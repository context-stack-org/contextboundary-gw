import { DurableObject } from "cloudflare:workers";
import policyData from "../policy/generated/data.json";
import { capabilityRecord, evaluateBoundary, identityRecord } from "../policy/evaluator.js";
import { applyDeclaredTransform, declaredTransforms, deferredCondition, resumeAction } from "../r4/transforms.js";
import { canonicalize, sha256Hex } from "./canonical.js";
import {
  driftReviewThreshold,
  evaluateIntentEnvelope,
  safeTraceAction,
  validateIntentEnvelope
} from "./envelope.js";

export class IntentSession extends DurableObject {
  async consumeNonce({ nonce, timestamp }) {
    const nonceState = (await this.ctx.storage.get("nonce_state")) ?? { nonces: [] };
    const now = Date.now();
    const retained = nonceState.nonces.filter((entry) => entry.expires_at > now);
    if (retained.some((entry) => entry.nonce === nonce)) return { ok: false, reason: "replay_detected" };
    retained.push({ nonce, expires_at: Math.max(now, Date.parse(timestamp)) + 10 * 60_000 });
    await this.ctx.storage.put("nonce_state", { nonces: retained });
    return { ok: true };
  }

  async start({ identity, sessionId, envelope }) {
    const existing = await this.ctx.storage.get("state");
    if (existing) return { ok: false, reason: "session_already_frozen" };

    const validation = await validateIntentEnvelope(envelope, identity, sessionId);
    if (!validation.valid) return { ok: false, reason: validation.reason };

    const state = {
      envelope: validation.envelope,
      envelope_hash: validation.envelope_hash,
      prior_action_trace: [],
      envelope_drift_count: 0,
      envelope_drift_review: false
    };
    await this.ctx.storage.put("state", state);
    return { ok: true, ...snapshot(state) };
  }

  async decide({ identityId, action, discoveryView = false }) {
    return this.ctx.storage.transaction(async (txn) => {
      const state = await txn.get("state");
      if (!state?.envelope) return { ok: false, reason: "no_envelope" };
      const evaluated = discoveryView
        ? { result: await evaluateBoundary(identityId, action), traceEventType: "discover", drift: false }
        : await evaluateAction(state, identityId, action);
      const rule = evaluated.result.decision === "allow" ? deferredCondition(action) : null;
      if (rule) {
        const token = crypto.randomUUID();
        const records = (await txn.get("deferred")) ?? {};
        records[token] = {
          status: "pending", identity_id: identityId, action, defer_rule: rule,
          created_at: new Date().toISOString()
        };
        await txn.put("deferred", records);
        evaluated.result = { ...evaluated.result, decision: "defer", rule_id: "R4", reason: rule.id,
          resume_token: token, defer_reason: rule.id };
        evaluated.r4Context = { resume_token: token, defer_reason: rule.id };
        evaluated.traceEventType = "defer";
        evaluated.drift = false;
      }
      return recordDecision(txn, state, action, evaluated);
    });
  }

  async resume({ resumeToken, identityId, condition }) {
    return this.ctx.storage.transaction(async (txn) => {
      const state = await txn.get("state");
      if (!state?.envelope) return { ok: false, reason: "deferred_record_unavailable" };
      const deferred = (await txn.get("deferred")) ?? {};
      const pending = deferred[resumeToken];
      const record = pending?.status === "pending" && pending.identity_id === identityId ? pending : null;
      const action = resumeAction(record, condition);
      let evaluated;
      if (action) {
        evaluated = await evaluateAction(state, identityId, action);
        deferred[resumeToken] = { ...record, status: "resumed", resumed_at: new Date().toISOString(),
          resumed_decision: evaluated.result.decision };
        await txn.put("deferred", deferred);
        evaluated.result = { ...evaluated.result, resumed_from: resumeToken };
      } else {
        evaluated = { result: { decision: "deny", rule_id: "R4",
          reason: record ? "resume_condition_unmet" : "deferred_record_unavailable",
          obligations: [], obligation: null, effective_tier: identityRecord(identityId)?.autonomy_tier ?? null,
          egress_tier_seen: null, detector_id: null, in_envelope: false,
          envelope_failing_dimension: record ? "resume_condition_unmet" : "deferred_record_unavailable" }, drift: false };
      }
      evaluated.result = { ...evaluated.result, resume_token: resumeToken };
      evaluated.r4Context = { ...evaluated.r4Context, resume_token: resumeToken,
        ...((action || record) ? { resulting_action_hash: await sha256Hex(canonicalize(action ?? record.action)) } : {}) };
      evaluated.traceEventType = "deferred.resume";
      evaluated.drift = false;
      return recordDecision(txn, state, action ?? record?.action ?? { type: "deferred.resume" }, evaluated);
    });
  }
}

async function evaluateAction(state, identityId, action) {
  async function evaluate(candidate) {
    return evaluateIntentEnvelope({
      envelope: state.envelope, priorActionTrace: state.prior_action_trace, action: candidate,
      baseResult: await evaluateBoundary(identityId, candidate, state), capability: capabilityRecord(candidate.capability)
    });
  }

  let evaluated = await evaluate(action);
  if (evaluated.result.decision === "deny") {
    for (const transform of declaredTransforms(evaluated.result)) {
      const transformed = await applyDeclaredTransform(action, transform);
      if (!transformed || transformed.action.type !== action.type || transformed.action.capability !== action.capability) continue;
      const candidate = await evaluate(transformed.action);
      if (candidate.result.decision !== "allow") continue;
      evaluated = { ...candidate, executionAction: transformed.action, r4Context: transformed,
        result: { ...candidate.result, decision: "modify", rule_id: "R4", reason: "transform_applied",
          transform_id: transformed.transform_id, original_action_hash: transformed.original_action_hash,
          resulting_action_hash: transformed.resulting_action_hash } };
      break;
    }
  }

  if (action.type !== "invoke" || !["allow", "modify", "defer"].includes(evaluated.result.decision)) return evaluated;
  const match = matchSessionRule(policyData.session_rules ?? [], state.prior_action_trace, action.capability);
  if (!match) return evaluated;
  const { rule, trigger } = match;
  const obligation = rule.outcome === "step_up" ? {
    approval_required: true, approver_role: identityRecord(identityId).accountable_owner,
    reason: "session_sequence", rule_id: "R3"
  } : null;
  const { transform_id, original_action_hash, resulting_action_hash, ...base } = evaluated.result;
  return {
    result: { ...base, decision: rule.outcome, rule_id: "R3", reason: "session_sequence",
      session_rule_id: rule.id, obligation, obligations: obligation ? [obligation] : [] },
    sessionTrigger: { seq: trigger.seq, capability: trigger.action.capability },
    traceEventType: "invoke", drift: evaluated.drift
  };
}

function matchSessionRule(rules, trace, capability) {
  let firstStepUp = null;
  for (const rule of rules) {
    if (!rule.then.includes(capability)) continue;
    const trigger = trace.find(entry => entry.action?.type === "invoke"
      && ["allow", "modify"].includes(entry.decision) && rule.first.includes(entry.action.capability));
    if (!trigger) continue;
    if (rule.outcome === "deny") return { rule, trigger };
    firstStepUp ??= { rule, trigger };
  }
  return firstStepUp;
}

async function recordDecision(txn, state, action, evaluated) {
  const { result, sessionTrigger, executionAction, r4Context } = evaluated;
  const driftCount = state.envelope_drift_count + (evaluated.drift ? 1 : 0);
  const next = {
    ...state,
    prior_action_trace: [...state.prior_action_trace, {
      seq: state.prior_action_trace.length, event_type: evaluated.traceEventType,
      action: safeTraceAction(action), decision: result.decision, rule_id: result.rule_id, reason: result.reason,
      ...(result.session_rule_id ? { session_rule_id: result.session_rule_id } : {}),
      ...(result.resume_token ? { resume_token: result.resume_token } : {})
    }],
    envelope_drift_count: driftCount,
    envelope_drift_review: state.envelope_drift_review || driftCount >= driftReviewThreshold(state.envelope)
  };
  await txn.put("state", next);
  return { ok: true, result, sessionTrigger, executionAction, r4Context, ...snapshot(next) };
}

function snapshot(state) {
  return {
    envelope: state.envelope,
    envelope_hash: state.envelope_hash,
    prior_action_trace: state.prior_action_trace,
    envelope_drift_count: state.envelope_drift_count,
    envelope_drift_review: state.envelope_drift_review
  };
}
