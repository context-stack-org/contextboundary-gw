import { lookupName } from "../policy/catalog.js";
import { DurableObject } from "cloudflare:workers";
import { openDeferred, sealDeferred } from "./deferred-target.js";
import { checkCardTarget, freezeTargets } from "./targets.js";
import { appendEntry, appendUnsent, readExport } from "../audit/session-record.js";
import { approvalFor, approverAccess, recordHold } from "./approvals.js";
import { keyForGateway } from "../audit/approval-proof.js";
import { policyArtifactHash } from "../audit/receipts.js";
import policyData from "../policy/generated/data.json";
import { capabilityRecord, evaluateBoundary, identityRecord } from "../policy/evaluator.js";
import { applyDeclaredTransform, declaredTransforms, deferredCondition, resumeAction } from "../r4/transforms.js";
import { offCardMatches, stepApprovalMatches } from "./step-approval.js";
import { findSubjectTrigger } from "./subject-ledger.js";
import { namedSubjects } from "./subject-values.js";
import { canonicalize, sha256Hex } from "./canonical.js";
import {
  allowsEgressEndpoint,
  driftReviewThreshold,
  evaluateIntentEnvelope,
  safeTraceAction,
  validateIntentEnvelope
} from "./envelope.js";

export class IntentSession extends DurableObject {
  async closeForStop(generation, unsentTickets = []) {
    return this.ctx.storage.transaction(async txn => {
      const existing = await txn.get("emergency_stop");
      if (existing) return existing;
      const opened = !!await txn.get("state");
      const unsent = new Set(unsentTickets);
      let approvals = 0;
      for (const [key, row] of await txn.list({ prefix: "approval:request:" })) {
        if (row.closed_by_stop || row.statement?.decision === "decline"
          || (row.used && !unsent.has(row.admission_ticket))
          || (!unsent.has(row.admission_ticket) && row.statement && Date.parse(row.statement.end_time) <= Date.now())) continue;
        await txn.put(key, { ...row, closed_by_stop: generation });
        approvals += 1;
      }
      const deferred = await txn.get("deferred");
      if (deferred) {
        for (const [key, row] of Object.entries(deferred)) {
          if (row.status === "pending") deferred[key] = { ...row, status: "stopped" };
        }
        await txn.put("deferred", deferred);
      }
      const result = { generation, opened, approvals, stopped_at: new Date().toISOString() };
      await txn.put("emergency_stop", result);
      return result;
    });
  }

  async appendProof(entry) {
    return appendEntry(this.ctx.storage, entry);
  }

  async recordUnsent(authorisation) {
    return appendUnsent(this.ctx.storage, authorisation);
  }

  async exportProof(request) {
    return readExport(this.ctx.storage, request);
  }

  async consumeNonce({ nonce, timestamp }) {
    const nonceState = (await this.ctx.storage.get("nonce_state")) ?? { nonces: [] };
    const now = Date.now();
    const retained = nonceState.nonces.filter((entry) => entry.expires_at > now);
    if (retained.some((entry) => entry.nonce === nonce)) return { ok: false, reason: "replay_detected" };
    retained.push({ nonce, expires_at: Math.max(now, Date.parse(timestamp)) + 10 * 60_000 });
    await this.ctx.storage.put("nonce_state", { nonces: retained });
    return { ok: true };
  }

  async start({ identity, sessionId, envelope, openingTicket }) {
    const existing = await this.ctx.storage.get("state");
    if (existing) return { ok: false, reason: "session_already_frozen" };

    const validation = await validateIntentEnvelope(envelope, identity, sessionId);
    if (!validation.valid) return { ok: false, reason: validation.reason };

    const card = await freezeTargets(validation.envelope, policyData, this.env.BOUNDARY_SUBJECT_KEY);
    if (card.reason) return { ok: false, reason: card.reason };
    const state = {
      envelope: validation.envelope,
      ...(openingTicket ? { openingTicket } : {}),
      envelope_hash: validation.envelope.envelope_hash,
      ...(card.targets ? { targets: card.targets } : {}),
      prior_action_trace: [],
      envelope_drift_count: 0,
      envelope_drift_review: false
    };
    return this.ctx.storage.transaction(async txn => {
      if (await txn.get("emergency_stop")) return { ok: false, reason: "job_closed" };
      if (await txn.get("state")) return { ok: false, reason: "session_already_frozen" };
      await txn.put("state", state);
      return { ok: true, ...snapshot(state) };
    });
  }

  async abortOpening(ticket) {
    await this.ctx.storage.transaction(async txn => {
      const state = await txn.get("state");
      if (state?.openingTicket === ticket) await txn.delete("state");
    });
  }

  async approvalAccess({ statement, sessionId, receivedAt }) {
    const hash = await policyArtifactHash(policyData);
    return this.ctx.storage.transaction(async txn => {
      if (await txn.get("emergency_stop")) return null;
      return approverAccess(txn, statement, sessionId, receivedAt, this.env, policyData, hash, matchesFor);
    });
  }

  async recordApprovalHold({ request, receipt }) {
    const hash = await policyArtifactHash(policyData);
    return this.ctx.storage.transaction(async txn => {
      if (await txn.get("emergency_stop")) return { request: null, waiting: false };
      const state = await txn.get("state");
      return recordHold(txn, request, receipt, hash, tool => matchesFor(state, tool));
    });
  }

  async decide({ identityId, action, toolSession, subject, admissionTicket }) {
    return this.ctx.storage.transaction(async (txn) => {
      if (await txn.get("emergency_stop")) return { ok: false, reason: "job_closed" };
      const state = await txn.get("state");
      if (!state?.envelope) return { ok: false, reason: "no_envelope" };
      const evaluated = await evaluateAction(state, identityId, action, {
        subject: subject ?? requireSubject(action), targetKey: this.env.BOUNDARY_SUBJECT_KEY
      });
      const endpointAllowed = !toolSession
        || allowsEgressEndpoint(state.envelope.authorized, identityRecord(identityId)?.endpoint);
      if (toolSession && evaluated.matches && evaluated.result.decision === "step_up") {
        const policy_hash = await policyArtifactHash(policyData);
        const { approval, approvalDecidedAt, declined, endpointBlocked } = await approvalFor(txn,
          { session_id: toolSession, agent_id: identityId, policy_hash, admissionTicket, endpointAllowed }, action,
          deferredCondition(action) ? { ...evaluated, ordinary: null } : evaluated, this.env, policyData);
        if (endpointBlocked) return recordEndpointRefusal(txn, state, action, evaluated.ordinary);
        if (approval) {
          const reason = evaluated.matches.some(match => !match.subject && !match.step)
            ? "session_sequence_approved" : evaluated.matches.some(match => match.subject)
              ? "subject_sequence_approved" : "step_approved";
          evaluated.result = { ...evaluated.ordinary, reason, rule_id: "R3", approval };
          evaluated.approvalDecidedAt = approvalDecidedAt;
        } else if (declined) {
          evaluated.approvalDeclined = declined.role;
        } else if (evaluated.ordinary.decision === "allow" && !deferredCondition(action)
          && evaluated.matches.every(({ rule }) => rule.approvable === true)) {
          const role = evaluated.result.obligation.approver_role;
          let entries;
          try { entries = lookupName(JSON.parse(this.env.BOUNDARY_APPROVER_KEYS ?? "{}"), role); } catch {}
          if (Array.isArray(entries) && entries.some(entry => keyForGateway(this.env, policyData, role, entry?.key_id)))
            evaluated.approvalHold = {
              policy_hash, rules: evaluated.matches.map(({ rule }) => rule.id),
              ...(evaluated.subjectReview ? { reasons: evaluated.subjectReview } : {}),
              ...(evaluated.stepReview ? { step_rules: evaluated.stepReview } : {}),
              ...(evaluated.review ? { presentation: evaluated.review } : {})
            };

        }
      }
      if (!endpointAllowed && ["allow", "modify"].includes(evaluated.result.decision))
        return recordEndpointRefusal(txn, state, action, evaluated.result);
      const rule = evaluated.result.decision === "allow" && !evaluated.result.approval ? deferredCondition(action) : null;
      if (rule) {
        const token = crypto.randomUUID();
        const records = (await txn.get("deferred")) ?? {};
        records[token] = {
          status: "pending", identity_id: identityId, defer_rule: rule,
          ...((state.targets && Object.hasOwn(state.targets, action.capability)) || subject?.target
            ? { sealed_action: await sealDeferred(action, this.env.BOUNDARY_SUBJECT_KEY, state.envelope.session_id, token) }
            : { action }),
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

  async readDeferred({ resumeToken, identityId, condition }) {
    const records = (await this.ctx.storage.get("deferred")) ?? {};
    let record = lookupName(records, resumeToken);
    if (record?.status !== "pending" || record.identity_id !== identityId) return null;
    const state = await this.ctx.storage.get("state");
    try {
      record = await openDeferred(record, this.env.BOUNDARY_SUBJECT_KEY, state.envelope.session_id, resumeToken);
    } catch {
      return null;
    }
    const action = resumeAction(record, condition);
    return action ? { action, originalAction: record.action } : null;
  }

  async resume({ resumeToken, identityId, condition, subject }) {
    return this.ctx.storage.transaction(async (txn) => {
      if (await txn.get("emergency_stop")) return { ok: false, reason: "job_closed" };
      const state = await txn.get("state");
      if (!state?.envelope) return { ok: false, reason: "deferred_record_unavailable" };
      const deferred = (await txn.get("deferred")) ?? {};
      const record = lookupName(deferred, resumeToken);
      if (record?.status !== "pending" || record.identity_id !== identityId)
        return { ok: false, reason: "deferred_record_unavailable" };

      let opened;
      try {
        opened = await openDeferred(record, this.env.BOUNDARY_SUBJECT_KEY, state.envelope.session_id, resumeToken);
      } catch {
        return { ok: false, reason: "subject_record_unavailable" };
      }
      const action = resumeAction(opened, condition);
      if (!action) return {
        ok: false, reason: "resume_condition_unmet",
        r4Context: { resume_token: resumeToken, resulting_action_hash: await sha256Hex(canonicalize(opened.action)) }
      };

      const evaluated = await evaluateAction(state, identityId, action, {
        remediate: false, subject: subject ?? requireSubject(opened.action) ?? requireSubject(action),
        targetKey: this.env.BOUNDARY_SUBJECT_KEY, originalAction: opened.action
      });
      deferred[resumeToken] = { ...record, status: "resumed", resumed_at: new Date().toISOString(),
        resumed_decision: evaluated.result.decision };
      await txn.put("deferred", deferred);
      evaluated.result = { ...evaluated.result, resume_token: resumeToken, resumed_from: resumeToken };
      evaluated.r4Context = { resume_token: resumeToken, resulting_action_hash: await sha256Hex(canonicalize(action)) };
      evaluated.traceEventType = "deferred.resume";
      evaluated.drift = false;
      return recordDecision(txn, state, action, evaluated);
    });
  }

  async snapshot() {
    const state = await this.ctx.storage.get("state");
    return state ? { ok: true, ...snapshot(state) } : { ok: false, reason: "no_envelope" };
  }
}

function requireSubject(action) {
  const [subject] = namedSubjects(policyData, action);
  if (subject) return { reason: "subject_record_unavailable", label: subject.label };
}

async function evaluateAction(state, identityId, action, { remediate = true, subject, targetKey, originalAction } = {}) {
  async function evaluate(candidate, current = state) {
    const evaluated = evaluateIntentEnvelope({
      envelope: current.envelope, priorActionTrace: current.prior_action_trace, action: candidate,
      baseResult: await evaluateBoundary(identityId, candidate, current), capability: capabilityRecord(candidate.capability),
      identity: identityRecord(identityId), now: subject?.decidedAt
    });
    if (!evaluated.result.in_envelope) return evaluated;
    const target = await checkCardTarget(current, candidate, originalAction ?? (candidate === action ? null : action),
      policyData, targetKey);
    if (!target) return evaluated;
    if (target.onCard || ["allow", "modify", "defer"].includes(evaluated.result.decision)
      && policyData.approval_rules?.some(rule => offCardMatches(rule, candidate, target))) {
      return { ...evaluated, cardTarget: target };
    }
    const reason = target.reason ?? "envelope_violation:target";
    return { ...evaluated, subjectLabel: target.label,
      ...(reason === "envelope_violation:target" ? {
        stepEvidence: { capability: candidate.capability, card: "off_card", matches: [] }
      } : {}),
      result: {
      ...evaluated.result, decision: "deny", rule_id: "R3", reason, obligation: null, obligations: [],
      ...(reason === "envelope_violation:target" ? { in_envelope: false, envelope_failing_dimension: "target" } : {})
    } };
  }

  let evaluated = await evaluate(action);
  if (remediate && evaluated.result.decision === "deny") {
    let traceState = state;
    for (const transform of declaredTransforms(evaluated.result)) {
      const transformed = await applyDeclaredTransform(action, transform);
      if (!transformed || transformed.action.type !== action.type || transformed.action.capability !== action.capability) continue;
      const candidate = await evaluate(transformed.action, traceState);
      // Non-invocation transform attempts historically consumed budget. Preserve
      // those entries in the same transaction, while each invoke gets one entry.
      if (action.type !== "invoke") traceState = appendTrace(traceState, transformed.action, candidate);
      if (candidate.result.decision !== "allow") continue;
      evaluated = { ...candidate, executionAction: transformed.action, r4Context: transformed,
        ...(traceState !== state ? { recordedState: traceState } : {}),
        result: { ...candidate.result, decision: "modify", rule_id: "R4", reason: "transform_applied",
          transform_id: transformed.transform_id, original_action_hash: transformed.original_action_hash,
          resulting_action_hash: transformed.resulting_action_hash } };
      break;
    }
    if (evaluated.result.decision === "deny" && traceState !== state)
      evaluated = { ...await evaluate(action, traceState), traceState };
  }

  if (action.type !== "invoke" || !["allow", "modify", "defer"].includes(evaluated.result.decision)) return evaluated;
  const sessionMatch = matchSessionRule(policyData.session_rules ?? [], state.prior_action_trace, action.capability);
  const sessionMatches = sessionMatch?.matches ?? [];
  const subjectDecidedAt = subject?.decidedAt === undefined ? undefined : new Date(subject.decidedAt).toISOString();
  const subjectEventId = subject?.eventId;
  if (subject?.reason && !sessionMatches.some(({ rule }) => rule.outcome === "deny")) {
    const { transform_id, original_action_hash, resulting_action_hash, ...base } = evaluated.result;
    return { ...evaluated, result: { ...base, decision: "deny", reason: subject.reason, rule_id: "R3",
      obligation: null, obligations: [] }, subjectLabel: subject.label };
  }
  const subjectMatches = subject?.history ? (policyData.subject_rules ?? []).flatMap(rule => {
    if (rule.subject !== subject.id) return [];
    const earlier = findSubjectTrigger(rule, subject.history, action.capability, subject.decidedAt);
    if (!earlier) return [];
    const trigger = {
      subject_event_id: earlier.eventId, capability: earlier.capability,
      timestamp: new Date(earlier.decidedAt).toISOString(), same_session: earlier.sessionTag === subject.sessionTag
    };
    return [{ rule, trigger, subject: true, label: subject.label, differentAgent: earlier.identityTag !== subject.identityTag }];
  }) : [];
  const earlierMatches = [...sessionMatches, ...subjectMatches];
  const stepMatches = stepApprovalMatches(policyData, action, subject, evaluated.cardTarget);
  const matches = [...earlierMatches, ...stepMatches];
  const match = earlierMatches.find(({ rule }) => rule.outcome === "deny") ?? matches[0];
  const stepEvidence = evaluated.cardTarget || policyData.approval_rules?.some(rule => rule.capabilities.includes(action.capability))
    ? { capability: action.capability, matches: matches.map(({ rule }) => rule.id),
      ...(evaluated.cardTarget ? { card: evaluated.cardTarget.onCard ? "on_card" : "off_card" } : {}) }
    : undefined;
  if (!match) return { ...evaluated, subjectDecidedAt, subjectEventId, stepEvidence };

  const { rule, trigger } = match;
  const reason = match.step ? match.reason : match.subject ? "subject_sequence" : "session_sequence";
  const obligation = rule.outcome === "step_up" ? {
    approval_required: true, approver_role: identityRecord(identityId).accountable_owner,
    reason, rule_id: "R3"
  } : null;
  const { transform_id, original_action_hash, resulting_action_hash, ...base } = evaluated.result;
  const subjectReview = subjectMatches.length || stepMatches.length && earlierMatches.length
    ? earlierMatches.map(item => item.subject ? {
    capability: item.trigger.capability, timestamp: item.trigger.timestamp, label: item.label,
    same_session: item.trigger.same_session, different_agent: item.differentAgent
  } : { capability: item.trigger.action.capability, same_session: true }) : undefined;
  return {
    matches, ordinary: evaluated.result, subjectDecidedAt, subjectEventId, subjectReview, stepEvidence,
    review: approvalPresentation(action.capability, stepMatches, subject, evaluated.cardTarget),
    ...(stepMatches.length ? {
      stepReview: stepMatches.map(({ rule, reason }) => ({ id: rule.id, reason, ...(rule.subject ? { subject: rule.subject } : {}),
        ...(rule.when === "new_target" ? { known_for_days: rule.known_for_days ?? 90 } : {}) })),
      incompleteApproval: evaluated.result.decision === "defer" || Boolean(deferredCondition(action))
    } : {}),
    result: { ...base, decision: rule.outcome, rule_id: "R3", reason, obligation,
      ...(match.step ? { approval_rule_id: rule.id } : match.subject
        ? { subject_rule_id: rule.id } : { session_rule_id: rule.id }),
      obligations: obligation ? [obligation] : [] },
    ...(match.subject ? { subjectTrigger: trigger, subjectLabel: match.label }
      : match.step ? {} : { sessionTrigger: { seq: trigger.seq, capability: trigger.action.capability } }),
    traceEventType: "invoke", drift: evaluated.drift
  };
}

function approvalPresentation(capability, stepMatches, subject, card) {
  if (!stepMatches.length && !subject?.target && !card) return undefined;
  const declared = (policyData.subjects ?? []).filter(item => Object.hasOwn(item.from, capability));
  const subjectId = card?.subject ?? subject?.id ?? stepMatches.find(item => item.rule.subject)?.rule.subject;
  const displaySubject = subjectId ? declared.find(item => item.id === subjectId)
    : declared.length === 1 ? declared[0] : undefined;
  const newRule = stepMatches.find(item => item.reason === "new_target")?.rule;
  const status = card?.onCard === false ? { kind: "off_card" }
    : newRule ? { kind: "new", days: newRule.known_for_days ?? 90 }
      : Number.isFinite(subject?.lastApprovedAt) ? { kind: "known", date: new Date(subject.lastApprovedAt).toISOString() }
        : undefined;
  const description = capabilityRecord(capability)?.description;
  return {
    ...(typeof description === "string" && description ? { description } : {}),
    ...(displaySubject ? { target: { label: displaySubject.label, path: displaySubject.from[capability] } } : {}),
    ...(status ? { status } : {})
  };
}

function matchesFor(state, tool) {
  return collectSessionRules(policyData.session_rules ?? [], state?.prior_action_trace ?? [], tool);
}

function collectSessionRules(rules, trace, capability) {
  return rules.flatMap(rule => {
    if (!rule.then.includes(capability)) return [];
    const trigger = trace.find(entry => entry.action?.type === "invoke"
      && ["allow", "modify"].includes(entry.decision) && rule.first.includes(entry.action.capability));
    return trigger ? [{ rule, trigger }] : [];
  });
}

function matchSessionRule(rules, trace, capability) {
  const matches = collectSessionRules(rules, trace, capability);
  const match = matches.find(({ rule }) => rule.outcome === "deny") ?? matches[0];
  return match ? { ...match, matches } : null;
}

function recordEndpointRefusal(txn, state, action, base) {
  return recordDecision(txn, state, action, {
    result: { ...base, decision: "deny", rule_id: "R3", reason: "envelope_violation:endpoint",
      in_envelope: false, envelope_failing_dimension: "endpoint", obligation: null, obligations: [] },
    traceEventType: "invoke", drift: true
  });
}

async function recordDecision(txn, state, action, evaluated) {
  const { result, sessionTrigger, executionAction, r4Context, approvalHold, approvalDeclined, approvalDecidedAt } = evaluated;
  if (evaluated.subjectEventId && ["allow", "modify"].includes(result.decision))
    result.subject_event_id = evaluated.subjectEventId;
  const { subjectTrigger, subjectLabel, subjectDecidedAt } = evaluated;
  const next = evaluated.recordedState ?? appendTrace(evaluated.traceState ?? state, action, evaluated);
  await txn.put("state", next);
  return { ok: true, result, sessionTrigger, executionAction, r4Context, approvalHold, approvalDeclined, approvalDecidedAt,
    subjectTrigger, subjectLabel, subjectDecidedAt, stepEvidence: evaluated.stepEvidence,
    incompleteApproval: evaluated.incompleteApproval, ...snapshot(next) };
}

function appendTrace(state, action, evaluated) {
  const { result } = evaluated;
  const driftCount = state.envelope_drift_count + (evaluated.drift ? 1 : 0);
  return {
    ...state,
    prior_action_trace: [...state.prior_action_trace, {
      seq: state.prior_action_trace.length, event_type: evaluated.traceEventType,
      action: safeTraceAction(action), decision: result.decision, rule_id: result.rule_id, reason: result.reason,
      ...(evaluated.subjectDecidedAt ? { timestamp: evaluated.subjectDecidedAt } : {}),
      ...(result.subject_event_id ? { subject_event_id: result.subject_event_id } : {}),
      ...(result.subject_rule_id ? { subject_rule_id: result.subject_rule_id } : {}),
      ...(result.approval_rule_id ? { approval_rule_id: result.approval_rule_id } : {}),
      ...(result.session_rule_id ? { session_rule_id: result.session_rule_id } : {}),
      ...(result.resume_token ? { resume_token: result.resume_token } : {})
    }],
    envelope_drift_count: driftCount,
    envelope_drift_review: state.envelope_drift_review || driftCount >= driftReviewThreshold(state.envelope)
  };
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
