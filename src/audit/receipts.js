import { lookupName } from "../policy/catalog.js";
import { approvalKey, matchesApprovedEvent, verifyStatement } from "./approval-proof.js";
import { canonicalize, hashIntentEnvelope, safeIntentEnvelope, sha256Hex } from "../intent/canonical.js";
import { actionCommitment, verifyAgentReceiptEvent } from "../identity/signatures.js";
import { signGatewaySeal, verifyGatewaySeal } from "../identity/gateway-key.js";

import { approvalRulesCover, replayDecision, authorityPath, verifyStepEvidence } from "./replay.js";

const GENESIS_PREFIX = "cb-audit-genesis";

export async function createSealedReceipt({ sessionId = crypto.randomUUID(), identity, action, result, policyHash, retention, gatewayKey, envelopeContext = null, agentAuth = null, r4Context = null, derivedEgress = null }) {
  if (!gatewayKey) throw new Error("GATEWAY_ED25519_PRIVATE_JWK is required to issue an R6 receipt");
  const timestamp = new Date().toISOString();
  const sessionSpanId = crypto.randomUUID();
  const base = {
    session_id: sessionId,
    hash_alg: "sha-256",
    agent_id: identity?.id ?? null,
    accountable_owner: identity?.accountable_owner ?? null,
    tier_in_force: identity?.autonomy_tier ?? null,
    policy_hash: policyHash,
    timestamp
  };
  const envelope = envelopeContext?.envelope ? safeIntentEnvelope(envelopeContext.envelope) : null;
  const start = await hashEvent({
    ...base, span_id: sessionSpanId, parent_span_id: null, seq: 0, event_type: "session.start",
    prev_hash: await genesisHash(sessionId, policyHash), action: { type: "session.start" }, decision: "allow", rule_id: "R1", reason: "session_opened",
    egress_tier_seen: null, detector_id: null, obligation: null, replay_inputs: {},
    ...(envelope ? { envelope_hash: envelopeContext.envelope_hash, declared_by: envelope.declared_by, expires_at: envelope.limits?.expires_at ?? null } : {})
  });
  const decidedAt = envelopeContext?.subjectDecidedAt ?? envelopeContext?.approvalDecidedAt;
  const decision = await hashEvent({
    ...base, ...(decidedAt ? { timestamp: decidedAt } : {}), span_id: crypto.randomUUID(), seq: 1, event_type: eventTypeFor(action), prev_hash: start.event_hash, parent_span_id: sessionSpanId,
    action: await actionCommitment(action), decision: result.decision, rule_id: result.rule_id, reason: result.reason,
    egress_tier_seen: result.egress_tier_seen ?? null, detector_id: result.detector_id ?? null, obligation: result.obligation ?? null,
    replay_inputs: replayInputs(action, result, envelopeContext?.sessionTrigger, envelopeContext?.subjectTrigger, envelopeContext?.stepEvidence), in_envelope: result.in_envelope === true, envelope_failing_dimension: result.envelope_failing_dimension ?? null,
    ...(result.reason === "session_sequence" ? { session_rule_id: result.session_rule_id } : {}),
    ...(result.reason === "subject_sequence" ? { subject_rule_id: result.subject_rule_id } : {}),
    ...(result.approval_rule_id ? { approval_rule_id: result.approval_rule_id } : {}),
    ...(result.subject_event_id ? { subject_event_id: result.subject_event_id } : {}),
    ...(["session_sequence_approved", "subject_sequence_approved", "step_approved"].includes(result.reason) ? { approval: result.approval } : {}),
    ...(result.spentApproval ? { spent_approval: result.spentApproval } : {}),
    agent_sig: agentAuth?.agent_sig ?? null, agent_key_id: agentAuth?.agent_key_id ?? null, nonce: agentAuth?.nonce ?? null,
    agent_timestamp: agentAuth?.timestamp ?? null, agent_seq: agentAuth?.seq ?? null,
    ...(r4Context?.original_action_hash ? { original_action_hash: r4Context.original_action_hash } : {}),
    ...(r4Context?.transform_id ? { transform_id: r4Context.transform_id } : {}),
    ...(r4Context?.resulting_action_hash ? { resulting_action_hash: r4Context.resulting_action_hash } : {}),
    ...(r4Context?.resume_token ? { resume_token: r4Context.resume_token } : {}),
    ...(r4Context?.defer_reason ? { defer_reason: r4Context.defer_reason } : {})
  });
  const intermediate = [start, decision];
  if (derivedEgress) {
    if (action.type !== "invoke" || !["allow", "modify"].includes(result.decision) || !agentAuth?.ok
      || derivedEgress.action.type !== "egress" || derivedEgress.action.capability !== action.capability)
      throw new Error("Derived egress requires an authorized parent invoke");
    const { action: egressAction, result: egressResult, r4Context: egressContext } = derivedEgress;
    intermediate.push(await hashEvent({
      ...base, timestamp: new Date().toISOString(), span_id: crypto.randomUUID(),
      seq: intermediate.length, event_type: "egress", prev_hash: decision.event_hash, parent_span_id: decision.span_id,
      action: await actionCommitment(egressAction), decision: egressResult.decision, rule_id: egressResult.rule_id, reason: egressResult.reason,
      egress_tier_seen: egressResult.egress_tier_seen ?? null, detector_id: egressResult.detector_id ?? null, obligation: egressResult.obligation ?? null,
      replay_inputs: replayInputs(egressAction, egressResult), in_envelope: egressResult.in_envelope === true,
      envelope_failing_dimension: egressResult.envelope_failing_dimension ?? null,
      agent_sig: null, agent_key_id: null, nonce: null, agent_timestamp: null, agent_seq: null,
      ...(egressContext?.original_action_hash ? { original_action_hash: egressContext.original_action_hash } : {}),
      ...(egressContext?.transform_id ? { transform_id: egressContext.transform_id } : {}),
      ...(egressContext?.resulting_action_hash ? { resulting_action_hash: egressContext.resulting_action_hash } : {})
    }));
  }
  if (result.envelope_amendment_required) {
    intermediate.push(await hashEvent({
      ...base, span_id: crypto.randomUUID(), seq: intermediate.length, event_type: "envelope.amend", prev_hash: intermediate.at(-1).event_hash, parent_span_id: sessionSpanId,
      action: { type: "envelope.amend" }, decision: "step_up", rule_id: "R3", reason: "envelope_amendment_required",
      egress_tier_seen: null, detector_id: null, obligation: result.obligation ?? null, replay_inputs: {},
      old_envelope_hash: envelopeContext?.envelope_hash ?? null, new_envelope_hash: null, amendment_status: "approval_required"
    }));
  }
  const sealDraft = await hashEvent({
    ...base, span_id: crypto.randomUUID(), seq: intermediate.length, event_type: "session.seal", prev_hash: intermediate.at(-1).event_hash,
    parent_span_id: sessionSpanId, action: { type: "session.seal" }, decision: "allow", rule_id: "R1", reason: "session_sealed",
    egress_tier_seen: null, detector_id: null, obligation: null, replay_inputs: {}, event_count: intermediate.length,
    sealed_final_hash: intermediate.at(-1).event_hash, retention, seal_alg: "ed25519", gateway_key_id: gatewayKey.key_id
  });
  const seal = { ...sealDraft, seal_sig: await signGatewaySeal(gatewayKey, withoutHashAndSignature(sealDraft)) };
  return { version: "contextboundary-audit/v1", ...(envelope ? { intent_envelope: envelope } : {}), events: [...intermediate, seal] };
}

export async function policyArtifactHash(policyData) {
  return sha256Hex(canonicalize(policyData));
}

export async function verifyReceipt(receipt, publicKeys) {
  const events = receipt?.events;
  if (!Array.isArray(events) || events.length < 2) return invalid("gap_detected", "receipt has no complete event sequence");
  const sessionId = events[0]?.session_id;
  const policyHash = events[0]?.policy_hash;
  if (!sessionId || !policyHash) return invalid("event_altered", "session_id and policy_hash are required");
  if (receipt.intent_envelope) {
    const envelopeHash = await hashIntentEnvelope(receipt.intent_envelope);
    if (events[0]?.envelope_hash !== envelopeHash) return invalid("envelope_tampered", "frozen envelope hash does not match");
    if (events[0]?.declared_by !== receipt.intent_envelope.declared_by || events[0]?.expires_at !== receipt.intent_envelope.limits?.expires_at) return invalid("envelope_tampered", "receipt envelope metadata does not match");
  }

  const seenNonces = new Set();
  const verifiedEvents = [];
  for (let index = 0; index < events.length; index += 1) {
    const event = events[index];
    if (event.seq !== index) return invalid("gap_detected", `expected seq ${index}, found ${event.seq}`);
    if (event.session_id !== sessionId) return invalid("event_altered", "events belong to different sessions");
    if (event.policy_hash !== policyHash) return invalid("policy_substituted", "events use different policy hashes");
    if (requiresAgentSignature(event) && event.rule_id === "E1") {
      if (event.decision !== "deny" || !["identity_unverified","replay_detected"].includes(event.reason) || event.agent_sig != null)
        return invalid("agent_sig_invalid", "E1 must be a pre-rule denial without agent signature");
      verifiedEvents.push({seq:event.seq,agent_authenticated:false});
    } else if (requiresAgentSignature(event) && event.event_type === "egress" && event.agent_sig == null) {
      // A response classification is made by the gateway, not requested by the agent.
      // Require the immediately preceding, authenticated, allowed invoke in this same request chain.
      const parent = events[index - 1];
      const parentVerified = verifiedEvents.some(e => e.seq === parent?.seq && e.agent_authenticated);
      if (index !== 2 || events.length !== 4 || events[0]?.event_type !== "session.start" || !parentVerified
        || parent?.event_type !== "invoke" || parent.action?.type !== "invoke" || !["allow", "modify"].includes(parent.decision)
        || event.parent_span_id !== parent.span_id || event.agent_id !== parent.agent_id
        || event.action?.type !== "egress" || event.action.capability !== parent.action.capability
        || event.accountable_owner !== parent.accountable_owner || event.tier_in_force !== parent.tier_in_force
        || [event.agent_key_id, event.nonce, event.agent_timestamp, event.agent_seq].some(value => value != null))
        return invalid("agent_sig_invalid", "gateway-derived egress has no verified parent invoke");
      verifiedEvents.push({ seq:event.seq, agent_authenticated:false });
    } else if (requiresAgentSignature(event)) {
      if (!event.agent_sig || !event.agent_key_id || !event.nonce || !Number.isInteger(event.agent_seq) || !event.agent_timestamp) return invalid("agent_sig_invalid", "decision event is missing agent signature evidence");
      if (seenNonces.has(event.nonce)) return invalid("replay_detected", "receipt reuses an agent nonce");
      seenNonces.add(event.nonce);
      const agentVerified = await verifyAgentReceiptEvent(event, publicKeys?.agent_keys);
      if (!agentVerified.ok) return invalid(agentVerified.code, "agent signature does not verify against the registered public key");
      verifiedEvents.push({seq:event.seq,agent_authenticated:true});
    }
    const expectedHash = await sha256Hex(canonicalize(withoutHashAndSignature(event)));
    if (event.event_hash !== expectedHash) return invalid("event_altered", `event ${index} hash does not match`);
    const expectedPrev = index === 0 ? await genesisHash(sessionId, policyHash) : events[index - 1].event_hash;
    if (event.prev_hash !== expectedPrev) return invalid("chain_broken", `event ${index} does not link to its predecessor`);
  }

  const seal = events.at(-1);
  if (seal.event_type !== "session.seal" || !seal.retention?.expires_at || seal.seal_alg !== "ed25519" || !seal.gateway_key_id || !seal.seal_sig) return invalid("seal_sig_invalid", "terminal Ed25519 seal is incomplete");
  if (seal.event_count !== events.length - 1 || seal.sealed_final_hash !== events.at(-2).event_hash) return invalid("seal_sig_invalid", "seal count or final hash does not match");
  const gatewayPublicKey = lookupName(publicKeys?.gateway_keys, seal.gateway_key_id);
  if (!gatewayPublicKey || !(await verifyGatewaySeal(gatewayPublicKey, withoutHashAndSignature(seal), seal.seal_sig))) return invalid("seal_sig_invalid", "gateway Ed25519 seal does not verify");
  return { valid: true, code: "intact", event_count: events.length, events: verifiedEvents };
}

export async function replayReceipt(receipt, publicKeys, artifact) {
  const verified = await verifyReceipt(receipt, publicKeys);
  if (!verified.valid) return verified;
  if (!artifact || await policyArtifactHash(artifact) !== receipt.events[0].policy_hash)
    return invalid("policy_substituted", "supplied policy artifact differs from recorded hash");
  const path = [];
  for (const event of receipt.events.filter(requiresAgentSignature)) {
    if (event.rule_id === "E1") continue;
    const evidence = event.replay_inputs?.step_evidence;
    if (evidence && !verifyStepEvidence(event, artifact, receipt.intent_envelope))
      return invalid("log_policy_divergence", "The recorded approval rule or card evidence does not match the policy.");
    if (event.reason === "approval_spent_not_sent" && event.spent_approval) {
      const statement = event.spent_approval;
      const key = approvalKey(publicKeys?.approver_keys, statement.role, statement.key_id);
      if (!key) return invalid("replay_insufficient", "The approver key is missing.");
      if (event.decision !== "deny" || !matchesApprovedEvent(statement, { ...event, decision: "allow" })
        || !await verifyStatement(statement, key)
        || !approvalRulesCover({ ...event, reason: "step_approved", approval: statement }, artifact, true))
        return invalid("log_policy_divergence", "The spent approval does not match this action or policy.");
      path.push(authorityPath(event));
      continue;
    }
    if (event.action?.type === "deferred.resume" && Object.hasOwn(event, "approval"))
      return invalid("log_policy_divergence", "An approval cannot authorise a resumption.");
    if (event.reason !== "subject_sequence" && Object.hasOwn(event, "subject_rule_id"))
      return invalid("log_policy_divergence", "The event carries an unexpected subject rule.");
    if (["session_sequence_approved", "subject_sequence_approved", "step_approved"].includes(event.reason)) {
      const approval = event.approval;
      const key = approvalKey(publicKeys?.approver_keys, approval?.role, approval?.key_id);
      if (!approval || !key) return invalid("replay_insufficient", "The approval statement or approver key is missing.");
      if (!matchesApprovedEvent(approval, event) || !await verifyStatement(approval, key)
        || !approvalRulesCover(event, artifact))
        return invalid("log_policy_divergence", "The recorded approval does not match this action or policy.");
      path.push(authorityPath(event));
      continue;
    }
    const expected = replayDecision(event, artifact);
    if (!expected) return invalid("replay_insufficient", "recorded evidence is insufficient for policy replay");
    if (event.decision !== expected.decision || event.rule_id !== expected.rule_id)
      return invalid("log_policy_divergence", "recorded decision does not replay under the supplied policy");
    path.push(authorityPath(event));
  }
  return {valid:true,code:"equivalent",authority_path:path};
}
export { canonicalize };

async function hashEvent(event) {
  return { ...event, event_hash: await sha256Hex(canonicalize(withoutHashAndSignature(event))) };
}

function withoutHashAndSignature(event) {
  const { event_hash, seal_sig, ...unsigned } = event;
  return unsigned;
}

function replayInputs(action, result, sessionTrigger, subjectTrigger, stepEvidence) {
  return { crossing_egress_tier: action?.crossing_egress_tier ?? null, payload_egress_tier: action?.payload_egress_tier ?? null,
    detector_firings: result?.detector_id ? [result.detector_id] : [],
    ...(stepEvidence ? { step_evidence: stepEvidence } : {}),
    ...(result.reason === "session_sequence" && sessionTrigger ? { session_trigger: sessionTrigger } : {}),
    ...(result.reason === "subject_sequence" && subjectTrigger ? {
      subject_trigger: {
        subject_event_id: subjectTrigger.subject_event_id,
        capability: subjectTrigger.capability,
        timestamp: subjectTrigger.timestamp,
        same_session: subjectTrigger.same_session
      }
    } : {}) };
}

function eventTypeFor(action) {
  if (action?.type === "continuity") return "reroute";
  return ["discover", "invoke", "egress", "reroute"].includes(action?.type) ? action.type : "invoke";
}

function requiresAgentSignature(event) {
  return !["session.start", "session.seal", "envelope.amend"].includes(event?.event_type);
}

async function genesisHash(sessionId, policyHash) {
  return sha256Hex(`${GENESIS_PREFIX}${sessionId}${policyHash}`);
}

function invalid(code, message) {
  return { valid: false, code, message };
}
