import { lookupName, ordinalFor } from "../policy/catalog.js";
import { subjectMatches } from "../intent/subject-ledger.js";

const stepReasons = { always: "step_approval", new_target: "new_target", off_card_target: "off_card_target" };

function scopedRules(artifact, capability) {
  return [
    ...(artifact.session_rules ?? []).filter(rule => rule.then.includes(capability)),
    ...(artifact.subject_rules ?? []).filter(rule =>
      rule.then.includes(capability) || rule.any_order === true && rule.first.includes(capability)),
    ...(artifact.approval_rules ?? []).filter(rule => rule.capabilities.includes(capability))
  ];
}

function sameOrder(left, right) {
  return left.length === right.length && left.every((id, index) => id === right[index]);
}

export function verifyStepEvidence(event, artifact, envelope) {
  const { matches, capability, card } = event.replay_inputs.step_evidence;
  const resumed = event.action?.type === "deferred.resume";
  if ((resumed && !event.resulting_action_hash) || (!resumed && (event.action?.type !== "invoke"
    || event.action.capability !== capability)) || !Object.hasOwn(artifact.capabilities, capability)
    || !Array.isArray(matches) || (card !== undefined && (!["on_card", "off_card"].includes(card)
      || !envelope?.authorized?.targets?.commitment))) return false;
  const rules = scopedRules(artifact, capability);
  if (!sameOrder(matches, rules.filter(rule => matches.includes(rule.id)).map(rule => rule.id))) return false;
  const first = rules.find(rule => rule.id === matches[0]);
  if (Object.values(stepReasons).includes(event.reason))
    return first?.id === event.approval_rule_id && stepReasons[first?.when] === event.reason
      && (event.reason !== "off_card_target" || card === "off_card");
  if (event.reason === "envelope_violation:target") return card === "off_card" && matches.length === 0;
  if (event.decision === "allow" && !event.approval && rules.some(rule => rule.when === "always")) return false;
  return true;
}

// Independent policy replay consumes classifications and policy evidence, never raw payload.
export function replayDecision(event, artifact) {
  const action = event.action;
  const identity = lookupName(artifact.identities, event.agent_id);
  const cap = lookupName(artifact.capabilities, action?.capability);
  const inputs = event.replay_inputs;
  const result = (decision, rule_id) => ({ decision, rule_id });
  if (event.rule_id === "E1") return null; // Cryptographic, not policy replay.
  if (["subject_unreadable", "subject_record_unavailable"].includes(event.reason)) return null;
  if (event.reason === "envelope_violation:target")
    return inputs?.step_evidence?.card === "off_card" ? result("deny", "R3") : null;
  if (Object.values(stepReasons).includes(event.reason))
    return inputs?.step_evidence ? result("step_up", "R3") : null;
  if (event.reason === "subject_sequence") {
    if (action?.type === "deferred.resume") return null;
    const trigger = inputs?.subject_trigger;
    const timestamp = Date.parse(event.timestamp);
    const earlier = Date.parse(trigger?.timestamp);
    if (!event.subject_rule_id || !action?.capability || typeof trigger?.subject_event_id !== "string"
      || !trigger.subject_event_id || typeof trigger.capability !== "string" || typeof trigger.same_session !== "boolean"
      || typeof event.timestamp !== "string" || typeof trigger.timestamp !== "string") return null;
    const rule = artifact.subject_rules?.find(({ id }) => id === event.subject_rule_id);
    if (action.type !== "invoke" || !rule || !subjectMatches(rule, trigger.capability, action.capability)
      || !Number.isFinite(timestamp) || !Number.isFinite(earlier)
      || earlier > timestamp || timestamp - earlier > rule.within_hours * 3_600_000)
      return result(null, "R3");
    return result(rule.outcome, "R3");
  }
  if (event.reason === "session_sequence") {
    if (action?.type === "deferred.resume") return null;
    const trigger = inputs?.session_trigger;
    if (!event.session_rule_id || !action?.capability || !Number.isInteger(trigger?.seq) || trigger.seq < 0
        || typeof trigger.capability !== "string") return null;
    const rule = artifact.session_rules?.find(({ id }) => id === event.session_rule_id);
    if (action.type !== "invoke" || !rule?.first.includes(trigger.capability) || !rule.then.includes(action.capability))
      return result(null, "R3");
    return result(rule.outcome, "R3");
  }
  if (action?.type === "continuity" || !inputs || !action || event.decision === "modify" || event.decision === "defer"
      || action.type === "deferred.resume" || action.type === "session" || event.envelope_failing_dimension && event.envelope_failing_dimension !== "base_policy") return null;
  if (!identity) return result("deny", "R1");
  if (action.type === "discover") return result("allow", "R2");
  if (action.type === "invoke") {
    if (!cap) return null;
    if (!identity.trusted_sources.includes(cap.source)) return result("deny", "R2");
    if (identity.tier_ordinal >= cap.required_tier_ordinal) return result("allow", "R3");
    return result(cap.requires_approval ? "step_up" : "deny", "R3");
  }
  if (action.type === "egress") {
    const protection = artifact.egress_protection;
    const ceiling = lookupName(artifact.endpoints, identity.endpoint)?.zone_protection;
    if (!cap || !protection || !Number.isInteger(ceiling) || !Object.hasOwn(inputs, "payload_egress_tier")
      || !Object.hasOwn(inputs, "crossing_egress_tier") || !Array.isArray(inputs.detector_firings)) return null;
    const payload = inputs.payload_egress_tier == null ? 0 : ordinalFor(protection, inputs.payload_egress_tier);
    const requested = inputs.crossing_egress_tier == null ? ceiling : ordinalFor(protection, inputs.crossing_egress_tier);
    if (payload === undefined || requested === undefined) return result("deny", "R4");
    if (!Number.isInteger(cap.egress_protection)) return null;
    let effective = Math.max(cap.egress_protection, payload);
    for (const detector of inputs.detector_firings) {
      const record = artifact.egress_detectors.find(d => d.id === detector);
      if (!Number.isInteger(record?.min_protection)) return null;
      effective = Math.max(effective, record.min_protection);
    }
    const crossing = Math.min(ceiling, requested);
    return result(effective > crossing ? "deny" : "allow", "R4");
  }
  if (action.type === "continuity") return null;
  // Unmatched action is replayable with the exact policy default.
  return result(artifact.metadata?.default_decision === "step_up" ? "step_up" : "deny", "R3");
}

export function authorityPath(event) {
  return {
    agent_id: event.agent_id, accountable_owner: event.accountable_owner,
    tier_in_force: event.tier_in_force, action: event.action, decision: event.decision,
    rule_id: event.rule_id, reason: event.reason, egress_tier_seen: event.egress_tier_seen,
    detector_id: event.detector_id,
    ...(event.session_rule_id ? { session_rule_id: event.session_rule_id } : {}),
    ...(event.subject_rule_id ? { subject_rule_id: event.subject_rule_id } : {}),
    ...(event.approval_rule_id ? { approval_rule_id: event.approval_rule_id } : {})
  };
}

export function approvalRulesCover(event, artifact, spent = false) {
  const capability = event.action?.capability;
  const { rules } = event.approval;
  const includesSession = rules.some(id => artifact.session_rules?.some(rule => rule.id === id));
  const includesSubject = rules.some(id => artifact.subject_rules?.some(rule => rule.id === id));
  const includesStep = rules.some(id => artifact.approval_rules?.some(rule => rule.id === id));
  const expected = includesSession ? "session_sequence_approved" : includesSubject ? "subject_sequence_approved" : "step_approved";
  if ((!spent && event.reason !== expected) || (!includesStep && !includesSession && !includesSubject)) return false;
  if (includesStep && !spent && !sameOrder(rules, event.replay_inputs?.step_evidence?.matches ?? [])) return false;
  return rules.every(id => {
    const session = artifact.session_rules?.find(rule => rule.id === id);
    if (session) return approvable(session) && session.then.includes(capability);
    const step = artifact.approval_rules?.find(rule => rule.id === id);
    if (step) return step.capabilities.includes(capability);
    const subject = artifact.subject_rules?.find(rule => rule.id === id);
    return subject && approvable(subject)
      && (subject.then.includes(capability) || subject.any_order === true && subject.first.includes(capability));
  });
}
const approvable = rule => rule.approvable === true && rule.outcome === "step_up";
