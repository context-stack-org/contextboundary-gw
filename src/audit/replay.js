// Independent policy replay consumes classifications and policy evidence, never raw payload.
export function replayDecision(event, artifact) {
  const action = event.action;
  const identity = artifact.identities?.[event.agent_id];
  const cap = artifact.capabilities?.[action?.capability];
  const inputs = event.replay_inputs;
  const result = (decision, rule_id) => ({ decision, rule_id });
  if (event.rule_id === "E1") return null; // Cryptographic, not policy replay.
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
    const ceiling = artifact.endpoints?.[identity.endpoint]?.zone_protection;
    if (!cap || !protection || !Number.isInteger(ceiling) || !Object.hasOwn(inputs, "payload_egress_tier")
      || !Object.hasOwn(inputs, "crossing_egress_tier") || !Array.isArray(inputs.detector_firings)) return null;
    const payload = inputs.payload_egress_tier == null ? 0 : protection[inputs.payload_egress_tier];
    if (payload === undefined) return null;
    let effective = Math.max(cap.egress_protection, payload);
    for (const detector of inputs.detector_firings) {
      const record = artifact.egress_detectors.find(d => d.id === detector);
      if (!record) return null;
      effective = Math.max(effective, record.min_protection);
    }
    const crossing = inputs.crossing_egress_tier == null ? ceiling : Math.min(ceiling, protection[inputs.crossing_egress_tier] ?? -1);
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
    ...(event.session_rule_id ? { session_rule_id: event.session_rule_id } : {})
  };
}
