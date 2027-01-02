const authentication = "The gateway could not verify authority for this request. Ask the session owner to check your access.";
const invalidSession = "The gateway could not open this session because its details were invalid. Ask the session owner to check the session file.";
const fallback = "The gateway did not allow the request. Give the displayed code to your support lead.";
const invalidSessionCodes = [
  "identity_unbound", "invalid_envelope", "session_id_mismatch", "invalid_declared_at", "declared_by_agent",
  "declared_by_not_accountable_owner", "invalid_authorized_set", "invalid_autonomy_tier",
  "autonomy_tier_ceiling_exceeds_agent", "invalid_egress_tier_ceiling", "invalid_limits", "invalid_targets",
  "invalid_drift_review_threshold", "invalid_amendment_policy", "envelope_hash_mismatch"
];
const checkTarget = "The call may have run. Check the target system before trying again.";
export const unreadableAnswer = "The tool's answer was unreadable or incomplete. " + checkTarget;
export const toolServerError = "The tool server reported an error. " + checkTarget;
const endpointScope = "The job card does not list this agent’s endpoint. Ask the session owner to add it.";
const withheldAnswer = "The tool answered, but the answer contains information that policy does not allow out. " + checkTarget;

export const reasons = Object.freeze({
  ...Object.fromEntries(invalidSessionCodes.map(code => ["invalid_envelope:" + code, invalidSession])),
  identity_unverified: authentication,
  replay_detected: authentication,
  unbound_identity: authentication,
  gateway_unavailable: "The gateway cannot take this request. Ask the session owner to check access.",
  admission_expired: "The admission expired. Nothing was sent.",
  job_closed: "The gateway cannot take this request. Ask the session owner to check access.",
  "invalid_envelope:owner_proof_invalid": authentication,
  "invalid_envelope:owner_proof_unavailable": authentication,
  export_refused: authentication,
  approval_refused: authentication,
  approval_clock_skew: "The clock on this computer differs too much from the gateway. Correct it and try again.",
  approval_spent_not_sent: "The approval was used, but the call could not be recorded, so it was not sent. Ask for a new approval.",
  "invalid_envelope:session_already_frozen": "This session is already open. Ask the owner which session to use.",
  no_envelope: "The gateway found no open session for this request. Ask the session owner to open one.",
  "envelope_violation:expiry": "This session has expired. Ask the session owner for a new session.",
  "envelope_violation:budget": "The session has reached its action limit. Ask the session owner what to do next.",
  "envelope_violation:capability": "The session does not cover this tool. Ask the session owner to check the task scope.",
  "envelope_violation:source": "The session does not cover this tool's source. Ask the session owner to check the task scope.",
  "envelope_violation:endpoint": endpointScope,
  "envelope_violation:egress": "The session does not permit this information to leave. Ask the session owner for an approved route.",
  "envelope_violation:autonomy": "The request exceeds the session's authority. Ask the session owner to review the task.",
  session_sequence: "This call was stopped and not sent because of an earlier tool call in this session. Ask the session owner to check the request.",
  subject_sequence: "The gateway stopped the call because an earlier action on the same subject makes it risky. Ask your support lead to check the request.",
  subject_unreadable: "The gateway could not tell which subject this call is about. Ask your support lead to check the request.",
  subject_record_unavailable: "The gateway could not check earlier actions on the subject. Try again later or ask your support lead.",
  off_card_target: "The policy held this call for approval.",
  new_target: "The policy held this call for approval.",
  step_approval: "The policy held this call for approval.",
  tier_escalation: "The gateway held this call because it needs higher authority. Ask the approver to review it.",
  insufficient_tier: "The gateway denied this call because the agent lacks the required authority. Ask the session owner to check access.",
  untrusted_source: "The gateway denied this call because the tool's source is untrusted. Ask the session owner for an approved source.",
  egress_violation: "This request contains information that policy does not allow out, so it was not sent. Remove it or ask your support lead.",
  undeclared_fallback: "The gateway denied the fallback because it is undeclared. Ask your support lead for an approved destination.",
  no_fallback: "The gateway stopped the request because no fallback was available. Ask your support lead to check the destination.",
  no_valid_fallback: "The gateway stopped the request because no available fallback met the policy. Ask your support lead to review the route.",
  closed_by_default: "The gateway stopped the request because no policy permitted it. Ask your support lead whether the request is supported.",
  deferred_record_unavailable: "The gateway could not find an available record for the deferred call. Ask your support lead to check the session.",
  resume_condition_unmet: "The deferred call is still stopped because its required condition has not been met. Ask your support lead to check the condition.",
  deferred: "The gateway deferred the call while it waits for a required condition. Ask your support lead to check the condition.",
  "wait-for-source-ready": "The gateway deferred the call because the source is not ready. Ask your support lead to check the source.",
  "wait-for-queue": "The gateway deferred the call because the queue is not ready. Ask your support lead to check the queue.",
  envelope_amendment_required: "The gateway held the call because it falls outside the session's scope. Ask the approver to review the scope.",
  transform_applied: "The gateway changed the call or its response to meet policy. Ask your support lead if you need more detail.",
  ungoverned_method: "The gateway stopped the request because this method is unsupported. Ask your support lead to check the client.",
  protocol_error: "The gateway rejected the request because it could not process the message. Ask your support lead to check the client.",
  record_unavailable: "The gateway could not save the required session record. Check the gateway before trying again.",
  outcome_unknown: "The gateway allowed the call but could not record its result. It may have run. Check the target system before trying again."
});

export function explain(result, policy, stage) {
  if (!result || result.decision === "allow" || typeof result.reason !== "string") return undefined;
  const code = /^[a-z][a-z0-9_:-]{0,95}$/iu.test(result.reason) ? result.reason : "unknown";
  const known = Object.hasOwn(reasons, code);
  let text = known ? reasons[code] : result.decision === "defer"
    && policy.remediation?.defer_rules?.some(rule => rule.id === code) ? reasons.deferred : fallback;
  if (stage === "unreadable-answer") return { code, text: unreadableAnswer };
  if (stage === "withheld-answer" && code === "envelope_violation:endpoint")
    return { code, text: "The tool answered, but its answer was withheld. " + endpointScope + " " + checkTarget };
  if (stage === "withheld-answer") return {
    code, text: code === "egress_violation" ? withheldAnswer : "The tool answered, but policy blocked the answer. " + checkTarget
  };
  if (code === "session_sequence") {
    const trigger = result.audit?.replay_inputs?.session_trigger?.capability;
    if (trigger && Object.hasOwn(policy.capabilities, trigger))
      text = result.decision === "step_up"
        ? "This call was held and not sent. " + trigger + " was already allowed in this session, and the two together can be risky. Ask the approver to check the request."
        : "This call was refused and not sent because " + trigger + " was already allowed in this session. Ask your support lead to check the request.";
  }
  if (stage === "before-send" && code !== "session_sequence" && code !== "egress_violation")
    text += " The call was not sent.";
  if (["step_up", "approve"].includes(result.decision)) {
    const role = result.obligation?.approver_role ?? result.audit?.accountable_owner;
    if (typeof role === "string" && (role === policy.metadata.default_approver_role
      || Object.values(policy.identities).some(identity => identity.accountable_owner === role)))
      text += " Approver role: " + role + ".";
  }
  return { code, text };
}
