const DAY_MS = 86_400_000;
export const knownWindow = rule => (rule.known_for_days ?? 90) * DAY_MS;

export function knownAt(subject, rule) {
  return Number.isFinite(subject?.lastApprovedAt)
    && subject.decidedAt <= subject.lastApprovedAt + knownWindow(rule);
}

export function offCardMatches(rule, action, target) {
  return rule.when === "off_card_target" && target?.onCard === false
    && rule.subject === target.subject && rule.capabilities.includes(action.capability);
}

export function stepApprovalMatches(policy, action, subject, target) {
  return (policy.approval_rules ?? []).flatMap(rule => {
    if (!rule.capabilities.includes(action.capability)) return [];
    const reason = rule.when === "always" ? "step_approval"
      : rule.when === "new_target" && !knownAt(subject, rule) ? "new_target"
        : offCardMatches(rule, action, target) ? "off_card_target" : null;
    return reason ? [{ rule: { ...rule, approvable: true, outcome: "step_up" }, step: true, reason }] : [];
  });
}
