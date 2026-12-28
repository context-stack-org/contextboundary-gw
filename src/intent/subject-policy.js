function nonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function mapping(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function overlaps(left, right) {
  const common = Math.min(left.length, right.length);
  return left.slice(0, common).every((part, index) => String(part) === String(right[index]));
}

export function validateSubjectRules(policy) {
  if (!Object.hasOwn(policy, "subjects") && !Object.hasOwn(policy, "subject_rules")) return;
  if (!Array.isArray(policy.subjects) || !Array.isArray(policy.subject_rules))
    throw new Error("subjects and subject_rules must both be lists");

  const capabilities = new Set(policy.capabilities.map(({ id }) => id));
  const subjects = new Map();
  const transforms = policy.remediation?.transforms ?? [];
  const deferrals = policy.remediation?.defer_rules ?? [];
  for (const subject of policy.subjects) {
    if (!nonEmptyString(subject?.id) || subjects.has(subject.id) || !nonEmptyString(subject.label)
      || !mapping(subject.from)) throw new Error("A subject needs a unique id, a label and a from map");
    if (Object.hasOwn(subject, "match") && !["exact", "ascii_case_insensitive"].includes(subject.match))
      throw new Error("Subject matching must be exact or ascii_case_insensitive");
    for (const [capability, path] of Object.entries(subject.from)) {
      if (!capabilities.has(capability) || !Array.isArray(path) || path.length < 1 || path[0] !== "payload"
        || path.some(part => !nonEmptyString(part) && (!Number.isSafeInteger(part) || part < 0)))
        throw new Error("A subject path must select signed arguments of a declared capability");
      if (transforms.some(transform => overlaps(path, transform.path))
        || deferrals.some(rule => rule.capability === capability && overlaps(path, rule.resume_path)))
        throw new Error("A subject path must not overlap a remediation or resume path");
    }
    subjects.set(subject.id, subject);
  }

  const ruleIds = new Set((policy.session_rules ?? []).map(({ id }) => id));
  const subjectForCapability = new Map();
  for (const rule of policy.subject_rules) {
    if (!nonEmptyString(rule?.id) || ruleIds.has(rule.id))
      throw new Error("Subject rule IDs must be unique across session and subject rules");
    ruleIds.add(rule.id);
    const subject = subjects.get(rule.subject);
    if (!subject) throw new Error("A subject rule must reference a declared subject");
    for (const side of [rule.first, rule.then]) {
      if (!Array.isArray(side) || !side.length || side.some(id => !capabilities.has(id) || !Object.hasOwn(subject.from, id)))
        throw new Error("A subject rule requires non-empty capability lists with declared subject paths");
      for (const capability of side) {
        const existing = subjectForCapability.get(capability);
        if (existing !== undefined && existing !== subject.id)
          throw new Error("A capability cannot belong to more than one subject used by a rule");
        subjectForCapability.set(capability, subject.id);
      }
    }
    if (!Number.isInteger(rule.within_hours) || rule.within_hours < 1 || rule.within_hours > 720)
      throw new Error("A subject rule window must be an integer from 1 to 720 hours");
    if (Object.hasOwn(rule, "any_order") && typeof rule.any_order !== "boolean")
      throw new Error("Subject rule any_order must be a boolean");
    if (!Object.hasOwn(rule, "outcome")) rule.outcome = "step_up";
    if (!["step_up", "deny"].includes(rule.outcome))
      throw new Error("A subject rule outcome must be step_up or deny");
    if (Object.hasOwn(rule, "approvable") && typeof rule.approvable !== "boolean")
      throw new Error("Subject rule approvable must be a boolean");
    if (rule.approvable && rule.outcome === "deny") throw new Error("A deny subject rule cannot be approvable");
    if (rule.approvable === false) delete rule.approvable;
  }
}
