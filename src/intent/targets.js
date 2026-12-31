import { canonicalize, hashIntentEnvelope, hmacSha256Hex } from "./canonical.js";
import { absentPathsClear, normalizeSubjectValue, subjectValue } from "./subject-values.js";

const object = value => value && typeof value === "object" && !Array.isArray(value);

function targetTag(key, sessionId, capability, subject, value) {
  return hmacSha256Hex(key, canonicalize(["card-target", sessionId, capability, subject, value]));
}

// Retain only keyed identifiers in the session. Exports bind the entire card to one commitment.
export async function freezeTargets(envelope, policy, key) {
  if (!Object.hasOwn(envelope.authorized, "targets")) return {};
  const lists = envelope.authorized.targets;
  if (!object(lists) || !Object.keys(lists).length || typeof key !== "string" || !key)
    return { reason: "invalid_targets" };
  const entries = [];
  for (const [capability, entry] of Object.entries(lists)) {
    const subject = policy.subjects?.find(item => item.id === entry?.subject);
    if (!envelope.authorized.capabilities.includes(capability) || !subject
      || !Object.hasOwn(subject.from, capability) || !Array.isArray(entry.values) || !entry.values.length)
      return { reason: "invalid_targets" };
    const values = entry.values.map(value => normalizeSubjectValue(value, subject.match));
    if (values.some(value => value === undefined)) return { reason: "invalid_targets" };
    const tags = await Promise.all([...new Set(values)]
      .map(value => targetTag(key, envelope.session_id, capability, subject.id, value)));
    entries.push([capability, { subject: subject.id, tags: tags.sort() }]);
  }
  const targets = Object.fromEntries(entries);
  const commitment = await hmacSha256Hex(key, canonicalize(["card", envelope.session_id, targets]));
  envelope.authorized.targets = { commitment };
  envelope.envelope_hash = await hashIntentEnvelope(envelope);
  return { targets };
}

export async function checkCardTarget({ targets, envelope }, action, originalAction, policy, key) {
  if (action.type !== "invoke" || !targets || !Object.hasOwn(targets, action.capability)) return null;
  const list = targets[action.capability];
  const subject = policy.subjects?.find(item => item.id === list.subject);
  const label = subject?.label ?? "target";
  if (!subject || typeof key !== "string" || !key) return { reason: "subject_record_unavailable", label };
  const value = subjectValue(action, subject);
  const original = originalAction ?? action;
  if (value === undefined || !absentPathsClear(action, subject) || !absentPathsClear(original, subject)
    || originalAction && (originalAction.capability !== action.capability || subjectValue(originalAction, subject) !== value))
    return { reason: "subject_unreadable", label };
  const digest = await targetTag(key, envelope.session_id, action.capability, subject.id, value);
  return { subject: subject.id, label, onCard: list.tags.includes(digest) };
}
