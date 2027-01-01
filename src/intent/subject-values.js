import { knownWindow } from "./step-approval.js";

const controlCharacters = /\p{Cc}/u;
const formatCharacters = /\p{Cf}/u;
const outsideWhitespace = /^\p{White_Space}|\p{White_Space}$/u;

export function readValue(action, path) {
  let value = action;
  for (const part of path) {
    if (!value || typeof value !== "object" || !Object.hasOwn(value, part)) return undefined;
    value = value[part];
  }
  return value;
}

export function subjectValue(action, subject, managed = subject.target === true) {
  if (!Object.hasOwn(subject.from, action.capability) || !absentPathsClear(action, subject)) return undefined;
  return normalizeSubjectValue(readValue(action, subject.from[action.capability]), subject.match, managed);
}

export function ruleSubjectId(policy, capability) {
  return policy.subject_rules?.find(rule => rule.first.includes(capability) || rule.then.includes(capability))?.subject
    ?? policy.approval_rules?.find(rule => rule.subject && rule.capabilities.includes(capability))?.subject;
}

export function absentPathsClear(action, subject) {
  const paths = Object.hasOwn(subject.must_be_absent ?? {}, action.capability) ? subject.must_be_absent[action.capability] : [];
  return Array.isArray(paths) && paths.every(path => {
    if (!Array.isArray(path) || path[0] !== "payload") return false;
    const value = readValue(action, path);
    return value === undefined || value === null || value === "" || Array.isArray(value) && value.length === 0;
  });
}

export function normalizeSubjectValue(raw, match, managed = false) {
  if (Number.isSafeInteger(raw)) return String(raw);
  if (typeof raw !== "string" || !raw || raw.length > 512 || [...raw].length > 256
    || controlCharacters.test(raw) || (managed && formatCharacters.test(raw)) || outsideWhitespace.test(raw)) return undefined;
  return match === "ascii_case_insensitive" ? raw.replace(/[A-Z]/gu, c => c.toLowerCase()) : raw;
}

export function namedSubjects(policy, action) {
  if (action.type !== "invoke") return [];
  const windows = new Map();
  for (const rule of policy.subject_rules ?? []) {
    if (rule.first.includes(action.capability) || rule.then.includes(action.capability))
      windows.set(rule.subject, Math.max(windows.get(rule.subject) ?? 0, rule.within_hours * 3_600_000));
  }
  const targetWindows = new Map();
  for (const rule of policy.approval_rules ?? []) {
    if (rule.when === "always" || !rule.capabilities.includes(action.capability)) continue;
    const duration = rule.when === "new_target" ? knownWindow(rule) : 0;
    targetWindows.set(rule.subject, Math.max(targetWindows.get(rule.subject) ?? 0, duration));
  }
  return (policy.subjects ?? []).filter(({ id }) => windows.has(id) || targetWindows.has(id))
    .map(subject => ({ ...subject, windowMs: windows.get(subject.id) ?? 60_000,
      ...(targetWindows.has(subject.id) ? { target: true, knownWindowMs: targetWindows.get(subject.id) } : {}) }));
}

export async function subjectKeys(subjects, action, originalAction, secret, sessionId, identityId) {
  const values = subjects.map(subject => subjectValue(action, subject));
  const unreadable = subjects.find((subject, index) => values[index] === undefined
    || originalAction && subjectValue(originalAction, subject) !== values[index]);
  if (unreadable) return { reason: "subject_unreadable", label: unreadable.label };
  if (typeof secret !== "string" || !secret) return { reason: "subject_record_unavailable", label: subjects[0].label };

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  async function tag(parts) {
    const bytes = await crypto.subtle.sign("HMAC", key, encoder.encode(JSON.stringify(parts)));
    return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
  }
  return {
    subjects: await Promise.all(subjects.map(async ({ id, label, windowMs, knownWindowMs, target }, index) => ({
      id, label, windowMs, ...(target ? { target, knownWindowMs } : {}), key: await tag(["subject", id, values[index]])
    }))),
    sessionTag: await tag(["session", sessionId]),
    identityTag: await tag(["identity", identityId])
  };
}
