import assert from "node:assert/strict";
import { namedSubjects, subjectKeys, subjectValue } from "../../src/intent/subject-values.js";

const action = user => ({ type: "invoke", capability: "reset", user: "caller-override", payload: { user } });
const subject = { id: "account", label: "account", from: { reset: ["payload", "user"] } };
for (const raw of [undefined, "", "x".repeat(257), ["a"], {}, false, 2 ** 53, 1.1, " a", "a ", "a\u0085b", "a\n"]) {
  assert.equal(subjectValue(action(raw), subject), undefined);
}
assert.equal(subjectValue(action("User"), subject), "User");
assert.equal(subjectValue(action(42), subject), subjectValue(action("42"), subject));
assert.equal(subjectValue(action("ÉUSER"), { ...subject, match: "ascii_case_insensitive" }), "Éuser");
const scope = [{ ...subject, windowMs: 3_600_000 }];
const example = await subjectKeys(scope, action("account-value"), null, "local-test-secret", "first-session", "first-agent");
const same = await subjectKeys(scope, action("account-value"), null, "local-test-secret", "second-session", "second-agent");
assert.equal(example.subjects[0].key, same.subjects[0].key);
assert.notEqual(example.sessionTag, same.sessionTag);
assert.notEqual(example.identityTag, same.identityTag);
assert.doesNotMatch(JSON.stringify(example), /account-value|first-session|first-agent/);
assert.equal((await subjectKeys(scope, action("changed"), action("account-value"), "local-test-secret", "s", "i")).reason, "subject_unreadable");
assert.equal((await subjectKeys(scope, action("account-value"), null, undefined, "s", "i")).reason, "subject_record_unavailable");
assert.notEqual(example.subjects[0].key, (await subjectKeys(scope, action("account-value"), null, "other-key", "s", "i")).subjects[0].key);
const policy = { subjects: [subject], subject_rules: [
  { subject: "account", first: ["reset"], then: ["change"], within_hours: 1 },
  { subject: "account", first: ["reset"], then: ["other"], within_hours: 2 }
] };
assert.equal(namedSubjects(policy, action(42))[0].windowMs, 7_200_000);
assert.deepEqual(namedSubjects(policy, { type: "invoke", capability: "unrelated" }), []);
console.log("PASS subject extraction, key separation and resumption comparison");
