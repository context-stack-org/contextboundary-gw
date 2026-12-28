import assert from "node:assert/strict";
import { validateSubjectRules } from "../../src/intent/subject-policy.js";

const makePolicy = () => ({
  capabilities: [{ id: "first" }, { id: "second" }],
  subjects: [{
    id: "account", label: "account",
    from: { first: ["payload", "user"], second: ["payload", "user"] }
  }],
  subject_rules: [{
    id: "pair", subject: "account", first: ["first"], then: ["second"], within_hours: 24
  }]
});

const valid = makePolicy();
validateSubjectRules(valid);
assert.equal(valid.subject_rules[0].outcome, "step_up");
for (const mutate of [
  policy => delete policy.subjects,
  policy => delete policy.subject_rules[0].within_hours,
  policy => { policy.subject_rules[0].within_hours = 0; },
  policy => { policy.subject_rules[0].within_hours = 721; },
  policy => { policy.subject_rules[0].within_hours = 23.5; },
  policy => { policy.subject_rules[0].any_order = "true"; },
  policy => { policy.subject_rules[0].outcome = "allow"; },
  policy => Object.assign(policy.subject_rules[0], { outcome: "deny", approvable: true }),
  policy => { policy.subject_rules[0].approvable = 1; },
  policy => { policy.subject_rules[0].then = []; },
  policy => { policy.subject_rules[0].first = ["missing"]; },
  policy => { policy.subject_rules[0].subject = "missing"; },
  policy => { policy.subject_rules.push({ ...policy.subject_rules[0] }); },
  policy => { policy.session_rules = [{ id: "pair" }]; },
  policy => { policy.subjects.push({ ...policy.subjects[0] }); },
  policy => { policy.subjects[0].label = ""; },
  policy => { policy.subjects[0].match = "unicode_case_insensitive"; },
  policy => { delete policy.subjects[0].from.second; },
  policy => { policy.subjects[0].from.first = ["capability"]; }
]) {
  const candidate = makePolicy();
  mutate(candidate);
  assert.throws(() => validateSubjectRules(candidate));
}
console.log("S-SUB-21 PASS declaration validation and default outcome");

for (const path of [["payload"], ["payload", "user"], ["payload", "user", "id"]]) {
  const deferral = makePolicy();
  deferral.remediation = { defer_rules: [{ capability: "first", resume_path: path }] };
  assert.throws(() => validateSubjectRules(deferral), /overlap/);
  const transform = makePolicy();
  transform.remediation = { transforms: [{ path }] };
  assert.throws(() => validateSubjectRules(transform), /overlap/);
}
const disjoint = makePolicy();
disjoint.remediation = {
  transforms: [{ path: ["payload", "secret"] }],
  defer_rules: [{ capability: "second", resume_path: ["payload", "work_complete"] }]
};
assert.doesNotThrow(() => validateSubjectRules(disjoint));
console.log("S-SUB-28 PASS overlapping resume and remediation paths rejected in both directions");

const ambiguous = makePolicy();
ambiguous.subjects.push({ id: "supplier", label: "supplier", from: { first: ["payload", "supplier"] } });
ambiguous.subject_rules.push({ id: "supplier-pair", subject: "supplier", first: ["first"], then: ["first"], within_hours: 24 });
assert.throws(() => validateSubjectRules(ambiguous), /more than one subject/);
console.log("PASS one subject per capability used in a rule");
