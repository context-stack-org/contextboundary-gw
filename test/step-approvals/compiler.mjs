import assert from "node:assert/strict";
import { validateSubjectRules } from "../../src/intent/subject-policy.js";

function policy() {
  return {
    capabilities: [{ id: "reset" }, { id: "send" }],
    subjects: [{
      id: "recipient", label: "mail address",
      from: { send: ["payload", "to"] },
      must_be_absent: { send: [["payload", "cc"], ["payload", "bcc"]] }
    }],
    approval_rules: [
      { id: "reset", when: "always", capabilities: ["reset"] },
      { id: "first-mail", when: "new_target", capabilities: ["send"], subject: "recipient" },
      { id: "off-card", when: "off_card_target", capabilities: ["send"], subject: "recipient" }
    ]
  };
}

for (const days of [undefined, 1, 90, 365]) {
  const candidate = policy();
  if (days !== undefined) candidate.approval_rules[1].known_for_days = days;
  assert.doesNotThrow(() => validateSubjectRules(candidate));
}
assert.doesNotThrow(() => validateSubjectRules({
  capabilities: [{ id: "reset" }], approval_rules: [policy().approval_rules[0]]
}));
assert.doesNotThrow(() => validateSubjectRules({ capabilities: [], subjects: [], approval_rules: [] }));
assert.throws(() => validateSubjectRules({ capabilities: [], approval_rules: [] }), /requires a subjects list/);
console.log("PASS valid approval rule kinds, optional subject declarations and known-target windows");

const invalid = [
  ["non-list block", p => { p.approval_rules = {}; }],
  ["empty id", p => { p.approval_rules[0].id = ""; }],
  ["duplicate id", p => { p.approval_rules[2].id = "first-mail"; }],
  ["session id collision", p => { p.session_rules = [{ id: "first-mail" }]; }],
  ["subject id collision", p => {
    p.subject_rules = [{ id: "first-mail", subject: "recipient", first: ["send"], then: ["send"], within_hours: 1 }];
  }],
  ["invalid kind", p => { p.approval_rules[0].when = "allow"; }],
  ["empty tool list", p => { p.approval_rules[0].capabilities = []; }],
  ["unknown tool", p => { p.approval_rules[0].capabilities = ["missing"]; }],
  ["missing subject", p => { delete p.approval_rules[1].subject; }],
  ["unknown subject", p => { p.approval_rules[1].subject = "missing"; }],
  ["missing subject path", p => { p.approval_rules[2].capabilities.push("reset"); }],
  ["subject on always", p => { p.approval_rules[0].subject = "recipient"; }],
  ["window on always", p => { p.approval_rules[0].known_for_days = 90; }],
  ["window on off-card", p => { p.approval_rules[2].known_for_days = 90; }],
  ["absence check on undeclared tool", p => { p.subjects[0].must_be_absent.reset = [["payload", " cc"]]; }],
  ["absence check outside signed arguments", p => { p.subjects[0].must_be_absent.send = [["cc"]]; }],
  ["competing approval subjects", p => {
    p.subjects.push({ id: "other", label: "other", from: { send: ["payload", "other"] } });
    p.approval_rules[2].subject = "other";
  }],
  ["competing subject-rule and approval subjects", p => {
    p.subjects.push({ id: "other", label: "other", from: { send: ["payload", "other"] } });
    p.subject_rules = [{ id: "prior", subject: "other", first: ["send"], then: ["send"], within_hours: 1 }];
  }],
  ...[0, 366, -1, 1.5, "90"].map(days => [
    "invalid window " + JSON.stringify(days), p => { p.approval_rules[1].known_for_days = days; }
  ])
];

for (const [name, change] of invalid) {
  const candidate = policy();
  change(candidate);
  assert.throws(() => validateSubjectRules(candidate), Error, name);
}
console.log("PASS " + invalid.length + " invalid approval declarations");
