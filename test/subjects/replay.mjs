import assert from "node:assert/strict";
import { approvalRulesCover, replayDecision } from "../../src/audit/replay.js";

const artifact = {
  session_rules: [{ id: "session", first: ["prepare"], then: ["first"], outcome: "step_up", approvable: true }],
  subject_rules: [{
    id: "subject", first: ["first"], then: ["second"], any_order: true,
    within_hours: 1, outcome: "step_up", approvable: true
  }]
};
const event = {
  action: { type: "invoke", capability: "first" }, rule_id: "R3", reason: "subject_sequence",
  decision: "step_up", subject_rule_id: "subject", timestamp: "2026-12-28T02:00:00.000Z",
  replay_inputs: { subject_trigger: {
    subject_event_id: crypto.randomUUID(), capability: "second", timestamp: "2026-12-28T01:00:00.000Z", same_session: false
  } }
};

assert.deepEqual(replayDecision(event, artifact), { decision: "step_up", rule_id: "R3" });
for (const change of [
  { capability: "unrelated" },
  { timestamp: "2026-12-28T00:59:59.999Z" },
  { timestamp: "2026-12-28T02:00:00.001Z" }
]) {
  const altered = { ...event, replay_inputs: { subject_trigger: { ...event.replay_inputs.subject_trigger, ...change } } };
  assert.deepEqual(replayDecision(altered, artifact), { decision: null, rule_id: "R3" });
}
assert.equal(replayDecision({ ...event, replay_inputs: {} }, artifact), null);
assert.equal(replayDecision({ ...event, action: { type: "deferred.resume" } }, artifact), null);
assert.equal(replayDecision({ ...event, reason: "subject_record_unavailable" }, artifact), null);
assert.equal(replayDecision({ ...event, reason: "subject_unreadable" }, artifact), null);
console.log("PASS subject trigger replay, window endpoints and insufficient evidence");

assert.ok(approvalRulesCover({ ...event, reason: "subject_sequence_approved", approval: { rules: ["subject"] } }, artifact));
assert.ok(approvalRulesCover({ ...event, reason: "session_sequence_approved", approval: { rules: ["session", "subject"] } }, artifact));
assert.equal(approvalRulesCover({ ...event, reason: "session_sequence_approved", approval: { rules: ["subject"] } }, artifact), false);
assert.equal(approvalRulesCover({ ...event, reason: "subject_sequence_approved", approval: { rules: ["session", "subject"] } }, artifact), false);
console.log("PASS reversed subject approval and rule kind checks");
