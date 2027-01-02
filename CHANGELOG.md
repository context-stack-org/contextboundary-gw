# Changelog

## 2.7.0 (2027-01-02)

- Added an optional emergency stop for a job, agent, solution or installation. It blocks new governed work in that reach and requires two distinct enrolled signers to lift. Calls already sent can still finish.
- Policy evaluation, task checks and independent replay reject explicitly unknown levels. Before sending a tool call, the gateway checks that the job card lists the agent’s policy-bound endpoint, including after approval. It sends nothing if the endpoint is missing or the list is empty. Tool responses retain their own endpoint check, and explicit egress uses the bound endpoint when none is supplied.
- The compiler now rejects reserved tier `domain` fields, wildcard source names, nonstandard egress tiers and unknown tier or detector-set references. It accepts an empty `trusted_sources` list and warns.
- Amendment responses and new audit events use `step_up`. Previously signed records with `approve` still verify.
- The task’s egress drift marker uses a known classification at the task ceiling.

- Task egress ceilings now use R4's protection order for explicit egress and tool responses. A ceiling of I or II now permits Tier III data when R4 and the other task limits allow it. Review existing job cards and workflows that relied on Tier III data being held back. Set the ceiling to the most protected tier the task may ever allow.
