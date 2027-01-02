# contextboundary-gw

[![PR gate](https://github.com/context-stack-org/contextboundary-gw/actions/workflows/pr-gate.yml/badge.svg?branch=main)](https://github.com/context-stack-org/contextboundary-gw/actions/workflows/pr-gate.yml)

`contextboundary-gw` is an open-source gateway between AI agents and your tools. It checks each MCP tool call against fixed rules and answers: go ahead, ask a person, or no. No AI model makes the decision.

**It can also connect steps across agents.** If one agent resets a user's password and another agent, in another session, later wants to change that user's sign-in phone, the second step waits until a person approves that exact request. This is called a [subject rule](#subject-rules-across-sessions).

**Current version: v2.7.0** 2027-01-02. Self-hosted, Apache 2.0. [Release notes](https://github.com/context-stack-org/contextboundary-gw/releases) · [Docs](https://context-stack.org/docs/) · [131 legacy conformance scenarios](test/TEST-CASES.csv) Official home: https://github.com/context-stack-org. Latest versions of all parts: https://context-stack.org/llms.txt

**A person can also approve a marked step or a new target.** Give the job card an explicit target list to stop calls to other targets. The review shows what the call does, who it affects, and why it was held. See [Step approvals and job card targets](#step-approvals-and-job-card-targets).

Technical summary: compiled OPA policy for tool discovery, calls and outbound data, signed agent identity, signed approvals, session rules, subject rules, and hash-chained receipts.

**AARM-aligned strict-determinism profile. All Core requirements (R1–R6) are implemented and CI-verified. Independent conformance review has not been undertaken.**

R7 is a designed deterministic divergence: envelope-drift counting replaces semantic-distance tracking to keep a model out of the enforcement path. R8 OpenTelemetry export is implemented as a non-authoritative mirror; JSONL remains the system of record.

## Hold and approve

```mermaid
sequenceDiagram
    participant R as Requester
    participant A as AI agent
    participant G as Rules engine
    participant P as Approver
    participant S as Support system
    participant L as Audit record
    R->>A: 1. Asks for help because they cannot sign in
    A->>G: 2. Asks to reset the password
    G->>L: 3. Checks the rules and records Allowed
    G->>S: 4. Resets the password
    S-->>L: Records the result
    A->>G: 5. Asks to change the MFA device
    G->>L: 6. Records Held, without sending the request
    G-->>P: Shows the exact held request
    alt Approved
        P->>G: 7. Approves the exact request
        G->>L: Records Approved
        A->>G: 8. Sends the same request again
        G->>L: 9. Checks the rules again and records Allowed by approval
        G->>S: 10. Changes the MFA device
        S-->>L: Records the result
    else Declined at step 7
        P->>G: Declines the request
        G->>L: Records Declined
        Note over G,S: The request stays blocked for this session
    end
```

[Play the full hold-and-approve explainer](https://context-stack.org/hold-and-approve.html).

## Quickstart

[See the 131 legacy conformance scenarios (CSV)](test/TEST-CASES.csv).

You need Git, Node.js 22.19 or later, and [OPA](https://www.openpolicyagent.org/docs/#1-download-opa), a small policy tool. OPA must be on your PATH. The two values below are for local tests only. They are not real keys.

The 17 PR-gate suites run locally using fixtures. After cloning and installing dependencies, the suites run offline. The 131 legacy scenarios include the 65 P-STRICT, 18 P-SESSION, 18 approval and 30 subject scenarios. The newer specification and emergency-stop checks run separately from that catalog.

```bash
opa version
git clone https://github.com/context-stack-org/contextboundary-gw.git
cd contextboundary-gw
npm ci

export TEST_AUDIT_SEAL_KEY='local-test-value'
export TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY='local-owner-bootstrap-value'

npm run test:conformance
npm run test:approvals
npm run test:subject-rules
npm run test:step-approvals
npm run test:interception
npm run test:receipts
npm run test:intent-envelope
npm run test:r4
npm run test:r6
npm run test:r8
npm run test:server-discover
npm run test:session-proof
npm run test:approval-guards
npm run test:subject-guards
npm run test:step-guards
npm run test:stop
```

```powershell
opa version
git clone https://github.com/context-stack-org/contextboundary-gw.git
Set-Location contextboundary-gw
npm.cmd ci

$env:TEST_AUDIT_SEAL_KEY = 'local-test-value'
$env:TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY = 'local-owner-bootstrap-value'

npm.cmd run test:conformance
npm.cmd run test:approvals
npm.cmd run test:subject-rules
npm.cmd run test:step-approvals
npm.cmd run test:interception
npm.cmd run test:receipts
npm.cmd run test:intent-envelope
npm.cmd run test:r4
npm.cmd run test:r6
npm.cmd run test:r8
npm.cmd run test:server-discover
npm.cmd run test:session-proof
npm.cmd run test:approval-guards
npm.cmd run test:subject-guards
npm.cmd run test:step-guards
npm.cmd run test:stop
```

`TEST_AUDIT_SEAL_KEY` and `TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY` are arbitrary, non-empty values used only by local tests; they are not production secrets. `test:conformance` and `test:intent-envelope` require both values. `test:interception` requires `TEST_AUDIT_SEAL_KEY`. Set both values for the full run. Tests that use generated signing credentials create them locally.

| Suite | Coverage | Local execution |
| --- | --- | --- |
| `test:conformance` | 65 P-STRICT scenarios and 18 optional P-SESSION sequence scenarios | Two isolated local Workers |
| `test:session-rules` | P-SESSION sequence scenarios alone | Local Worker |
| `test:approvals` | Approval workflow, scope, expiry and replay | Local Worker and local spy upstream |
| `test:subject-rules` | Cross-session subject ordering and replay | Local Workers |
| `test:step-approvals` | Step approval, card targets, remembered targets, review, audit and replay | Local Worker and local spy upstream |
| `test:interception` | 93 assertions for discovery, invocation, response interception and router closure | Local Worker and local spy upstream |
| `test:receipts` | 10 assertions for chained receipts and public-key verification | Node-only |
| `test:intent-envelope` | Frozen declared-intent envelopes, the full egress ceiling matrix and specification regressions | Local Workers |
| `test:r4` | MODIFY and DEFER outcomes, and action-budget regressions | Local Worker and local spy upstream |
| `test:r6` | 17 assertions for agent signatures, rotation, replay, and public-key verification | Local Worker |
| `test:r8` | 10 assertions for OpenTelemetry export | Node-only with a local collector |
| `test:server-discover` | 16 assertions for locally-answered, policy-filtered discovery | Local Worker and local spy upstream |
| `test:session-proof` | Signed session traffic and export verification | Local Worker |
| `test:approval-guards`, `test:subject-guards`, `test:step-guards` | Verify that the suites detect isolated removal of checks | Disposable local copies |
| `test:stop` | Emergency stop, lift, isolated reaches, accounting and recovery | Local Workers and a local spy upstream |
| `test:example` | AMS example, receipt verification and a stale-context refusal | Local Worker |

Use `npm run test:stop -- --measure` for the larger concurrency, timing and capacity runs. Use `npm run test:step-compiler` to run the compiler checks from `test:step-approvals` alone.

Optional session rules use a deployment-bound policy and an open session. The P-SESSION fixture covers ordered capability pairs, deferred resumption, and replay of a recorded trigger. The gateway can raise an approval obligation or deny the later action. The rules operate on capability IDs in one session.

A `tools/call` invocation with a `modify` decision now forwards the transformed invocation upstream, as specified in Boundary Policy §3.9. Previously, the gateway returned without dispatch. The current valid policy vocabulary cannot reach this outcome on an invocation. The invoke checks use bound identity, capability, source, tier, and session controls, and the transform path preserves the action type and capability. Response egress can still be modified under R4.

Run `npm run test:approval-guards` to check that the approval tests notice when nine approval checks are broken one at a time in temporary copies. The command passes only when the unmodified tests pass and the tests notice every break. It does not cover other checks in the gateway.

## Version 2.0.0: breaking changes

- `step_up` replaces `approve` as the R1–R5 approval decision (ContextBoundary policy spec v0.6.0). Policy source may still say `approve`; the compiler normalises it, and the policy hash is unchanged.
- A `default_decision: step_up` policy holds unmatched actions for approval by `metadata.default_approver_role`.
- `tools/call` responses, results and errors alike, are classified under R4 before release. A denied response returns the decision and no upstream content. Streamed responses are denied (see Current limitations).
- A `tools/call` receipt chains the invoke and the response classification in one sealed chain. When the response is released, the receipt is in the `boundary-receipt` header (base64url JSON).
- Resuming your own deferred action with an unmet condition is denied `resume_condition_unmet`; a missing or foreign record stays `deferred_record_unavailable`.

## Release date check

Replace the entire `(DATE)` marker, including the parentheses, with the release date in `YYYY-MM-DD` format and run `npm run check:release` before creating the version tag. CI runs the same check on version tags.

## Emergency stop

An enrolled operator can stop new admissions for governed work in a selected reach. Work admitted before the press can still dispatch before confirmation. A call already sent can still finish.

| Reach | Work covered |
| --- | --- |
| Job | One job card |
| Agent | One agent’s jobs |
| Solution | Jobs for the agents assigned to one solution |
| All | All governed work in this gateway installation |

To enable it, bind the stop coordinator, configure the installation and agent-to-solution map, enroll operator public keys and set `BOUNDARY_STOP_ENABLED` to `true`. Two distinct enrolled people must sign to lift a stop. See [STOP.md](STOP.md) for setup, confirmation and recovery.

## Mediation boundary

- `tools/call` is evaluated before forwarding. The job card must list the agent’s policy-bound endpoint before a call can be sent, including after approval. Only an `allow` decision is proxied upstream. The upstream response is then classified under R4 (policy-bound endpoint ceiling, capability floor, detectors) before it is released; only an `allow` or `modify` decision releases it.
- `tools/list` is evaluated; a non-ALLOW result returns an empty list, and an allowed upstream list is filtered to permitted capabilities and envelope scope.
- The POST router is closed by default. Only `initialize`, `ping` and `notifications/*` pass through without policy evaluation. Other non-governed methods, including resources and prompts, are refused. Batch requests are not supported. A pass-through request is forwarded as the gateway parsed it, not as raw bytes. Other HTTP methods are refused, except `DELETE` (session termination), which is forwarded without a body. Forwarding strips boundary identity and signature headers.

The gateway also handles `server/discover`, `boundary/evaluate`, `boundary/benchmark`, `boundary/session.start`, and `boundary/deferred.resume` locally.

The task's `egress_tier_ceiling` is the most protected data tier that the task allows to pass. For example, a ceiling of `II` allows data classified as `II` or `III` and holds back `I`. The task check applies to explicit egress decisions and tool responses after R4 allows the data. When an egress action omits its endpoint, the task checks the endpoint bound to the agent in policy. An empty task endpoint list allows no egress. The policy's endpoint ceiling can further restrict either path.

## Receipts and verification

Decision receipts are hash-chained and sealed with Ed25519. Verification uses public keys only, so a third party can verify a receipt without a private key. The gateway uses HMAC-SHA256 for the intent-envelope bootstrap proof, the owner-authenticated record export proof, keyed subject and learned-target tags, job-card and individual target commitments, and deriving the AES key used for deferred targets.

Run the verifier with a receipt and public-key bundle:

```bash
node audit/verify-receipt.mjs receipt.json --public-keys public-keys.json
```

See [`audit/verify-receipt.mjs`](audit/verify-receipt.mjs) and the runnable [AMS ticket-change example](examples/ams-ticket-change/).

## Current limitations

- MCP resources and prompts are refused, not governed. Governing them (identity on the request, R4 on the content) is planned.
- Response classification parses a single JSON-RPC response. A streamed (`text/event-stream`) upstream response is denied as unclassifiable; buffering and classifying streamed responses is planned.
- This is a self-hosted reference implementation, not a hosted service; it is not deployed.
- Independent conformance review has not been undertaken.
- The gateway governs what passes through it. Agents that do not speak MCP, direct API calls that bypass the gateway, and side channels are outside its control. It is a control point, not a network perimeter.
- Determinism is a runtime property. Policy authoring, capability registration, and intent-envelope issuance sit upstream of the enforcement path, not inside it.
- Adversarial scenarios are authored in this repository. No external red team has reviewed them.
- R6 proves that the key registered to agent X signed an action. It does not identify the human behind that agent.
- R7 deliberately differs from AARM's semantic-distance approach by using deterministic envelope-drift counting.
- Production operation requires deployment-specific Worker bindings, an agent public-key registry, and gateway signing material configured outside this repository.

## Specifications and related projects

- [ContextBoundary](https://github.com/context-stack-org/ContextBoundary)
- [Boundary Policy Schema](https://github.com/context-stack-org/ContextBoundary/blob/main/boundary-policy-spec.md)
- [Boundary Conformance Scenarios](https://github.com/context-stack-org/ContextBoundary/blob/main/boundary-conformance-scenarios.md)
- [Runtime maturity ladder](https://github.com/context-stack-org/ContextBoundary/blob/main/maturity-ladder.md)

## Local support demo

Run `npm run demo:session-proof` from a checkout with the dependencies installed and OPA on PATH. The command starts a local gateway, fake support tools and an official MCP SDK client. It compiles the demo policy in a temporary folder and closes the services when it finishes.

The client lists two tools. The password reset succeeds. The MFA change is held because the password was reset earlier in the session. The error names the approver role. The fake server confirms that it received one password reset and zero MFA changes. The owner then exports the record and checks it offline. The demo ends with the held call.

### Connect an MCP client

Use the client's stdio transport. Set the command to `node` and the arguments to the absolute paths of `connector/connector.mjs` and the private `session.json`. The connector signs the discovery action and signs tool names and arguments. The JSON-RPC version, request ID and method name are sent outside that signature. The gateway session ID, sequence, nonce and timestamp are signed. The gateway still forwards its session header upstream, so use this connector with stateless upstream tools. The connector reports failed or unreadable responses as errors and never retries a tool call. Check the target system before retrying a call whose outcome is unknown.

### Owner commands

Run these commands outside the connector. Use a new private directory outside the repository, with an existing parent directory. Register the printed public key under the agent ID in `AGENT_KEY_REGISTRY`.

```text
node connector/owner.mjs setup <new-private-directory> <gateway-mcp-url> <agent-id> <key-id>
node connector/owner.mjs open <private-agent-json> <private-owner-json> <task-json>
node connector/owner.mjs export <private-owner-json> <gateway-mcp-url> <session-id> <new-record-json>
node connector/owner.mjs verify <record-json> <trusted-public-keys-json>
```

The task JSON needs `task_ref`, `allowed_tools`, `action_limit` and an ISO 8601 `expiry`. Use a short reference such as a ticket number for `task_ref`. It appears in the exported record and must be 1 to 64 characters with no spaces or `@`. A private owner JSON supplies `role`, `bootstrap_key`, `export_key`, `sources`, `endpoints`, `egress_tier` and `autonomy_tier`. Match the bootstrap key to `INTENT_ENVELOPE_BOOTSTRAP_KEY`. Store a separate export key per accountable role in the gateway's `BOUNDARY_OWNER_EXPORT_KEYS` JSON binding. `open` writes `session.json` next to `agent.json`. Keep both owner credentials out of the connector's files and environment. Supply trusted `agent_keys` and `gateway_keys` to the offline verifier, including retained public keys for withdrawn agents.

An export describes the session up to the recorded point. If an authorisation has no matching outcome, the verifier reports “authorised, outcome unknown.” It may have run. Check the target system before trying again. An outcome records the gateway's decision on an upstream response. Verify the result in the target system when you need proof of the work itself.

Session records and deferred calls are not deleted automatically. A persistent local gateway retains its records until its storage is removed. The support demo uses temporary storage and removes it at teardown. If the owner and agent share one Windows user, that account can read both sets of credentials. An agent that can reach a tool directly can act outside the gateway. An operator with the gateway signing key could rewrite history. The verifier detects changes relative to the signed export and trusted public keys.

## Approve one later call

On Windows, run `npm.cmd ci` from the checkout, then `npm.cmd run demo:approvals`. The demo checks Node.js, its installed packages, and OPA before starting. It uses the separate P-APPROVAL fixture and fake support tools.

`node connector/approver.mjs setup <new-private-folder> <role> <key-id>` creates the approver key and prints its public half. Register that output under the role in `BOUNDARY_APPROVER_KEYS`. Use `BOUNDARY_APPROVER_NAMES` to configure readable names. A key registered for an agent cannot approve.

When the connector reports a request number, use `node connector/approver.mjs review <private-approver-json> <private-request-json>` in an interactive terminal. It shows the exact call and asks for `approve` or `decline`. Keep the review on screen and avoid saving its output to a log. The connector writes `approval-<request-id>.json` beside its private session configuration. The review command removes that file after it confirms a recorded decision, and the connector clears leftovers when it starts. Keep that folder private. A successful approval gives the agent one later send, and the connector sends nothing automatically.

The offline verifier needs the approvers' trusted public keys as `approver_keys`, keyed by role, alongside `gateway_keys` and `agent_keys`. An approved call with an unknown outcome may have run. Check the target system before sending again.

One Windows user can hold every key, so the separation on one laptop is limited. Records show which key signed a decision and the role assigned to that key. The session opener can also hold the approver role. A short, guessable argument can be inferred from its action hash, so exports are not anonymous. Legacy deferrals still store their arguments, including after resumption. Changes to exported evidence can be detected.

## Step approvals and job card targets

Run `npm run demo:step-approvals` to see a local password reset, a sign-in phone change and administrator rights held for approval, and mail checks for new, known and off-card targets. The demo uses fake tools and a throwaway approver that signs a local fixture decision. No live tool is called. Run `npm run test:step-guards` to verify that the tests detect isolated removal of the new checks.

Add an optional `approval_rules` block to the policy. `always` asks on every otherwise permitted call. `new_target` asks the first time a tool addresses a target for an accountable role. `off_card_target` asks when the target is outside the list for that tool. An off-card target without its own rule is denied, even when the envelope requires approval to amend scope. A held call that needs deferral or transformation does not get an approval request. Send it as a new call once it is complete.

In the owner task JSON, the optional `targets` object maps a tool in `allowed_tools` to a declared subject and a nonempty `values` array. The subject supplies the path into signed arguments and matches any subject that the policy already uses for that tool. To enforce target lists without approval rules, declare the relevant `subjects` and set `approval_rules: []` in the policy. For example:

```json
"targets": {
  "send-first-mail": {
    "subject": "recipient",
    "values": ["support@example.invalid"]
  }
}
```

Use `BOUNDARY_SUBJECT_KEY` for target identifiers and retention. The session stores keyed target identifiers and exposes only the card commitment in receipts. Deferred target arguments are encrypted at rest. The approval client shows the original target after verifying the full call hash and marks non-ASCII code points. Keep local approval request files private.

Only a used approval that names the matching `new_target` rule makes its target known. The default interval is 90 days, configurable from 1 to 365. Knowledge is shared by agents with the same accountable role for that tool and target, with any content. Use `always` when every call needs its own approval. If a known-target write fails after approval is spent, the gateway withholds the call. The target comparison covers only the declared path and any configured absence checks. A recipient in another field, in the text or behind a link is outside the comparison. Short values can be guessed from a public action hash given enough supporting information. The target feature makes no claim of preventing fraud or data leaks.

## Subject rules across sessions

Run `npm run demo:subject-rules` to try the P-SUBJECT policy with fake IT support and finance tools. The policy names the subject path in signed arguments and the capability pairs to check. The rule can hold a call after an earlier permitted call on that subject, across sessions or agents, within its configured window.

Configure `BOUNDARY_SUBJECT_KEY` as a dedicated, high-entropy secret for subject identifiers. Use a different key from the gateway signing key, approvals and owner bootstrap keys. If the secret or subject storage is unavailable, calls that need subject rules fail closed. Changing the key loses the link to prior subject history. Each subject has its own storage object and expiry alarm. A capability can occur in rules for one subject. Records store keyed identifiers and decision metadata, and older entries expire. A permitted call whose subject entry cannot be completed remains counted and is stopped before sending.

Subject rules compare identifiers only where the policy declares a pair. Use the same identifier across tools that act on the same resource. The checks cover one gateway deployment and its configured time windows. They do not detect account takeover or general cumulative risk.
