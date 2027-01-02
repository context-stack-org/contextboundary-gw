# Security Policy

## Reporting

Use GitHub's private vulnerability reporting: open this repository's Security tab and select **Report a vulnerability**. Do not open a public issue for a security vulnerability.

## What to expect

Reports are reviewed on a best-effort basis. This open-source project is maintained by an individual. No deadline or financial reward is promised.

## Supported versions

The current `main` branch is supported. Security fixes are not backported to older tags.

## Scope

Code in this repository is in scope. Report vulnerabilities in third-party dependencies to the relevant upstream project.

## Gateway context

contextboundary-gw is a security-relevant component whose policy decisions are enforcement decisions. It is a self-hosted reference implementation, not a hosted service, and independent conformance review has not been undertaken.

## Emergency stop limits

- The stop applies only to work that goes through this gateway.
- A call already sent can still finish.
- The stop is off until you configure and enable it.
- Testing used one computer and up to 200 concurrent calls, with cloud behaviour and larger agent populations still untested.
- With the stop enabled, all governed gateway work requires the installation’s shared coordinator. The gateway refuses governed work when that coordinator is unavailable.
- An admission lasts five seconds, and a call is refused if the checks before dispatch outlast the admission.

## Fixed vulnerabilities

### Policy and task validation accepted invalid names or omitted endpoints (unreleased fix)

- **Affected:** v1.1.0 through v2.6.0 for policy and task validation of explicit actions, v2.0.0 through v2.6.0 for tool-response endpoint checks and independent audit replay, and the v2.7.0 candidate before this fix.
- **Issue:** Some invalid tier names could yield incorrect authorization or replay decisions. Task validation could omit the endpoint allowlist check when an egress action supplied no endpoint. Earlier gateways could also send a tool call before applying the job card’s endpoint list to its answer. The compiler could accept invalid declarations and references.
- **Fix:** A tool call is refused before sending if the job card omits the agent’s bound endpoint, including after approval. The gateway still checks each tool answer separately.
- **Scope:** These flaws affected individual gates and replay. Other applicable gates still applied. Replay verifies recorded decisions and does not dispatch calls or release response content.
- **Action:** Upgrade to v2.7.0 when released. Check that policies compile, verify each job card’s endpoint list against the agent’s policy binding, and review recorded decisions that used invalid classifications or relied on omitted endpoints.

### Task egress ceiling compared in the wrong direction (unreleased fix)

- **Affected:** v1.1.0 through v2.6.0 for explicit egress evaluations, v2.0.0 through v2.6.0 for tool responses, and the v2.7.0 candidate before this fix.
- **Issue:** The task treated its ceiling as a minimum protection level. It could allow data more protected than the job card allowed and withhold less-protected data.
- **Scope:** R4 still made its own policy decision before the task check. The defect affected the task's additional restriction.
- **Fix:** Both paths now allow classified data at or below the task ceiling after R4 permits it. A Tier II task ceiling permits Tier II and Tier III and holds back Tier I.
- **Regression test:** The intent-envelope suite checks all nine tier pairs for explicit egress and tool responses.
- **Action:** Until the fix is available, enforce the intended upper limit through the identity's policy-bound endpoint and review that policy before relying on the task ceiling. Upgrade to v2.7.0 when released and review existing job cards and workflows that relied on a Tier I or Tier II task ceiling holding back Tier III data.

### R4 egress ceiling read from the request (fixed in v1.2.0)

- **Affected:** v1.1.0 and earlier.
- **Issue:** R4 compared a response's sensitivity with a ceiling read from the action's own `crossing_egress_tier`. A request could therefore claim a less restrictive ceiling, and response data more sensitive than the policy allows could be returned to the caller.
- **Fix:** v1.2.0 derives the ceiling from the calling identity's policy-bound endpoint (`identities[].endpoint`, ContextBoundary policy spec v0.4.0). A request can only tighten it.
- **Found by:** an external review of the specification (September 2026). Fixed 2026-12-01.
- **Exposure:** no known deployments of v1.1.0.
- **Regression test:** conformance scenario S-R4-05.
- **Action:** upgrade to v1.2.0.

### R4 not applied to tool responses (fixed in v2.0.0)

- **Affected:** v1.2.0 and earlier.
- **Issue:** `tools/call` evaluated the invocation (R1–R3), then returned the upstream response without R4 classification. R4 ran only on `egress` actions submitted to `boundary/evaluate`. A tool response more sensitive than the crossing allows could therefore reach the caller. The v1.2.0 fix above corrected how R4 computes its ceiling; on the `tools/call` path, R4 was not applied at all.
- **Fix:** v2.0.0 classifies every `tools/call` upstream result and error under R4 before release. A denied response returns the decision and no upstream content; a streamed or unparseable response is denied.
- **Found by:** internal conformance work (ContextBoundary G3). Fixed 2026-12-03.
- **Exposure:** no known deployments.
- **Regression tests:** conformance scenarios S-AUD-08 and S-AUD-09; the interception suite's response-path tests.
- **Action:** upgrade to v2.0.0.

### Router forwarded unevaluated requests (fixed in v2.1.0)

- **Affected:** v2.0.0 and earlier.
- **Issue:** the router evaluated only `tools/call`, `tools/list`, `server/discover` and the `boundary/*` methods, and forwarded every other request to the upstream unevaluated. That included JSON-RPC batch bodies, which could contain `tools/call`; methods such as `resources/read` and `prompts/get`, whose content was never classified; requests whose `mcp-method` header disagreed with the body; and non-POST methods carrying a body. Whether a forwarded request then acted depended on the upstream, not on the gateway. This broke ContextBoundary's closed-by-default requirement (policy spec §1).
- **Fix:** v2.1.0 closes the router by default. Batches are rejected. The `mcp-method` header must match the body. Only `initialize`, `ping` and `notifications/*` pass through, forwarded as the gateway parsed them rather than as raw bytes. Every other method is refused with `ungoverned_method`, including MCP resources and prompts, until they are governed. Only `POST` and `DELETE` (session termination, without a body) reach the upstream.
- **Found by:** internal review while refreshing the AARM gap analysis (G4). Fixed 2026-12-05.
- **Exposure:** no known deployments.
- **Regression tests:** the interception suite's router-closure tests, which assert refusal and that the upstream receives nothing.
- **Action:** upgrade to v2.1.0.
