import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { verifyExport } from "../../src/audit/session-record.js";
import { APPROVAL_DECIDE } from "../../src/audit/approval-proof.js";
import { signGatewaySeal } from "../../src/identity/gateway-key.js";
import { hashIntentEnvelope, hmacSha256Hex } from "../../src/intent/canonical.js";
import { namedSubjects, subjectKeys } from "../../src/intent/subject-values.js";
import { gatewayClient } from "../../connector/http.mjs";
import { exportSession, openSession } from "../../connector/owner.mjs";
import { createEphemeralR6Fixtures, thirdPartyPublicKeys } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const source = process.env.STEP_GUARDS_SOURCE ?? root;
const { knownAt } = await import(pathToFileURL(resolve(source, "src/intent/step-approval.js")).href);
const { reviewApproval } = await import(pathToFileURL(resolve(source, "connector/approver.mjs")).href);
const { replayReceipt } = await import(pathToFileURL(resolve(source, "src/audit/receipts.js")).href);
const scratch = await mkdtemp(resolve(tmpdir(), "step-approvals-"));
const reset = "reset-user-password";
const mfa = "change-mfa-device";
const admin = "grant-admin-rights";
const mail = "send-external-message";
const suppress = "suppress-alert";
const firstMail = "send-first-mail", otherMail = "send-other-mail";
const otherRole = "role:run-lead-other";
const otherAgentId = "agent:run-l3-other";
const demo = process.argv.includes("--demo");
const counts = new Map([reset, mfa, mail, suppress, firstMail, otherMail, admin].map(tool => [tool, 0]));
const upstream = fakeSupport(undefined, counts);
let runtime;
try {
  const { agent, gateway, keyId, gatewayKeyId, agentRegistry } = await createEphemeralR6Fixtures();
  const otherPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const otherKeyId = "step-other-agent";
  agentRegistry[otherAgentId] = [{ key_id: otherKeyId, public_jwk: await crypto.subtle.exportKey("jwk", otherPair.publicKey) }];
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const approver = { role: owner.role, key_id: "step-approver",
    private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey) };
  const registry = { [owner.role]: [{ key_id: approver.key_id,
    public_jwk: await crypto.subtle.exportKey("jwk", pair.publicKey) }, agentRegistry["agent:run-l3"][0]] };
  const fixture = await compiledWorker(scratch, source, false, false, "p-step.yaml", "test/step-approvals/wrapper.mjs",
    demo ? policy => {
      policy.session_rules = [];
      policy.subject_rules = [];
      policy.approval_rules = policy.approval_rules.filter(rule => rule.when !== "off_card_target");
    } : null);
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  runtime = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: fixture.modules,
    compatibilityDate: "2026-07-08",
    durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true },
      INTENT_SUBJECTS: { className: "IntentSubject", useSQLite: true } },
    bindings: {
      UPSTREAM_MCP_URL: "http://127.0.0.1:" + upstream.address().port + "/mcp",
      GATEWAY_ED25519_KEY_ID: gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(gateway.private_jwk),
      AGENT_KEY_REGISTRY: JSON.stringify(agentRegistry), INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
      BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }),
      BOUNDARY_APPROVER_KEYS: JSON.stringify(registry), BOUNDARY_SUBJECT_KEY: "local-step-fixture"
    }
  }));
  const gatewayUrl = new URL("/mcp", await runtime.ready).href;
  const connector = { gateway: gatewayUrl, agent_id: "agent:run-l3", key_id: keyId, private_jwk: agent.private_jwk };
  const foreignAgent = { gateway: gatewayUrl, agent_id: otherAgentId, key_id: otherKeyId,
    private_jwk: await crypto.subtle.exportKey("jwk", otherPair.privateKey) };
  const newSession = (options = {}, foreign = false) => openSession(foreign ? foreignAgent : connector,
    foreign ? { ...owner, role: otherRole } : owner, {
    task_ref: "FIXTURE-STEP", allowed_tools: [...counts.keys()], action_limit: 35,
    expiry: new Date(Date.now() + 120_000).toISOString(), ...options
  });
  async function amendmentSession(targets) {
    const session = { ...connector, session_id: randomUUID() };
    const envelope = {
      envelope_id: randomUUID(), session_id: session.session_id, task_ref: "FIXTURE-AMEND",
      declared_by: owner.role, declared_at: new Date().toISOString(), amendment_policy: "approval_required",
      authorized: { capabilities: [...counts.keys()], sources: owner.sources, endpoints: owner.endpoints,
        egress_tier_ceiling: owner.egress_tier, autonomy_tier_ceiling: owner.autonomy_tier, targets },
      limits: { max_actions: 20, expires_at: new Date(Date.now() + 120_000).toISOString() }
    };
    const ownerProof = await hmacSha256Hex(owner.bootstrap_key, await hashIntentEnvelope(envelope));
    const opened = await gatewayClient(session)("boundary/session.start", { intent_envelope: envelope },
      { action: { type: "session.start" }, ownerProof });
    assert.equal(opened.result?.decision, "allow");
    return session;
  }
  const send = async (session, capability, payload) => {
    const reply = await gatewayClient(session)("tools/call", { name: capability, arguments: payload },
      { action: { type: "invoke", capability, payload } });
    assert.ok(reply.result, JSON.stringify(reply.error));
    return reply.result;
  };
  const approve = (session, held, tool, args, show = () => {}, choice = "approve") => reviewApproval(approver, {
    gateway: gatewayUrl, session_id: session.session_id, request_id: held.approval_request.id, tool, arguments: args
  }, { show, ask: () => choice });

  async function runDemo() {
    const account = "support-fixture-user";
    const address = "demo-recipient@example.invalid";
    const session = await newSession({ targets: {
      [reset]: { subject: "account", values: [account] },
      [mfa]: { subject: "account", values: [account] },
      [firstMail]: { subject: "recipient", values: [address] }
    } });
    await send(session, reset, { user: account });
    assert.equal(counts.get(reset), 1);
    console.log("Password reset for the account on the card arrived without approval.");

    const phone = await send(session, mfa, { user: account, device: "new synthetic sign-in phone" });
    assert.equal(phone.reason, "step_approval");
    assert.ok(phone.approval_request);
    assert.equal(counts.get(mfa), 0);
    console.log("The new sign-in phone was held for approval.");

    const grant = await send(session, admin, { user: account });
    assert.equal(grant.reason, "step_approval");
    assert.ok(grant.approval_request);
    assert.equal(counts.get(admin), 0);
    console.log("The administrator rights change was held for approval.");

    const letter = { to: address, body: "A fixture message" };
    const held = await send(session, firstMail, letter);
    assert.equal(held.reason, "new_target");
    await approve(session, held, firstMail, letter, text => assert.match(text, /New\. Nobody has approved/));
    await send(session, firstMail, letter);
    assert.equal(counts.get(firstMail), 1);
    console.log("The first mail was held, approved, and sent once.");

    await send(session, firstMail, { ...letter, body: "Another fixture message" });
    assert.equal(counts.get(firstMail), 2);
    console.log("A second mail to the same target passed without approval.");

    const denied = await send(session, firstMail, { ...letter, to: "outside-card@example.invalid" });
    assert.equal(denied.reason, "envelope_violation:target");
    assert.equal(counts.get(firstMail), 2);
    console.log("Mail to a target outside the card was denied.");
  }
  if (demo) {
    await runDemo();
  } else await runIntegration();

  async function runIntegration() {
    const session = await newSession();
    const incomplete = await send(session, mail, { ready: false, body: "test fixture" });
    assert.equal(incomplete.decision, "step_up");
    assert.equal(incomplete.approval_rule_id, "ask-for-mail");
    assert.equal(incomplete.approval_request, undefined);
    assert.equal(incomplete.resume_token, undefined);
    assert.equal(counts.get(mail), 0);

    const ready = { ready: true, body: "test fixture" };
    const held = await send(session, mail, ready);
    assert.equal(held.reason, "step_approval");
    assert.deepEqual((await approve(session, held, mail, ready, text => {
      assert.match(text, /^For whom: This tool has no declared target\. Read the content below\.$/m);
      assert.match(text, /^Why it was held:$/m);
      assert.match(text, /^The policy requires approval every time this tool is used\. Rule: ask-for-mail\.$/m);
    })).rules, ["ask-for-mail"]);
    assert.equal((await send(session, mail, { ...ready, body: "different content" })).decision, "step_up");
    assert.equal(counts.get(mail), 0);
    await send(session, mail, ready);
    assert.equal(counts.get(mail), 1);
    assert.equal((await send(session, mail, ready)).decision, "step_up");
    assert.equal(counts.get(mail), 1);
    console.log("S-STEP-01 PASS approval is exact and single-use");
    console.log("S-STEP-23 PASS incomplete request has no approval request or resume token");

    const mixed = await newSession();
    await send(mixed, reset, { user: "fixture-account" });
    const device = { user: "fixture-account" };
    const both = await send(mixed, mfa, device);
    assert.equal(both.reason, "session_sequence");
    assert.deepEqual((await approve(mixed, both, mfa, device, text => {
      assert.match(text, /^The policy requires approval every time this tool is used\. Rule: ask-for-mfa\.$/m);
    })).rules, ["account-takeover", "same-account-change", "ask-for-mfa"]);
    await send(mixed, mfa, device);
    assert.equal(counts.get(mfa), 1);
    const denied = await newSession();
    await send(denied, suppress, {});
    const refused = await send(denied, mfa, device);
    assert.equal(refused.decision, "deny");
    assert.equal(refused.session_rule_id, "deny-account-change");
    assert.equal(refused.approval_request, undefined);
    assert.equal(counts.get(mfa), 1);
    console.log("S-STEP-14 PASS approval names session, subject and always rules");
    console.log("S-STEP-13 PASS session deny takes precedence and session and step matches are collected");

    const target = "PRIVATE-FIXTURE-ACCOUNT";
    const card = await newSession({ targets: { [reset]: { subject: "account", values: [target] } } });
    const beforeReset = counts.get(reset);
    const wrong = await send(card, reset, { user: "other-account" });
    assert.equal(wrong.decision, "deny");
    assert.equal(wrong.reason, "envelope_violation:target");
    assert.equal(wrong.receipt.events[1].envelope_failing_dimension, "target");
    assert.equal(counts.get(reset), beforeReset);
    const malformed = await send(card, reset, { user: [target] });
    assert.equal(malformed.reason, "subject_unreadable");
    await send(card, reset, { user: target.toLowerCase() });
    assert.equal(counts.get(reset), beforeReset + 1);
    assert.doesNotMatch(JSON.stringify(await exportSession(owner, gatewayUrl, card.session_id)), /PRIVATE-FIXTURE-ACCOUNT|private-fixture-account/);
    const deferred = await send(card, reset, { user: target, ready: false });
    assert.equal(deferred.decision, "defer");
    const condition = { id: "reset-ready", satisfied: true };
    const resumed = await gatewayClient(card)("boundary/deferred.resume", { resume_token: deferred.resume_token, condition },
      { action: { type: "deferred.resume", resume_token: deferred.resume_token, condition_id: condition.id } });
    assert.equal(resumed.result?.decision, "allow");
    assert.doesNotMatch(JSON.stringify(resumed.result), /PRIVATE-FIXTURE-ACCOUNT|private-fixture-account/);
    console.log("S-STEP-08 PASS the card checks targets at the declared subject path without exporting values");

    await assert.rejects(newSession({ allowed_tools: [mfa],
      targets: { [reset]: { subject: "account", values: [target] } } }), /did not open/);
    await assert.rejects(newSession({
      targets: { [reset]: { subject: "missing", values: [target] } } }), /did not open/);
    await assert.rejects(newSession({
      targets: { [reset]: { subject: "account", values: [] } } }), /did not open/);
    console.log("S-STEP-10 PASS invalid target lists are refused");

    const legacyCard = await newSession({ allowed_tools: [reset] });
    const prior = counts.get(reset);
    await send(legacyCard, reset, { user: "legacy-fixture-account" });
    assert.equal(counts.get(reset), prior + 1);
    console.log("S-STEP-09 PASS a card without targets uses the existing authority checks");

    const address = "first@example.invalid";
    const letter = { to: address, body: "First fixture letter" };
    const mailCard = await newSession({ targets: { [firstMail]: { subject: "recipient", values: [address] } } });
    const first = await send(mailCard, firstMail, letter);
    assert.equal(first.reason, "new_target");
    await approve(mailCard, first, firstMail, letter);
    assert.equal((await send(await newSession(), firstMail, letter)).reason, "new_target");
    assert.equal(counts.get(firstMail), 0);
    await send(mailCard, firstMail, letter);
    assert.equal(counts.get(firstMail), 1);
    await send(await newSession(), firstMail, { to: "FIRST@example.invalid", body: "Second fixture letter" });
    assert.equal(counts.get(firstMail), 2);
    console.log("S-STEP-03 PASS first use learns the target across sessions and content");
    const declinedAddress = { to: "declined@example.invalid" };
    const declineSession = await newSession();
    const declinedHold = await send(declineSession, firstMail, declinedAddress);
    await approve(declineSession, declinedHold, firstMail, declinedAddress, undefined, "decline");
    assert.equal((await send(await newSession(), firstMail, declinedAddress)).reason, "new_target");
    console.log("S-STEP-07 PASS outstanding and declined approvals do not teach a target");

    assert.equal((await send(await newSession({}, true), firstMail, letter)).reason, "new_target");
    assert.equal((await send(await newSession(), otherMail, letter)).reason, "new_target");
    assert.equal((await send(await newSession(), firstMail, { ...letter, cc: ["extra@example.invalid"] })).reason, "subject_unreadable");
    assert.equal((await send(await newSession(), firstMail, { body: "Missing target" })).reason, "subject_unreadable");
    assert.equal((await send(await newSession(), firstMail, { ...letter, to: [address] })).reason, "subject_unreadable");
    assert.equal((await send(await newSession(), firstMail, { ...letter, to: address + " " })).reason, "subject_unreadable");
    assert.equal((await send(await newSession(), firstMail, { ...letter, to: "a".repeat(257) })).reason, "subject_unreadable");
    const twoSessions = await Promise.all([newSession(), newSession()]);
    const secondAddress = { to: "concurrent@example.invalid", body: "Fixture letter" };
    const parallel = await Promise.all(twoSessions.map(context => send(context, firstMail, secondAddress)));
    assert.deepEqual(parallel.map(result => result.reason), ["new_target", "new_target"]);
    const start = 1_700_000_000_000;
    const now = start + 86_400_000;
    assert.equal(knownAt({ lastApprovedAt: start, decidedAt: now }, { known_for_days: 1 }), true);
    assert.equal(knownAt({ lastApprovedAt: start, decidedAt: now + 1 }, { known_for_days: 1 }), false);
    assert.equal(knownAt({ lastApprovedAt: start, decidedAt: now + 1 }, { known_for_days: 2 }), true);
    console.log("S-STEP-04 PASS accountable role separates knowledge");
    console.log("S-STEP-05 PASS tool separates knowledge");
    console.log("S-STEP-06 PASS known interval includes the exact boundary");
    console.log("S-STEP-15 PASS missing or malformed targets are denied");
    console.log("S-STEP-16 PASS alternate recipient paths must be empty");
    console.log("S-STEP-17 PASS concurrent new-target calls both hold");

    const failures = await newSession();
    const failing = { to: "unavailable@example.invalid", body: "Fixture letter" };
    const failureAction = { type: "invoke", capability: firstMail, payload: failing };
    const keys = await subjectKeys(namedSubjects(fixture.policy, failureAction), failureAction, null, "local-step-fixture",
      failures.session_id, connector.agent_id);
    const failKnown = async mode => {
      const response = await fetch(new URL("/__step-fixture", gatewayUrl), {
        method: "POST", body: JSON.stringify({ subjectKey: keys.subjects[0].key, mode })
      });
      assert.equal(response.status, 204);
    };
    await failKnown("get");
    assert.equal((await send(failures, firstMail, failing)).reason, "subject_record_unavailable");
    await failKnown(null);
    const toApprove = await send(failures, firstMail, failing);
    await approve(failures, toApprove, firstMail, failing);
    const beforeFailure = counts.get(firstMail);
    await failKnown("put");
    const failed = await gatewayClient(failures)("tools/call", { name: firstMail, arguments: failing }, { action: failureAction });
    assert.equal(failed.error?.data?.reason, "approval_spent_not_sent");
    assert.equal(counts.get(firstMail), beforeFailure);
    await failKnown(null);
    assert.equal((await send(failures, firstMail, failing)).decision, "step_up");
    assert.equal(counts.get(firstMail), beforeFailure);
    console.log("S-STEP-18 PASS unavailable known state denies, and a failed write spends approval without dispatch");

    const amended = await amendmentSession({
      [reset]: { subject: "account", values: ["listed-account"] },
      [firstMail]: { subject: "recipient", values: ["listed@example.invalid"] }
    });
    const notListed = await send(amended, reset, { user: "not-listed-account" });
    assert.equal(notListed.decision, "deny");
    assert.equal(notListed.reason, "envelope_violation:target");
    assert.equal(notListed.approval_request, undefined);
    const offCard = { to: "off-card@example.invalid", body: "Fixture letter" };
    const offCardHold = await send(amended, firstMail, offCard);
    assert.equal(offCardHold.decision, "step_up");
    assert.ok(offCardHold.approval_request);
    await send(amended, suppress, {});
    const mixedHold = await send(amended, firstMail, offCard);
    assert.equal(mixedHold.reason, "session_sequence");
    const event = mixedHold.receipt.events[1];
    const partial = {
      purpose: APPROVAL_DECIDE, session_id: amended.session_id, request_id: mixedHold.approval_request.id,
      action_hash: event.action.action_hash, agent_id: connector.agent_id, policy_hash: event.policy_hash,
      rules: ["off-card-address"], decision: "approve", role: approver.role, key_id: approver.key_id,
      time: new Date().toISOString(), end_time: new Date(Date.now() + 60_000).toISOString()
    };
    const refusedPartial = await gatewayClient({ gateway: gatewayUrl, session_id: amended.session_id })(
      "boundary/approval.decide", { ...partial, signature: await signGatewaySeal(approver, partial) });
    assert.equal(refusedPartial.error?.data?.reason, "approval_refused");
    const agentDecision = { ...partial, rules: ["mail-after-suppression", "first-address", "off-card-address"], key_id: keyId };
    const refusedAgent = await gatewayClient({ gateway: gatewayUrl, session_id: amended.session_id })(
      "boundary/approval.decide", { ...agentDecision,
        signature: await signGatewaySeal({ private_jwk: agent.private_jwk }, agentDecision) });
    assert.equal(refusedAgent.error?.data?.reason, "approval_refused");
    console.log("S-STEP-19 PASS the registered agent key cannot approve the held step");

    let reviewText;
    const combined = await approve(amended, mixedHold, firstMail, offCard, text => { reviewText = text; });
    assert.deepEqual(combined.rules, ["mail-after-suppression", "first-address", "off-card-address"]);
    for (const line of ["What: ", "For whom: ", "Not on the job card.", "Why it was held:", "Time left to decide:",
      "Actions left on the card:", "Content of the call. The agent wrote it.", "Technical details"]) assert.ok(reviewText.includes(line));
    assert.ok(reviewText.indexOf("For whom:") < reviewText.indexOf("Why it was held"));
    assert.ok(reviewText.indexOf("Content of the call.") < reviewText.indexOf("Technical details"));
    const beforeMixed = counts.get(firstMail);
    await send(amended, firstMail, offCard);
    assert.equal(counts.get(firstMail), beforeMixed + 1);
    await assert.rejects(newSession({ targets: { [firstMail]: { subject: "alternate-recipient", values: [address] } } }), /did not open/);
    console.log("S-STEP-11 PASS an off-card rule can hold an otherwise eligible call");
    console.log("S-STEP-12 PASS a signed approval missing either rule does not cover the call");
    console.log("S-STEP-24 PASS amendment policy never substitutes for an off-card rule");
    console.log("S-STEP-25 PASS the exact approval names off-card, new-target and earlier session rules");

    const other = await newSession();
    const lookalike = { to: "caf\u00e9@example.invalid", body: "Fixture letter" };
    const otherAction = { type: "invoke", capability: otherMail, payload: lookalike };
    const otherTarget = (await subjectKeys(namedSubjects(fixture.policy, otherAction), otherAction, null, "local-step-fixture",
      other.session_id, connector.agent_id)).subjects[0].key;
    const readKnown = async () => (await fetch(new URL("/__step-fixture", gatewayUrl), {
      method: "POST", body: JSON.stringify({ subjectKey: otherTarget, read: true })
    })).json();
    const otherHeld = await send(other, otherMail, lookalike);
    const initial = await approve(other, otherHeld, otherMail, lookalike, text => {
      assert.match(text, /café \[U\+00E9\]@example\.invalid/);
      assert.match(text, /^New\. Nobody has approved this mail address for this tool in the last day\.$/m);
      assert.match(text, /^The policy requires approval for a new target\. Rule: first-address\.$/m);
      assert.match(text, /^The policy requires approval every time this tool is used\. Rule: ask-for-other-mail\.$/m);
    });
    assert.deepEqual(initial.rules, ["first-address", "ask-for-other-mail"]);
    await send(other, otherMail, lookalike);
    const initialKnown = await readKnown();
    assert.equal(initialKnown.length, 1);
    const repeat = await send(other, otherMail, lookalike);
    const alwaysOnly = await approve(other, repeat, otherMail, lookalike, text => assert.match(text, /Known\. Last approved on/));
    assert.deepEqual(alwaysOnly.rules, ["ask-for-other-mail"]);
    await send(other, otherMail, lookalike);
    assert.deepEqual(await readKnown(), initialKnown);
    console.log("S-STEP-02 PASS always stays approvable after the same target becomes known");
    console.log("S-STEP-26 PASS an approval for another rule does not renew a known target");

    for (const value of [" ", 0, false, {}, [""]])
      assert.equal((await send(await newSession(), firstMail, { to: address, cc: value })).reason, "subject_unreadable");
    for (const value of [null, "", []])
      assert.equal((await send(await newSession(), firstMail, { to: "fresh@example.invalid", cc: value })).reason, "new_target");
    const invisible = "part\u200b@example.invalid";
    assert.equal((await send(await newSession(), firstMail, { to: invisible })).reason, "subject_unreadable");
    await assert.rejects(newSession({ targets: { [firstMail]: { subject: "recipient", values: [invisible] } } }), /did not open/);
    console.log("S-STEP-27 PASS absence accepts only missing, null, empty string or empty list");
    console.log("S-STEP-28 PASS format characters fail managed target validation and non-ASCII letters are annotated");

    const trusted = { ...thirdPartyPublicKeys({ agentRegistry, gatewayKeyId, gateway }), approver_keys: registry };
    for (const context of [session, amended, failures, other]) {
      const exported = await exportSession(owner, gatewayUrl, context.session_id);
      const integrity = await verifyExport(exported, trusted);
      assert.equal(integrity.valid, true, JSON.stringify(integrity));
      const events = exported.entries.filter(entry => entry.receipt?.events[1].replay_inputs?.step_evidence
        || entry.receipt?.events[1].spent_approval);
      assert.ok(events.length);
      for (const { receipt } of events) {
        const replay = await replayReceipt(receipt, trusted, fixture.policy);
        assert.equal(replay.code, "equivalent", JSON.stringify({ replay, event: receipt.events[1] }));
      }
      assert.doesNotMatch(JSON.stringify(exported), /off-card@example|listed@example|unavailable@example|example\.invalid/u);
    }
    const rawState = await fetch(new URL("/__step-fixture", gatewayUrl), {
      method: "POST", body: JSON.stringify({ sessionId: card.session_id })
    });
    assert.equal(rawState.status, 200);
    assert.doesNotMatch(JSON.stringify(await rawState.json()), /PRIVATE-FIXTURE-ACCOUNT|private-fixture-account|off-card@example|other-account/u);
    console.log("S-STEP-20 PASS state, export and audit omit plain targets and signed receipts replay");

    const waiting = await newSession({ expiry: new Date(Date.now() + 172_800_000).toISOString() });
    const later = { to: address, body: "Deferred fixture letter", ready: false };
    const heldDeferred = await send(waiting, firstMail, later);
    assert.equal(heldDeferred.decision, "defer");
    assert.ok(heldDeferred.resume_token);
    const deferredAction = { type: "invoke", capability: firstMail, payload: later };
    const scoped = await subjectKeys(namedSubjects(fixture.policy, deferredAction), deferredAction, null, "local-step-fixture",
      waiting.session_id, connector.agent_id);
    await fetch(new URL("/__step-fixture", gatewayUrl), {
      method: "POST", body: JSON.stringify({ subjectKey: scoped.subjects[0].key, clock: Date.now() + 86_400_010 })
    });
    const readyCondition = { id: "first-mail-ready", satisfied: true };
    const resume = await gatewayClient(waiting)("boundary/deferred.resume", { resume_token: heldDeferred.resume_token, condition: readyCondition },
      { action: { type: "deferred.resume", resume_token: heldDeferred.resume_token, condition_id: readyCondition.id } });
    assert.equal(resume.result?.reason, "new_target");
    assert.equal(resume.result?.approval_request, undefined);
    assert.equal((await replayReceipt(resume.result.receipt, trusted, fixture.policy)).code, "equivalent");
    console.log("S-STEP-22 PASS resumption stays held and never creates an approval request");
  }
} finally {
  await runtime?.dispose();
  if (upstream.listening) await new Promise(done => upstream.close(done));
  await rm(scratch, { recursive: true, force: true });
}
