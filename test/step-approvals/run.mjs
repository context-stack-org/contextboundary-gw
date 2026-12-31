import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { reviewApproval } from "../../connector/approver.mjs";
import { gatewayClient } from "../../connector/http.mjs";
import { exportSession, openSession } from "../../connector/owner.mjs";
import { createEphemeralR6Fixtures } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const scratch = await mkdtemp(resolve(tmpdir(), "step-approvals-"));
const reset = "reset-user-password";
const mfa = "change-mfa-device";
const mail = "send-external-message";
const suppress = "suppress-alert";
const counts = new Map([reset, mfa, mail, suppress].map(tool => [tool, 0]));
const upstream = fakeSupport(undefined, counts);
let runtime;
try {
  const { agent, gateway, keyId, gatewayKeyId, agentRegistry } = await createEphemeralR6Fixtures();
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const approver = { role: owner.role, key_id: "step-approver",
    private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey) };
  const registry = { [owner.role]: [{ key_id: approver.key_id,
    public_jwk: await crypto.subtle.exportKey("jwk", pair.publicKey) }] };
  const fixture = await compiledWorker(scratch, process.env.STEP_GUARDS_SOURCE ?? root, false, false, "p-approval.yaml", null, policy => {
    policy.subjects = [{ id: "account", label: "user account", match: "ascii_case_insensitive",
      from: { [reset]: ["payload", "user"] } }];
    policy.subject_rules = [];
    policy.remediation.defer_rules.push({ id: "wait-for-reset", action_type: "invoke", capability: reset,
      when: { path: ["payload", "ready"], equals: false }, resume_condition: "reset-ready",
      resume_path: ["payload", "ready"] });
    policy.approval_rules = [
      { id: "ask-for-mail", when: "always", capabilities: [mail] },
      { id: "ask-for-mfa", when: "always", capabilities: [mfa] }
    ];
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  runtime = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: fixture.modules,
    compatibilityDate: "2026-07-08",
    durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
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
  const newSession = (options = {}) => openSession(connector, owner, {
    task_ref: "FIXTURE-STEP", allowed_tools: [...counts.keys()], action_limit: 35,
    expiry: new Date(Date.now() + 120_000).toISOString(), ...options
  });
  const send = async (session, capability, payload) => {
    const reply = await gatewayClient(session)("tools/call", { name: capability, arguments: payload },
      { action: { type: "invoke", capability, payload } });
    assert.ok(reply.result, JSON.stringify(reply.error));
    return reply.result;
  };
  const approve = (session, held, tool, args) => reviewApproval(approver, {
    gateway: gatewayUrl, session_id: session.session_id, request_id: held.approval_request.id, tool, arguments: args
  }, { show() {}, ask: () => "approve" });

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
  assert.deepEqual((await approve(session, held, mail, ready)).rules, ["ask-for-mail"]);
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
  assert.deepEqual((await approve(mixed, both, mfa, device)).rules, ["account-takeover", "ask-for-mfa"]);
  await send(mixed, mfa, device);
  assert.equal(counts.get(mfa), 1);
  const denied = await newSession();
  await send(denied, suppress, {});
  const refused = await send(denied, mfa, device);
  assert.equal(refused.decision, "deny");
  assert.equal(refused.session_rule_id, "deny-account-change");
  assert.equal(refused.approval_request, undefined);
  assert.equal(counts.get(mfa), 1);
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
} finally {
  await runtime?.dispose();
  if (upstream.listening) await new Promise(done => upstream.close(done));
  await rm(scratch, { recursive: true, force: true });
}
