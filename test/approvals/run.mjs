import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { approvalWindow, APPROVAL_DECIDE, decisionFresh } from "../../src/audit/approval-proof.js";
import { signGatewaySeal } from "../../src/identity/gateway-key.js";
import { sealExport, verifyExport } from "../../src/audit/session-record.js";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { gatewayClient } from "../../connector/http.mjs";
import { reviewApproval, setupApprover } from "../../connector/approver.mjs";
import { exportSession, openSession } from "../../connector/owner.mjs";
import { makePrivateDirectory } from "../../connector/private-files.mjs";
import { createEphemeralR6Fixtures, thirdPartyPublicKeys } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const sourceRoot = process.env.APPROVAL_GUARDS_SOURCE ?? root;
const reset = "reset-user-password", mfa = "change-mfa-device";
const tools = [reset, mfa, "view-status", "suppress-alert", "apply-change", "send-external-message"];
const payload = { user: "fixture-apr-account" };
const role = owner.role;
const { agent, gateway, keyId, gatewayKeyId, agentRegistry: baseAgentRegistry } = await createEphemeralR6Fixtures();
const otherAgentId = "agent:run-l3-other", otherAgentKeyId = "agent:run-l3-other-ed25519-v1";
const otherAgentKeypair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const otherAgent = { private_jwk: await crypto.subtle.exportKey("jwk", otherAgentKeypair.privateKey) };
const agentRegistry = {
  ...baseAgentRegistry,
  [otherAgentId]: [{ key_id: otherAgentKeyId, public_jwk: await crypto.subtle.exportKey("jwk", otherAgentKeypair.publicKey) }]
};
const keypair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const approver = { role, key_id: "fixture-approver", private_jwk: await crypto.subtle.exportKey("jwk", keypair.privateKey) };
const approvers = { [role]: [{ key_id: approver.key_id, public_jwk: await crypto.subtle.exportKey("jwk", keypair.publicKey) }] };
const trusted = { ...thirdPartyPublicKeys({ agentRegistry, gatewayKeyId, gateway }), approver_keys: approvers };
const scratch = await makePrivateDirectory(resolve(tmpdir(), "approval-cases-" + randomUUID()));
const fixture = await compiledWorker(scratch, sourceRoot, false, false, "p-approval.yaml", "test/approvals/wrapper.mjs");
const changedPolicyDir = resolve(scratch, "changed-policy");
await mkdir(changedPolicyDir);
const changedPolicy = await compiledWorker(changedPolicyDir, sourceRoot, false, false, "p-approval.yaml", "test/approvals/wrapper.mjs",
  policy => { policy.session_rules.push({ id: "extra-read-view", first: ["read-customer-record"], then: ["view-status"] }); });

async function run(test, options = {}) {
  const calls = new Map(tools.map(tool => [tool, 0]));
  const arrived = Promise.withResolvers();
  const release = Promise.withResolvers();
  const fake = fakeSupport(options.upstream, calls, options.slow ? async tool => {
    if (tool === mfa) { arrived.resolve(); await release.promise; }
  } : undefined);
  fake.listen(0, "127.0.0.1");
  await once(fake, "listening");
  const storage = resolve(scratch, "storage-" + randomUUID());
  const launch = (active, activeApprovers) => new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: resolve(active.modules[0].path, ".."), modules: active.modules,
    resourcePersistencePath: storage, compatibilityDate: "2026-07-02",
    durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
    bindings: {
      UPSTREAM_MCP_URL: "http://127.0.0.1:" + fake.address().port + "/mcp",
      GATEWAY_ED25519_KEY_ID: gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(gateway.private_jwk),
      AGENT_KEY_REGISTRY: JSON.stringify(agentRegistry), INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
      BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [role]: owner.export_key }),
      BOUNDARY_APPROVER_KEYS: JSON.stringify({ ...activeApprovers, [role]: [...(activeApprovers[role] ?? []), agentRegistry["agent:run-l3"][0]] }),
      TEST_FAILURE: options.failure ?? ""
    }
  }));
  let runtime = launch(fixture, approvers);
  try {
    let url = new URL("/mcp", await runtime.ready).href;
    const connector = { gateway: url, agent_id: "agent:run-l3", key_id: keyId, private_jwk: agent.private_jwk };
    const sessions = [];
    const newSession = async (limit = 30, duration = 240_000) => {
      const opened = await openSession(connector, owner, {
        task_ref: "FIXTURE-APR", allowed_tools: tools, action_limit: limit, expiry: new Date(Date.now() + duration).toISOString()
      });
      sessions.push(opened.session_id);
      return opened;
    };
    const session = await newSession(options.limit, options.duration);
    const restart = async (replacement, registry) => {
      await runtime.dispose();
      runtime = launch(replacement ?? fixture, registry ?? approvers);
      url = new URL("/mcp", await runtime.ready).href;
      session.gateway = url;
      connector.gateway = url;
    };
    const send = (name, args = payload, context = session, method = "tools/call") => {
      const action = { type: "invoke", capability: name, payload: args };
      return gatewayClient(context)(method, method === "tools/call" ? { name, arguments: args } : { action }, { action });
    };
    const request = async (context = session) => {
      const held = await send(mfa, payload, context);
      assert.equal(held.result?.decision, "step_up");
      assert.ok(held.result.approval_request);
      return { request_id: held.result.approval_request.id, session_id: context.session_id, gateway: url, tool: mfa, arguments: payload };
    };
    const prompt = (local, choice = "approve", key = approver) =>
      reviewApproval(key, local, { show() {}, ask() { return choice; } });
    const initialise = async () => {
      await send(reset);
      assert.equal(calls.get(reset), 1);
    };
    const prepared = async () => {
      await initialise();
      const local = await request();
      return { local, statement: await prompt(local) };
    };
    const exportRecord = () => exportSession(owner, url, session.session_id);
    const shift = async ms => {
      const reply = await fetch(new URL("/__test-clock", url), { method: "POST",
        body: JSON.stringify({ sessionId: session.session_id, ms }) });
      assert.equal(reply.status, 204);
    };
    const storageSnapshot = async () => (await fetch(new URL("/__test-storage", url), {
      method: "POST", body: JSON.stringify({ sessionId: session.session_id })
    })).json();
    await test({ calls, send, session, newSession, request, prompt, initialise, prepared, exportRecord, shift, restart, storageSnapshot,
      arrived: arrived.promise, release: release.resolve });
    for (const id of sessions) {
      const record = await exportSession(owner, url, id);
      const verified = await verifyExport(record, trusted);
      assert.ok(verified.valid, "Record failed offline verification: " + verified.reason);
    }
  } finally {
    release.resolve();
    await runtime.dispose();
    await new Promise(done => fake.close(done));
  }
}

const held = reply => assert.equal(reply.result?.decision, "step_up");
const notAllowed = reply => assert.ok(!reply.result?.content);
const count = (ctx, expected) => assert.equal(ctx.calls.get(mfa), expected);
const approveAndSend = async ctx => {
  await ctx.prepared();
  assert.ok((await ctx.send(mfa)).result?.content);
  count(ctx, 1);
};

const cases = [
  [1, approveAndSend],
  [2, async ctx => { await approveAndSend(ctx); held(await ctx.send(mfa)); count(ctx, 1); }],
  [3, async ctx => { const { local } = await ctx.prepared();
    const changed = await ctx.send(mfa, { user: "different" }); held(changed);
    assert.notEqual(changed.result.approval_request.id, local.request_id); count(ctx, 0); }],
  [4, async ctx => { await ctx.prepared(); notAllowed(await ctx.send(mfa, payload, { ...ctx.session, agent_id: "agent:run-l1" })); count(ctx, 0); }],
  [5, async ctx => { await ctx.prepared(); const other = await ctx.newSession(); await ctx.send(reset, payload, other);
    held(await ctx.send(mfa, payload, other)); count(ctx, 0); }],
  [6, expiryCase],
  [7, async ctx => { await ctx.prepared(); await ctx.shift(65_000);
    assert.equal((await ctx.send(mfa)).result?.reason, "envelope_violation:expiry"); count(ctx, 0); }, { duration: 60_000 }],
  [8, async ctx => { await ctx.prepared(); await ctx.send("view-status");
    assert.equal((await ctx.send(mfa)).result?.reason, "envelope_violation:budget"); count(ctx, 0); }, { limit: 3 }],
  [9, async ctx => { await ctx.initialise(); const local = await ctx.request(); await ctx.prompt(local, "decline");
    const reply = await ctx.send(mfa); held(reply); assert.match(reply.result.explanation.text, /declined/u);
    const record = await ctx.exportRecord();
    assert.ok((await verifyExport(record, trusted)).valid);
    record.entries.find(entry => entry.kind === "approval-decision").statement.decision = "approve";
    assert.equal((await verifyExport(record, trusted)).valid, false);
    count(ctx, 0); }],
  [10, async ctx => { await ctx.initialise(); const local = await ctx.request();
    await assert.rejects(ctx.prompt(local, "approve", { role, key_id: keyId, private_jwk: agent.private_jwk })); count(ctx, 0); }],
  [11, async ctx => { await ctx.initialise(); const local = await ctx.request();
    await assert.rejects(ctx.prompt(local, "approve", { ...approver, role: "role:someone-else" })); count(ctx, 0); }],
  [12, async ctx => { const { local } = await ctx.prepared(); await ctx.send("view-status"); const next = await ctx.request();
    assert.notEqual(next.request_id, local.request_id); count(ctx, 0); }],
  [13, async ctx => { await ctx.prepared(); await ctx.send("suppress-alert");
    assert.equal((await ctx.send(mfa)).result?.decision, "deny"); count(ctx, 0); }],
  [14, async ctx => { await ctx.send("suppress-alert"); const result = await ctx.send("apply-change");
    held(result); assert.equal(result.result.approval_request, undefined); assert.equal(ctx.calls.get("apply-change"), 0); }],
  [15, async ctx => { await ctx.prepared(); const results = await Promise.all([ctx.send(mfa), ctx.send(mfa)]);
    assert.equal(results.filter(reply => reply.result?.content).length, 1); held(results.find(reply => !reply.result?.content)); count(ctx, 1); }],
  [16, async ctx => { await ctx.prepared(); const result = await ctx.send(mfa, payload, ctx.session, "boundary/evaluate");
    held(result); assert.equal(result.result.approval_request, undefined); count(ctx, 0);
    assert.ok((await ctx.send(mfa)).result?.content); count(ctx, 1); }],
  [17, async ctx => { await ctx.prepared();
    const reply = await ctx.send(mfa, payload, { ...ctx.session, agent_id: otherAgentId, key_id: otherAgentKeyId, private_jwk: otherAgent.private_jwk });
    held(reply); count(ctx, 0);
    assert.ok((await ctx.send(mfa)).result?.content); count(ctx, 1); }],
  [18, async ctx => { const { local } = await ctx.prepared(); await ctx.restart(changedPolicy);
    const reply = await ctx.send(mfa); held(reply);
    assert.notEqual(reply.result.approval_request.id, local.request_id); count(ctx, 0); }]
];

async function expiryCase(ctx) {
  await ctx.initialise();
  const local = await ctx.request();
  const { result: review } = await readForDecision(ctx, local);
  const time = Date.now();
  const statement = {
    ...review, purpose: APPROVAL_DECIDE, decision: "approve", key_id: approver.key_id,
    time: new Date(time).toISOString(), end_time: new Date(time + 45_000).toISOString()
  };
  assert.ok((await submit(ctx, statement)).result?.statement);
  await ctx.shift(45_000);
  const next = await ctx.request();
  assert.notEqual(next.request_id, local.request_id);
  count(ctx, 0);
}

async function readForDecision(ctx, local, time = Date.now(), key = approver) {
  const input = { purpose: "contextboundary-approval/read/v1", session_id: ctx.session.session_id,
    request_id: local.request_id, role, key_id: approver.key_id, time: new Date(time).toISOString() };
  const reply = await gatewayClient(ctx.session)("boundary/approval.read",
    { ...input, signature: await signGatewaySeal(key, input) });
  if (!reply.result) return reply;
  const { result } = reply;
  const { session_id, request_id, agent_id, action_hash, rules, policy_hash } = result;
  return { result: { session_id, request_id, agent_id, action_hash, rules, policy_hash, role }, review: result };
}
async function submit(ctx, statement) {
  return gatewayClient(ctx.session)("boundary/approval.decide", { ...statement, signature: await signGatewaySeal(approver, statement) });
}

async function sealFixtureEntries(record, bodies) {
  const entries = [];
  let prev_hash = null;
  for (const body of bodies) {
    const entry = { ...body, index: entries.length, prev_hash };
    const hash = await sha256Hex(canonicalize(entry));
    entries.push({ ...entry, hash });
    prev_hash = hash;
  }
  const { entries: original, signature, gateway_key_id, ...header } = record;
  return sealExport({ ...header, entries, final_hash: prev_hash, entry_count: entries.length },
    { key_id: gatewayKeyId, private_jwk: gateway.private_jwk });
}

async function approvalBindingChecks(ctx) {
  await approveAndSend(ctx);
  const record = await ctx.exportRecord();
  const originals = record.entries.map(({ index, hash, prev_hash, ...entry }) => entry);
  const decision = originals.findIndex(entry => entry.kind === "approval-decision");
  const approved = originals.find(entry => entry.kind === "authorisation" && entry.receipt.events[1].approval);
  const without = originals.slice(0, decision).concat(originals.slice(decision + 1)
    .filter(entry => entry.kind !== "outcome"));
  assert.match((await verifyExport(await sealFixtureEntries(record, without), trusted)).reason, /recorded decision/u);
  const reordered = [...originals.slice(0, decision), approved, originals[decision]];
  assert.match((await verifyExport(await sealFixtureEntries(record, reordered), trusted)).reason, /recorded decision/u);
  const reused = originals.filter(entry => entry.kind !== "outcome").concat(approved);
  assert.match((await verifyExport(await sealFixtureEntries(record, reused), trusted)).reason, /more than once/u);
  const copied = structuredClone(originals.slice(0, decision + 1));
  copied.at(-1).statement.session_id = randomUUID();
  assert.match((await verifyExport(await sealFixtureEntries(record, copied), trusted)).reason, /recorded hold/u);
}

async function edgeCases() {
  const start = Date.parse("2026-12-27T00:00:00.000Z");
  const end = start + 60_000;
  const timestamped = { time: new Date(start).toISOString(), end_time: new Date(end).toISOString() };
  assert.equal(decisionFresh(timestamped, end - 1), true);
  assert.equal(decisionFresh(timestamped, end), false);
  await run(async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    await ctx.shift(65_000);
    await assert.rejects(ctx.prompt(local), /new session/u);
    count(ctx, 0);
  }, { duration: 60_000 });
  await run(async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    await ctx.send("view-status");
    await assert.rejects(ctx.prompt(local), /new session/u);
    count(ctx, 0);
  }, { limit: 3 });
  await run(async ctx => {
    await ctx.initialise();
    const ids = new Set();
    for (let index = 0; index < 11; index++) {
      const { result } = await ctx.send(mfa, { item: index });
      assert.equal(result.decision, "step_up");
      if (index < 10) ids.add(result.approval_request.id);
      else {
        assert.equal(result.approval_request, undefined);
        assert.match(result.explanation.text, /too many open/u);
      }
    }
    assert.equal(ids.size, 10);
    count(ctx, 0);
  });
  const altered = resolve(scratch, "altered-policy");
  await mkdir(altered);
  const newPolicy = await compiledWorker(altered, sourceRoot, false, false, "p-approval.yaml", "test/approvals/wrapper.mjs",
    policy => { policy.session_rules = policy.session_rules.filter(rule => rule.id !== "account-takeover"); });
  await run(async ctx => {
    await ctx.prepared();
    await ctx.restart(newPolicy);
    assert.ok((await ctx.send(mfa)).result?.content);
    const record = await ctx.exportRecord();
    const used = record.entries.find(entry => entry.kind === "authorisation" && entry.receipt.events[1].action.capability === mfa);
    assert.equal(used.receipt.events[1].approval, undefined);
    count(ctx, 1);
  });
  await run(async ctx => {
    const deferred = await ctx.send("send-external-message", { ready: false, legacy: "defer-fixture" });
    assert.equal(deferred.result.decision, "defer");
    const before = (await ctx.storageSnapshot()).deferred;
    await approveAndSend(ctx);
    const after = await ctx.storageSnapshot();
    assert.deepEqual(after.deferred, before);
    delete after.deferred;
    for (const secret of [payload.user, approver.private_jwk.d, gateway.private_jwk.d, agent.private_jwk.d,
      owner.bootstrap_key, owner.export_key]) assert.ok(!JSON.stringify(after).includes(secret));
    assert.ok(!JSON.stringify(await ctx.exportRecord()).includes(payload.user));
  });
  await run(async ctx => {
    await ctx.prepared();
    await ctx.restart(null, {});
    held(await ctx.send(mfa));
    count(ctx, 0);
  });
  await run(async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    await ctx.send("view-status");
    await assert.rejects(ctx.prompt(local), /no longer open/u);
    assert.notEqual((await ctx.request()).request_id, local.request_id);
    count(ctx, 0);
  });
  await run(async ctx => { await ctx.prepared(); const results = await Promise.all([ctx.send(mfa), ctx.send(mfa)]);
    assert.equal(results.filter(reply => reply.result?.content).length, 1);
    assert.equal(results.find(reply => !reply.result?.content).result.reason, "envelope_violation:budget"); count(ctx, 1); }, { limit: 3 });
  await run(async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    assert.equal((await ctx.request()).request_id, local.request_id);
    const { result } = await readForDecision(ctx, local);
    const time = Date.now();
    const statement = { ...result, purpose: APPROVAL_DECIDE, decision: "approve", key_id: approver.key_id,
      time: new Date(time).toISOString(), end_time: new Date(time + Math.min(60_000, approvalWindow)).toISOString() };
    const initial = (await submit(ctx, statement)).result.statement;
    assert.deepEqual((await submit(ctx, statement)).result.statement, initial);
    assert.ok((await submit(ctx, { ...statement, decision: "decline" })).error);
    assert.equal((await verifyExport(await ctx.exportRecord(), trusted)).approvals_without_use.length, 1);
    count(ctx, 0);
  });
  await run(async ctx => { await ctx.initialise(); const response = await ctx.send(mfa);
    assert.equal(response.error?.data?.reason, "record_unavailable");
    assert.doesNotMatch(JSON.stringify(await ctx.exportRecord()), /request_id/u); count(ctx, 0); }, { failure: "hold" });
  await run(async ctx => { await ctx.initialise(); const local = await ctx.request();
    await assert.rejects(ctx.prompt(local), /did not record/u);
    held(await ctx.send(mfa)); count(ctx, 0); }, { failure: "decision" });
  await run(async ctx => { const { local } = await ctx.prepared(); const response = await ctx.send(mfa);
    assert.equal(response.error?.data?.reason, "approval_spent_not_sent");
    assert.notEqual((await ctx.request()).request_id, local.request_id); count(ctx, 0); }, { failure: "authorisation" });
  await run(async ctx => { await ctx.prepared(); const response = await ctx.send(mfa);
    assert.equal(response.error?.data?.reason, "outcome_unknown");
    const local = await ctx.request();
    const { result } = await readForDecision(ctx, local);
    assert.ok(result.request_id);
    assert.equal((await verifyExport(await ctx.exportRecord(), trusted)).outcome_unknown.length, 1); count(ctx, 1); }, { failure: "outcome" });
  await run(async ctx => {
    await ctx.initialise();
    for (const args of [{ user: "fixture-\u001b[31m" }, { user: "x".repeat(65536) }]) {
      const response = await ctx.send(mfa, args);
      const local = { request_id: response.result.approval_request.id, session_id: ctx.session.session_id,
        gateway: ctx.session.gateway, tool: mfa, arguments: args };
      if (args.user.length > 100) {
        await assert.rejects(ctx.prompt(local), /too large/u);
      } else {
        await reviewApproval(approver, local, {
          show(text) { assert.ok(!text.includes(String.fromCharCode(27)) && text.includes("\\u001b")); },
          ask() { return "decline"; }
        });
      }
    }
    count(ctx, 0);
  });
  await run(async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    await assert.rejects(ctx.prompt({ ...local, arguments: { user: "other" } }), /do not match/u);
    await assert.rejects(ctx.prompt(local, "yes"), /Type approve or decline/u);
    await assert.rejects(setupApprover(scratch, role, "existing"), { code: "EEXIST" });
    assert.equal((await ctx.request()).request_id, local.request_id);
    await ctx.prompt(local); await ctx.send(mfa);
    const record = await ctx.exportRecord();
    assert.ok((await verifyExport(record, trusted)).valid);
    assert.ok(!JSON.stringify(record).includes(payload.user));
    assert.match((await verifyExport(record, { ...trusted, approver_keys: {} })).reason, /Approver key/u);
    const index = record.entries.findIndex(entry => entry.kind === "approval-decision");
    for (const alter of [
      copy => { copy.entries.splice(index, 1); },
      copy => { copy.entries[index].statement.decision = "decline"; },
      copy => { copy.entries[index].statement.session_id = randomUUID(); },
      copy => { [copy.entries[index], copy.entries[index - 1]] = [copy.entries[index - 1], copy.entries[index]]; },
      copy => { copy.entries.push(copy.entries[index + 1]); }
    ]) {
      const copy = structuredClone(record);
      alter(copy);
      const verdict = await verifyExport(copy, trusted);
      assert.equal(verdict.valid, false);
      assert.ok(verdict.reason);
    }
    count(ctx, 1);
  });
}

const clockMessage = "The clock on this computer differs too much from the gateway. Correct it and try again.";

async function roundTwo() {
  const failures = [];
  async function check(name, test, options) {
    try {
      await run(test, options);
      console.log("PASS " + name);
    } catch (error) {
      failures.push(new Error(name + ": " + error.message));
    }
  }
  await check("slow response after expiry", async ctx => {
    await ctx.initialise();
    const local = await ctx.request();
    const { result } = await readForDecision(ctx, local);
    const now = Date.now();
    const decision = { ...result, purpose: APPROVAL_DECIDE, decision: "approve", key_id: approver.key_id,
      time: new Date(now).toISOString(), end_time: new Date(now + 30_000).toISOString() };
    assert.ok((await submit(ctx, decision)).result?.statement);
    const sending = ctx.send(mfa);
    await Promise.race([ctx.arrived, sending.then(() => assert.fail("Call did not reach the slow tool"))]);
    await ctx.shift(60_000);
    ctx.release();
    const reply = await sending;
    assert.ok(reply.result?.content);
    const record = await ctx.exportRecord();
    const authorised = record.entries.find(entry => entry.kind === "authorisation" && entry.receipt.events[1].approval);
    const outcome = record.entries.find(entry => entry.kind === "outcome" && entry.receipt.events[1].approval);
    assert.ok((await verifyExport(record, trusted)).valid, (await verifyExport(record, trusted)).reason);
    assert.equal(authorised.receipt.events[1].timestamp, outcome.receipt.events[1].timestamp);
    assert.ok(Date.parse(outcome.receipt.events[2].timestamp) > Date.parse(decision.end_time));
    count(ctx, 1);
  }, { slow: true });
  for (const seconds of [-5, -240, 1, 20, 40]) {
    await check("approver clock " + seconds + " seconds", async ctx => {
      await ctx.initialise();
      const local = await ctx.request();
      const ordinaryRead = await readForDecision(ctx, local);
      const read = await readForDecision(ctx, local, Date.now() + seconds * 1000);
      const now = Date.now();
      const decision = { ...ordinaryRead.result, purpose: APPROVAL_DECIDE, decision: "approve", key_id: approver.key_id,
        time: new Date(now + seconds * 1000).toISOString(), end_time: new Date(now + 100_000).toISOString() };
      const answer = await submit(ctx, decision);
      if (seconds === 40) {
        for (const reply of [read, answer]) assert.equal(reply.error?.explanation?.text, clockMessage);
        const unauthenticated = await readForDecision(ctx, local, now + 40_000, { private_jwk: agent.private_jwk });
        assert.equal(unauthenticated.error?.data?.reason, "approval_refused");
        held(await ctx.send(mfa)); count(ctx, 0);
      } else {
        assert.ok(read.result);
        assert.ok(answer.result?.statement);
        assert.ok((await ctx.send(mfa)).result?.content);
        count(ctx, 1);
      }
    });
  }
  await check("unknown-outcome review", async ctx => {
    await ctx.prepared();
    assert.equal((await ctx.send(mfa)).error?.data?.reason, "outcome_unknown");
    const local = await ctx.request();
    const read = await readForDecision(ctx, local);
    assert.equal(read.review.earlier, reset);
    assert.equal(read.review.earlier_calls[0].outcome, "authorised, outcome unknown");
    let screen;
    await assert.rejects(reviewApproval(approver, local, { show(text) { screen = text; }, ask() { return ""; } }),
      /Type approve or decline/u);
    assert.match(screen, /Why it was held: reset-user-password was already allowed/u);
    assert.match(screen, /Earlier identical calls: WARNING: The same call was already allowed at .*, and its result is unknown\. It may have run\. Check the target system before you approve\./u);
    assert.ok(screen.indexOf("Arguments:") < screen.indexOf("Why it was held:"));
    assert.ok(screen.indexOf("If you approve:") < screen.indexOf("Technical details:"));
    count(ctx, 1);
  }, { failure: "outcome" });
  await check("known-outcome review", async ctx => {
    await approveAndSend(ctx);
    const local = await ctx.request();
    let screen;
    await assert.rejects(reviewApproval(approver, local, { show(text) { screen = text; }, ask() { return ""; } }),
      /Type approve or decline/u);
    assert.match(screen, /Earlier identical calls: The same call was already sent at .*, and a result came back\./u);
    count(ctx, 1);
  });
  if (failures.length) throw new AggregateError(failures, "Approval second-round checks failed");
}

try {
  if (!process.argv.includes("--round-two-only")) {
    for (const [id, test, options] of cases) {
      const scenario = "S-APR-" + String(id).padStart(2, "0");
      await run(async ctx => {
        try {
          await test(ctx);
        } catch (error) {
          if (error instanceof assert.AssertionError) console.error(scenario + " ASSERTION FAILED");
          throw error;
        }
      }, options);
      console.log(scenario + " PASS");
    }
    await edgeCases();
    await run(approvalBindingChecks);
    console.log("Approval storage, concurrency, command and export checks passed.");
  }
  await roundTwo();
} finally {
  await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
