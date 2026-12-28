import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { reviewApproval } from "../../connector/approver.mjs";
import { gatewayClient } from "../../connector/http.mjs";
import { openSession, exportSession } from "../../connector/owner.mjs";
import { subjectKeys, namedSubjects } from "../../src/intent/subject-values.js";
import { verifyExport } from "../../src/audit/session-record.js";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { signGatewaySeal } from "../../src/identity/gateway-key.js";
import { createEphemeralR6Fixtures, thirdPartyPublicKeys } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const source = process.env.SUBJECT_GUARDS_SOURCE ?? root;
const { replayReceipt, verifyReceipt } = await import(pathToFileURL(resolve(source, "src/audit/receipts.js")).href);
const scratch = await mkdtemp(resolve(tmpdir(), "subject-cases-"));
const secret = randomUUID();
const agentId = "agent:run-l3", otherId = "agent:run-l3-other", deniedId = "agent:run-l1";
const reset = "reset-user-password", mfa = "change-mfa-device", alerts = "disable-account-alerts";
const bank = "change-supplier-bank-details", pay = "release-supplier-payment", status = "view-status";
const tools = [reset, mfa, bank, pay, alerts, status];
const windowMs = 24 * 3_600_000;
const user = () => ({ user: "account-" + randomUUID() });
const { agent, gateway, keyId, gatewayKeyId, agentRegistry } = await createEphemeralR6Fixtures();
const approverPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const approver = { role: owner.role, key_id: "test-approver", private_jwk: await crypto.subtle.exportKey("jwk", approverPair.privateKey) };
const approvers = { [owner.role]: [{ key_id: approver.key_id, public_jwk: await crypto.subtle.exportKey("jwk", approverPair.publicKey) }] };
const identities = { [agentId]: { key_id: keyId, private_jwk: agent.private_jwk } };
for (const identity of [otherId, deniedId]) {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const key_id = identity + "-test";
  identities[identity] = { key_id, private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey) };
  agentRegistry[identity] = [{ key_id, public_jwk: await crypto.subtle.exportKey("jwk", pair.publicKey) }];
}
const keys = { ...thirdPartyPublicKeys({ agentRegistry, gatewayKeyId, gateway }), approver_keys: approvers };
const calls = new Map(tools.map(tool => [tool, 0]));
const outputs = [];
const sessions = [];
const markers = new Set();
let runtime, fake, url, artifact;
const fixture = "p-subject.yaml";
const wrapper = "test/subjects/wrapper.mjs";

async function launch(testFixture, options = {}) {
  artifact = testFixture.policy;
  fake = fakeSupport(options.toolError ? "tool-error" : undefined, calls);
  fake.listen(0, "127.0.0.1");
  await once(fake, "listening");
  runtime = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: resolve(testFixture.modules[0].path, ".."), modules: testFixture.modules,
    compatibilityDate: "2026-07-08",
    ...(options.persist ? { resourcePersistencePath: options.persist } : {}),
    durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true },
      ...(options.unavailable ? {} : { INTENT_SUBJECTS: { className: "IntentSubject", useSQLite: true } }) },
    bindings: {
      UPSTREAM_MCP_URL: "http://127.0.0.1:" + fake.address().port + "/mcp",
      GATEWAY_ED25519_KEY_ID: gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(gateway.private_jwk),
      AGENT_KEY_REGISTRY: JSON.stringify(agentRegistry), INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
      BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }),
      BOUNDARY_APPROVER_KEYS: JSON.stringify(approvers), BOUNDARY_SUBJECT_KEY: secret,
      TEST_FAILURE: options.failure ?? "", TEST_SLOW_RECEIPT: options.slowReceipt ?? false, TEST_RACE: options.race ?? false
    }
  }));
  url = new URL("/mcp", await runtime.ready).href;
}

async function close() {
  await runtime?.dispose();
  if (fake) await new Promise(done => fake.close(done));
  runtime = fake = null;
}

async function session(identity = agentId) {
  const config = { gateway: url, agent_id: identity, ...identities[identity] };
  const opened = await openSession(config, identity === deniedId ? { ...owner, autonomy_tier: "T1" } : owner, {
    task_ref: "SUBJECT-TEST", allowed_tools: tools, action_limit: 100, expiry: new Date(Date.now() + 300_000).toISOString()
  });
  sessions.push(opened);
  markers.add(opened.session_id);
  return opened;
}

async function subjectKey(name, payload, context) {
  const action = { type: "invoke", capability: name, payload };
  const scope = namedSubjects(artifact, action);
  if (!scope.length) return;
  const tags = await subjectKeys(scope, action, null, secret, context.session_id, context.agent_id);
  if (tags.subjects) {
    for (const { key } of tags.subjects) markers.add(key);
    markers.add(tags.sessionTag);
    markers.add(tags.identityTag);
    return tags.subjects[0].key;
  }
}

async function send(context, name, payload, extra = {}) {
  for (const raw of [payload.user, payload.supplier]) if (typeof raw === "string" && raw.length > 12) markers.add(raw);
  await subjectKey(name, payload, context);
  const action = { type: "invoke", capability: name, payload };
  const reply = await gatewayClient(context)("tools/call", { name, arguments: payload, ...extra }, { action });
  outputs.push({ context, reply });
  return reply.result ?? reply.error;
}

function allowed(result) {
  assert.ok(result?.content, JSON.stringify(result?.reason ?? result?.code ?? result?.message));
}
function held(result, reason = "subject_sequence") {
  assert.equal(result?.decision, "step_up");
  assert.equal(result.reason, reason);
  assert.equal(result.rule_id, "R3");
  assert.equal(result.obligation.approver_role, owner.role);
}

async function testControl(data) {
  return fetch(new URL("/__subject-test", url), { method: "POST", body: JSON.stringify(data) });
}

async function age(context, name, payload, ms) {
  assert.equal((await testControl({ kind: "age", key: await subjectKey(name, payload, context), ms })).status, 204);
}

async function approve(result, context, name, payload, show = () => {}, choice = "approve") {
  assert.ok(result.approval_request);
  return reviewApproval(approver, {
    request_id: result.approval_request.id, session_id: context.session_id, gateway: url, tool: name, arguments: payload
  }, { show, ask: () => choice });
}

async function resume(context, deferred, value) {
  const condition = { id: "device-ready", satisfied: true, value };
  const token = deferred.resume_token;
  const action = { type: "deferred.resume", resume_token: token, condition_id: condition.id };
  const reply = await gatewayClient(context)("boundary/deferred.resume", { resume_token: token, condition }, { action });
  outputs.push({ context, reply });
  return reply.result;
}

async function outcomeReceipt(context) {
  const record = await exportSession(owner, url, context.session_id);
  return record.entries.findLast(entry => entry.kind === "outcome").receipt;
}

async function reseal(receipt, change) {
  const clone = structuredClone(receipt);
  change(clone.events[1]);
  for (const [index, event] of clone.events.entries()) {
    if (!index) continue;
    event.prev_hash = clone.events[index - 1].event_hash;
    const { event_hash, seal_sig, ...unsigned } = event;
    if (event.event_type === "session.seal") {
      event.sealed_final_hash = event.prev_hash;
      unsigned.sealed_final_hash = event.prev_hash;
      event.seal_sig = await signGatewaySeal({ private_jwk: gateway.private_jwk }, unsigned);
    }
    event.event_hash = await sha256Hex(canonicalize(unsigned));
  }
  return clone;
}

async function validateEvidence(startSessions, startOutputs) {
  for (const context of sessions.slice(startSessions)) {
    const record = await exportSession(owner, url, context.session_id);
    const verified = await verifyExport(record, keys);
    assert.ok(verified.valid, verified.reason);
    for (const item of record.entries) if (item.receipt) checkPrivacy(item.receipt, context.session_id);
  }
  checkPrivacy(await (await testControl({ kind: "audit" })).json());
  for (const { context, reply } of outputs.slice(startOutputs)) {
    checkPrivacy(reply, context.session_id);
    const receipt = reply.result?.receipt;
    if (receipt) assert.ok((await verifyReceipt(receipt, keys)).valid);
  }
}

function checkPrivacy(evidence, ownSession) {
  const contents = JSON.stringify(evidence);
  for (const value of markers) if (value !== ownSession) assert.ok(!contents.includes(value), "Subject evidence disclosed a private identifier");
}
const pair = async (sameSession = false, payload = user()) => {
  const first = await session();
  const second = sameSession ? first : await session(otherId);
  allowed(await send(first, reset, payload));
  return { first, second, payload, result: await send(second, mfa, payload) };
};

const cases = new Map([
  [1, async () => {
    for (const name of tools) {
      const context = await session();
      allowed(await send(context, name, { ...user(), supplier: "supplier-" + randomUUID() }));
    }
  }],
  [2, async () => {
    const { result } = await pair();
    held(result);
    assert.equal(result.subject_rule_id, "account-takeover-any-session");
    assert.match(result.explanation.text, /same user account/);
    assert.equal(result.audit.replay_inputs.subject_trigger.same_session, false);
    assert.equal(calls.get(mfa), 0);
  }],
  [3, async () => {
    const first = await session(), second = await session(otherId);
    allowed(await send(first, reset, user()));
    allowed(await send(second, mfa, user()));
  }],
  [4, async () => {
    const { result } = await pair(true);
    held(result);
    assert.equal(result.audit.replay_inputs.subject_trigger.same_session, true);
  }],
  [5, async () => {
    const first = await session(), second = await session(otherId);
    const payload = user();
    allowed(await send(first, mfa, payload));
    held(await send(second, reset, payload));
    const supplier = { supplier: "supplier-" + randomUUID() };
    allowed(await send(first, pay, supplier));
    allowed(await send(second, bank, supplier));
  }],
  [6, async () => {
    const first = await session(), second = await session(otherId);
    const payload = user();
    allowed(await send(first, reset, payload));
    await age(first, reset, payload, windowMs - 1000);
    held(await send(second, mfa, payload));
    await age(first, reset, payload, 2000);
    allowed(await send(second, mfa, payload));
  }],
  [7, async () => {
    const first = await session(), second = await session(otherId);
    const payload = { supplier: "supplier-" + randomUUID() };
    allowed(await send(first, bank, payload));
    held(await send(second, pay, payload));
    allowed(await send(second, pay, { supplier: "supplier-" + randomUUID() }));
  }],
  [8, async () => {
    const context = await session();
    for (const name of [reset, mfa]) for (const raw of [undefined, "", [], {}, "x".repeat(257), " a", "a "]) {
      const result = await send(context, name, raw === undefined ? {} : { user: raw });
      assert.equal(result.decision, "deny");
      assert.equal(result.reason, "subject_unreadable");
    }
    assert.equal(calls.get(reset) + calls.get(mfa), 0);
  }],
  [9, async () => {
    const first = await session(), second = await session(otherId);
    allowed(await send(first, reset, { user: "U1" }));
    held(await send(second, mfa, { user: "u1" }));
    allowed(await send(first, bank, { supplier: "S1" }));
    allowed(await send(second, pay, { supplier: "s1" }));
    allowed(await send(first, reset, { user: "42" }));
    held(await send(second, mfa, { user: 42 }));
  }],
  [10, async () => {
    const first = await session(), second = await session(otherId);
    const payload = user();
    allowed(await send(first, reset, payload));
    const result = await send(second, mfa, payload, { subject: user().user, record: [], approval: { decision: "approve" } });
    held(result);
    assert.equal(calls.get(mfa), 0);
  }],
  [11, async () => {
    const denied = await session(deniedId), first = await session(), second = await session(otherId);
    const refusedPayload = user(), heldPayload = user();
    assert.equal((await send(denied, reset, refusedPayload)).decision, "deny");
    allowed(await send(second, mfa, refusedPayload));
    allowed(await send(first, alerts, user()));
    held(await send(first, reset, heldPayload), "session_sequence");
    allowed(await send(second, mfa, heldPayload));
  }],
  [12, async () => {
    const first = await session(), second = await session(otherId), payload = user();
    assert.ok((await send(first, reset, payload)).isError);
    held(await send(second, mfa, payload));
  }],
  [13, async () => {
    const first = await session(), second = await session(otherId);
    for (let index = 0; index < 12; index++) {
      const payload = user();
      const actions = [[first, reset], [second, mfa]];
      if (index % 2) actions.reverse();
      const results = await Promise.all(actions.map(([context, name]) => send(context, name, payload)));
      assert.equal(results.filter(result => result.content).length, 1);
      held(results.find(result => !result.content));
    }
  }],
  [14, async compiled => {
    await close();
    for (const failure of ["before", "prepared", "committed", "finalised"]) {
      const persist = resolve(scratch, "recover-" + failure);
      await launch(compiled, { failure, persist });
      const first = await session(), second = await session(otherId), payload = user();
      assert.equal((await send(first, reset, payload)).reason, "subject_record_unavailable");
      assert.equal(calls.get(reset), 0);
      await close();
      await launch(compiled, { persist });
      for (const context of [first, second]) context.gateway = url;
      const result = await send(second, mfa, payload);
      if (failure === "before") allowed(result);
      else held(result);
      await validateEvidence(sessions.length - 2, outputs.length - 2);
      await close();
    }
  }],
  [15, async () => {
    const context = await session();
    const result = await send(context, reset, user());
    assert.equal(result.decision, "deny");
    assert.equal(result.reason, "subject_record_unavailable");
    assert.equal(calls.get(reset), 0);
  }],
  [16, async () => {
    const first = await session(), second = await session(otherId), payload = user();
    allowed(await send(first, reset, payload));
    allowed(await send(first, alerts, payload));
    const result = await send(second, mfa, payload);
    assert.equal(result.decision, "deny");
    assert.equal(result.subject_rule_id, "protect-account-alerts");
  }],
  [17, async () => {
    const first = await session(), second = await session(otherId), payload = user();
    allowed(await send(second, alerts, user()));
    const sessionHold = await send(second, mfa, payload);
    held(sessionHold, "session_sequence");
    await approve(sessionHold, second, mfa, payload);
    allowed(await send(first, reset, payload));
    const both = await send(second, mfa, payload);
    held(both, "session_sequence");
    assert.equal(both.audit.replay_inputs.subject_trigger, undefined);
    assert.notEqual(both.approval_request.id, sessionHold.approval_request.id);
    let screen;
    const approval = await approve(both, second, mfa, payload, value => { screen = value; });
    assert.equal(approval.rules.length, 2);
    assert.match(screen, /same user account.*in another session, by another agent/);
    assert.ok(!screen.includes(first.session_id));
    const permitted = await send(second, mfa, payload);
    allowed(permitted);
    assert.equal((await outcomeReceipt(second)).events[1].reason, "session_sequence_approved");
    assert.ok((await replayReceipt((await outcomeReceipt(second)), keys, artifact)).valid);
  }],
  [18, async () => {
    const { second, payload, result } = await pair();
    await approve(result, second, mfa, payload);
    allowed(await send(second, mfa, payload));
    const receipt = await outcomeReceipt(second);
    assert.equal(receipt.events[1].reason, "subject_sequence_approved");
    assert.ok(receipt.events[1].approval.signature);
    assert.ok((await replayReceipt(receipt, keys, artifact)).valid);
    held(await send(second, mfa, payload));
    assert.equal(calls.get(mfa), 1);

    const stale = await pair();
    const statement = await approve(stale.result, stale.second, mfa, stale.payload);
    await age(stale.first, reset, stale.payload, windowMs + 1);
    allowed(await send(stale.second, mfa, stale.payload));
    assert.equal((await outcomeReceipt(stale.second)).events[1].approval, undefined);
    const exported = await exportSession(owner, url, stale.second.session_id);
    const verified = await verifyExport(exported, keys);
    assert.ok(verified.approvals_without_use.some(row => row.request_id === statement.request_id));
  }],
  [19, async () => {
    const first = await session(), second = await session(otherId), payload = user();
    const deferred = await send(second, mfa, { ...payload, ready: false });
    assert.equal(deferred.decision, "defer");
    allowed(await send(first, reset, payload));
    const candidate = await send(second, mfa, { ...payload, ready: true });
    await approve(candidate, second, mfa, { ...payload, ready: true });
    const result = await resume(second, deferred, true);
    held(result);
    assert.equal(result.approval_request, undefined);
    assert.equal(result.receipt.events[1].approval, undefined);
    assert.equal((await replayReceipt(result.receipt, keys, artifact)).code, "replay_insufficient");
    assert.equal(calls.get(mfa), 0);
    allowed(await send(second, mfa, { ...payload, ready: true }));
    const clean = await send(second, mfa, { ...user(), ready: false });
    const resumed = await resume(second, clean, true);
    assert.equal(resumed.decision, "allow");
    assert.ok(resumed.receipt.events[1].subject_event_id);
  }],
  [20, async () => {
    const context = await session(), payload = user();
    allowed(await send(context, reset, payload));
    await age(context, reset, payload, windowMs + 1);
    assert.equal(await (await testControl({ kind: "clear", key: await subjectKey(reset, payload, context) })).json(), 0);
  }],
  [22, async () => {
    const { result } = await pair();
    assert.ok((await replayReceipt(result.receipt, keys, artifact)).valid);
    for (const change of [event => { event.replay_inputs.subject_trigger.capability = pay; },
      event => { event.replay_inputs.subject_trigger.timestamp = new Date(Date.parse(event.timestamp) - windowMs - 1).toISOString(); }]) {
      const altered = await reseal(result.receipt, change);
      assert.equal((await replayReceipt(altered, keys, artifact)).code, "log_policy_divergence");
    }
  }],
  [23, async () => {
    const { result, second, payload } = await pair();
    await approve(result, second, mfa, payload);
    allowed(await send(second, mfa, payload));
    assert.equal((await send(second, reset, {})).reason, "subject_unreadable");
  }],
  [24, async () => {
    const first = await session(), second = await session(deniedId), payload = user();
    allowed(await send(first, reset, payload));
    const result = await send(second, mfa, payload);
    assert.equal(result.decision, "deny");
    assert.equal(result.reason, "insufficient_tier");
  }],
  [25, async () => {
    for (const mixed of [false, true]) {
      const first = await session(), second = await session(otherId), payload = user();
      if (mixed) allowed(await send(second, alerts, user()));
      allowed(await send(first, mfa, payload));
      const stopped = await send(second, reset, payload);
      held(stopped, mixed ? "session_sequence" : "subject_sequence");
      await approve(stopped, second, reset, payload);
      const permitted = await send(second, reset, payload);
      allowed(permitted);
      assert.equal((await outcomeReceipt(second)).events[1].reason, mixed ? "session_sequence_approved" : "subject_sequence_approved");
      assert.ok((await replayReceipt((await outcomeReceipt(second)), keys, artifact)).valid);
      held(await send(second, reset, payload), mixed ? "session_sequence" : "subject_sequence");
    }
  }],
  [26, async () => {
    const first = await session(), second = await session(otherId), payload = user();
    allowed(await send(first, reset, payload));
    await age(first, reset, payload, windowMs - 1000);
    const result = await send(second, mfa, payload);
    held(result);
    assert.ok((await replayReceipt(result.receipt, keys, artifact)).valid);
  }],
  [27, async () => {
    const { second, payload, result } = await pair();
    await approve(result, second, mfa, payload);
    allowed(await send(second, mfa, payload));
    const altered = await reseal((await outcomeReceipt(second)), event => { event.reason = "session_sequence_approved"; });
    assert.equal((await replayReceipt(altered, keys, artifact)).code, "log_policy_divergence");
  }],
  [29, async () => {
    const context = await session(), payload = user();
    const deferred = await send(context, mfa, { ...payload, ready: false });
    assert.equal(deferred.decision, "defer");
    await testControl({ kind: "legacy", key: context.session_id, token: deferred.resume_token });
    const result = await resume(context, deferred, user().user);
    assert.equal(result.decision, "deny");
    assert.equal(result.reason, "subject_unreadable");
    assert.equal(calls.get(mfa), 0);
  }],
  [30, async () => {
    const context = await session();
    const deferred = await send(context, mfa, { ...user(), ready: false });
    const result = await resume(context, deferred, true);
    const altered = await reseal(result.receipt, event => { event.approval = {}; });
    assert.equal((await replayReceipt(altered, keys, artifact)).code, "log_policy_divergence");
  }]
]);

async function demo() {
  async function forSubject(id) {
    const folder = resolve(scratch, id);
    await mkdir(folder);
    return compiledWorker(folder, source, false, false, fixture, wrapper, policy => {
      policy.subjects = policy.subjects.filter(subject => subject.id === id);
      policy.subject_rules = policy.subject_rules.filter(rule => rule.subject === id);
    });
  }
  await launch(await forSubject("user-account"));
  const { result, second, payload } = await pair();
  held(result);
  console.log("IT support: " + result.explanation.text);
  allowed(await send(second, mfa, user()));
  console.log("IT support: a different account was allowed.");
  await approve(result, second, mfa, payload, screen => console.log(screen.split("\n").find(line => line.startsWith("Why it was held:"))));
  allowed(await send(second, mfa, payload));
  held(await send(second, mfa, payload));
  console.log("IT support: the approved call was sent once. The next attempt was held.");
  await close();
  await launch(await forSubject("supplier"));
  const finance = { supplier: "supplier-" + randomUUID() };
  const first = await session(), payer = await session(otherId);
  allowed(await send(first, bank, finance));
  const stopped = await send(payer, pay, finance);
  held(stopped);
  console.log("Finance: " + stopped.explanation.text);
  allowed(await send(payer, pay, { supplier: "supplier-" + randomUUID() }));
  console.log("Finance: payment to a different supplier was allowed.");
}

async function timing(compiled) {
  const baselineFolder = resolve(scratch, "baseline");
  await mkdir(baselineFolder);
  const baseline = await compiledWorker(baselineFolder, source, false, false, fixture, wrapper, policy => {
    delete policy.subject_rules;
    delete policy.subjects;
  });
  const samples = { baseline: { named: [], unlisted: [] }, enabled: { named: [], unlisted: [] } };
  for (const labels of [["baseline", "enabled"], ["enabled", "baseline"], ["baseline", "enabled"]]) {
    for (const label of labels) {
      await launch(label === "baseline" ? baseline : compiled);
      const context = await session();
      for (let index = 0; index < 45; index++) {
        for (const [name, kind] of [[reset, "named"], [status, "unlisted"]]) {
          const payload = user();
          const action = { type: "invoke", capability: name, payload };
          const start = performance.now();
          const reply = await gatewayClient(context)("tools/call", { name, arguments: payload }, { action });
          allowed(reply.result);
          if (index >= 5) samples[label][kind].push(performance.now() - start);
        }
      }
      await close();
    }
  }
  const quantile = (values, fraction) => values.toSorted((a, b) => a - b)[Math.ceil(values.length * fraction) - 1];
  for (const kind of ["named", "unlisted"]) {
    const before = samples.baseline[kind], after = samples.enabled[kind];
    console.log(JSON.stringify({ kind, samples_per_policy: before.length, units: "ms",
      baseline_median: quantile(before, 0.5), enabled_median: quantile(after, 0.5),
      extra_median: quantile(after, 0.5) - quantile(before, 0.5),
      baseline_p95: quantile(before, 0.95), enabled_p95: quantile(after, 0.95)
    }));
  }
}

async function approvalHold(kind) {
  const first = await session(), second = await session(otherId), payload = user();
  if (kind !== "subject") allowed(await send(second, alerts, user()));
  if (kind !== "session-only") allowed(await send(first, reset, payload));
  const result = await send(second, mfa, payload);
  held(result, kind === "subject" ? "subject_sequence" : "session_sequence");
  return { second, payload, result };
}

async function approvalClock(compiled) {
  await launch(compiled);
  const failures = [];
  for (const kind of ["subject", "mixed", "session-only"]) {
    for (const seconds of [5, 20, -240]) {
      const label = `Approval clock ${kind} ${seconds}s`;
      const firstSession = sessions.length, firstOutput = outputs.length;
      const baseline = calls.get(mfa);
      try {
        const { second, payload, result } = await approvalHold(kind);
        const RealDate = Date;
        let statement;
        try {
          globalThis.Date = class extends RealDate {
            constructor(...args) { super(...(args.length ? args : [RealDate.now() + seconds * 1000])); }
            static now() { return RealDate.now() + seconds * 1000; }
          };
          statement = await approve(result, second, mfa, payload);
        } finally {
          globalThis.Date = RealDate;
        }
        assert.equal(statement.decision, "approve");
        allowed(await send(second, mfa, payload));
        const receipt = await outcomeReceipt(second);
        assert.equal(receipt.events[1].approval.signature, statement.signature);
        if (seconds > 0) assert.ok(Date.parse(receipt.events[1].timestamp) < Date.parse(statement.time));
        assert.ok((await replayReceipt(receipt, keys, artifact)).valid);
        held(await send(second, mfa, payload), result.reason);
        assert.equal(calls.get(mfa), baseline + 1);
        await validateEvidence(firstSession, firstOutput);
        console.log("PASS " + label);
      } catch (error) {
        console.error("FAIL " + label + " " + error.message);
        failures.push(error);
      }
    }
  }
  await close();
  assert.equal(failures.length, 0, "Clock regressions");
}

async function approvalReplyCodes(compiled) {
  await launch(compiled);
  const firstSession = sessions.length, firstOutput = outputs.length;
  for (const kind of ["subject", "mixed", "session-only"]) {
    const { second, payload, result } = await approvalHold(kind);
    const baseline = calls.get(mfa);
    assert.equal((await approve(result, second, mfa, payload, undefined, "decline")).decision, "decline");
    const declined = await send(second, mfa, payload);
    assert.equal(declined.explanation.code, declined.receipt.events[1].reason);
    assert.match(declined.explanation.text, /declined/);
    assert.equal(calls.get(mfa), baseline);
  }

  const first = await session(), second = await session(otherId);
  for (let index = 0; index < 11; index++) {
    const payload = user();
    allowed(await send(first, reset, payload));
    const result = await send(second, mfa, payload);
    held(result);
    if (index < 10) {
      assert.ok(result.approval_request);
    } else {
      assert.equal(result.approval_request, undefined);
      assert.equal(result.explanation.code, result.receipt.events[1].reason);
      assert.match(result.explanation.text, /too many open approval requests/);
    }
  }
  await validateEvidence(firstSession, firstOutput);
  await close();
  console.log("PASS decline and open-request limit explanation codes");
}

const selected = process.argv.slice(2).map(Number);
try {
  const compiled = await compiledWorker(scratch, source, false, false, fixture, wrapper);
  if (process.argv.includes("--demo")) await demo();
  else if (process.argv.includes("--timing")) await timing(compiled);
  else if (process.argv.includes("--approval-clock")) await approvalClock(compiled);
  else if (process.argv.includes("--approval-replies")) await approvalReplyCodes(compiled);
  else {
    for (const [number, test] of cases) {
      if (selected.length && !selected.includes(number)) continue;
      calls.forEach((_, name) => calls.set(name, 0));
      await launch(compiled, { toolError: number === 12, unavailable: number === 15, slowReceipt: number === 26, race: number === 13 });
      const firstSession = sessions.length, firstOutput = outputs.length;
      try {
        await test(compiled);
        if (runtime) await validateEvidence(firstSession, firstOutput);
        console.log("S-SUB-" + String(number).padStart(2, "0") + " PASS");
      } catch (error) {
        console.error("S-SUB-" + String(number).padStart(2, "0") + " FAIL " + error.name);
        throw error;
      } finally {
        await close();
      }
    }
    if (!selected.length) {
      await approvalClock(compiled);
      await approvalReplyCodes(compiled);
    }
  }
} finally {
  await close();
  await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
