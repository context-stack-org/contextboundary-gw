import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdir, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { compiledWorker, fakeSupport, owner, tools } from "./demo.mjs";
import { gatewayClient } from "../../connector/http.mjs";
import { connector } from "../../connector/connector.mjs";
import { exportSession, openSession } from "../../connector/owner.mjs";
import { makePrivateDirectory } from "../../connector/private-files.mjs";
import { reasons, explain } from "../../src/reasons.js";
import { verifyReceipt } from "../../src/audit/receipts.js";
import { appendEntry, exportProof, readExport, verifyExport } from "../../src/audit/session-record.js";
import { createEphemeralR6Fixtures, ownerProof, signedHeaders, thirdPartyPublicKeys } from "../helpers/r6.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const [reset, mfa] = tools;
const agent_id = "agent:run-l3";
const keys = await createEphemeralR6Fixtures();
const publicKeys = thirdPartyPublicKeys(keys);
const args = { user: "example-private-argument" };
const expiry = new Date(Date.now() + 900_000).toISOString();
const task = { task: "Support test", allowed_tools: tools, action_limit: 12, expiry };
const action = (capability, payload = args) => ({ type: "invoke", capability, payload });
const counter = () => new Map(tools.map(tool => [tool, 0]));
const scratch = await makePrivateDirectory(resolve(tmpdir(), "boundary-checks-" + randomUUID()));

async function local(port, fixture, bindings, options = {}) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: resolve(fixture.modules[0].path, ".."), modules: fixture.modules,
    compatibilityDate: "2026-07-02", durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
    bindings: {
      GATEWAY_ED25519_KEY_ID: keys.gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(keys.gateway.private_jwk),
      AGENT_KEY_REGISTRY: JSON.stringify(keys.agentRegistry), INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
      BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }),
      UPSTREAM_MCP_URL: "http://127.0.0.1:" + port + "/mcp", ...bindings
    }, ...options
  }));
  return { mf, gateway: new URL("/mcp", await mf.ready).href };
}

async function testServer(fixture, options, test) {
  const calls = counter();
  const server = fakeSupport(options.upstream, calls);
  let runtime;
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    runtime = await local(server.address().port, fixture, { STORAGE_TEST: options.storage ?? "" });
    const agent = { gateway: runtime.gateway, agent_id, key_id: keys.keyId, private_jwk: keys.agent.private_jwk };
    await test(agent, calls);
  } finally {
    if (runtime) await runtime.mf.dispose();
    await new Promise(close => server.close(close));
  }
}

async function raw(agent, method, params, extra = {}, includeHeaders = false) {
  const id = randomUUID();
  const res = await fetch(agent.gateway, {
    method: "POST", headers: { "content-type": "application/json", "mcp-session-id": agent.session_id,
      "boundary-agent-id": agent_id, ...extra },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params })
  });
  const body = await res.json();
  return includeHeaders ? { body, headers: res.headers } : body;
}

const requestTool = (request, name) => request("tools/call", { name, arguments: args }, { action: action(name) });
const recordFor = session => exportSession(owner, session.gateway, session.session_id);
const localClient = async (config, timeout, test) => {
  const server = connector(config, timeout);
  const client = new Client({ name: "official-sdk-test", version: "1.0.0" });
  const [clientPort, serverPort] = InMemoryTransport.createLinkedPair();
  await server.connect(serverPort);
  await client.connect(clientPort);
  try { await test(client); }
  finally { await client.close(); await server.close(); }
};

async function transportFailure() {
  let sent = 0;
  const server = createServer((request, response) => {
    sent++;
    request.resume();
    if (sent === 1) response.end("nonsense");
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const gateway = "http://127.0.0.1:" + server.address().port + "/mcp";
  const session = { gateway, agent_id, key_id: keys.keyId, private_jwk: keys.agent.private_jwk, session_id: randomUUID() };
  async function check(client) {
    const verdict = await client.callTool({ name: reset, arguments: args });
    assert.equal(verdict.isError, true);
    assert.match(verdict.content[0].text, /may have run/u);
  }
  try {
    await localClient(session, 1_000, check);
    await localClient(session, 200, check);
    assert.equal(sent, 2);
  } finally {
    server.closeAllConnections();
    await new Promise(close => server.close(close));
  }
  await localClient(session, 200, check);
  await localClient({ ...session, session_id: undefined }, 200, async client => {
    const result = await client.callTool({ name: reset, arguments: args });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /No session/u);
  });
}

async function proofFailures(fixture) {
  for (const [storage, upstream, sent, uncertain] of [
    ["first-write", undefined, 0, false], ["second-write", undefined, 1, true],
    ["", "no-response", 1, true]
  ]) {
    await testServer(fixture, { storage, upstream }, async (agent, calls) => {
      const session = await openSession(agent, owner, task);
      const reply = await requestTool(gatewayClient(session), reset);
      assert.equal(reply.error?.code, -32004, storage || upstream);
      assert.equal(calls.get(reset), sent);
      const record = await recordFor(session);
      assert.deepEqual(record.entries.map(entry => entry.kind), uncertain ? ["decision", "authorisation"] : ["decision"]);
      const verified = await verifyExport(record, publicKeys);
      assert.deepEqual(verified.outcome_unknown, uncertain ? [{ index: 1, status: "authorised, outcome unknown" }] : []);
      assert.ok(verified.valid);
    });
  }
}

async function gatewayStopsAfterAuthorisation(fixture) {
  const calls = counter();
  const server = fakeSupport(undefined, calls);
  const persistence = resolve(scratch, "interrupted-record");
  const saved = Promise.withResolvers();
  const hold = Promise.withResolvers();
  let before, after;
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const port = server.address().port;
    before = await local(port, fixture, { STORAGE_TEST: "after-first-write" }, {
      resourcePersistencePath: persistence,
      serviceBindings: { CHECKPOINT: async () => { saved.resolve(); return hold.promise; } }
    });
    const agent = { gateway: before.gateway, agent_id, key_id: keys.keyId, private_jwk: keys.agent.private_jwk };
    const session = await openSession(agent, owner, task);
    const response = requestTool(gatewayClient(session, 8_000), reset).then(() => "answered", () => "lost");
    await Promise.race([saved.promise, response.then(() => assert.fail("Gateway did not reach the persisted authorisation"))]);
    await before.mf.dispose();
    before = null;
    assert.equal(await response, "lost");
    assert.equal(calls.get(reset), 0);
    after = await local(port, fixture, {}, { resourcePersistencePath: persistence });
    const record = await recordFor({ ...session, gateway: after.gateway });
    const verified = await verifyExport(record, publicKeys);
    assert.ok(verified.valid);
    assert.deepEqual(verified.outcome_unknown, [{ index: 1, status: "authorised, outcome unknown" }]);
  } finally {
    hold.resolve(new Response(null));
    if (before) await before.mf.dispose();
    if (after) await after.mf.dispose();
    await new Promise(close => server.close(close));
  }
}

async function ownerAndRecord(fixture) {
  await testServer(fixture, {}, async agent => {
    const unopened = { ...agent, session_id: randomUUID() };
    const signed = gatewayClient(unopened);
    const refused = await requestTool(signed, reset);
    assert.equal(refused.result.reason, "no_envelope");
    assert.match(refused.result.explanation.text, /no open session/iu);
    const unopenedRecord = await recordFor(unopened);
    assert.deepEqual(unopenedRecord.entries.map(entry => entry.kind), ["stopped"]);

    const session = await openSession(agent, owner, task);
    const body = { intent_envelope: {
      envelope_id: randomUUID(), session_id: session.session_id, declared_by: owner.role, declared_at: new Date().toISOString(),
      task_ref: "Support test", authorized: { capabilities: tools, sources: owner.sources, endpoints: owner.endpoints,
        egress_tier_ceiling: owner.egress_tier, autonomy_tier_ceiling: owner.autonomy_tier },
      limits: { max_actions: 12, expires_at: expiry }
    } };
    const startProof = await ownerProof(owner.bootstrap_key, body.intent_envelope);
    const signedStart = () => signedHeaders(keys, { sessionId: session.session_id, seq: 200, action: { type: "session.start" } });
    const makeProof = () => ({ owner: owner.role, nonce: randomUUID(), timestamp: new Date().toISOString() });
    const params = makeProof();
    const proof = await exportProof(owner.export_key, { session_id: session.session_id, ...params });
    assert.equal((await raw(session, "boundary/session.start", body, { "boundary-owner-proof": startProof })).result.reason, "identity_unverified");
    assert.equal((await raw(session, "boundary/session.start", body, await signedStart())).result.reason, "invalid_envelope:owner_proof_invalid");
    assert.equal((await raw(session, "boundary/session.start", body, { ...await signedStart(), "boundary-owner-proof": proof })).result.reason, "invalid_envelope:owner_proof_invalid");
    for (const headers of [{ ...await signedStart() }, { "boundary-owner-proof": startProof }]) {
      assert.equal((await raw(session, "boundary/session.export", params, headers)).error.data.reason, "export_refused");
    }
    assert.equal((await raw(unopened, "boundary/session.export", params, { "boundary-owner-proof": proof })).error.data.reason, "export_refused");
    const valid = await raw(session, "boundary/session.export", params, { "boundary-owner-proof": proof });
    assert.equal((await verifyExport(valid.result, publicKeys)).valid, true);
    assert.equal((await raw(session, "boundary/session.export", params, { "boundary-owner-proof": proof })).error.data.reason, "export_refused");

    const call = { name: reset, arguments: args };
    const headers = await signedHeaders(keys, { sessionId: session.session_id, seq: 1, action: action(reset) });
    const count = valid.result.entry_count;
    assert.equal((await raw(session, "tools/call", call)).result.reason, "identity_unverified");
    assert.equal((await recordFor(session)).entry_count, count);
    await raw(session, "tools/call", call, headers);
    const after = (await recordFor(session)).entry_count;
    assert.equal((await raw(session, "tools/call", call, headers)).result.reason, "replay_detected");
    assert.equal((await recordFor(session)).entry_count, after);

    const another = await openSession(agent, owner, task);
    const request = gatewayClient(another);
    const responses = await Promise.all([requestTool(request, reset), requestTool(request, reset)]);
    assert.ok(responses.every(reply => reply.result?.content));
    const record = await recordFor(another);
    assert.equal((await verifyExport(record, publicKeys)).valid, true);
    assert.equal(record.entry_count, 5);
    assert.deepEqual(record.entries.map(entry => entry.index), [0, 1, 2, 3, 4]);
    assert.ok(!JSON.stringify(record).includes(args.user));
    const mutations = [
      [entries => entries.splice(1, 1), /Entry count/u],
      [entries => { entries[1].kind = "stopped"; }, /Entry content/u],
      [entries => { [entries[1], entries[2]] = [entries[2], entries[1]]; }, /sequence/u],
      [entries => entries.pop(), /Entry count/u]
    ];
    for (const [mutate, reason] of mutations) {
      const altered = structuredClone(record);
      mutate(altered.entries);
      const result = await verifyExport(altered, publicKeys);
      assert.equal(result.valid, false);
      assert.match(result.reason, reason);
    }
  });
}

async function compareBaseline(current) {
  const source = resolve(scratch, "baseline-source");
  const bundle = resolve(scratch, "baseline-bundle");
  await Promise.all([mkdir(source), mkdir(bundle)]);
  const snapshot = execFileSync("git", ["archive", "d29bc98", "src", "scripts/compile-policy.mjs", "policy/egress-detectors.json"], { cwd: root });
  execFileSync("tar", ["-xf", "-", "-C", source], { input: snapshot });
  const baseline = await compiledWorker(bundle, source);
  async function sample(fixture) {
    let collected;
    await testServer(fixture, {}, async agent => {
      const session = await openSession(agent, owner, task);
      const request = gatewayClient(session);
      const discover = await request("tools/list", {}, { action: { type: "discover" } });
      const evaluate = await request("boundary/evaluate", { action: action(reset) }, { action: action(reset) });
      const call = { name: reset, arguments: args };
      const headers = await signedHeaders(keys, { sessionId: session.session_id, seq: 50, action: action(reset) });
      const allowed = await raw(session, "tools/call", call, headers, true);
      const receipt = JSON.parse(Buffer.from(allowed.headers.get("boundary-receipt"), "base64url").toString());
      assert.ok((await verifyReceipt(receipt, publicKeys)).valid);
      const withheld = await requestTool(request, mfa);
      const repeated = await requestTool(request, mfa);
      const fields = result => ({ decision: result.decision, reason: result.reason, rule_id: result.rule_id,
        obligation: result.obligation, session_trace: result.session_trace,
        receipt: result.receipt?.events.map(({ event_type, action, decision, rule_id, reason, policy_hash, replay_inputs }) =>
          ({ event_type, action, decision, rule_id, reason, policy_hash, replay_inputs })) });
      for (const reply of [evaluate, withheld, repeated]) {
        if (reply.result.receipt) assert.ok((await verifyReceipt(reply.result.receipt, publicKeys)).valid);
      }
      collected = [discover.result, fields(evaluate.result), fields({ receipt }), allowed.body.result, fields(withheld.result), fields(repeated.result)];
    });
    return collected;
  }
  assert.deepEqual(await sample(current), await sample(baseline));
}

async function verifyUnopenedOwnerScope() {
  const map = new Map();
  const txn = {
    async get(key) { return map.get(key); },
    async put(key, value) { map.set(key, value); },
    async list({ prefix }) { return new Map([...map].filter(([key]) => key.startsWith(prefix))); }
  };
  const storage = { transaction: operation => operation(txn) };
  const add = accountable_owner => appendEntry(storage, { kind: "stopped", receipt: { events: [{}, { accountable_owner }] } });
  const request = { owner: owner.role, session_id: randomUUID(), nonce: randomUUID(), timestamp: new Date().toISOString() };
  await add(owner.role);
  assert.equal((await readExport(storage, request)).session_state, "unopened");
  await add("role:second-owner");
  for (const role of [owner.role, "role:second-owner"]) {
    assert.equal(await readExport(storage, { ...request, owner: role, nonce: randomUUID() }), null);
  }
}

async function reasonCoverage() {
  const files = ["src/policy/compile/boundary.rego", "src/policy/evaluator.js", "src/worker.js", "src/intent/session.js"];
  const allowed = new Set(["tier_satisfied", "suspension_reroute", "egress_within_boundary", "discovery_filtered",
    "intent_envelope_frozen", "session_reconstructable"]);
  const required = new Set(["identity_unverified", "replay_detected", "wait-for-source-ready", "wait-for-queue",
    "record_unavailable", "outcome_unknown"]);
  for (const file of files) {
    const text = await readFile(resolve(root, file), "utf8");
    for (const match of text.matchAll(/(?:reason|"reason")\s*:\s*"([a-z_]+)"/gu)) {
      const code = match[1];
      if (!allowed.has(code)) required.add(["owner_proof_invalid", "owner_proof_unavailable", "session_already_frozen"].includes(code)
        ? "invalid_envelope:" + code : code);
    }
  }
  const envelope = await readFile(resolve(root, "src/intent/envelope.js"), "utf8");
  for (const [, code] of envelope.matchAll(/return invalid\("([a-z_]+)"\)/gu)) required.add("invalid_envelope:" + code);
  for (const [, code] of envelope.matchAll(/return "(capability|source|endpoint|egress|autonomy|budget|expiry)"/gu))
    required.add("envelope_violation:" + code);
  for (const code of required) assert.ok(Object.hasOwn(reasons, code), "Missing fixed sentence for " + code);
  assert.deepEqual(explain({ reason: "identity_unverified" }, {}), { code: "identity_unverified", text: reasons.replay_detected });
  assert.equal(explain({ reason: "unlisted_code" }, {}).code, "unlisted_code");
}

try {
  const currentDir = resolve(scratch, "current");
  const adapterDir = resolve(scratch, "adapter");
  await Promise.all([mkdir(currentDir), mkdir(adapterDir)]);
  const fixture = await compiledWorker(currentDir, root);
  const adapter = await compiledWorker(adapterDir, root, true);
  await compareBaseline(fixture);
  console.log("Baseline comparison passed.");
  await transportFailure();
  console.log("Gateway outage, timeout and unreadable response checks passed.");
  await proofFailures(adapter);
  await gatewayStopsAfterAuthorisation(adapter);
  console.log("All four storage and stop checks passed.");
  await ownerAndRecord(fixture);
  console.log("Record alteration, owner proof, replay, concurrent calls and privacy checks passed.");
  await verifyUnopenedOwnerScope();
  await reasonCoverage();
  console.log("Fixed reason coverage passed.");
} finally {
  await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
