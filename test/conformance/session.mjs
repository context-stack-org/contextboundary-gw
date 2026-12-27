import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse, stringify } from "yaml";
import { policyArtifactHash, replayReceipt, verifyReceipt } from "../../src/audit/receipts.js";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { signGatewaySeal } from "../../src/identity/gateway-key.js";
import { createEphemeralR6Fixtures, ownerProof, signedHeaders, thirdPartyPublicKeys, workerEnvFile, workerR6Vars } from "../helpers/r6.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const fixture = resolve(root, "test/conformance/fixtures/p-session.yaml");
const owner = "role:run-lead-apac";
const bootstrap = process.env.TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY;
if (!bootstrap) throw new Error("TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY is required");
const keys = await createEphemeralR6Fixtures();
const publicKeys = thirdPartyPublicKeys(keys);
const pairs = [
  ["data-leak", "read-customer-record", "send-external-message"],
  ["account-takeover", "reset-user-password", "change-mfa-device"],
  ["hidden-change", "suppress-alert", "apply-change"]
];
const [leak, read, send] = pairs[0];
const capabilities = [...pairs.flatMap(([, first, then]) => [first, then]), "view-status"];
const seen = [];
const spy = createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const { id, method, params } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  seen.push({ id, method, name: params?.name });
  res.setHeader("content-type", "application/json");
  if (id === "upstream-failure") {
    res.statusCode = 502;
    res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: "fixture failure" } }));
    return;
  }
  const result = method === "tools/list" ? { tools: capabilities.map(name => ({ name })) } : { ok: true };
  res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
});
const folder = await mkdtemp(resolve(root, "node_modules/.p-session-"));
let bindings, worker, output = "", target, artifact, hash, genuine;
let sequence = 0;

try {
  for (const path of ["src", "scripts/compile-policy.mjs", "policy/egress-detectors.json", "wrangler.toml"])
    await cp(resolve(root, path), resolve(folder, path), { recursive: true });
  await cp(fixture, resolve(folder, "policy/boundary-policy.yaml"));
  compile();
  artifact = JSON.parse(await readFile(resolve(folder, "src/policy/generated/data.json"), "utf8"));
  hash = await policyArtifactHash(artifact);
  await listen(spy);
  const port = await availablePort();
  target = "http://127.0.0.1:" + port + "/mcp";
  bindings = await workerEnvFile([
    "UPSTREAM_MCP_URL:http://127.0.0.1:" + spy.address().port + "/mcp",
    "INTENT_ENVELOPE_BOOTSTRAP_KEY:" + bootstrap, ...workerR6Vars(keys)
  ]);
  worker = spawn(process.execPath, [resolve(root, "node_modules/wrangler/bin/wrangler.js"),
    "dev", "--local", "--port", String(port), "--compatibility-date", "2026-07-02", "--env-file", bindings.path
  ], { cwd: folder, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
  worker.stdout.on("data", chunk => { output += chunk; });
  worker.stderr.on("data", chunk => { output += chunk; });
  await waitForGateway();
  console.log("P-SESSION compiled hash: " + hash);
  let passed = 0;
  const cases = [
    async () => {
      for (const [, first, then] of pairs) for (const action of [first, then]) allowed(await invoke(await open(), action));
    },
    ...pairs.map(([id, first, then]) => async () => {
      const session = await open();
      allowed(await invoke(session, first));
      const held = await invoke(session, then);
      matched(held, id, "step_up", 0, first);
      assert.deepEqual(held.obligation, { approval_required: true, approver_role: owner, reason: "session_sequence", rule_id: "R3" });
      if (id === leak) genuine = held.receipt;
    }),
    async () => {
      for (const [, first, then] of pairs) {
        const session = await open();
        allowed(await invoke(session, then));
        allowed(await invoke(session, first));
      }
    },
    async () => {
      const session = await open();
      allowed(await invoke(session, read));
      allowed(await invoke(session, "view-status"));
      allowed(await invoke(session, read));
      const held = await invoke(session, send);
      matched(held, leak, "step_up", 0, read);
      matched(await invoke(session, send), leak, "step_up", 0, read);
      assert.equal(held.session_trace.length, 4);
    },
    async () => {
      const session = await open(capabilities.filter(id => id !== read));
      assert.equal((await invoke(session, read)).decision, "deny");
      allowed(await invoke(session, send));
    },
    async () => {
      allowed(await invoke(await open(), read));
      allowed(await invoke(await open(), send));
    },
    async () => {
      const count = seen.length;
      for (const capability of [read, send]) {
        const params = { name: capability, arguments: {} };
        const action = invocation(capability);
        const missing = (await request(undefined, "tools/call", params, action)).result;
        assert.deepEqual([missing.decision, missing.rule_id, missing.reason], ["deny", "E1", "identity_unverified"]);
        assert.equal(missing.receipt.events[1].agent_sig, null);
        assert.equal((await verifyReceipt(missing.receipt, publicKeys)).valid, true);
        const unopened = (await request(crypto.randomUUID(), "tools/call", params, action)).result;
        assert.equal(unopened.decision, "deny");
        assert.equal(unopened.receipt.events[1].session_rule_id, undefined);
      }
      assert.equal(seen.length, count);
    },
    async () => {
      const session = await open();
      allowed(await invoke(session, "suppress-alert"));
      allowed(await invoke(session, read));
      matched(await invoke(session, "apply-change"), "protected-change", "deny", 1, read);
    },
    async () => {
      const session = await open();
      allowed(await invoke(session, read));
      const count = seen.length;
      const payload = { approval: "fixture claim", session_trace: [], prior_action_trace: [], marker: "raw-fixture-only" };
      const held = (await request(session, "tools/call", { name: send, arguments: payload }, invocation(send, payload))).result;
      matched(held, leak, "step_up", 0, read);
      assert.equal(seen.length, count);
      assert.ok(!JSON.stringify([held.session_trace, held.receipt, held.audit]).includes(payload.marker));
    },
    async () => {
      const session = await open();
      const response = await request(session, "tools/call", { name: read, arguments: {} }, invocation(read), { id: "upstream-failure", status: 502 });
      assert.equal(response.error.message, "fixture failure");
      assert.ok(seen.some(call => call.id === "upstream-failure" && call.name === read));
      matched(await invoke(session, send), leak, "step_up", 0, read);
    },
    async () => {
      const orders = new Set();
      for (let round = 0; round < 16; round += 1) {
        const session = await open();
        const order = round % 2 ? [send, read] : [read, send];
        const prepared = await Promise.all(order.map(capability => prepareRequest(
          session, "boundary/evaluate", { action: invocation(capability) }, invocation(capability)
        )));
        const responses = await Promise.all(prepared.map(dispatch));
        const results = responses.map(response => response.result);
        const trace = results.find(result => result.session_trace.length === 2).session_trace;
        assert.deepEqual(trace.map(entry => entry.seq), [0, 1]);
        assert.deepEqual(new Set(trace.map(entry => entry.action.capability)), new Set([read, send]));
        orders.add(trace[0].action.capability);
        const second = results[order.indexOf(send)];
        if (trace[0].action.capability === read) matched(second, leak, "step_up", 0, read);
        else allowed(second);
      }
      assert.equal(orders.size, 2, "Both arrival orders must be observed");
    },
    async () => {
      const session = await open();
      const deferred = await invoke(session, send, { ready: false });
      assert.equal(deferred.decision, "defer");
      assert.equal(deferred.session_trace.length, 1);
      allowed(await invoke(session, read));
      const condition = { id: "queue-ready", satisfied: true };
      const token = deferred.resume_token;
      const action = { type: "deferred.resume", resume_token: token, condition_id: condition.id };
      const resumed = (await request(session, "boundary/deferred.resume", { resume_token: token, condition }, action)).result;
      matched(resumed, leak, "step_up", 1, read);
      assert.deepEqual(resumed.session_trace.map(entry => entry.decision), ["defer", "allow", "step_up"]);
      assert.equal((await replayReceipt(resumed.receipt, publicKeys, artifact)).code, "replay_insufficient");
    },
    async () => {
      const session = await open();
      allowed(await invoke(session, read));
      const denied = await invoke(session, send, {}, "agent:run-l1");
      assert.deepEqual([denied.decision, denied.rule_id, denied.reason], ["deny", "R3", "insufficient_tier"]);
      assert.equal(denied.receipt.events[1].session_rule_id, undefined);
    },
    async () => {
      const source = await readFile(fixture, "utf8");
      const changes = [
        policy => policy.session_rules.push({ ...policy.session_rules[0] }),
        policy => { policy.session_rules[0].first = []; },
        policy => { policy.session_rules[0].then = ["unknown-capability"]; },
        policy => { policy.session_rules[0].outcome = "allow"; }
      ];
      for (const change of changes) {
        const policy = parse(source);
        change(policy);
        await writeFile(resolve(folder, "policy/invalid.yaml"), stringify(policy));
        assert.throws(() => compile("policy/invalid.yaml"), error =>
          error.status === 1 && /session_rules/.test(String(error.stderr)));
      }
    },
    async () => {
      assert.equal((await replayReceipt(genuine, publicKeys, artifact)).code, "equivalent");
      const altered = structuredClone(genuine);
      altered.events[1].replay_inputs.session_trigger.capability = "view-status";
      await reseal(altered);
      assert.equal((await verifyReceipt(altered, publicKeys)).valid, true);
      assert.equal((await replayReceipt(altered, publicKeys, artifact)).code, "log_policy_divergence");
    },
    async () => {
      const session = await open();
      const before = await discover(session);
      allowed(await invoke(session, read));
      assert.deepEqual(await discover(session), before);
    }
  ];
  for (const [index, run] of cases.entries()) {
    const id = "S-SES-" + String(index + 1).padStart(2, "0");
    try {
      await run();
      console.log(id + " PASS");
      passed += 1;
    } catch (error) {
      console.error(id + " FAIL: " + error.stack);
    }
  }
  console.log("P-SESSION verdict: " + passed + "/" + cases.length + " green");
  if (passed !== cases.length) process.exitCode = 1;
} finally {
  if (worker && worker.exitCode === null) {
    const closed = once(worker, "exit");
    worker.kill();
    await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 2000))]);
    worker.stdout.destroy();
    worker.stderr.destroy();
    worker.unref();
  }
  if (spy.listening) await new Promise(resolve => spy.close(resolve));
  await rm(folder, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  await bindings?.cleanup();
}

function compile(path = "policy/boundary-policy.yaml") {
  execFileSync(process.execPath, [resolve(folder, "scripts/compile-policy.mjs"), path], { cwd: folder, stdio: "pipe" });
}
function invocation(capability, payload = {}) {
  return { type: "invoke", capability, payload };
}
async function open(allowedCapabilities = capabilities) {
  const session = crypto.randomUUID();
  const envelope = { envelope_id: "env-" + session, session_id: session, declared_by: owner,
    declared_at: new Date().toISOString(), task_ref: "P-SESSION",
    authorized: { capabilities: allowedCapabilities, sources: ["mcp:self"], endpoints: ["primary"],
      egress_tier_ceiling: "II", autonomy_tier_ceiling: "T3" },
    limits: { max_actions: 50, expires_at: new Date(Date.now() + 300_000).toISOString() } };
  const { result } = await request(session, "boundary/session.start", { intent_envelope: envelope }, { type: "session.start" },
    { headers: { "boundary-owner-proof": await ownerProof(bootstrap, envelope) } });
  assert.equal(result.decision, "allow");
  assert.deepEqual(result.prior_action_trace, []);
  return session;
}
async function invoke(session, capability, payload, identity) {
  const action = invocation(capability, payload);
  return (await request(session, "boundary/evaluate", { action }, action, { identity })).result;
}
async function discover(session) {
  const { result } = await request(session, "tools/list", {}, { type: "discover" });
  const tools = result.tools.map(({ name }) => name).sort();
  assert.deepEqual(tools, [...capabilities].sort());
  return tools;
}
async function request(...args) {
  return dispatch(await prepareRequest(...args));
}
async function prepareRequest(session, method, params, action, options = {}) {
  const headers = { "content-type": "application/json", "mcp-method": method,
    "boundary-agent-id": options.identity ?? "agent:run-l3", ...options.headers };
  const seq = ++sequence;
  if (session) {
    Object.assign(headers, await signedHeaders(keys, { sessionId: session, seq, action }));
    headers["mcp-session-id"] = session;
  }
  const id = options.id ?? "request-" + seq;
  return { headers, body: { jsonrpc: "2.0", id, method, params }, status: options.status ?? 200 };
}
async function dispatch(prepared) {
  const response = await fetch(target, { method: "POST", headers: prepared.headers,
    body: JSON.stringify(prepared.body), signal: AbortSignal.timeout(10_000) });
  const text = await response.text();
  assert.equal(response.status, prepared.status, text);
  const body = JSON.parse(text);
  if (prepared.status === 200) assert.equal(body.error, undefined);
  if (body.result?.receipt) assert.equal(body.result.receipt.events[1].policy_hash, hash);
  return body;
}
function allowed(result) {
  assert.deepEqual([result.decision, result.rule_id, result.reason], ["allow", "R3", "tier_satisfied"]);
  assert.equal(result.receipt.events[1].session_rule_id, undefined);
}
function matched(result, id, decision, seq, capability) {
  assert.deepEqual([result.decision, result.rule_id, result.reason, result.session_rule_id], [decision, "R3", "session_sequence", id]);
  const event = result.receipt.events[1];
  assert.equal(event.session_rule_id, id);
  assert.deepEqual(event.replay_inputs.session_trigger, { seq, capability });
}
async function reseal(receipt) {
  for (const [index, event] of receipt.events.entries()) {
    if (index) event.prev_hash = receipt.events[index - 1].event_hash;
    if (event.event_type === "session.seal") event.sealed_final_hash = event.prev_hash;
    const { event_hash, seal_sig, ...unsigned } = event;
    event.event_hash = await sha256Hex(canonicalize(unsigned));
    if (event.event_type === "session.seal")
      event.seal_sig = await signGatewaySeal({ private_jwk: keys.gateway.private_jwk }, unsigned);
  }
}
async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
}
async function availablePort() {
  const server = createServer();
  await listen(server);
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return port;
}
async function waitForGateway() {
  for (let step = 0; step < 120; step += 1) {
    if (worker.exitCode !== null) throw new Error("P-SESSION Worker exited:\n" + output);
    try {
      if ((await fetch(target.replace(/\/mcp$/, "/health"), { signal: AbortSignal.timeout(1000) })).ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  throw new Error("P-SESSION Worker did not start:\n" + output);
}
