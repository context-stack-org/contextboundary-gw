import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { gatewayClient } from "../../connector/http.mjs";
import { openSession } from "../../connector/owner.mjs";
import { replayDecision } from "../../src/audit/replay.js";
import { evaluateIntentEnvelope, validateIntentEnvelope } from "../../src/intent/envelope.js";
import { applyDeclaredTransform } from "../../src/r4/transforms.js";
import { createEphemeralR6Fixtures } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const tool = "view-status";
const identity = { id: "agent:run-l3", autonomy_tier: "T3", accountable_owner: owner.role, endpoint: "primary" };
const action = { type: "egress", capability: tool, payload: "Fixture status" };
const authorized = { capabilities: [tool], sources: ["mcp:self"], endpoints: ["primary"],
  autonomy_tier_ceiling: "T3", egress_tier_ceiling: "II" };
const limits = { max_actions: 4, expires_at: new Date(Date.now() + 300_000).toISOString() };
const baseResult = { decision: "allow", effective_tier: "T3", egress_tier_seen: "II" };

function direct(overrides = {}) {
  return evaluateIntentEnvelope({ envelope: { authorized, limits }, identity, action, baseResult,
    capability: { source: "mcp:self" }, ...overrides }).result;
}

for (const unknown of ["unknown", "constructor"]) {
  test("§3.1 rejects an undeclared task autonomy level " + unknown, async () => {
    const session = "fixture-session";
    const envelope = { envelope_id: "fixture-card", session_id: session, task_ref: "FIXTURE",
      declared_at: new Date().toISOString(), declared_by: owner.role, limits,
      authorized: { ...authorized, autonomy_tier_ceiling: unknown } };
    assert.equal((await validateIntentEnvelope(envelope, identity, session)).valid, false);
  });
}

test("§3.1 task scope refuses an unknown effective autonomy level", () => {
  assert.equal(direct({ baseResult: { ...baseResult, effective_tier: "unknown" } }).envelope_failing_dimension, "autonomy");
});

test("§4 R4 task scope refuses an invalid declared egress level", () => {
  assert.equal(direct({ action: { ...action, payload_egress_tier: "unknown" } }).envelope_failing_dimension, "egress");
});

test("§3.3 task scope checks the bound endpoint when the action omits it", () => {
  assert.equal(direct().decision, "allow");
  const envelope = { authorized: { ...authorized, endpoints: [] }, limits };
  assert.equal(direct({ envelope }).envelope_failing_dimension, "endpoint");
});

test("§4 task budget expires at the exact end time", () => {
  const expires_at = new Date(Date.now() + 120_000).toISOString();
  const envelope = { authorized, limits: { ...limits, expires_at } };
  assert.equal(direct({ envelope, now: Date.parse(expires_at) - 1 }).decision, "allow");
  assert.equal(direct({ envelope, now: Date.parse(expires_at) }).envelope_failing_dimension, "expiry");
});

test("§4 R4 replay refuses a supplied unknown classification", () => {
  const artifact = {
    identities: { [identity.id]: identity }, capabilities: { [tool]: { egress_protection: 2 } },
    endpoints: { primary: { zone_protection: 2 } }, egress_protection: { I: 3, II: 2, III: 1 }, egress_detectors: []
  };
  const inputs = { payload_egress_tier: null, crossing_egress_tier: null, detector_firings: [] };
  const event = { action, rule_id: "R4", agent_id: identity.id, replay_inputs: inputs };
  assert.deepEqual(replayDecision(event, artifact), { decision: "allow", rule_id: "R4" });
  for (const field of ["payload_egress_tier", "crossing_egress_tier"]) {
    assert.deepEqual(replayDecision({ ...event, replay_inputs: { ...inputs, [field]: "unknown" } }, artifact),
      { decision: "deny", rule_id: "R4" });
  }
});

test("§3.9 a tier transform leaves unknown levels unchanged", async () => {
  const transform = { id: "clamp_tier", path: ["payload_egress_tier"], ceiling: "I" };
  assert.equal(await applyDeclaredTransform({ ...action, payload_egress_tier: "unknown" }, transform), null);
  assert.equal((await applyDeclaredTransform({ ...action, payload_egress_tier: "II" }, transform)).action.payload_egress_tier, "I");
});

const invalidPolicies = [
  ["§3.1 rejects a reserved domain field", p => { p.tiers[1].domain = "fixture"; }],
  ["§3.2 rejects a nonstandard egress level", p => { p.egress_tiers.push({ id: "IV" }); }],
  ["§3.3 rejects an asterisk in a source", p => { p.identities[0].trusted_sources = ["mcp:*"]; }],
  ["§3.3 rejects a question mark in a source", p => { p.identities[0].trusted_sources = ["mcp:fixture?"]; }],
  ["§3.1 rejects an inherited name as autonomy level", p => { p.identities[0].autonomy_tier = "constructor"; }],
  ["§3.2 rejects an inherited name as egress level", p => { p.capabilities[0].egress_tier = "constructor"; }],
  ["§3.7 rejects an inherited name as detector set", p => {
    p.egress_detectors = [{ id: "det:fixture", match: "constructor", min_tier: "I" }];
  }]
];

async function inScratch(fn) {
  const path = await mkdtemp(resolve(tmpdir(), "gateway-spec-"));
  try { return await fn(path); }
  finally { await rm(path, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 }); }
}

for (const [name, edit] of invalidPolicies) {
  test(name, () => inScratch(path => assert.rejects(compiledWorker(path, root, false, false, "p-session.yaml", null, edit),
    error => /domain|egress|trusted_sources|unknown tier|unknown pattern set/i.test(String(error.stderr)))));
}

test("§3.3 accepts an empty source list and warns", () => inScratch(async path => {
  const policyPath = resolve(path, "policy/boundary-policy.yaml");
  await compiledWorker(path, root, false, false, "p-session.yaml", null, policy => {
    policy.identities[0].trusted_sources = [];
  });
  const { stderr } = await promisify(execFile)(process.execPath, [resolve(path, "scripts/compile-policy.mjs"), policyPath],
    { cwd: path, windowsHide: true });
  assert.match(stderr, /empty trusted_sources/);
}));

test("§3.7, §3.9 and §4 ordinary gateway decisions", async t => inScratch(async path => {
  const display = await compiledWorker(path, root, false, true);
  const keys = await createEphemeralR6Fixtures();
  const upstream = fakeSupport(undefined, new Map([[tool, 0]]));
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  let runtime;
  try {
    runtime = new Miniflare(convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, modulesRoot: path, modules: display.modules, compatibilityDate: "2026-07-08",
      durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
      bindings: {
        UPSTREAM_MCP_URL: "http://127.0.0.1:" + upstream.address().port + "/mcp",
        GATEWAY_ED25519_KEY_ID: keys.gatewayKeyId,
        GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(keys.gateway.private_jwk),
        AGENT_KEY_REGISTRY: JSON.stringify({
          [identity.id]: [{ key_id: keys.keyId, public_jwk: keys.agent.public_jwk }]
        }),
        INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key
      }
    }));
    const agent = { agent_id: identity.id, key_id: keys.keyId, private_jwk: keys.agent.private_jwk,
      gateway: new URL("/mcp", await runtime.ready).href };
    const job = async (overrides, capability = [tool]) => gatewayClient(await openSession(
      agent, { ...owner, ...overrides }, { task_ref: "FIXTURE", allowed_tools: capability,
        action_limit: 10, expiry: limits.expires_at }));
    const evaluate = async (request, action) => (await request("boundary/evaluate", { action }, { action })).result;
    await t.test("§4 R4 refuses a non-null unknown data tier before the task check", async () => {
      const result = await evaluate(await job(), { ...action, payload_egress_tier: "unknown" });
      assert.deepEqual([result.decision, result.rule_id, result.envelope_failing_dimension], ["deny", "R4", "base_policy"]);
    });
    await t.test("§3.3 tool responses check the task endpoint allowlist", async () => {
      const request = await job({ endpoints: [] });
      const invoke = { type: "invoke", capability: tool, payload: {} };
      const reply = await request("tools/call", { name: tool, arguments: {} }, { action: invoke });
      assert.equal(reply.result.reason, "envelope_violation:endpoint");
    });
    await t.test("§3.7 detector examines exactly 65,536 units and escalates 65,537", async () => {
      const request = await job();
      const at = await evaluate(request, { ...action, payload: "a".repeat(65_536) });
      const over = await evaluate(request, { ...action, payload: "a".repeat(65_537) });
      assert.deepEqual([at.decision, at.egress_tier_seen, at.detector_id], ["allow", "II", null]);
      assert.deepEqual([over.decision, over.egress_tier_seen, over.detector_id], ["deny", "I", "det:test-answer"]);
    });
  } finally {
    await runtime?.dispose();
    await new Promise(done => upstream.close(done));
  }
}));
