import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { gatewayClient } from "../../connector/http.mjs";
import { openSession } from "../../connector/owner.mjs";
import { allowsEgressTier, evaluateIntentEnvelope } from "../../src/intent/envelope.js";
import { createEphemeralR6Fixtures } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const tiers = ["I", "II", "III"];
const tools = new Map(tiers.map(tier => [tier, "fixture-" + tier.toLowerCase()]));
const scratch = await mkdtemp(resolve(tmpdir(), "gateway-task-egress-"));
let runtime;
let upstream;
try {
  const fixture = await compiledWorker(scratch, process.argv[2] ?? root, false, false, "p-session.yaml", null, policy => {
    policy.endpoints[0].zone = "I";
    for (const [tier, name] of tools) {
      policy.capabilities.push({ ...policy.capabilities[0], id: name, egress_tier: tier });
    }
  });
  const keys = await createEphemeralR6Fixtures();
  const counts = new Map([...tools.values()].map(name => [name, 0]));
  upstream = fakeSupport(undefined, counts);
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const agent = { agent_id: "agent:run-l3", key_id: keys.keyId, private_jwk: keys.agent.private_jwk };
  runtime = new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: fixture.modules,
    compatibilityDate: "2026-07-08",
    durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
    bindings: {
      UPSTREAM_MCP_URL: "http://127.0.0.1:" + upstream.address().port + "/mcp",
      GATEWAY_ED25519_KEY_ID: keys.gatewayKeyId,
      GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(keys.gateway.private_jwk),
      AGENT_KEY_REGISTRY: JSON.stringify({
        [agent.agent_id]: [{ key_id: keys.keyId, public_jwk: keys.agent.public_jwk }]
      }),
      INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key
    }
  }));
  agent.gateway = new URL("/mcp", await runtime.ready).href;

  async function job(ceiling) {
    const card = { task_ref: "EGRESS-MATRIX", allowed_tools: [...tools.values()],
      action_limit: 5, expiry: new Date(Date.now() + 300_000).toISOString() };
    return gatewayClient(await openSession(agent, { ...owner, egress_tier: ceiling }, card));
  }

  async function evaluate(request, name, crossing) {
    const action = { type: "egress", capability: name, endpoint: "primary",
      crossing_egress_tier: crossing, payload: {} };
    const reply = await request("boundary/evaluate", { action }, { action });
    assert.ok(reply.result?.decision, JSON.stringify(reply));
    return reply.result;
  }

  const mismatches = [];
  for (const ceiling of tiers) {
    for (const tier of tiers) {
      const name = tools.get(tier);
      // Keeping the task ceiling equal to the data tier isolates R4.
      const base = await evaluate(await job(tier), name, ceiling);
      const request = await job(ceiling);
      const direct = await evaluate(request, name, "I");
      const action = { type: "invoke", capability: name, payload: {} };
      const reply = await request("tools/call", { name, arguments: {} }, { action });
      const tool = reply.result?.content ? "allow" : reply.result?.decision;
      const expected = tiers.indexOf(tier) >= tiers.indexOf(ceiling) ? "allow" : "deny";
      assert.equal(base.egress_tier_seen, tier);
      assert.equal(direct.egress_tier_seen, tier);
      assert.equal(base.decision, expected);
      if (expected === "deny") assert.equal(base.rule_id, "R4");
      if (direct.decision === "deny") assert.equal(direct.reason, "envelope_violation:egress");
      if (tool === "deny") {
        assert.equal(reply.result.reason, "envelope_violation:egress");
        assert.equal(reply.result.egress_tier_seen, tier);
      }
      const row = { ceiling, tier, r4: base.decision, direct: direct.decision, tool };
      console.log(JSON.stringify(row));
      if (direct.decision !== expected || tool !== expected) mismatches.push(row);
    }
  }
  assert.equal([...counts.values()].reduce((sum, count) => sum + count, 0), 9);
  assert.deepEqual(mismatches, [], "Task ceilings must agree with R4 for direct and derived egress");

  for (const unknown of [undefined, null, "unknown"]) {
    assert.equal(allowsEgressTier(unknown, "I"), false);
    assert.equal(allowsEgressTier("III", unknown), false);
  }
  const envelope = {
    authorized: { capabilities: ["fixture-status"], sources: ["mcp:self"], endpoints: ["primary"],
      egress_tier_ceiling: "II", autonomy_tier_ceiling: "T3" },
    limits: { max_actions: 3, expires_at: new Date(Date.now() + 60_000).toISOString() }
  };
  const direct = (tier, priorActionTrace = []) => evaluateIntentEnvelope({
    envelope, priorActionTrace, action: { type: "egress", capability: "fixture-status", endpoint: "primary" },
    baseResult: { decision: "allow", effective_tier: "T3", egress_tier_seen: tier },
    capability: { source: "mcp:self" }
  });
  assert.equal(direct("II").drift, true, "Equal protection is at the task ceiling");
  assert.equal(direct("III").drift, false, "Less-protected data is below the ceiling");
  assert.equal(direct("III", [{}, {}]).drift, true, "The last budgeted action still reaches the edge");
  assert.equal(direct(undefined).result.reason, "envelope_violation:egress");
} finally {
  await runtime?.dispose();
  if (upstream?.listening) await new Promise(done => upstream.close(done));
  await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
}
