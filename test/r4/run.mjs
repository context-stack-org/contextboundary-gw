import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { createEphemeralR6Fixtures, ownerProof, signedHeaders, workerEnvFile, workerR6Vars } from "../helpers/r6.mjs";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const signer = await createEphemeralR6Fixtures();
const ownerBootstrapKey = "r4-owner-bootstrap-ephemeral";
const upstreamCalls = [];
const upstream = createServer(async (request, response) => {
  const chunks = []; for await (const chunk of request) chunks.push(chunk);
  upstreamCalls.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
  response.writeHead(200, { "content-type": "application/json" });
  response.end(JSON.stringify({ jsonrpc: "2.0", id: "spy", result: { reached_upstream: true } }));
});
await listen(upstream);
const port = await availablePort();
const bindings = await workerEnvFile(["INTENT_ENVELOPE_BOOTSTRAP_KEY:" + ownerBootstrapKey, ...workerR6Vars(signer), "UPSTREAM_MCP_URL:" + "http://127.0.0.1:" + upstream.address().port + "/mcp"]);
const workerArgs = [findWrangler(), "dev", "--local", "--port", String(port), "--compatibility-date", "2026-07-02", "--env-file", bindings.path];
const worker = spawn(process.execPath, workerArgs, { cwd: repoRoot, stdio: ["ignore", "pipe", "pipe"] });
let output = ""; worker.stdout.on("data", (chunk) => { output += chunk; }); worker.stderr.on("data", (chunk) => { output += chunk; });

try {
  const gateway = `http://127.0.0.1:${port}/mcp`;
  await waitForGateway(gateway);

  const mod = await session(gateway, "mod");
  const modAction = egress({ legacy_credential: 'password="old-relay-credential-9f3k2m"' });
  const modified = await evaluate(gateway, mod, modAction, 1);
  assert.equal(modified.decision, "modify", "S-R4-MOD-01 declared strip_field produces MODIFY");
  assert.ok(modified.original_action_hash && modified.transform_id && modified.resulting_action_hash, "MODIFY returns three hash-linked fields");
  assert.equal(modified.receipt.events[1].transform_id, "strip_field", "receipt records declared transform id");

  const noTransform = await session(gateway, "mod-none");
  const denied = await evaluate(gateway, noTransform, egress({ unknown_secret: 'password="old-relay-credential-9f3k2m"' }), 1);
  assert.equal(denied.decision, "deny", "S-R4-MOD-02 no declared transform that works remains DENY");

  const stillBlocked = await session(gateway, "mod-envelope", { endpoints: ["primary"] });
  const blocked = await evaluate(gateway, stillBlocked, { ...modAction, endpoint: "secondary" }, 1);
  assert.equal(blocked.decision, "deny", "S-R4-MOD-03 transform cannot bypass a second envelope rule");
  assert.deepEqual([modified, blocked].map(result => result.session_trace.map(({ decision, reason }) => [decision, reason])), [
    [["allow", "egress_within_boundary"]],
    [["deny", "envelope_violation:endpoint"], ["deny", "egress_violation"], ["deny", "egress_violation"]]
  ], "Explicit egress transforms retain their prior trace and action budget");

  const deferredSession = await session(gateway, "defer");
  const deferredAction = { type: "invoke", capability: "triage-alert", payload: { source_ready: false } };
  const deferred = await toolCall(gateway, deferredSession, deferredAction, 1);
  assert.equal(deferred.decision, "defer", "S-R4-DEF-01 declared condition yields DEFER");
  assert.ok(deferred.resume_token && deferred.defer_reason, "DEFER records resume token and reason");
  assert.equal(upstreamCalls.length, 0, "DEFER never reaches upstream");

  const resumeAction = { type: "deferred.resume", resume_token: deferred.resume_token, condition_id: "source-ready" };
  const resumed = await raw(gateway, deferredSession, "boundary/deferred.resume", { resume_token: deferred.resume_token, condition: { id: "source-ready", satisfied: true } }, await signedHeaders(signer, { sessionId: deferredSession, seq: 2, action: resumeAction }));
  assert.equal(resumed.decision, "allow", "S-R4-DEF-02 resume reevaluates the stored action after its condition");
  assert.equal(resumed.resume_token, deferred.resume_token, "resume receipt/result references the held token");

  const stepUpSession = await session(gateway, "stepup");
  const stepUp = await evaluate(gateway, stepUpSession, { type: "invoke", capability: "apply-change", payload: {} }, 1);
  assert.equal(stepUp.decision, "step_up", "S-R4-DEF-03 STEP_UP remains distinct from DEFER");
  assert.equal(stepUp.resume_token, undefined, "STEP_UP has no defer token");

  // These calls are not evaluated resumptions or budgeted tools/list operations.
  const discoverySession = await session(gateway, "discovery-budget", { maxActions: 2 });
  for (const seq of [1, 2]) {
    const action = { type: "discover" };
    const view = await raw(gateway, discoverySession, "server/discover", {},
      await signedHeaders(signer, { sessionId: discoverySession, seq, action }));
    assert.ok(Object.hasOwn(view.capabilities.tools, "triage-alert"));
  }
  const triage = { type: "invoke", capability: "triage-alert", payload: {} };
  const afterDiscovery = await evaluate(gateway, discoverySession, triage, 3);

  const resumeSession = await session(gateway, "refused-resume-budget", { maxActions: 2 });
  const pending = await evaluate(gateway, resumeSession, deferredAction, 1);
  assert.equal(pending.decision, "defer");
  const refusals = [];
  for (const [seq, token] of [[2, pending.resume_token], [3, crypto.randomUUID()]]) {
    const condition = { id: "source-ready", satisfied: false };
    const action = { type: "deferred.resume", resume_token: token, condition_id: condition.id };
    const result = await raw(gateway, resumeSession, "boundary/deferred.resume", { resume_token: token, condition },
      await signedHeaders(signer, { sessionId: resumeSession, seq, action }));
    refusals.push({
      decision: result.decision, rule: result.rule_id, reason: result.reason,
      traceReturned: Object.hasOwn(result, "session_trace"),
      receiptEnvelope: Object.hasOwn(result.receipt, "intent_envelope"),
      tokenMatches: result.receipt.events[1].resume_token === token,
      actionHashRecorded: Object.hasOwn(result.receipt.events[1], "resulting_action_hash")
    });
  }
  const afterRefusals = await evaluate(gateway, resumeSession, triage, 4);

  const listSession = await session(gateway, "tools-list-budget", { maxActions: 2 });
  await raw(gateway, listSession, "tools/list", {}, await signedHeaders(signer, {
    sessionId: listSession, seq: 1, action: { type: "discover" }
  }));
  const afterList = await evaluate(gateway, listSession, triage, 2);

  const budgetResult = {
    "two server/discover calls": [afterDiscovery.decision, afterDiscovery.reason, afterDiscovery.session_trace.length],
    "two refused resumptions": [afterRefusals.decision, afterRefusals.reason, afterRefusals.session_trace.length],
    "one tools/list call": [afterList.decision, afterList.reason, afterList.session_trace.length]
  };
  console.log("SES-01 action budget regressions: " + JSON.stringify(budgetResult));
  assert.deepEqual(budgetResult, {
    "two server/discover calls": ["allow", "tier_satisfied", 1],
    "two refused resumptions": ["allow", "tier_satisfied", 2],
    "one tools/list call": ["allow", "tier_satisfied", 2]
  });
  const expectedRefusal = { decision: "deny", rule: "R4", traceReturned: false, receiptEnvelope: false, tokenMatches: true };
  assert.deepEqual(refusals, [
    { ...expectedRefusal, reason: "resume_condition_unmet", actionHashRecorded: true },
    { ...expectedRefusal, reason: "deferred_record_unavailable", actionHashRecorded: false }
  ]);

  console.log(JSON.stringify({ status: "green", assertions: 21, profile: "R4-five-decision-outcomes" }, null, 2));
} finally {
  worker.kill(); worker.stdout.destroy(); worker.stderr.destroy(); worker.unref();
  await Promise.race([once(worker, "exit"), new Promise((resolveDelay) => setTimeout(resolveDelay, 2_000))]);
  await new Promise((resolveClose) => upstream.close(resolveClose));
  await bindings.cleanup();
}

async function session(gateway, suffix, overrides = {}) {
  const sessionId = `r4-${suffix}-${crypto.randomUUID()}`;
  const envelope = { envelope_id: `env-${sessionId}`, session_id: sessionId, declared_by: "role:run-lead-apac", declared_at: new Date().toISOString(), task_ref: "R4", authorized: { capabilities: ["triage-alert", "apply-change"], sources: ["mcp:self"], endpoints: overrides.endpoints ?? ["primary"], egress_tier_ceiling: "II", autonomy_tier_ceiling: "T1" }, limits: { max_actions: overrides.maxActions ?? 20, expires_at: new Date(Date.now() + 300_000).toISOString() } };
  const result = await raw(gateway, sessionId, "boundary/session.start", { intent_envelope: envelope }, { ...await signedHeaders(signer, { sessionId, seq: 0, action: { type: "session.start" } }), "boundary-owner-proof": await ownerProof(ownerBootstrapKey, envelope) });
  assert.equal(result.decision, "allow", "R4 test session opens");
  return sessionId;
}

function egress(payload) {
  return { type: "egress", capability: "triage-alert", endpoint: "primary", crossing_egress_tier: "II", payload_egress_tier: "II", payload };
}

async function evaluate(gateway, sessionId, action, seq) {
  return raw(gateway, sessionId, "boundary/evaluate", { action }, await signedHeaders(signer, { sessionId, seq, action }));
}

async function toolCall(gateway, sessionId, action, seq) {
  return raw(gateway, sessionId, "tools/call", { name: action.capability, arguments: action.payload }, await signedHeaders(signer, { sessionId, seq, action }));
}

async function raw(gateway, sessionId, method, params, authHeaders) {
  const response = await fetch(gateway, { method: "POST", headers: { "content-type": "application/json", "mcp-method": method, "boundary-agent-id": "agent:run-l1", "mcp-session-id": sessionId, ...authHeaders }, body: JSON.stringify({ jsonrpc: "2.0", id: `${method}:${sessionId}`, method, params }) });
  const body = await response.json();
  assert.equal(response.status, 200, `${method} HTTP status`); assert.equal(body.error, undefined, `${method} JSON-RPC result`);
  return body.result;
}

async function waitForGateway(gateway) {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (worker.exitCode !== null) throw new Error(`Wrangler exited:\n${output}`);
    try { if ((await fetch(gateway.replace(/\/mcp$/, "/health"))).ok) return; } catch {}
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 250));
  }
  throw new Error(`Worker timed out:\n${output}`);
}

async function listen(server) { server.listen(0, "127.0.0.1"); await once(server, "listening"); }
async function availablePort() { const server = createServer(); await listen(server); const { port } = server.address(); await new Promise((resolveClose) => server.close(resolveClose)); return port; }
function findWrangler() { const local = resolve(repoRoot, "node_modules", "wrangler", "bin", "wrangler.js"); if (existsSync(local)) return local; const global = process.env.APPDATA && resolve(process.env.APPDATA, "npm", "node_modules", "wrangler", "bin", "wrangler.js"); if (global && existsSync(global)) return global; throw new Error("Wrangler is required for R4 verification."); }
