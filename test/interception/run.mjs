import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { createEphemeralR6Fixtures, ownerProof, signedHeaders, workerEnvFile, workerR6Vars, thirdPartyPublicKeys } from "../helpers/r6.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..", "..");
import { verifyReceipt } from "../../src/audit/receipts.js";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { signGatewaySeal } from "../../src/identity/gateway-key.js";
const calls = [];
const routingHeaders = [];
const rawBodies = [];
const responses = new Map();
const testSealKey = process.env.TEST_AUDIT_SEAL_KEY;
if (!testSealKey) throw new Error("TEST_AUDIT_SEAL_KEY is required for the local interception test");
const ownerBootstrapKey = "interception-owner-bootstrap-ephemeral";
const r6 = await createEphemeralR6Fixtures();
const upstream = createServer(async (request, response) => {
  const body = await readBody(request);
  rawBodies.push({ method: request.method, body });
  const message = body ? JSON.parse(body) : { http_method: request.method };
  calls.push(message);
  routingHeaders.push({ method: request.headers["mcp-method"], name: request.headers["mcp-name"] });
  const mode=message.params?.arguments?.fixture;
  const result = message.method === "tools/list"
    ? { tools: [{ name: "triage-alert" }, { name: "apply-change" }, { name: "read-secrets" }] }
    : mode==="denied" ? {message:'api_secret = "credential-value-12345"',marker:"synthetic restricted-content marker"}
    : mode==="modified" ? {legacy_credential:'password = "credential-value-12345"',message:"synthetic ordinary note"}
    : { reached_upstream: true, tool: message.params?.name };
  const raw=mode==="stream" ? "event: message\ndata: "+JSON.stringify({jsonrpc:"2.0",id:message.id,result:{message:"synthetic streamed result"}})+"\n\n"
    : mode==="non-json" ? "synthetic malformed upstream bytes"
    : mode==="error" ? JSON.stringify({jsonrpc:"2.0",id:message.id,error:{code:-32000,message:"synthetic upstream error"}})
    : mode==="error-denied" ? JSON.stringify({jsonrpc:"2.0",id:message.id,error:{code:-32000,message:"synthetic upstream error",data:{message:'api_secret = "credential-value-12345"'}}})
    : mode==="error-modified" ? JSON.stringify({jsonrpc:"2.0",id:message.id,error:{code:-32000,message:"synthetic upstream error",legacy_credential:'password = "credential-value-12345"'}})
    : JSON.stringify({jsonrpc:"2.0",id:message.id,result});
  responses.set(message.id,raw);
  response.writeHead(200, { "content-type": mode==="stream"?"text/event-stream":mode==="non-json"?"text/plain":"application/json" });
  response.end(raw);
});

await listen(upstream);
const upstreamPort = upstream.address().port;
const gatewayPort = await availablePort();
const wrangler = findWrangler();
const bindings = await workerEnvFile(["INTENT_ENVELOPE_BOOTSTRAP_KEY:" + ownerBootstrapKey, ...workerR6Vars(r6), "UPSTREAM_MCP_URL:" + "http://127.0.0.1:" + upstreamPort + "/mcp"]);
const workerArgs = [wrangler, "dev", "--local", "--port", String(gatewayPort), "--compatibility-date", "2026-07-02", "--env-file", bindings.path];
const worker = spawn(process.execPath, workerArgs, {
  cwd: repoRoot,
  stdio: ["ignore", "pipe", "pipe"]
});
let workerOutput = "";
worker.stdout.on("data", (chunk) => { workerOutput += chunk; });
worker.stderr.on("data", (chunk) => { workerOutput += chunk; });

try {
  const gateway = `http://127.0.0.1:${gatewayPort}/mcp`;
  await waitForGateway(gateway, worker);

  const allowedSession = `intercept-${crypto.randomUUID()}`;
  await startSession(gateway, allowedSession);
  const allowed = await call(gateway, "agent:run-l1", "tools/call", { name: "triage-alert", arguments: { ticket: "INC-42137" } }, allowedSession, await signedHeaders(r6, { sessionId: allowedSession, seq: 1, action: { type: "invoke", capability: "triage-alert", payload: { ticket: "INC-42137" } } }));
  assert.equal(allowed.result.reached_upstream, true, "ALLOW must reach upstream");
  assert.equal(calls.length, 1, "only the ALLOW call may reach the spy");
  assert.deepEqual(routingHeaders[0], { method: "tools/call", name: "triage-alert" });

  const stepUpSession = `intercept-${crypto.randomUUID()}`;
  await startSession(gateway, stepUpSession);
  const stepUp = await call(gateway, "agent:run-l1", "tools/call", { name: "apply-change", arguments: {} }, stepUpSession, await signedHeaders(r6, { sessionId: stepUpSession, seq: 1, action: { type: "invoke", capability: "apply-change", payload: {} } }));
  assert.equal(stepUp.result.decision, "step_up", "STEP_UP must be returned to the caller");
  assert.equal(calls.length, 1, "STEP_UP must not reach the spy");

  const deniedSession = `intercept-${crypto.randomUUID()}`;
  await startSession(gateway, deniedSession);
  const denied = await call(gateway, "agent:run-l1", "tools/call", { name: "read-secrets", arguments: {} }, deniedSession, await signedHeaders(r6, { sessionId: deniedSession, seq: 1, action: { type: "invoke", capability: "read-secrets", payload: {} } }));
  assert.equal(denied.result.decision, "deny", "DENY must be returned to the caller");
  assert.equal(calls.length, 1, "DENY must not reach the spy");

  const unbound = await call(gateway, null, "tools/call", { name: "triage-alert", arguments: {} });
  assert.equal(unbound.result.decision, "deny", "missing identity must fail closed");
  assert.equal(calls.length, 1, "an unbound direct tools/call must not bypass policy");

  const discoverySession = `intercept-${crypto.randomUUID()}`;
  await startSession(gateway, discoverySession);
  const discovery = await call(gateway, "agent:run-l1", "tools/list", {}, discoverySession, await signedHeaders(r6, { sessionId: discoverySession, seq: 1, action: { type: "discover" } }));
  assert.deepEqual(discovery.result.tools.map((tool) => tool.name), ["triage-alert"], "tools/list must expose only policy-authorized tools");
  assert.equal(calls.length, 2, "tools/list may query upstream only after policy filtering is established");

  // Response-side R4: inspect released bytes and authenticated per-request receipt.
  const keys=thirdPartyPublicKeys(r6);
  async function responseFixture(mode, options={}) {
    const sessionId="intercept-response-"+crypto.randomUUID();
    await startSession(gateway,sessionId,options);
    const id="response-"+mode, action={type:"invoke",capability:"triage-alert",payload:{fixture:mode}};
    const response=await fetch(gateway,{method:"POST",headers:{"content-type":"application/json","boundary-agent-id":"agent:run-l1","mcp-session-id":sessionId,...await signedHeaders(r6,{sessionId,seq:1,action})},
      body:JSON.stringify({jsonrpc:"2.0",id,method:"tools/call",params:{name:action.capability,arguments:action.payload}})});
    const raw=await response.text(),body=JSON.parse(raw);
    const receipt=body.result?.receipt ?? JSON.parse(Buffer.from(response.headers.get("boundary-receipt"),"base64url").toString("utf8"));
    const verification=await verifyReceipt(receipt,keys);
    assert.equal(verification.valid,true);
    return {raw,body,receipt,verification,sessionId,upstream:responses.get(id)};
  }
  const responseAllowed=await responseFixture("allowed");
  assert.equal(responseAllowed.raw,responseAllowed.upstream,"allowed response propagates byte-for-byte");
  assert.deepEqual(responseAllowed.receipt.events.map(e=>e.event_type),["session.start","invoke","egress","session.seal"]);
  assert.deepEqual(responseAllowed.verification.events,[{seq:1,agent_authenticated:true},{seq:2,agent_authenticated:false}]);
  assert.equal(responseAllowed.receipt.events[2].parent_span_id,responseAllowed.receipt.events[1].span_id);
  const responseDenied=await responseFixture("denied");
  assert.deepEqual([responseDenied.body.result.decision,responseDenied.body.result.rule_id,responseDenied.body.result.reason],["deny","R4","egress_violation"]);
  assert.equal(responseDenied.raw.includes("credential-value-12345"),false);
  assert.equal(responseDenied.raw.includes("synthetic restricted-content marker"),false);
  assert.deepEqual(responseDenied.receipt.events.slice(1,3).map(e=>e.decision),["allow","deny"]);
  const responseError=await responseFixture("error");
  assert.equal(responseError.raw,responseError.upstream,"error-only upstream response passes byte-for-byte");
  assert.deepEqual(responseError.receipt.events.map(e=>e.event_type),["session.start","invoke","egress","session.seal"]);
  assert.equal(responseError.receipt.events[2].decision,"allow");
  const errorDenied=await responseFixture("error-denied");
  assert.deepEqual([errorDenied.body.result.decision,errorDenied.body.result.rule_id,errorDenied.body.result.reason],["deny","R4","egress_violation"]);
  assert.equal(errorDenied.raw.includes("credential-value-12345"),false);
  assert.equal(errorDenied.raw.includes("synthetic upstream error"),false);
  assert.deepEqual(errorDenied.receipt.events.slice(1,3).map(e=>e.decision),["allow","deny"]);
  const errorModified=await responseFixture("error-modified");
  assert.deepEqual(errorModified.body.error,{code:-32000,message:"synthetic upstream error"});
  assert.equal(errorModified.receipt.events[2].decision,"modify");
  assert.equal(errorModified.raw.includes("credential-value-12345"),false);
  const lastBudget=await responseFixture("budget-last",{maxActions:1});
  assert.equal(lastBudget.raw,lastBudget.upstream,"last budgeted invoke releases its allowed response");
  assert.deepEqual(lastBudget.receipt.events.slice(1,3).map(e=>e.decision),["allow","allow"]);
  const beforeBudget=calls.length;
  const nextAction={type:"invoke",capability:"triage-alert",payload:{}};
  const afterBudget=await call(gateway,"agent:run-l1","tools/call",{name:nextAction.capability,arguments:nextAction.payload},lastBudget.sessionId,await signedHeaders(r6,{sessionId:lastBudget.sessionId,seq:2,action:nextAction}));
  assert.equal(afterBudget.result.reason,"envelope_violation:budget");
  assert.equal(calls.length,beforeBudget,"spent budget prevents the next invocation");
  const envelopeBlocked=await responseFixture("envelope-ceiling",{egressCeiling:"III"});
  assert.equal(envelopeBlocked.body.result.decision,"deny");
  assert.equal(envelopeBlocked.body.result.reason,"envelope_violation:egress");
  assert.equal(envelopeBlocked.raw.includes("reached_upstream"),false);
  const malformed=await responseFixture("non-json");
  assert.deepEqual([malformed.body.result.decision,malformed.body.result.rule_id,malformed.body.result.egress_tier_seen],["deny","R4","I"]);
  assert.equal(malformed.body.result.detector_id,"det:credential-pattern");
  assert.equal(malformed.raw.includes("synthetic malformed upstream bytes"),false);
  const streamed=await responseFixture("stream");
  assert.deepEqual([streamed.body.result.decision,streamed.body.result.rule_id,streamed.body.result.egress_tier_seen],["deny","R4","I"]);
  assert.equal(streamed.body.result.detector_id,"det:credential-pattern");
  assert.equal(streamed.raw.includes("synthetic streamed result"),false);
  assert.equal(streamed.raw.includes("event: message"),false);
  const modified=await responseFixture("modified");
  assert.deepEqual(modified.body.result,{message:"synthetic ordinary note"});
  assert.equal(modified.receipt.events[2].decision,"modify");
  assert.equal(modified.receipt.events[2].transform_id,"strip_field");
  assert.equal(modified.raw.includes("credential-value-12345"),false);

  // Verify a legitimately sealed but structurally invalid derived event is still rejected.
  const invalid=structuredClone(responseAllowed.receipt);
  const unsigned=({event_hash,seal_sig,...rest})=>rest;
  invalid.events[2].parent_span_id=invalid.events[0].span_id;
  invalid.events[2].event_hash=await sha256Hex(canonicalize(unsigned(invalid.events[2])));
  const seal=invalid.events[3];
  seal.prev_hash=invalid.events[2].event_hash;
  seal.sealed_final_hash=seal.prev_hash;
  seal.event_hash=await sha256Hex(canonicalize(unsigned(seal)));
  seal.seal_sig=await signGatewaySeal({private_jwk:r6.gateway.private_jwk},unsigned(seal));
  assert.equal((await verifyReceipt(invalid,keys)).code,"agent_sig_invalid");
  // Closed router: refusals leave the recording upstream untouched.
  async function refused(body, code, extraHeaders = {}, expected = {}) {
    const before = calls.length;
    const response = await fetch(gateway, {
      method: "POST",
      headers: { "content-type": "application/json", ...extraHeaders },
      body: JSON.stringify(body)
    });
    const reply = await response.json();
    assert.equal(reply.error?.code, code);
    assert.equal(calls.length, before, "refused request must not reach the spy");
    for (const [key, value] of Object.entries(expected)) assert.deepEqual(reply.error[key], value);
  }
  const rpc = (method, params = {}) => ({ jsonrpc: "2.0", id: "router-" + method, method, params });
  await refused([rpc("tools/call", { name: "triage-alert" })], -32600, {}, { message: "batch requests are not supported" });
  await refused(rpc("resources/read"), -32601, {}, { data: { reason: "ungoverned_method" } });
  await refused(rpc("prompts/get"), -32601, {}, { data: { reason: "ungoverned_method" } });
  await refused(rpc("ping"), -32600, { "mcp-method": "tools/call" });
  await refused({ jsonrpc: "2.0", id: "invalid" }, -32600);
  for (const method of ["initialize", "ping"]) {
    const before = calls.length;
    const reply = await call(gateway, null, method, {}, undefined, { "mcp-name": "unused" });
    assert.equal(reply.result?.reached_upstream, true);
    assert.equal(calls.length, before + 1);
    assert.equal(calls.at(-1).method, method);
    assert.deepEqual(routingHeaders.at(-1), { method, name: undefined });
  }
  // A pass-through body is re-serialized: the upstream never sees bytes the router did not parse.
  {
    const before = calls.length;
    const dup = '{"jsonrpc":"2.0","id":"router-dup","method":"tools/call","params":{},"method":"ping"}';
    const response = await fetch(gateway, { method: "POST", headers: { "content-type": "application/json" }, body: dup });
    assert.equal((await response.json()).result?.reached_upstream, true);
    assert.equal(calls.length, before + 1);
    assert.equal(rawBodies.at(-1).body, JSON.stringify(JSON.parse(dup)), "upstream receives the parsed message, not the raw bytes");
    assert.equal((rawBodies.at(-1).body.match(/"method"/g) ?? []).length, 1);
    assert.deepEqual(routingHeaders.at(-1), { method: "ping", name: undefined });
  }
  // Only POST and DELETE reach the upstream; DELETE carries no body or routing headers.
  for (const httpMethod of ["PUT", "PATCH"]) {
    const before = calls.length;
    const response = await fetch(gateway, { method: httpMethod, headers: { "content-type": "application/json", "mcp-method": "tools/call" }, body: JSON.stringify(rpc("tools/call", { name: "triage-alert" })) });
    assert.equal(response.status, 405);
    assert.equal(calls.length, before, httpMethod + " must not reach the spy");
  }
  {
    const before = calls.length;
    const response = await fetch(gateway, { method: "DELETE", headers: { "mcp-method": "tools/call", "mcp-name": "triage-alert", "mcp-session-id": "router-delete" } });
    assert.equal(response.status, 200);
    assert.equal(calls.length, before + 1);
    assert.deepEqual(rawBodies.at(-1), { method: "DELETE", body: "" });
    assert.deepEqual(routingHeaders.at(-1), { method: undefined, name: undefined });
  }
  console.log(JSON.stringify({ status: "green", assertions: 93, upstream_calls: calls.length }, null, 2));
} finally {
  worker.kill();
  worker.stdout.destroy();
  worker.stderr.destroy();
  worker.unref();
  await Promise.race([
    once(worker, "exit"),
    new Promise((resolveDelay) => setTimeout(resolveDelay, 2_000))
  ]);
  await new Promise((resolveClose) => upstream.close(resolveClose));
  await bindings.cleanup();
}

async function call(gateway, identity, method, params, sessionId, authHeaders = {}) {
  const response = await fetch(gateway, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "mcp-method": method,
      ...(identity ? { "boundary-agent-id": identity } : {}),
      ...(sessionId ? { "mcp-session-id": sessionId } : {}),
      ...authHeaders
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: `${method}-${identity ?? "unbound"}`, method, params })
  });
  assert.equal(response.status, 200, `${method} must return HTTP 200`);
  return response.json();
}

async function startSession(gateway, sessionId, {maxActions=10,egressCeiling="I"}={}) {
  const envelope = { envelope_id: `env-${sessionId}`, session_id: sessionId, declared_by: "role:run-lead-apac", declared_at: new Date().toISOString(), task_ref: "INTERCEPTION", authorized: { capabilities: ["triage-alert", "apply-change", "read-secrets"], sources: ["mcp:self", "mcp:vendor"], endpoints: ["primary"], egress_tier_ceiling: egressCeiling, autonomy_tier_ceiling: "T1" }, limits: { max_actions: maxActions, expires_at: new Date(Date.now() + 300_000).toISOString() } };
  const response = await call(gateway, "agent:run-l1", "boundary/session.start", { intent_envelope: envelope }, sessionId, { ...await signedHeaders(r6, { sessionId, seq: 0, action: { type: "session.start" } }), "boundary-owner-proof": await ownerProof(ownerBootstrapKey, envelope) });
  assert.equal(response.result.decision, "allow", "session start must be allowed");
}

async function waitForGateway(url, worker) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (worker.exitCode !== null) throw new Error(`Wrangler exited before starting:\n${workerOutput}`);
    try {
      const response = await fetch(url.replace(/\/mcp$/, "/health"), { signal: AbortSignal.timeout(1_000) });
      if (response.ok) return;
    } catch {
      // The local Worker is still starting.
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 250));
  }
  throw new Error(`Timed out starting the local Worker:\n${workerOutput}`);
}

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
}

async function availablePort() {
  const probe = createServer();
  await listen(probe);
  const { port } = probe.address();
  await new Promise((resolveClose) => probe.close(resolveClose));
  return port;
}

async function readBody(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

function findWrangler() {
  const local = resolve(repoRoot, "node_modules", "wrangler", "bin", "wrangler.js");
  if (existsSync(local)) return local;
  const global = process.env.APPDATA
    ? resolve(process.env.APPDATA, "npm", "node_modules", "wrangler", "bin", "wrangler.js")
    : null;
  if (global && existsSync(global)) return global;
  throw new Error("Wrangler is required for the local interception test. Run npm ci first.");
}
