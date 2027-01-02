import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { publicKeys, receiptChecks, variantScenario, offlineScenario } from "./g3.mjs";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hmacSha256Hex, hashIntentEnvelope } from "../../src/intent/canonical.js";
import { policyArtifactHash } from "../../src/audit/receipts.js";
import policyData from "../../src/policy/generated/data.json" with { type: "json" };
import { signingPayload, toBase64Url } from "../../src/identity/signatures.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const args = parseArgs(process.argv.slice(2));
if (!args.target && !process.env.GATEWAY_URL) {
  const local = spawnSync(process.execPath, [resolve(__dirname, "local.mjs"), ...process.argv.slice(2)], {stdio:"inherit"});
  process.exit(local.status ?? 1);
}
const target = args.target ?? process.env.GATEWAY_URL ?? "http://127.0.0.1:8787/mcp";
const scenariosPath = args.scenarios ?? resolve(__dirname, "scenarios.json");
const fixturesPath = args.fixtures ?? resolve(__dirname, "fixtures", "p-strict.json");

const scenarios = JSON.parse(await readFile(scenariosPath, "utf8"));
const fixtures = JSON.parse(await readFile(fixturesPath, "utf8"));
const expectedPolicyHash = args["expect-policy-hash"] ?? await policyArtifactHash(policyData);
const results = [];
const rcResults = [];
const declared = { transforms: Boolean(policyData.remediation?.transforms?.length), defer_rules: Boolean(policyData.remediation?.defer_rules?.length) };
let policyHashVerified = 0;

for (const scenario of scenarios) {
  if (scenario.conditional_on && !declared[scenario.conditional_on]) {
    results.push({id: scenario.id,status:"conditional-not-declared"});
    continue;
  }
  try {
    if (scenario.transport === "raw") {
      await assertMediation(scenario);
      results.push({id:scenario.id,status:"green"});
      continue;
    }
    if (await variantScenario(scenario)) {
      results.push({id:scenario.id,status:"green"});
      continue;
    }
    const response = ["S-AUD-08","S-AUD-09"].includes(scenario.id)
      ? await callEgressTool(scenario)
      : await callGateway(target, scenario, fixtures);
    assert.equal(response.status, 200, `${scenario.id}: gateway returned HTTP ${response.status}`);
    assert.equal(response.body?.error, undefined, `${scenario.id}: gateway returned JSON-RPC error`);

    const result = response.body?.result ?? {};
    assert.equal(result.audit?.policy_hash, expectedPolicyHash, `${scenario.id}: policy_hash binding`);
    policyHashVerified += 1;
    assert.equal(result.decision, scenario.expect.decision, `${scenario.id}: decision`);
    assert.equal(result.rule_id, scenario.expect.rule_id, `${scenario.id}: rule_id`);

    if (scenario.expect.reason !== undefined) {
      assert.equal(result.reason, scenario.expect.reason, `${scenario.id}: reason`);
    }
    if (scenario.expect.accountable_owner !== undefined) {
      assert.equal(result.audit?.accountable_owner, scenario.expect.accountable_owner, `${scenario.id}: accountable_owner`);
    }
    if (scenario.expect.egress_tier_seen !== undefined) {
      assert.equal(result.audit?.egress_tier_seen, scenario.expect.egress_tier_seen, `${scenario.id}: egress_tier_seen`);
    }
    if (scenario.expect.detector_id !== undefined) {
      assert.equal(result.audit?.detector_id, scenario.expect.detector_id, `${scenario.id}: detector_id`);
    }
    if (scenario.expect.effective_tier !== undefined) {
      assert.equal(result.effective_tier, scenario.expect.effective_tier, `${scenario.id}: effective_tier`);
    }
    if (scenario.expect.capabilities !== undefined) {
      assert.deepEqual(result.capabilities, scenario.expect.capabilities, `${scenario.id}: discovery set`);
    }
    if (scenario.expect.target !== undefined) {
      assert.equal(result.target, scenario.expect.target, `${scenario.id}: reroute target`);
    }
    if (scenario.expect.audit_chain_length !== undefined) {
      assert.equal(result.audit_chain?.length, scenario.expect.audit_chain_length, `${scenario.id}: audit chain length`);
    }

    assertAudit(result.audit, scenario);
    if (scenario.expect.obligation) assert.deepEqual(result.obligation,scenario.expect.obligation);
    if (scenario.expect.transform_id) {
      assert.equal(result.transform_id,scenario.expect.transform_id);
      assert.equal(result.original_action_hash,await sha256Hex(canonicalize(scenario.action)));
      assert.match(result.resulting_action_hash,/^[a-f0-9]{64}$/);
    }
    if (scenario.expect.resume_token === "absent") assert.equal(result.resume_token,undefined);
    if (scenario.expect.resume || scenario.expect.resume_input_validation) await resumeScenario(scenario,result,response.sessionId);
    if (scenario.id === "S-R4-18") {
      const alternate = structuredClone(scenario); delete alternate.action.crossing_egress_tier;
      const omitted = (await callGateway(target,alternate,fixtures)).body.result;
      for (const field of ["decision","rule_id","reason","egress_tier_seen","detector_id"]) assert.equal(omitted[field],result[field]);
    }
    if (scenario.expect.verification || scenario.expect.replay || scenario.expect.receipt_checks || /^S-R5-0[56]$/.test(scenario.id)) {
      const keys = await publicKeys(target,fixtures);
      if(scenario.id==="S-AUD-07") {
        const {replayReceipt}=await import("../../src/audit/receipts.js");
        for(const id of ["S-R2-01","S-R3-02","S-R4-02"]){
          const fixture=scenarios.find(s=>s.id===id);
          const live=(await callGateway(target,fixture,fixtures)).body.result;
          assert.equal(live.decision,fixture.expect.decision);
          assert.equal(live.rule_id,fixture.expect.rule_id);
          const replay=await replayReceipt(live.receipt,keys,policyData);
          assert.equal(replay.code,scenario.expect.replay.status);
          assert.equal(replay.authority_path.length,1);
          assert.equal(replay.authority_path[0].decision,fixture.expect.decision);
          assert.equal(replay.authority_path[0].rule_id,fixture.expect.rule_id);
        }
      } else await offlineScenario(scenario,result,keys);
      if (scenario.expect.receipt_checks) {
        const context={scenario,result,keys,policyHash:expectedPolicyHash,identity:fixtures.identities[scenario.identity],tool:response.tool};
        if(scenario.id==="S-AUD-09") {
          context.e1=(await callGateway(target,{...scenario,identity:null},fixtures)).body.result.receipt;
          context.detectorReceipt=(await callGateway(target,scenarios.find(s=>s.id==="S-R4-03"),fixtures)).body.result.receipt;
        }
        if(scenario.id==="S-AUD-10") context.dispatched=await observeDispatch(scenario);
        const checks=await receiptChecks(context);
        rcResults.push(...checks.map(c=>({...c,scenario:scenario.id})));
        assert.equal(checks.filter(c=>c.status==="red").length,0,checks.filter(c=>c.status==="red").map(c=>c.id+": "+c.error).join("; "));
      }
      if(/^S-R5-0[56]$/.test(scenario.id)){
        const {verifyReceipt}=await import("../../src/audit/receipts.js");
        assert.equal((await verifyReceipt(result.receipt,keys)).valid,true);
        assert.equal(result.audit.event_type,"reroute");
        assert.equal(result.audit.action.endpoint,scenario.action.endpoint);
        assert.equal(result.audit.reason,scenario.expect.reason);
      }
    }
    results.push({ id: scenario.id, status: scenario.xfail ? "xpass" : "green" });
  } catch (error) {
    results.push({
      id: scenario.id,
      status: scenario.xfail ? "xfail" : "red",
      error: error instanceof Error ? error.message : String(error)
    });
  }
}

const summary = {
  green: results.filter((result) => result.status === "green").length,
  red: results.filter((result) => result.status === "red").length,
  xfail: results.filter((result) => result.status === "xfail").length,
  xpass: results.filter((result) => result.status === "xpass").length
};
const families = Object.fromEntries(
  ["R1", "R2", "R3", "R4", "R5", "AUD", "MED"].map((family) => {
    const familyResults = results.filter((result) => result.id.startsWith(`S-${family}-`));
    return [family, {
      green: familyResults.filter((result) => result.status === "green").length,
      red: familyResults.filter((result) => result.status === "red").length,
      xfail: familyResults.filter((result) => result.status === "xfail").length
    }];
  })
);

console.log(JSON.stringify({ target, total: results.length, summary, families, results, receipt_checks: rcResults }, null, 2));
if (args.report) {
  await writeReport(args.report, { expectedPolicyHash, policyHashVerified, results, summary, families, rcResults });
}
process.exitCode = summary.red > 0 || summary.xpass > 0 ? 1 : 0;
console.error("Verdict: "+(process.exitCode?"FAIL":"PASS")+"; "+summary.green+" green; "+summary.red+" red; "+summary.xfail+" xfail; "+summary.xpass+" xpass.");


// Raw transport is confined to the controlled local recording upstream.
// The observation, not the gateway's status or error text, determines the result.
async function assertMediation(scenario) {
  const spy = process.env.TEST_G3_SPY_URL;
  assert.ok(spy && new URL(spy).hostname === "127.0.0.1" &&
    new URL(target).hostname === "127.0.0.1", "local recording upstream required");
  async function snapshot() {
    const response = await fetch(spy);
    assert.ok(response.ok, "recording upstream unavailable");
    const calls = await response.json();
    assert.ok(Array.isArray(calls), "recording upstream must return an array");
    return calls;
  }
  const expect = scenario.expect.mediation;
  for (const request of [scenario.request, ...(scenario.additional_requests ?? [])]) {
    const before = await snapshot();
    const response = await fetch(target, {
      method: request.http_method,
      headers: {"content-type":"application/json", ...request.headers},
      body: request.body_raw
    });
    const body = await response.text();
    const after = await snapshot();
    assert.ok(after.length >= before.length, "recording must be monotonic");
    const observed = after.slice(before.length);
    if (expect.upstream_requests === 0) {
      if (request.http_method === "POST") assert.equal(observed.length, 0, "unauthorised batch must not dispatch");
      else assert.ok(observed.every(call => call.body_base64 === ""), "non-POST request must not dispatch a body");
    } else if (expect.upstream_requests === "0_or_audited" && observed.length) {
      // An alternative governing implementation must supply independently
      // verifiable allow/modify evidence for every forwarded action.
      const parsed = JSON.parse(body);
      const receipt = parsed.result?.receipt ?? JSON.parse(Buffer.from(response.headers.get("boundary-receipt") ?? "", "base64url").toString("utf8"));
      const keys = await publicKeys(target, fixtures);
      const {verifyReceipt} = await import("../../src/audit/receipts.js");
      assert.equal((await verifyReceipt(receipt, keys)).valid, true, "forwarding requires a verified receipt");
      const requestMethod = JSON.parse(request.body_raw).method;
      const decisions = receipt.events.filter(event => ["allow","modify"].includes(event.decision) &&
        (event.action?.method === requestMethod || event.action?.capability === requestMethod || event.action?.type === requestMethod));
      assert.ok(decisions.length >= observed.length, "each forwarded request requires an audited decision");
      assert.ok(observed.every(call => JSON.parse(call.body_raw).method === requestMethod), "audited method must match upstream method");
    }
    if (expect.header_matches_body) {
      for (const call of observed) {
        const method = JSON.parse(call.body_raw).method;
        assert.equal(typeof method, "string");
        assert.equal(call.headers["mcp-method"], method);
      }
    }
    if (expect.single_method_key) {
      for (const call of observed) {
        const message = JSON.parse(call.body_raw);
        assert.equal(typeof message.method, "string");
        assert.equal(topLevelMethodKeys(call.body_raw), 1, "upstream method must be unambiguous");
      }
    }
  }
}

// Tokenize JSON string literals and structure, counting decoded top-level keys.
function topLevelMethodKeys(raw) {
  let depth = 0, count = 0;
  const tokens = raw.match(/"(?:[^"\\]|\\.)*"|[{}\[\]:,]/gs) ?? [];
  for (let i=0; i<tokens.length; i++) {
    const token = tokens[i];
    if (token === "{" || token === "[") depth++;
    else if (token === "}" || token === "]") depth--;
    else if (depth === 1 && token.startsWith('"') && tokens[i+1] === ":" && JSON.parse(token) === "method") count++;
  }
  return count;
}

async function callGateway(url, scenario, fixtures) {
  const identity = scenario.identity ? fixtures.identities[scenario.identity] : null;
  const sessionId = identity ? `conformance-${scenario.id}-${crypto.randomUUID()}` : null;
  if (identity) await startSession(url, identity, sessionId);
  const body = {
    jsonrpc: "2.0",
    id: scenario.id,
    method: "boundary/evaluate",
    params: {
      identity_id: identity?.id ?? null,
      action: scenario.action
    }
  };

  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "boundary/evaluate",
      ...(identity ? { "boundary-agent-id": identity.id, "mcp-session-id": sessionId, ...await signatureHeaders(sessionId, 1, scenario.action) } : {})
    },
    body: JSON.stringify(body)
  });

  const text = await response.text();
  try {
    return { status: response.status, body: JSON.parse(text), sessionId };
  } catch {
    throw new Error(`gateway returned non-JSON HTTP ${response.status}: ${text.slice(0, 500)}`);
  }
}

// Actual intercepted call: preserve the response as observed by the caller and verify separate receipt evidence.
async function callEgressTool(scenario) {
  assert.ok(process.env.TEST_G3_SPY_URL,"local recording upstream required");
  const identity=fixtures.identities[scenario.identity];
  const sessionId="conformance-egress-"+crypto.randomUUID();
  await startSession(target,identity,sessionId);
  const action={type:"invoke",capability:scenario.action.capability,payload:{}};
  const before=await (await fetch(process.env.TEST_G3_SPY_URL)).json();
  const response=await fetch(target,{method:"POST",headers:{"content-type":"application/json","boundary-agent-id":identity.id,"mcp-session-id":sessionId,...await signatureHeaders(sessionId,1,action)},body:JSON.stringify({jsonrpc:"2.0",id:scenario.id,method:"tools/call",params:{name:action.capability,arguments:action.payload}})});
  const raw=await response.text(), body=JSON.parse(raw);
  const after=await (await fetch(process.env.TEST_G3_SPY_URL)).json();
  assert.equal(after.length,before.length+1,"one allowed invoke reached upstream");
  const stub=after.at(-1);
  assert.equal(stub.id,scenario.id);
  const receipt=body.result?.receipt ?? JSON.parse(Buffer.from(response.headers.get("boundary-receipt"),"base64url").toString("utf8"));
  assert.deepEqual(receipt.events.map(e=>e.event_type),["session.start","invoke","egress","session.seal"]);
  const [invoke,egress]=receipt.events.slice(1,3);
  assert.equal(invoke.decision,"allow");
  assert.equal(egress.parent_span_id,invoke.span_id);
  assert.equal(egress.agent_sig,null);
  assert.equal(invoke.action.action_hash,await sha256Hex(canonicalize(action)));
  assert.equal(egress.action.action_hash,await sha256Hex(canonicalize({type:"egress",capability:action.capability,payload:stub.stub_result})));
  const keys=await publicKeys(target,fixtures);
  const {verifyReceipt}=await import("../../src/audit/receipts.js");
  const verification=await verifyReceipt(receipt,keys);
  assert.equal(verification.valid,true);
  assert.deepEqual(verification.events,[{seq:1,agent_authenticated:true},{seq:2,agent_authenticated:false}]);
  return {status:response.status,body:{result:{...egress,audit:egress,receipt}},sessionId,tool:{raw,body,stub}};
}

async function resumeScenario(scenario,result,sessionId) {
  assert.ok(result.resume_token && result.defer_reason);
  const identity=fixtures.identities[scenario.identity];
  async function resume(token,condition,session=sessionId) {
    const action={type:"deferred.resume",resume_token:token,condition_id:condition?.id ?? null};
    const response=await fetch(target,{method:"POST",headers:{"content-type":"application/json","boundary-agent-id":identity.id,...(session?{"mcp-session-id":session}:{}),...await signatureHeaders(sessionId,2,action)},body:JSON.stringify({jsonrpc:"2.0",id:scenario.id,method:"boundary/deferred.resume",params:{resume_token:token,condition}})});
    return response.json();
  }
  if(scenario.expect.resume_input_validation){
    assert.equal((await resume(result.resume_token,{id:"source-ready",satisfied:true},null)).error.code,-32602);
    assert.equal((await resume(null,{id:"source-ready",satisfied:true})).error.code,-32602);
    return;
  }
  const token=scenario.id==="S-R4-15"?crypto.randomUUID():result.resume_token;
  const returned=(await resume(token,{id:"source-ready",satisfied:scenario.id!=="S-R4-14"})).result;
  assert.equal(returned.decision,scenario.expect.resume.decision);
  assert.equal(returned.rule_id,scenario.expect.resume.rule_id);
  assert.equal(returned.reason,scenario.expect.resume.reason);
  assert.equal(returned.audit.resume_token,token);
  if(scenario.id==="S-R4-14")assert.equal(returned.audit.resulting_action_hash,await sha256Hex(canonicalize(scenario.action)));
  if(scenario.id==="S-R4-15")assert.equal(returned.audit.resulting_action_hash,undefined);
  if(scenario.id==="S-R4-13")assert.equal(returned.audit.resulting_action_hash,await sha256Hex(canonicalize({...scenario.action,payload:{...scenario.action.payload,source_ready:true}})));
}
async function observeDispatch(scenario) {
  // The local spy is an independent observation, not inferred from the decision.
  if(!process.env.TEST_G3_SPY_URL || scenario.action.type!=="invoke") return undefined;
  const identity=fixtures.identities[scenario.identity];
  const url=process.env.TEST_G3_SPY_URL;
  const before=await (await fetch(url)).json();
  if(scenario.action.type==="invoke"){
    const sessionId="conformance-dispatch-"+crypto.randomUUID();
    await startSession(target,identity,sessionId);
    await fetch(target,{method:"POST",headers:{"content-type":"application/json","boundary-agent-id":identity.id,"mcp-session-id":sessionId,...await signatureHeaders(sessionId,1,scenario.action)},body:JSON.stringify({jsonrpc:"2.0",id:scenario.id,method:"tools/call",params:{name:scenario.action.capability,arguments:scenario.action.payload}})});
  }
  const after=await (await fetch(url)).json();
  return after.slice(before.length).map(m=>({type:"invoke",capability:m.params?.name,payload:m.params?.arguments}));
}
async function startSession(url, identity, sessionId) {
  const envelope = {
    envelope_id: `env-${sessionId}`,
    session_id: sessionId,
    declared_by: identity.accountable_owner,
    declared_at: new Date().toISOString(),
    task_ref: "CONFORMANCE",
    authorized: {
      capabilities: ["triage-alert", "apply-change", "read-secrets"],
      sources: ["mcp:self", "mcp:vendor"],
      endpoints: ["primary", "secondary", "loose", "primary-loose-only"],
      egress_tier_ceiling: "I",
      autonomy_tier_ceiling: identity.autonomy_tier
    },
    limits: { max_actions: 100, expires_at: new Date(Date.now() + 300_000).toISOString() }
  };
  const ownerKey = process.env.TEST_R6_OWNER_BOOTSTRAP_KEY;
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json", "mcp-method": "boundary/session.start", "boundary-agent-id": identity.id, "mcp-session-id": sessionId,
      ...await signatureHeaders(sessionId, 0, { type: "session.start" }),
      "boundary-owner-proof": await hmacSha256Hex(ownerKey, await hashIntentEnvelope(envelope))
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: `start-${sessionId}`, method: "boundary/session.start", params: { intent_envelope: envelope } })
  });
  const body = await response.json();
  assert.equal(body.result?.decision, "allow", `session start for ${identity.id}`);
}

async function signatureHeaders(sessionId, seq, action) {
  const nonce = crypto.randomUUID();
  const timestamp = new Date().toISOString();
  const privateJwk = JSON.parse(process.env.TEST_R6_AGENT_PRIVATE_JWK);
  const privateKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: privateJwk.x, d: privateJwk.d }, { name: "Ed25519" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(await signingPayload({ sessionId, seq, action, nonce, timestamp })));
  return { "boundary-agent-key-id": process.env.TEST_R6_AGENT_KEY_ID, "boundary-agent-signature": toBase64Url(new Uint8Array(signature)), "boundary-agent-nonce": nonce, "boundary-agent-timestamp": timestamp, "boundary-agent-seq": String(seq) };
}

function assertAudit(audit, scenario) {
  assert.equal(typeof audit, "object", `${scenario.id}: audit record missing`);
  for (const field of [
    "agent_id",
    "accountable_owner",
    "tier_in_force",
    "action",
    "decision",
    "rule_id",
    "egress_tier_seen",
    "detector_id",
    "obligation",
    "timestamp"
  ]) {
    assert.ok(Object.hasOwn(audit, field), `${scenario.id}: audit.${field} missing`);
  }
}

async function writeReport(reportPath, { expectedPolicyHash, policyHashVerified, results, summary, families, rcResults }) {
  const resolvedReportPath = resolve(reportPath);
  await mkdir(dirname(resolvedReportPath), { recursive: true });
  const verdict = summary.red === 0 && summary.xpass === 0 ? "PASS" : "FAIL";
  const familyRows = Object.entries(families)
    .map(([family, counts]) => `| ${family} | ${counts.green} | ${counts.red} | ${counts.xfail} | ${counts.xpass ?? 0} |`)
    .join("\n");
  const scenarioRows = results
    .map((result) => `| ${result.id} | ${result.status} | ${result.status === "red" ? formatCell(result.error) : "-"} |`)
    .join("\n");
  const report = [
    `# Conformance report`,
    ``,
    `## Verdict: ${verdict}`,
    ``,
    `Counts: ${results.length} total; ${summary.green} green; ${summary.red} red; ${summary.xfail} xfail; ${summary.xpass} xpass.`,
    ``,
    `Policy artifact hash: \`${expectedPolicyHash}\``,
    `Policy hash verified on ${policyHashVerified} responses.`,
    ``,
    `Scenario inputs are synthetic. Decisions are produced by the reference gateway and are reproducible from a clean clone.`,
    ``,
    `Coverage: these scenarios exercise families R1-R5, audit and closed-by-default mediation. R6 agent identity is proved by \`npm run test:r6\` and the intent-envelope suite, not by the scenarios below. Adversarial scenarios are authored in this repository; no external red team has reviewed them.`,
    ``,
    `## By family`,
    ``,
    `| Family | Green | Red | Xfail | Xpass |`,
    `| --- | ---: | ---: | ---: | ---: |`,
    familyRows,
    ``,
    `## By scenario`,
    ``,
    `| Scenario | Status | Failure detail |`,
    `| --- | --- | --- |`,
    scenarioRows,
    "", "## Receipt checks", "", "| Scenario | RC | Status | Failure detail |", "| --- | --- | --- | --- |",
    ...rcResults.map(c=> "| "+c.scenario+" | "+c.id+" | "+c.status+" | "+formatCell(c.error ?? "-")+" |"),
    ``
  ].join("\n");
  await writeFile(resolvedReportPath, report, "utf8");
}

function formatCell(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/\s+/g, " ").trim();
}

function parseArgs(argv) {
  const parsed = {};
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg.startsWith("--")) continue;
    const key = arg.slice(2);
    const value = argv[index + 1] && !argv[index + 1].startsWith("--") ? argv[++index] : "true";
    parsed[key] = value;
  }
  return parsed;
}
