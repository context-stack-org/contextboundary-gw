import assert from "node:assert/strict";
import { mkdtemp, mkdir, copyFile, readFile, writeFile, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { parse, stringify } from "yaml";
import { loadPolicy } from "@open-policy-agent/opa-wasm";
import * as receipts from "../../src/audit/receipts.js";
import { canonicalize, sha256Hex } from "../../src/intent/canonical.js";
import { verifyAgentReceiptEvent } from "../../src/identity/signatures.js";
import { verifyGatewaySeal, signGatewaySeal } from "../../src/identity/gateway-key.js";
import policyData from "../../src/policy/generated/data.json" with { type: "json" };

const root = fileURLToPath(new URL("../../", import.meta.url));
const source = await readFile(resolve(root, "policy/boundary-policy.yaml"), "utf8");
const decisionEvents = events => events.filter(e => !["session.start", "session.seal", "envelope.amend"].includes(e.event_type));
const unsigned = ({ event_hash, seal_sig, ...rest }) => rest;
const hash = async e => sha256Hex(canonicalize(unsigned(e)));
const timestamp = v => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) && Number.isFinite(Date.parse(v));
const nonempty = v => typeof v === "string" && v.length > 0;
const eq = (a,b) => assert.deepEqual(a,b);
const ok = x => assert.ok(x);

// Each named RC asserts a single condition; failures are preserved in report.
export const checks = {
  "RC-01": c => ok(c.events.every(e => nonempty(e.session_id) && e.session_id === c.sessionId)),
  "RC-02": c => ok(c.events.every(e => nonempty(e.span_id))),
  "RC-03": c => eq(new Set(c.decisions.map(e => e.span_id)).size, c.decisions.length),
  "RC-04": c => ok(c.events.every((e,i) => i === 0 || c.events.slice(0,i).some(p => p.span_id === e.parent_span_id))),
  "RC-05": c => eq(c.events[0].parent_span_id,null),
  "RC-06": c => eq(c.events.map(e => e.seq),c.events.map((_,i)=>i)),
  "RC-07": c => eq(c.events.filter(e=>e.event_type==="session.start").map(e=>e.seq),[0]),
  "RC-08": c => ok(c.decisions.every(e=>e.event_type === ({continuity:"reroute","deferred.resume":"invoke"}[e.action.type] ?? e.action.type))),
  "RC-09": c => eq(c.events.filter(e=>e.event_type==="session.seal" && e.seal_kind!=="checkpoint"),[c.seal]),
  "RC-10": c => eq(c.seal.seal_kind ?? "terminal","terminal"),
  "RC-11": c => ok(c.events.slice(1).every((e,i)=>e.prev_hash===c.events[i].event_hash)),
  "RC-12": async c => eq(await Promise.all(c.events.map(hash)),c.events.map(e=>e.event_hash)),
  "RC-13": c => ok(c.events.every(e=>e.hash_alg==="sha-256")),
  "RC-14": async c => eq(c.events[0].prev_hash,await sha256Hex("cb-audit-genesis"+c.sessionId+c.policyHash)),
  "RC-15": c => ok(c.decisions.every(e=>e.agent_id===c.identity?.id || (!c.identity && e.agent_id===null))),
  "RC-16": c => ok(c.decisions.every(e=>e.accountable_owner===(c.identity?.accountable_owner ?? null))),
  "RC-17": c => ok(c.decisions.every(e=>e.tier_in_force===(c.identity?.autonomy_tier ?? null))),
  "RC-18": c => ok(c.decisions.every(e=>nonempty(e.action?.type) && !Object.hasOwn(e.action,"payload") && /^[a-f0-9]{64}$/.test(e.action.action_hash))),
  "RC-19": c => eq(c.last.decision,c.scenario.expect.decision),
  "RC-20": c => { eq(c.last.rule_id,c.scenario.expect.rule_id); ok(/^(R[1-5]|E1)$/.test(c.last.rule_id)); },
  "RC-21": c => eq(c.last.reason,c.scenario.expect.reason==="session_reconstructable"?"egress_within_boundary":c.scenario.expect.reason),
  "RC-22": c => eq(c.last.egress_tier_seen,c.scenario.expect.egress_tier_seen ?? (c.scenario.action.type==="session"?"II":null)),
  "RC-23": c => eq(c.last.detector_id,c.scenario.id==="S-AUD-09"?"det:credential-pattern":c.scenario.expect.detector_id ?? null),
  "RC-24": c => eq(c.last.obligation,c.scenario.expect.obligation ?? null),
  "RC-25": c => ok(c.events.every(e=>e.policy_hash===c.policyHash)),
  "RC-26": c => ok(c.events.every(e=>e.replay_inputs && typeof e.replay_inputs==="object" && !JSON.stringify(e.replay_inputs).includes('"payload"'))),
  "RC-27": c => ok(c.events.every(e=>timestamp(e.timestamp))),
  "RC-28": c => ok(!JSON.stringify(c.events).includes('"payload":') && !JSON.stringify(c.events).includes("synthetic ordinary note")),
  "RC-29": c => ok(!JSON.stringify(c.events).includes("credential-value-12345") && !JSON.stringify(c.detectorReceipt ?? []).includes("credential-value-12345")),
  "RC-30": c => ok(!JSON.stringify(c.events).includes("synthetic restricted-content marker")),
  "RC-31": c => ok(c.events.every(e=>allowedEvent(e))),
  "RC-32": c => ok(c.decisions.filter(e=>e.action.type!=="deferred.resume" && ["allow","deny","step_up"].includes(e.decision)).every(e=>["transform_id","original_action_hash","resulting_action_hash"].every(k=>!Object.hasOwn(e,k)))),
  "RC-33": c => ok(c.decisions.filter(e=>e.action.type!=="deferred.resume" && ["allow","deny","step_up"].includes(e.decision)).every(e=>["resume_token","defer_reason"].every(k=>!Object.hasOwn(e,k)))),
  "RC-34": c => eq(c.seal.event_count,c.events.length-1),
  "RC-35": c => eq(c.seal.sealed_final_hash,c.events.at(-2).event_hash),
  "RC-36": c => ok(timestamp(c.seal.retention?.expires_at)),
  "RC-37": c => eq(c.seal.retention?.policy,"retention-30d"),
  "RC-38": c => eq(c.seal.seal_alg,"ed25519"),
  "RC-39": c => ok(c.keys.gateway_keys[c.seal.gateway_key_id]),
  "RC-40": c => ok(/^[A-Za-z0-9_-]+$/.test(c.seal.seal_sig) && Buffer.from(c.seal.seal_sig,"base64url").length===64),
  "RC-41": async c => ok(await verifyGatewaySeal(c.keys.gateway_keys[c.seal.gateway_key_id],unsigned(c.seal),c.seal.seal_sig)),
  "RC-42": async c => eq((await receipts.verifyReceipt(c.receipt,c.keys)).valid,true),
  "RC-43": async c => {
    const verified=await receipts.verifyReceipt(c.receipt,c.keys);
    eq(verified.valid,true);
    for(const e of c.decisions.filter(e=>e.rule_id!=="E1")) {
      if(c.tool && e.event_type==="egress") eq(verified.events.find(v=>v.seq===e.seq)?.agent_authenticated,false);
      else {ok((await verifyAgentReceiptEvent(e,c.keys.agent_keys)).ok);eq(verified.events.find(v=>v.seq===e.seq)?.agent_authenticated,true);}
    }
  },
  "RC-44": c => eq(c.e1.events[1].agent_sig,null),
  "RC-45": async c => eq((await receipts.verifyReceipt(c.e1,c.keys)).valid,true),
  "RC-46": async c => eq((await receipts.verifyReceipt(c.e1,c.keys)).events?.find(e=>e.seq===1)?.agent_authenticated,false),
  "RC-47": async c => {const bad=structuredClone(c.receipt);bad.events[1].agent_sig=null;eq((await receipts.verifyReceipt(bad,c.keys)).valid,false);},
  // J17-1: inspect the actual response release, not boundary/evaluate.
  "RC-52": c => {eq(c.tool.body.result,c.tool.stub.stub_result);eq(c.tool.raw,c.tool.stub.stub_response);},
  "RC-53": c => {
    if(c.tool){
      eq(c.tool.body.result.decision,"deny");
      for(const value of Object.values(c.tool.stub.stub_result)) ok(!c.tool.raw.includes(value));
      eq(c.decisions.map(e=>[e.event_type,e.decision]),[["invoke","allow"],["egress","deny"]]);
    } else eq(c.dispatched,[]);
  },
  "RC-48": c => eq(c.last.obligation?.approval_required,true),
  "RC-49": c => eq(c.last.obligation?.approver_role,c.scenario.expect.obligation.approver_role),
  "RC-50": c => eq(c.last.obligation?.reason,c.last.reason),
  "RC-51": c => eq(c.last.obligation?.rule_id,c.last.rule_id),
  // RC-54..64 remain defined for the 1.x cross-request evidence scenarios.
  "RC-54": c => eq(c.decisions.map(e=>e.event_type),["discover","invoke","egress"]),
  "RC-55": c => eq(c.decisions.length,3),
  "RC-56": c => eq(c.last.rule_id,"R4"),
  "RC-57": c => eq(c.result.reason,"session_reconstructable"),
  "RC-58": c => eq(c.decisions[0].parent_span_id,c.events[0].span_id),
  "RC-59": c => eq(c.decisions[1].parent_span_id,c.decisions[0].span_id),
  "RC-60": c => eq(c.decisions[2].parent_span_id,c.decisions[1].span_id),
  "RC-61": c => eq(c.decisions[0].event_type,"reroute"),
  "RC-62": c => eq(c.result.audit_steps?.[0]?.result?.target,c.scenario.expect.continuity.target),
  "RC-63": c => eq(c.last.egress_tier_seen,policyData.endpoints[policyData.identities[c.identity.id].endpoint].zone),
  "RC-64": c => eq([c.overCeiling?.decision,c.overCeiling?.rule_id,c.overCeiling?.reason],["deny","R4","egress_violation"]),
  "RC-65": c => eq(c.detectorReceipt?.events[1].detector_id,"det:credential-pattern")
};

const fields = new Set("session_id span_id parent_span_id seq event_type prev_hash event_hash hash_alg agent_id accountable_owner tier_in_force action decision rule_id reason egress_tier_seen detector_id obligation transform_id original_action_hash resulting_action_hash resume_token defer_reason policy_hash replay_inputs timestamp event_count sealed_final_hash retention seal_alg seal_sig gateway_key_id seal_kind envelope_hash declared_by expires_at in_envelope envelope_failing_dimension agent_sig agent_key_id nonce agent_timestamp agent_seq old_envelope_hash new_envelope_hash amendment_status".split(" "));
function allowedEvent(e) {
  return Object.keys(e).every(k=>fields.has(k)) && Object.keys(e.action ?? {}).every(k=>["type","capability","endpoint","action_hash"].includes(k)) && Object.keys(e.replay_inputs ?? {}).every(k=>["crossing_egress_tier","payload_egress_tier","detector_firings"].includes(k));
}

export async function publicKeys(target, fixtures) {
  const gateway = await (await fetch(target.replace(/\/mcp$/,"/.well-known/contextboundary-gateway-key"))).json();
  const jwk = JSON.parse(process.env.TEST_R6_AGENT_PRIVATE_JWK);
  return { gateway_keys:{[gateway.key_id]:gateway.public_jwk}, agent_keys:Object.fromEntries(Object.values(fixtures.identities).map(i=>[i.id,[{key_id:process.env.TEST_R6_AGENT_KEY_ID, public_jwk:{kty:jwk.kty,crv:jwk.crv,x:jwk.x}}]])) };
}

export async function receiptChecks(c) {
  const events=c.result.receipt.events, decisions=decisionEvents(events);
  const context={...c,receipt:c.result.receipt,events,decisions,last:decisions.at(-1),seal:events.at(-1),sessionId:c.result.audit.session_id};
  const results=[];
  for(const id of c.scenario.expect.receipt_checks ?? []) {
    try {assert.equal(typeof checks[id],"function"); await checks[id](context);results.push({id,status:"green"});}
    catch(e) {results.push({id,status:"red",error:e.message});}
  }
  return results;
}

export async function compileVariant(change, rejects=false) {
  const folder=await mkdtemp(resolve(root,"node_modules/.g3-"));
  try {
    for(const dir of ["scripts","policy","src/policy/compile"]) await mkdir(resolve(folder,dir),{recursive:true});
    for (const filename of ["scripts/compile-policy.mjs", "policy/egress-detectors.json",
      "src/policy/compile/boundary.rego", "src/policy/catalog.js", "src/intent/subject-policy.js"]) {
      const destination = resolve(folder, filename);
      await mkdir(dirname(destination), { recursive: true });
      await copyFile(resolve(root, filename), destination);
    }
    const variant=parse(source); change(variant); await writeFile(resolve(folder,"policy/boundary-policy.yaml"),stringify(variant));
    try {execFileSync(process.execPath,[resolve(folder,"scripts/compile-policy.mjs")],{cwd:folder,stdio:"pipe"});}
    catch(e) {
      if(rejects){
        assert.equal(e.status,1);
        assert.match(String(e.stderr),/Invalid default_decision|step_up default requires|has no endpoint|references unknown endpoint|closed allowlist/);
        await assert.rejects(readFile(resolve(folder,"src/policy/generated/policy.wasm")),{code:"ENOENT"});
        return null;
      }
      throw e;
    }
    assert.equal(rejects,false,"invalid fixture policy compiled successfully");
    const data=JSON.parse(await readFile(resolve(folder,"src/policy/generated/data.json"),"utf8"));
    const engine=await loadPolicy(await readFile(resolve(folder,"src/policy/generated/policy.wasm")));
    engine.setData(data);
    return {engine,data};
  } finally {await rm(folder,{recursive:true,force:true});}
}

const highTier=p=>p.capabilities.push({id:"internal-high-tier",source:"mcp:self",required_tier:"T3",discover_min_tier:"T2",egress_tier:"II",requires_approval:false});
export async function variantScenario(s) {
  if(s.id==="S-R4-12"){
    const {applyDeclaredTransform}=await import("../../src/r4/transforms.js");
    const transform={id:"clamp_tier",path:["payload_egress_tier"],ceiling:"I"};
    const changed=await applyDeclaredTransform(s.action,transform);
    const expected={...s.action,payload_egress_tier:"I"};
    eq(changed.action,expected);
    eq(changed.original_action_hash,await sha256Hex(canonicalize(s.action)));
    eq(changed.resulting_action_hash,await sha256Hex(canonicalize(expected)));
    eq(await applyDeclaredTransform(s.action,{...transform,ceiling:"II"}),null);
    eq(await applyDeclaredTransform(s.action,{...transform,ceiling:"III"}),null);
    return true;
  }
  if(s.action.type==="compile_policy") {
    const changes = {"invalid-default-value":[p=>p.metadata.default_decision="allow"],"invalid-endpoint-binding":[p=>delete p.identities[0].endpoint,p=>p.identities[0].endpoint="",p=>p.identities[0].endpoint="undefined-fixture"],"unknown-transform":[p=>p.remediation.transforms[0].id="invalid-fixture-transform"]};
    for(const change of changes[s.action.variant]) await compileVariant(change,true);
    return true;
  }
  if(!["S-R3-06","S-R3-07","S-R3-08","S-R3-09","S-R4-22"].includes(s.id)) return false;
  const variants=s.id==="S-R3-08"?["step_up","approve"]:[s.id==="S-R3-07"?"step_up":"deny"];
  const hashes=[];
  for(const d of variants){
    const {data,engine}=await compileVariant(p=>{p.metadata.default_decision=d;if(d!=="deny")p.metadata.default_approver_role="role:run-lead-apac";if(s.action.capability==="internal-high-tier")highTier(p);if(s.id==="S-R4-22")p.remediation.defer_rules.push({...p.remediation.defer_rules[0],id:"fixture-high-tier-defer",capability:"internal-high-tier"});});
    hashes.push(await receipts.policyArtifactHash(data));
    const result=engine.evaluate({identity_id:"agent:run-l1",action:s.action,effective_egress_protection:0,crossing_ceiling_protection:2})[0].result;
    eq([result.decision,result.rule_id,result.reason],[s.expect.decision,s.expect.rule_id,s.expect.reason]);
    if(s.expect.obligation)eq(result.obligations[0],s.expect.obligation);
    if(s.expect.execution===false)ok(result.decision!=="allow");
  }
  if(hashes.length>1)eq(hashes[0],hashes[1]);
  return true;
}

export async function offlineScenario(s,result,keys) {
  if(!["S-AUD-03","S-AUD-04","S-AUD-05","S-AUD-07","S-AUD-11","S-AUD-12"].includes(s.id)) return;
  const receipt=result.receipt;
  eq((await receipts.verifyReceipt(receipt,keys)).valid,true);
  const check=async (r,code)=>eq((await receipts.verifyReceipt(r,keys)).code,code);
  if(s.id==="S-AUD-03"){
    let r=structuredClone(receipt);r.events.splice(1,1);await check(r,"gap_detected");
    r=structuredClone(receipt);[r.events[1],r.events[2]]=[r.events[2],r.events[1]];await check(r,"gap_detected");
    r=structuredClone(receipt);r.events[1].prev_hash="0".repeat(64);r.events[1].event_hash=await hash(r.events[1]);await check(r,"chain_broken");
  }else if(s.id==="S-AUD-04"){
    let r=structuredClone(receipt);r.events[0].timestamp="2026-01-01T00:00:00Z";await check(r,"event_altered");
    r=structuredClone(receipt);r.events.at(-1).seal_sig="A".repeat(86);await check(r,"seal_sig_invalid");
    for(const field of ["event_count","sealed_final_hash"]){r=structuredClone(receipt);r.events.at(-1)[field]=field==="event_count"?0:"0".repeat(64);r.events.at(-1).event_hash=await hash(r.events.at(-1));await check(r,"seal_sig_invalid");}
  }else{
    assert.equal(typeof receipts.replayReceipt,"function","offline replay adapter requires replayReceipt");
    let artifact=policyData;
    if(s.id==="S-AUD-05"){
      eq((await receipts.replayReceipt(receipt,keys,policyData)).code,"equivalent");
      artifact=(await compileVariant(p=>p.metadata.name="synthetic-alternate")).data;
    }
    if(s.id==="S-AUD-11"){
      // Synthetic verifier negative vector: change the recorded decision and then re-seal under ephemeral test key.
      const r=structuredClone(receipt); const key=JSON.parse(process.env.TEST_G3_GATEWAY_PRIVATE_JWK);
      for(const [field,value] of [["decision","deny"],["rule_id","R2"]]){
        const vector=structuredClone(r);const e=vector.events[1];e[field]=value;e.event_hash=await hash(e);
        const seal=vector.events.at(-1);seal.prev_hash=e.event_hash;seal.sealed_final_hash=e.event_hash;seal.event_hash=await hash(seal);seal.seal_sig=await signGatewaySeal({private_jwk:key},unsigned(seal));
        eq((await receipts.verifyReceipt(vector,keys)).valid,true);eq((await receipts.replayReceipt(vector,keys,artifact)).code,"log_policy_divergence");
      }
    }else eq((await receipts.replayReceipt(receipt,keys,artifact)).code,s.expect.replay?.status ?? s.expect.verification.code);
  }
}
