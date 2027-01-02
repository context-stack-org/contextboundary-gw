#!/usr/bin/env node
// Governed AMS Ticket Change Agent - end-to-end demo.
// The accountable-owner bootstrap freezes an intent envelope before the agent acts.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, createHmac, randomUUID, webcrypto } from "node:crypto";
import { signingPayload, toBase64Url } from "../../src/identity/signatures.js";
import { verifyReceipt } from "../../src/audit/receipts.js";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const target = argValue("--target") ?? "http://127.0.0.1:8787/mcp";
const fixtureDate = argValue("--local-fixture-at");
const simulateStale = args.includes("--stale");
const saveReceipts = args.includes("--save-receipts");
const ownerBootstrapKey = process.env.BOUNDARY_OWNER_BOOTSTRAP_KEY;
const configuredAgentPrivateJwk = parseJsonEnv("DEMO_AGENT_PRIVATE_JWK");
const configuredAgentKeyId = process.env.DEMO_AGENT_KEY_ID;
const receiptsDir = process.env.DEMO_RECEIPTS_DIR ?? join(here, "receipts");
let rpcId = 0;
let agentSigner;
let gatewayPublicKey;

function argValue(flag) {
  const index = args.indexOf(flag);
  return index >= 0 ? args[index + 1] : undefined;
}

async function contextOpsGate(manifest, now) {
  const failures = [];
  if (!manifest.context?.context_owner) failures.push("ownership: no accountable context owner");
  const lastValidated = simulateStale ? now - 30 * 24 * 3600 * 1000 : Date.parse(manifest.context.last_validated);
  const ageHours = (now - lastValidated) / 3600000;
  const maxAge = manifest.context.max_age_hours;
  if (!Number.isFinite(ageHours) || ageHours < 0 || !Number.isFinite(maxAge) || maxAge <= 0)
    failures.push("freshness: invalid validation time or age limit");
  else if (ageHours > maxAge) failures.push(`freshness: ${ageHours.toFixed(0)}h old, max ${maxAge}h`);
  if (manifest.operational_context?.change_window?.state !== "open") failures.push("operational context: change window is not open");
  if (!manifest.operational_context?.cab_reference) failures.push("operational context: no CAB reference");
  const untrusted = (manifest.context.sources ?? []).filter((source) => source.trust !== "trusted");
  if (untrusted.length) failures.push(`source trust: ${untrusted.map((source) => source.id).join(", ")}`);
  return failures;
}

async function boundaryRequest(agentId, method, params, sessionId, extraHeaders = {}) {
  const action = method === "boundary/session.start" ? { type: "session.start" } : params.action;
  const signatureHeaders = await agentSigner.sign(sessionId, action);
  const response = await fetch(target, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "mcp-method": method,
      "boundary-agent-id": agentId,
      "mcp-session-id": sessionId,
      ...signatureHeaders,
      ...extraHeaders
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params })
  });
  if (!response.ok) throw new Error(`gateway HTTP ${response.status}`);
  const body = await response.json();
  if (!body.result) throw new Error(`no result in response: ${JSON.stringify(body)}`);
  return body.result;
}

async function createEphemeralAgentSigner(agentId) {
  const keyPair = configuredAgentPrivateJwk
    ? null
    : await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const privateJwk = configuredAgentPrivateJwk ?? await webcrypto.subtle.exportKey("jwk", keyPair.privateKey);
  const publicJwk = configuredAgentPrivateJwk ?? await webcrypto.subtle.exportKey("jwk", keyPair.publicKey);
  if (privateJwk?.kty !== "OKP" || privateJwk?.crv !== "Ed25519" || typeof privateJwk.x !== "string" || typeof privateJwk.d !== "string") {
    throw new Error("DEMO_AGENT_PRIVATE_JWK must be an Ed25519 private JWK when set");
  }
  const keyId = configuredAgentKeyId ?? `demo:${agentId}:ed25519-ephemeral`;
  const privateKey = await webcrypto.subtle.importKey("jwk", privateJwk, { name: "Ed25519" }, false, ["sign"]);
  let sequence = 0;
  return {
    keyId,
    publicRecord: { key_id: keyId, public_jwk: { kty: "OKP", crv: "Ed25519", x: publicJwk.x } },
    async sign(sessionId, action) {
      const nonce = randomUUID();
      const timestamp = new Date().toISOString();
      const payload = await signingPayload({ sessionId, seq: sequence, action, nonce, timestamp });
      const signature = await webcrypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(payload));
      const headers = {
        "boundary-agent-key-id": keyId,
        "boundary-agent-signature": toBase64Url(new Uint8Array(signature)),
        "boundary-agent-nonce": nonce,
        "boundary-agent-timestamp": timestamp,
        "boundary-agent-seq": String(sequence)
      };
      sequence += 1;
      return headers;
    }
  };
}

async function thirdPartyVerify(receipt, agentId) {
  const gateway = await publishedGatewayKey();
  const result = await verifyReceipt(receipt, {
    agent_keys: { [agentId]: [agentSigner.publicRecord] },
    gateway_keys: { [gateway.key_id]: gateway.public_jwk }
  });
  if (!result.valid) throw new Error(`third-party receipt verification failed: ${result.code}`);
  return result;
}

async function publishedGatewayKey() {
  if (gatewayPublicKey) return gatewayPublicKey;
  const response = await fetch(new URL("/.well-known/contextboundary-gateway-key", target));
  if (!response.ok) throw new Error("gateway did not publish its Ed25519 public key");
  gatewayPublicKey = await response.json();
  return gatewayPublicKey;
}

function parseJsonEnv(name) {
  if (!process.env[name]) return null;
  try {
    return JSON.parse(process.env[name]);
  } catch {
    throw new Error(`${name} must contain JSON`);
  }
}

async function boundarySessionStart(agentId, intentEnvelope, sessionId) {
  if (!ownerBootstrapKey) {
    throw new Error("BOUNDARY_OWNER_BOOTSTRAP_KEY is required: only the accountable-owner bootstrap may declare a session envelope");
  }
  return boundaryRequest(agentId, "boundary/session.start", { intent_envelope: intentEnvelope }, sessionId, {
    "boundary-owner-proof": ownerProof(intentEnvelope)
  });
}

function buildIntentEnvelope(manifest, sessionId) {
  const template = manifest.intent_envelope_template;
  return {
    envelope_id: `env-${manifest.ticket.id}-${randomUUID()}`,
    session_id: sessionId,
    declared_by: template.declared_by,
    declared_at: new Date().toISOString(),
    task_ref: template.task_ref,
    authorized: template.authorized,
    limits: {
      max_actions: template.limits.max_actions,
      expires_at: new Date(Date.now() + template.limits.expires_after_minutes * 60_000).toISOString(),
      ...(template.limits.drift_review_threshold ? { drift_review_threshold: template.limits.drift_review_threshold } : {})
    },
    amendment_policy: template.amendment_policy
  };
}

function ownerProof(intentEnvelope) {
  const envelopeHash = createHash("sha256").update(canonicalize({
    authorized: intentEnvelope.authorized,
    limits: intentEnvelope.limits
  })).digest("hex");
  return createHmac("sha256", ownerBootstrapKey).update(envelopeHash).digest("hex");
}

function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
}

function printDecision(label, result) {
  const badge = result.decision === "allow" ? "[ALLOW]" : result.decision === "deny" ? "[DENY]" : "[APPROVE]";
  console.log(`\n${badge} ${label}`);
  console.log(`          rule: ${result.rule_id} - reason: ${result.reason ?? "-"}`);
  if (result.obligation) console.log(`          obligation: ${JSON.stringify(result.obligation)}`);
  if (result.audit) console.log(`          receipt: agent=${result.audit.agent_id} owner=${result.audit.accountable_owner} tier=${result.audit.tier_in_force} ts=${result.audit.timestamp}`);
}

async function main() {
  const manifest = JSON.parse(await readFile(join(here, "context-manifest.json"), "utf8"));
  const contextNow = fixtureDate === undefined ? Date.now() : Date.parse(fixtureDate);
  if (fixtureDate !== undefined) {
    if (new URL(target).hostname !== "127.0.0.1" || !Number.isFinite(contextNow))
      throw new Error("The local fixture needs a valid date and a loopback gateway.");
    manifest.context.last_validated = new Date(contextNow).toISOString();
    console.log(`Local fixture validation time: ${manifest.context.last_validated}; maximum age: ${manifest.context.max_age_hours}h.`);
  }
  const agent = manifest.agent_binding.agent_id;
  agentSigner = await createEphemeralAgentSigner(agent);
  console.log(`Governed AMS Ticket Change Agent - ${manifest.ticket.id}: ${manifest.ticket.summary}`);
  console.log(`Gateway: ${target}`);
  console.log(`Ephemeral agent key: ${agentSigner.keyId}`);
  console.log(configuredAgentPrivateJwk
    ? "The local launcher registered this runtime-only public key with the local gateway."
    : `Register this public key in the gateway's trusted AGENT_KEY_REGISTRY before running: ${JSON.stringify(agentSigner.publicRecord)}`);

  const failures = await contextOpsGate(manifest, contextNow);
  if (failures.length) {
    for (const failure of failures) console.log(`[BLOCK] ${failure}`);
    process.exit(2);
  }
  console.log(`[PASS] owner=${manifest.context.context_owner}; context fresh; change window open; CAB=${manifest.operational_context.cab_reference}`);

  const sessionId = `ams-${manifest.ticket.id}-${randomUUID()}`;
  const intentEnvelope = buildIntentEnvelope(manifest, sessionId);
  const receipts = [];
  const session = await boundarySessionStart(agent, intentEnvelope, sessionId);
  printDecision("Session start - accountable-owner declared intent envelope", session);
  receipts.push({ flow: "session-start", receipt: session.receipt });

  const flowA = await boundaryRequest(agent, "boundary/evaluate", {
    action: { type: "invoke", capability: "triage-alert", payload: { ticket: manifest.ticket.id } }
  }, sessionId);
  printDecision(`Flow A - triage ${manifest.ticket.id}`, flowA);
  receipts.push({ flow: "A-allow", receipt: flowA.receipt });

  const flowB = await boundaryRequest(agent, "boundary/evaluate", {
    action: { type: "invoke", capability: "apply-change", payload: { ticket: manifest.ticket.id, change: "rotate smtp relay config" } }
  }, sessionId);
  printDecision("Flow B - apply high-risk change", flowB);
  receipts.push({ flow: "B-approve", receipt: flowB.receipt });

  const flowC = await boundaryRequest(agent, "boundary/evaluate", {
    action: {
      type: "egress", capability: "triage-alert", endpoint: "primary", crossing_egress_tier: "II", payload_egress_tier: "II",
      payload: { label: "II", message: 'password = "old-relay-credential-9f3k2m"' }
    }
  }, sessionId);
  printDecision("Flow C - credential-bearing egress", flowC);
  receipts.push({ flow: "C-deny", receipt: flowC.receipt });

  for (const { flow, receipt } of receipts) {
    const result = await thirdPartyVerify(receipt, agent);
    console.log(`[VERIFY]  ${flow} - third-party Ed25519 verification (${result.event_count} events)`);
  }

  if (saveReceipts) {
    await mkdir(receiptsDir, { recursive: true });
    const runId = new Date().toISOString().replace(/[:.]/g, "-");
    const gateway = await publishedGatewayKey();
    const keysFile = join(receiptsDir, `run-${runId}-public-keys.json`);
    await writeFile(keysFile, JSON.stringify({
      agent_keys: { [agent]: [agentSigner.publicRecord] },
      gateway_keys: { [gateway.key_id]: gateway.public_jwk }
    }, null, 2));
    console.log(`\nReceipt verification keys: ${keysFile}`);
    for (const { flow, receipt } of receipts) {
      const file = join(receiptsDir, `run-${runId}-${flow}.json`);
      await writeFile(file, JSON.stringify(receipt, null, 2));
      console.log(`Receipt (${flow}): ${file}`);
      console.log(`Verify: node audit/verify-receipt.mjs "${file}" --public-keys "${keysFile}"`);
    }
  }
}

main().catch((error) => {
  console.error(`demo failed: ${error.message}`);
  process.exit(1);
});
