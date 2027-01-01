import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { hashIntentEnvelope, hmacSha256Hex } from "../src/intent/canonical.js";
import { exportProof, verifyExport } from "../src/audit/session-record.js";
import { gatewayClient } from "./http.mjs";
import { makePrivateDirectory, privateJson, writePrivate } from "./private-files.mjs";

export async function setup(path, { gateway, agent_id, key_id }) {
  const folder = await makePrivateDirectory(path);
  const { privateKey, publicKey } = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const public_jwk = await crypto.subtle.exportKey("jwk", publicKey);
  const agent = { gateway, agent_id, key_id, private_jwk: await crypto.subtle.exportKey("jwk", privateKey) };
  await writePrivate(resolve(folder, "agent.json"), agent);
  return { key_id, public_jwk };
}

class InvalidTaskReference extends Error {}

export async function openSession(agent, owner, task) {
  const reference = task?.task_ref;
  if (typeof reference !== "string" || !reference || [...reference].length > 64 || /[\s@]/u.test(reference))
    throw new InvalidTaskReference("Use task_ref with a short reference of 1 to 64 characters, with no spaces or @.");
  if (!Array.isArray(task.allowed_tools) || !task.allowed_tools.length
      || task.allowed_tools.some(tool => typeof tool !== "string" || !tool) || !Number.isInteger(task.action_limit)
      || task.action_limit < 1 || Date.parse(task.expiry) <= Date.now() || !Number.isFinite(Date.parse(task.expiry)))
    throw new Error("The session file must specify allowed tools, positive action limit and future expiry.");
  const session_id = randomUUID();
  const envelope = {
    envelope_id: randomUUID(), session_id, declared_by: owner.role, declared_at: new Date().toISOString(),
    task_ref: reference,
    authorized: { capabilities: task.allowed_tools, sources: owner.sources, endpoints: owner.endpoints,
      egress_tier_ceiling: owner.egress_tier, autonomy_tier_ceiling: owner.autonomy_tier,
      ...(Object.hasOwn(task, "targets") ? { targets: task.targets } : {}) },
    limits: { max_actions: task.action_limit, expires_at: task.expiry }
  };
  const reply = await gatewayClient({ ...agent, session_id })("boundary/session.start", { intent_envelope: envelope },
    { action: { type: "session.start" }, ownerProof: await hmacSha256Hex(owner.bootstrap_key, await hashIntentEnvelope(envelope)) });
  if (reply.result?.decision !== "allow") throw new Error("The gateway did not open the session.");
  return { ...agent, session_id };
}

export async function exportSession(owner, gateway, session_id) {
  const proof = { session_id, owner: owner.role, nonce: randomUUID(), timestamp: new Date().toISOString() };
  const { session_id: _, ...params } = proof;
  const reply = await gatewayClient({ gateway, session_id })("boundary/session.export", params,
    { ownerProof: await exportProof(owner.export_key, proof) });
  if (!reply.result?.signature) throw new Error("The gateway did not export a record.");
  return reply.result;
}

async function fileJson(path) {
  return JSON.parse(await readFile(path, "utf8"));
}

async function main([command, ...args]) {
  if (command === "setup") console.log(JSON.stringify(await setup(args[0], { gateway: args[1], agent_id: args[2], key_id: args[3] })));
  else if (command === "open") {
    const agent = await privateJson(args[0]);
    const session = await openSession(agent, await privateJson(args[1]), await fileJson(args[2]));
    await writePrivate(resolve(args[0], "..", "session.json"), session);
    console.log("Session opened. ID: " + session.session_id);
  } else if (command === "export") {
    const record = await exportSession(await privateJson(args[0]), args[1], args[2]);
    await writeFile(args[3], JSON.stringify(record, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log("Session record saved.");
  } else if (command === "verify") {
    const result = await verifyExport(await fileJson(args[0]), await fileJson(args[1]));
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
  } else throw new Error("Use setup, open, export or verify.");
}
if (import.meta.main) {
  try { await main(process.argv.slice(2)); }
  catch (error) {
    console.error(error instanceof InvalidTaskReference ? error.message
      : "The owner command failed. Check the command arguments, file permissions, and gateway.");
    process.exitCode = 1;
  }
}
