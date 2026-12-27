import { stat, unlink } from "node:fs/promises";
import { resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { APPROVAL_DECIDE, APPROVAL_READ, approvalWindow } from "../src/audit/approval-proof.js";
import { actionCommitment } from "../src/identity/signatures.js";
import { signGatewaySeal } from "../src/identity/gateway-key.js";
import { gatewayClient } from "./http.mjs";
import { makePrivateDirectory, privateJson, writePrivate } from "./private-files.mjs";

class ReviewError extends Error {}

const maxBytes = 64 * 1024;
const display = value => JSON.stringify(value, null, 2).replace(/[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/gu,
  char => "\\u{" + char.codePointAt(0).toString(16) + "}");

export async function setupApprover(folder, role, key_id) {
  const path = await makePrivateDirectory(folder);
  const keys = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const public_jwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
  await writePrivate(resolve(path, "approver.json"), { role, key_id, private_jwk: await crypto.subtle.exportKey("jwk", keys.privateKey) });
  return { key_id, public_jwk };
}

async function signed(key, value) {
  return { ...value, signature: await signGatewaySeal(key, value) };
}

export async function reviewApproval(key, local, { show, ask }) {
  const request = gatewayClient({ gateway: local.gateway, session_id: local.session_id });
  const common = { session_id: local.session_id, request_id: local.request_id, role: key.role, key_id: key.key_id };
  const { result: review } = await request("boundary/approval.read",
    await signed(key, { ...common, purpose: APPROVAL_READ, time: new Date().toISOString() }));
  if (!review) throw new ReviewError("The gateway refused to show this request.");
  const action = { type: "invoke", capability: local.tool, payload: local.arguments };
  if (!action.payload || Array.isArray(action.payload) || typeof action.payload !== "object" ||
    review.tool !== local.tool || review.action_hash !== (await actionCommitment(action)).action_hash)
    throw new ReviewError("The arguments do not match the held call.");
  const text = display({ request: review, tool: local.tool, arguments: local.arguments });
  if (Buffer.byteLength(text) > maxBytes) throw new ReviewError("The full call is too large to review here.");
  await show(text);
  if (review.statement) return review.statement;
  if (review.status === "session_ended") throw new ReviewError("Approval cannot help. Ask the owner for a new session.");
  if (review.status !== "waiting") throw new ReviewError("This request is no longer open. Ask the agent to send the call again.");
  const choice = await ask("Type approve or decline: ");
  if (!["approve", "decline"].includes(choice)) throw new ReviewError("Type approve or decline. No decision was sent.");
  const now = Date.now();
  const decision = {
    ...common, purpose: APPROVAL_DECIDE, action_hash: review.action_hash, agent_id: review.agent_id,
    rules: review.rules, policy_hash: review.policy_hash, decision: choice, time: new Date(now).toISOString(),
    end_time: new Date(Math.min(now + approvalWindow, Date.parse(review.session_end))).toISOString()
  };
  const { result } = await request("boundary/approval.decide", await signed(key, decision));
  if (!result?.statement) throw new ReviewError(result?.status === "session_ended"
    ? "Approval cannot help. Ask the owner for a new session."
    : "The gateway did not record a decision.");
  return result.statement;
}

async function main([command, first, second, third]) {
  if (command === "setup") {
    console.log(JSON.stringify(await setupApprover(first, second, third)));
    return;
  }
  if (command !== "review") throw new ReviewError("Use setup or review.");
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new ReviewError("Use an interactive terminal to review and decide.");
  if ((await stat(second)).size > maxBytes) throw new ReviewError("The full call is too large to review here.");
  const input = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const result = await reviewApproval(await privateJson(first), await privateJson(second), {
      show: text => new Promise((done, fail) => process.stdout.write(text + "\n", error => error ? fail(error) : done())),
      ask: prompt => input.question(prompt)
    });
    console.log(result.decision === "approve"
      ? "Approved until " + result.end_time + ". Nothing has been sent by this command."
      : "Declined. Nothing has been sent.");
    if (/^approval-[0-9a-f-]{36}\.json$/u.test(second.split(/[\\/]/u).at(-1))) await unlink(second);
  } finally {
    input.close();
  }
}

if (import.meta.main) {
  try { await main(process.argv.slice(2)); }
  catch (error) {
    console.error(error instanceof ReviewError ? error.message
      : "The approver command failed. No call was sent. Check the private files and gateway, and review again if the result is unknown.");
    process.exitCode = 1;
  }
}
