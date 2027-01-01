import { stat, unlink } from "node:fs/promises";
import { resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { APPROVAL_DECIDE, APPROVAL_READ, approvalWindow } from "../src/audit/approval-proof.js";
import { readValue } from "../src/intent/subject-values.js";
import { actionCommitment } from "../src/identity/signatures.js";
import { signGatewaySeal } from "../src/identity/gateway-key.js";
import { gatewayClient } from "./http.mjs";
import { makePrivateDirectory, privateJson, writePrivate } from "./private-files.mjs";

class ReviewError extends Error {}

const maxBytes = 64 * 1024;
const display = value => JSON.stringify(value, null, 2).replace(/[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/gu,
  char => "\\u{" + char.codePointAt(0).toString(16) + "}");

const line = value => display(String(value)).slice(1, -1);

export function localTime(value) {
  const instant = new Date(value);
  const offset = -instant.getTimezoneOffset();
  const local = new Date(instant.getTime() + offset * 60_000).toISOString().slice(0, -1);
  const two = value => String(value).padStart(2, "0");
  return local.replace("T", " ") + (offset < 0 ? "-" : "+")
    + two(Math.floor(Math.abs(offset) / 60)) + ":" + two(Math.abs(offset) % 60);
}

function formatReview(review, local, key) {
  const earlier = review.earlier_calls.map(call => call.outcome === "authorised, outcome unknown"
    ? "WARNING: The same call was already allowed at " + localTime(call.time)
      + ", and its result is unknown. It may have run. Check the target system before you approve."
    : "The same call was already sent at " + localTime(call.time) + ", and a result came back.");
  const reasons = review.reasons?.map(reason => reason.label
    ? line(reason.capability) + " was already allowed for the same " + line(reason.label)
      + " at " + localTime(reason.timestamp) + (reason.same_session ? ", in this session" : ", in another session")
      + (reason.different_agent ? ", by another agent" : "") + ", and the two together can be risky."
    : line(reason.capability) + " was already allowed in this session, and the two together can be risky.");
  const stepReasons = review.step_rules?.map(rule => line(rule.id) + " requires approval for this step.");
  const allReasons = [...(reasons ?? []), ...(stepReasons ?? [])];
  if (review.presentation) return formatStepReview(review, local, key, reasons ?? [], earlier);
  return [
    "Request " + line(review.request_id),
    "Tool: " + line(review.tool),
    "Arguments: " + display(local.arguments),
    "Why it was held: " + (allReasons.length ? allReasons.join("\n") : line(review.earlier) + " was already allowed in this session, and the two together can be risky."),
    "Agent: " + line(review.agent_id),
    "Task reference: " + line(review.task_ref),
    "Held at: " + localTime(review.held_time),
    "Session ends at: " + localTime(review.session_end),
    "Actions left: " + review.actions_left,
    "Earlier identical calls: " + (earlier.length ? earlier.join("\n") : "None in this session."),
    "If you approve: one identical call can go through within 15 minutes.",
    "Technical details: " + display({ rules: review.rules, action_hash: review.action_hash,
      policy_hash: review.policy_hash, session_id: review.session_id, approver_role: review.role, approver_key_id: key.key_id })
  ].join("\n");
}

function formatStepReview(review, local, key, priorReasons, earlier) {
  const { description, target, status } = review.presentation;
  const raw = target ? readValue({ payload: local.arguments }, target.path) : undefined;
  const value = typeof raw === "string" || Number.isSafeInteger(raw) ? String(raw) : undefined;
  const marked = value === undefined ? undefined : [...value].map(character => {
    const code = character.codePointAt(0);
    return code <= 0x7f ? character : character + " [U+" + code.toString(16).toUpperCase().padStart(4, "0") + "]";
  }).join("");
  const label = target ? line(target.label) : "target";
  const statusText = status?.kind === "new"
    ? "New. Nobody has approved this " + label + " for this tool in the last " + (status.days === 1 ? "day." : status.days + " days.")
    : status?.kind === "known" ? "Known. Last approved on " + localTime(status.date).split(" ")[0] + "."
      : status?.kind === "off_card" ? "Not on the job card." : undefined;
  const details = { request_id: review.request_id, agent_id: review.agent_id, task_ref: review.task_ref,
    rules: review.rules, action_hash: review.action_hash, policy_hash: review.policy_hash,
    session_id: review.session_id, approver_role: review.role, approver_key_id: key.key_id };
  const seconds = Math.max(0, Math.floor((Date.parse(review.session_end) - Date.parse(review.gateway_time)) / 1000));
  const byReason = {
    step_approval: "The policy requires approval every time this tool is used.",
    new_target: "The policy requires approval for a new target.",
    off_card_target: "The policy requires approval for a target outside the job card."
  };
  return [
    "What: " + line(review.tool) + (description ? " (" + line(description) + ")" : ""),
    "For whom: " + (!target ? "This tool has no declared target. Read the content below."
      : marked === undefined ? "No target is available to display." : label + " " + line(marked)),
    ...(statusText ? [statusText] : []),
    "Why it was held:",
    ...priorReasons,
    ...(review.step_rules ?? []).map(rule => byReason[rule.reason] + " Rule: " + line(rule.id) + "."),
    "Time left to decide: " + Math.floor(seconds / 60) + " min " + seconds % 60 + " sec",
    "Actions left on the card: " + review.actions_left,
    ...earlier,
    "Content of the call. The agent wrote it.",
    display(local.arguments),
    "Technical details",
    display(details)
  ].join("\n");
}

function checkClock(reply) {
  if (reply.error?.data?.reason === "approval_clock_skew")
    throw new ReviewError(reply.error.explanation.text);
}

export function decisionMessage(result) {
  return result.decision === "approve"
    ? "Approved until " + localTime(result.end_time) + ". Nothing has been sent by this command."
    : "Declined. Nothing has been sent.";
}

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
  const read = async () => {
    const reply = await request("boundary/approval.read",
      await signed(key, { ...common, purpose: APPROVAL_READ, time: new Date().toISOString() }));
    checkClock(reply);
    return reply.result;
  };
  const review = await read();
  if (!review) throw new ReviewError("The gateway refused to show this request.");
  const action = { type: "invoke", capability: local.tool, payload: local.arguments };
  if (!action.payload || Array.isArray(action.payload) || typeof action.payload !== "object" ||
    review.tool !== local.tool || review.action_hash !== (await actionCommitment(action)).action_hash)
    throw new ReviewError("The arguments do not match the held call.");
  const text = formatReview(review, local, key);
  if (Buffer.byteLength(text) > maxBytes) throw new ReviewError("The full call is too large to review here.");
  await show(text);
  if (review.statement) return review.statement;
  if (review.status === "session_ended") throw new ReviewError("Approval cannot help. Ask the owner for a new session.");
  if (review.status !== "waiting") throw new ReviewError("This request is no longer open. Ask the agent to send the call again.");
  const choice = await ask("Type approve or decline: ");
  if (!["approve", "decline"].includes(choice)) throw new ReviewError("Type approve or decline. No decision was sent.");
  const current = await read();
  if (current?.status === "session_ended") throw new ReviewError("Approval cannot help. Ask the owner for a new session.");
  if (current?.statement && current.statement.decision === choice) return current.statement;
  if (current?.status !== "waiting") throw new ReviewError("This request is no longer open. Ask the agent to send the call again.");
  const now = Date.now();
  const decision = {
    ...common, purpose: APPROVAL_DECIDE, action_hash: review.action_hash, agent_id: review.agent_id,
    rules: review.rules, policy_hash: review.policy_hash, decision: choice, time: new Date(now).toISOString(),
    end_time: new Date(Math.min(Date.parse(current.gateway_time) + approvalWindow, Date.parse(current.session_end))).toISOString()
  };
  const reply = await request("boundary/approval.decide", await signed(key, decision));
  checkClock(reply);
  const { result } = reply;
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
    console.log(decisionMessage(result));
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
