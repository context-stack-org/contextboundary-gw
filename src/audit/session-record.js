import { canonicalize, hmacSha256Hex, sha256Hex } from "../intent/canonical.js";
import { signGatewaySeal, verifyGatewaySeal } from "../identity/gateway-key.js";
import { APPROVAL_DECIDE, approvalKey, boundTo, matchesApprovedEvent, verifyStatement } from "./approval-proof.js";
import { verifyReceipt } from "./receipts.js";

const VERSION = "contextboundary-session-record/v1";
const APPROVAL_VERSION = "contextboundary-session-record/v2";
const CLOCK_WINDOW = 300_000;
const entryKey = index => "proof:entry:" + String(index).padStart(16, "0");

export function exportProof(key, { session_id, owner, nonce, timestamp }) {
  return hmacSha256Hex(key, canonicalize({ purpose: VERSION + "/export", session_id, owner, nonce, timestamp }));
}

export function freshExport({ nonce, timestamp }, now = Date.now()) {
  return typeof nonce === "string" && /^[0-9a-f-]{36}$/u.test(nonce)
    && typeof timestamp === "string" && Math.abs(now - Date.parse(timestamp)) <= CLOCK_WINDOW;
}

export async function appendEntry(storage, input) {
  return storage.transaction(txn => appendInTransaction(txn, input));
}

export async function appendInTransaction(txn, input) {
  const head = await txn.get("proof:head") ?? { count: 0, hash: null };
  if (input.kind === "outcome") {
    const parent = await txn.get(entryKey(input.authorisation_index));
    if (parent?.kind !== "authorisation" || parent.hash !== input.authorisation_hash)
      throw new Error("Missing authorisation entry");
  }
  const entry = { ...JSON.parse(JSON.stringify(input)), index: head.count, prev_hash: head.hash };
  entry.hash = await sha256Hex(canonicalize(entry));
  await txn.put(entryKey(entry.index), entry);
  await txn.put("proof:head", { count: entry.index + 1, hash: entry.hash });
  return { index: entry.index, hash: entry.hash };
}

export async function appendUnsent(storage, authorisation) {
  return storage.transaction(async txn => {
    const parent = await txn.get(entryKey(authorisation.index));
    if (parent?.kind !== "authorisation" || parent.hash !== authorisation.hash) throw new Error("Missing authorisation");
    const cancellation = "proof:unsent:" + parent.index;
    if (await txn.get(cancellation)) return;
    const approval = parent.receipt.events[1].approval;
    if (approval) {
      const key = "approval:request:" + approval.request_id;
      const row = await txn.get(key);
      if (!row?.used) throw new Error("Approval use is missing");
      await txn.put(key, { ...row, used: false });
    }
    await appendInTransaction(txn, { kind: "not-dispatched", authorisation_index: parent.index,
      authorisation_hash: parent.hash, reason: "admission_expired" });
    await txn.put(cancellation, true);
  });
}

export async function readExport(storage, request) {
  return storage.transaction(async txn => {
    if (!freshExport(request)) return null;
    const state = await txn.get("state");
    const stopped = await txn.get("emergency_stop");
    const head = await txn.get("proof:head");
    if (!head) return null;
    const first = await txn.get(entryKey(0));
    const owner = state?.envelope?.declared_by ?? first?.receipt?.events?.[1]?.accountable_owner;
    if (owner !== request.owner) return null;
    const nonceKey = "proof:export:" + request.nonce;
    if (await txn.get(nonceKey)) return null;
    const entries = [...(await txn.list({ prefix: "proof:entry:" })).values()];
    if (entries.length !== head.count) throw new Error("Stored record is incomplete");
    // Before an envelope binds the session, all recorded identities must agree on the accountable role.
    if (!state && entries.some(entry => entry.receipt?.events?.[1]?.accountable_owner !== owner)) return null;
    await txn.put(nonceKey, true);
    return {
      version: entries.some(entry => entry.request_id || entry.kind === "approval-decision") ? APPROVAL_VERSION : VERSION, session_id: request.session_id, accountable_owner: owner,
      exported_at: new Date().toISOString(),
      status: "up to this point",
      session_state: stopped ? "stopped" : !state ? "unopened" : Date.now() < Date.parse(state.envelope.limits.expires_at) ? "active" : "expired",
      ...(stopped ? { emergency_stop: { generation: stopped.generation, stopped_at: stopped.stopped_at ?? null } } : {}),
      entry_count: head.count, final_hash: head.hash, entries
    };
  });
}

export async function sealExport(snapshot, key) {
  const { entries, ...metadata } = snapshot;
  const header = { ...metadata, gateway_key_id: key.key_id };
  return { ...header, signature: await signGatewaySeal(key, header), entries };
}

export async function verifyExport(record, keys) {
  const failure = reason => ({ valid: false, reason });
  if (!record || typeof record !== "object") return failure("Missing record.");
  const { entries, signature, ...header } = record;
  if (![VERSION, APPROVAL_VERSION].includes(header.version) || !Array.isArray(entries)) return failure("Unsupported record format.");
  const publicKey = Object.hasOwn(keys?.gateway_keys ?? {}, header.gateway_key_id) && keys.gateway_keys[header.gateway_key_id];
  if (!publicKey || !await verifyGatewaySeal(publicKey, header, signature)) return failure("Record header signature is invalid.");
  if (entries.length !== header.entry_count) return failure("Entry count differs from the signed header.");
  const unknown = new Map();
  const holds = new Map();
  const decisions = new Map();
  const uses = new Set();
  let previous = null;
  for (const [index, entry] of entries.entries()) {
    if (!entry || entry.index !== index) return failure("Entry sequence is missing or reordered.");
    const { hash, ...body } = entry;
    if (body.prev_hash !== previous) return failure("Previous entry hash does not match.");
    if (hash !== await sha256Hex(canonicalize(body))) return failure("Entry content changed.");
    if (body.kind === "approval-decision" && header.version === APPROVAL_VERSION) {
      const statement = body.statement;
      const hold = holds.get(statement?.request_id);
      const approver = approvalKey(keys?.approver_keys, statement?.role, statement?.key_id);
      if (!hold || statement.purpose !== APPROVAL_DECIDE || !boundTo(statement, hold)
        || !Number.isFinite(Date.parse(statement.time))
        || !Number.isFinite(Date.parse(statement.end_time))
        || !["approve", "decline"].includes(statement.decision) || decisions.has(statement.request_id))
        return failure("Approval decision does not follow its recorded hold.");
      if (!approver || !await verifyStatement(statement, approver)) return failure("Approver key or signature is invalid.");
      decisions.set(statement.request_id, statement);
      previous = hash;
      continue;
    }
    if (body.kind === "not-dispatched") {
      if (body.reason !== "admission_expired" || !unknown.has(body.authorisation_index)
        || unknown.get(body.authorisation_index) !== body.authorisation_hash)
        return failure("Unsent decision does not match a preceding authorisation.");
      const id = entries[body.authorisation_index].receipt.events[1].approval?.request_id;
      if (id) uses.delete(id);
      unknown.delete(body.authorisation_index);
      previous = hash;
      continue;
    }
    if (!["authorisation", "outcome", "decision", "stopped"].includes(body.kind))
      return failure("Unknown entry type.");
    const receiptCheck = await verifyReceipt(body.receipt, keys);
    if (!receiptCheck.valid || body.receipt.events[0].session_id !== header.session_id)
      return failure("Stored receipt is invalid for this session.");
    const event = body.receipt.events[1];
    if (body.request_id) {
      const rule = event.reason === "session_sequence" ? event.session_rule_id
        : event.reason === "subject_sequence" ? event.subject_rule_id : event.approval_rule_id;
      if (header.version !== APPROVAL_VERSION || body.kind !== "stopped" || !rule || event.action?.type === "deferred.resume"
        || event.decision !== "step_up" || !Array.isArray(body.rules) || !body.rules.includes(rule))
        return failure("Approval request is missing its held action or matching rules.");
      if (!holds.has(body.request_id)) holds.set(body.request_id, {
        session_id: event.session_id, request_id: body.request_id, agent_id: event.agent_id,
        action_hash: event.action.action_hash, role: event.obligation?.approver_role, policy_hash: event.policy_hash,
        rules: body.rules
      });
    }
    if (["session_sequence_approved", "subject_sequence_approved", "step_approved"].includes(event.reason)) {
      const id = event.approval?.request_id;
      const decision = decisions.get(id);
      if (!decision || canonicalize(event.approval) !== canonicalize(decision) || !matchesApprovedEvent(decision, event))
        return failure("Approved action does not match its recorded decision.");
      if (body.kind === "authorisation") {
        if (uses.has(id)) return failure("Approval was used more than once.");
        uses.add(id);
      } else if (body.kind !== "outcome" || entries[body.authorisation_index]?.receipt?.events?.[1]?.approval?.request_id !== id
        || entries[body.authorisation_index]?.receipt?.events?.[1]?.timestamp !== event.timestamp) {
        return failure("Approval outcome does not match its authorisation.");
      }
    } else if (event.approval) return failure("Unexpected approval on an ordinary decision.");
    if (event.spent_approval) {
      const id = event.spent_approval.request_id;
      const statement = decisions.get(id);
      if (uses.has(id) || event.reason !== "approval_spent_not_sent" || event.decision !== "deny" || !statement
        || canonicalize(event.spent_approval) !== canonicalize(statement)
        || !matchesApprovedEvent(statement, { ...event, decision: "allow" }))
        return failure("Spent approval does not match its recorded decision.");
      uses.add(id);
    }
    if (body.kind === "authorisation") unknown.set(index, hash);
    if (body.kind === "outcome") {
      if (unknown.get(body.authorisation_index) !== body.authorisation_hash)
        return failure("Outcome does not match a preceding authorisation.");
      unknown.delete(body.authorisation_index);
    }
    previous = hash;
  }
  if (previous !== header.final_hash) return failure("Final entry hash differs from the signed header.");
  return { valid: true, status: header.status,
    ...(header.version === APPROVAL_VERSION ? {
      approvals_without_use: [...decisions.values()].filter(statement => statement.decision === "approve" && !uses.has(statement.request_id))
        .map(statement => ({ request_id: statement.request_id, status: "approved, no recorded use" }))
    } : {}),
    outcome_unknown: [...unknown.keys()].map(index => ({ index, status: "authorised, outcome unknown" })) };
}
