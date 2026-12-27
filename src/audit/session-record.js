import { canonicalize, hmacSha256Hex, sha256Hex } from "../intent/canonical.js";
import { signGatewaySeal, verifyGatewaySeal } from "../identity/gateway-key.js";
import { verifyReceipt } from "./receipts.js";

const VERSION = "contextboundary-session-record/v1";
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
  return storage.transaction(async txn => {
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
  });
}

export async function readExport(storage, request) {
  return storage.transaction(async txn => {
    if (!freshExport(request)) return null;
    const state = await txn.get("state");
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
      version: VERSION, session_id: request.session_id, accountable_owner: owner,
      exported_at: new Date().toISOString(),
      status: "up to this point",
      session_state: !state ? "unopened" : Date.now() < Date.parse(state.envelope.limits.expires_at) ? "active" : "expired",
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
  if (header.version !== VERSION || !Array.isArray(entries)) return failure("Unsupported record format.");
  const publicKey = Object.hasOwn(keys?.gateway_keys ?? {}, header.gateway_key_id) && keys.gateway_keys[header.gateway_key_id];
  if (!publicKey || !await verifyGatewaySeal(publicKey, header, signature)) return failure("Record header signature is invalid.");
  if (entries.length !== header.entry_count) return failure("Entry count differs from the signed header.");
  const unknown = new Map();
  let previous = null;
  for (const [index, entry] of entries.entries()) {
    if (!entry || entry.index !== index) return failure("Entry sequence is missing or reordered.");
    const { hash, ...body } = entry;
    if (body.prev_hash !== previous) return failure("Previous entry hash does not match.");
    if (hash !== await sha256Hex(canonicalize(body))) return failure("Entry content changed.");
    if (!["authorisation", "outcome", "decision", "stopped"].includes(body.kind))
      return failure("Unknown entry type.");
    const receiptCheck = await verifyReceipt(body.receipt, keys);
    if (!receiptCheck.valid || body.receipt.events[0].session_id !== header.session_id)
      return failure("Stored receipt is invalid for this session.");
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
    outcome_unknown: [...unknown.keys()].map(index => ({ index, status: "authorised, outcome unknown" })) };
}
