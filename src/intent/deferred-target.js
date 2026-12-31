import { hmacSha256Hex } from "./canonical.js";

// Deferred calls need their arguments for resumption. Protect them at rest when they carry a managed target.
async function keyFor(secret) {
  if (typeof secret !== "string" || !secret) throw new Error("Target storage key unavailable");
  const hex = await hmacSha256Hex(secret, "contextboundary/deferred-target/v1");
  return crypto.subtle.importKey("raw", Uint8Array.from(hex.match(/../gu), pair => Number.parseInt(pair, 16)), "AES-GCM", false, ["encrypt", "decrypt"]);
}

function binding(sessionId, token) {
  return new TextEncoder().encode(JSON.stringify([sessionId, token]));
}

export async function sealDeferred(action, secret, sessionId, token) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: binding(sessionId, token) },
    await keyFor(secret), new TextEncoder().encode(JSON.stringify(action)));
  return { iv, ciphertext };
}

export async function openDeferred(record, secret, sessionId, token) {
  if (!record.sealed_action) return record;
  const { iv, ciphertext } = record.sealed_action;
  const bytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: binding(sessionId, token) },
    await keyFor(secret), ciphertext);
  return { ...record, action: JSON.parse(new TextDecoder().decode(bytes)) };
}
