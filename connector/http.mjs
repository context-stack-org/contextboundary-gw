import { randomUUID } from "node:crypto";
import { canonicalize } from "../src/intent/canonical.js";
import { signingPayload, toBase64Url } from "../src/identity/signatures.js";

const encoder = new TextEncoder();

export function gatewayUrl(value) {
  const url = new URL(value);
  if (url.username || url.password || url.search || url.hash || url.pathname !== "/mcp"
      || !(url.protocol === "https:" || (url.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname))))
    throw new Error("Use an HTTPS gateway URL or a loopback HTTP URL ending in /mcp.");
  return url;
}

export function gatewayClient(config, timeout = 15_000) {
  const target = gatewayUrl(config.gateway);
  let sequence = 0;
  const signingKey = config.private_jwk
    ? crypto.subtle.importKey("jwk", config.private_jwk, { name: "Ed25519" }, false, ["sign"])
    : null;
  return async function request(method, params, { action, ownerProof } = {}) {
    const id = randomUUID();
    const headers = { "content-type": "application/json", "mcp-method": method };
    if (config.session_id) headers["mcp-session-id"] = config.session_id;
    if (action) {
      const seq = sequence++;
      const nonce = randomUUID();
      const timestamp = new Date().toISOString();
      const signature = await crypto.subtle.sign("Ed25519", await signingKey,
        encoder.encode(await signingPayload({ sessionId: config.session_id, seq, action, nonce, timestamp })));
      Object.assign(headers, {
        "boundary-agent-id": config.agent_id, "boundary-agent-key-id": config.key_id,
        "boundary-agent-nonce": nonce, "boundary-agent-timestamp": timestamp,
        "boundary-agent-seq": String(seq), "boundary-agent-signature": toBase64Url(new Uint8Array(signature))
      });
    }
    if (ownerProof) headers["boundary-owner-proof"] = ownerProof;
    const response = await fetch(target, {
      method: "POST", headers, redirect: "error", signal: AbortSignal.timeout(timeout),
      body: canonicalize({ jsonrpc: "2.0", id, method, params })
    });
    const body = await response.json();
    if (body?.jsonrpc !== "2.0" || body.id !== id || Object.hasOwn(body, "error") === Object.hasOwn(body, "result"))
      throw new Error("Invalid gateway response.");
    if (!response.ok && !body.error) throw new Error("Gateway returned an HTTP error.");
    const marker = response.headers.get("boundary-explanation");
    Object.defineProperties(body, {
      gatewayExplanation: { value: marker === "1" },
      toolServerError: { value: marker === "tool-error" }
    });
    return body;
  };
}
