import {
  benchmarkBoundary,
  capabilityRecord,
  evaluateBoundary,
  identityRecord
} from "./policy/evaluator.js";
import { exportProof, freshExport, sealExport } from "./audit/session-record.js";
import { explain } from "./reasons.js";
import policyData from "./policy/generated/data.json";
import { createSealedReceipt, policyArtifactHash } from "./audit/receipts.js";
import { canonicalize, hashIntentEnvelope, hmacSha256Hex, sha256Hex } from "./intent/canonical.js";
import { allowsEgressEndpoint, allowsEgressTier } from "./intent/envelope.js";
import { gatewayKeyMaterial } from "./identity/gateway-key.js";
import { APPROVAL_READ, APPROVAL_DECIDE, keyForGateway, verifyStatement } from "./audit/approval-proof.js";
import { verifyAgentSignature, toBase64Url } from "./identity/signatures.js";
import { applyDeclaredTransform, declaredTransforms } from "./r4/transforms.js";
import { exportOtlpReceipt } from "./r8/otel.js";
import { coordinateSubject } from "./intent/subject.js";
import { namedSubjects } from "./intent/subject-values.js";
import { coordinator, handleStopControl, solutionFor, STOP_PATH, stopEnabled, validJob } from "./stop/control.js";
export { StopCoordinator } from "./stop/coordinator.js";
export { IntentSubject } from "./intent/subject.js";
export { IntentSession } from "./intent/session.js";

const DEFAULT_UPSTREAM_MCP_URL = "https://mcp.context-stack.org/mcp";
const SUPPORTED_MCP_VERSIONS = ["2026-07-28"];
const GATEWAY_SERVER_INFO = { name: "contextboundary-gw", version: "2.7.0" };
const ADMISSION_HANDOFF = Symbol("stopAdmissionHandoff");
const ADMISSION_TICKET = Symbol("stopAdmissionTicket");
class ExpiredStopTicket extends Error {}
const STOP_GOVERNED_METHODS = new Set([
  "tools/call", "tools/list", "server/discover", "boundary/evaluate", "boundary/deferred.resume",
  "boundary/session.start", "boundary/approval.read", "boundary/approval.decide"
]);

export default {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    if (path === STOP_PATH) return handleStopControl(request, env, policyData);
    if (!stopEnabled(env) || path !== "/mcp" || ["GET", "OPTIONS"].includes(request.method)) {
      return gatewayFetch(request, env, ctx);
    }
    const message = request.method === "POST" ? await readJsonRpcMessage(request.clone()) : null;
    // Owner-authenticated exports remain available for incident review.
    if (message?.method === "boundary/session.export") return gatewayFetch(request, env, ctx, message);
    const deny = () => jsonRpcError(message?.id ?? null, -32004, "Gateway unavailable", { reason: "gateway_unavailable" });
    if (!STOP_GOVERNED_METHODS.has(message?.method)) return deny();
    try {
      const store = coordinator(env);
      const job = request.headers.get("mcp-session-id");
      const start = message?.method === "boundary/session.start";
      const approval = ["boundary/approval.read", "boundary/approval.decide"].includes(message?.method);
      const agent = request.headers.get("boundary-agent-id");
      if (!validJob(job) || (request.headers.has("mcp-method") && request.headers.get("mcp-method") !== message.method)
        || !await verifiedBeforeAdmission(message, request.headers, env, job, approval)) return deny();
      const result = await store.admit({ job, agent, solution: start ? solutionFor(env, agent) : null, start, approval });
      if (!result.ticket) {
        await store.countRefusal(result.reason);
        return deny();
      }
      let handedOff = false;
      let openedUntil = null;
      const dispatch = async upstream => {
        handedOff = true;
        const response = await store.dispatch(result.ticket, upstream);
        if (!response) throw new ExpiredStopTicket();
        return response;
      };
      const admittedEnv = Object.create(env, {
        [ADMISSION_HANDOFF]: { value: dispatch },
        [ADMISSION_TICKET]: { value: result.ticket }
      });
      let response;
      try {
        response = await gatewayFetch(request, admittedEnv, ctx, message);
        if (start && (await response.clone().json()).result?.decision === "allow") {
          openedUntil = Date.parse(message.params.intent_envelope.limits.expires_at);
        }
      } finally {
        if (!handedOff && !await store.finish(result.ticket, openedUntil)) {
          if (start) await intentSession(env, job).abortOpening(result.ticket);
          response = deny();
        }
      }
      return response;
    } catch {
      console.error("stop_admission_unavailable");
      return deny();
    }
  }
};

async function verifiedBeforeAdmission(message, headers, env, job, approval) {
  if (approval) {
    const statement = message.params;
    const purpose = message.method === "boundary/approval.read" ? APPROVAL_READ : APPROVAL_DECIDE;
    return statement?.session_id === job && statement.purpose === purpose
      && await verifyStatement(statement, keyForGateway(env, policyData, statement.role, statement.key_id));
  }
  let action;
  switch (message.method) {
    case "boundary/session.start": action = { type: "session.start" }; break;
    case "tools/list":
    case "server/discover": action = { type: "discover" }; break;
    case "boundary/evaluate": action = message.params?.action ?? {}; break;
    case "boundary/deferred.resume":
      action = { type: "deferred.resume", resume_token: message.params?.resume_token,
        condition_id: message.params?.condition?.id ?? null }; break;
    case "tools/call":
      action = { type: "invoke", capability: message.params?.name, payload: message.params?.arguments ?? {} }; break;
  }
  return (await verifyRequestAgent(identityRecord(headers.get("boundary-agent-id") ?? ""), action, headers, env, job)).ok;
}

async function gatewayFetch(request, env, ctx, parsed) {
    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }));
    }

    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      const gatewayKey = gatewayKeyMaterial(env);
      return jsonResponse({
        status: "ok",
        name: "contextboundary-gw",
        mode: "transparent-proxy",
        upstream: upstreamUrl(env).toString(),
        mcp: "/mcp",
        gateway_key_id: gatewayKey?.key_id ?? null
      });
    }

    if (request.method === "GET" && url.pathname === "/.well-known/contextboundary-gateway-key") {
      const gatewayKey = gatewayKeyMaterial(env);
      return gatewayKey
        ? jsonResponse({ key_id: gatewayKey.key_id, public_jwk: gatewayKey.public_jwk })
        : jsonResponse({ error: "Gateway signing key is not configured" }, { status: 503 });
    }

    if (request.method === "GET" && url.pathname === "/mcp") {
      return jsonResponse({
        name: "contextboundary-gw",
        transport: "streamable-http-json-rpc",
        mode: "transparent-proxy",
        upstream: upstreamUrl(env).toString(),
        note: "Send MCP JSON-RPC requests to this endpoint."
      });
    }

    if (url.pathname !== "/mcp") {
      return jsonResponse({ error: "Not found" }, { status: 404 });
    }

    if (request.method === "POST") {
      const message = parsed ?? await readJsonRpcMessage(request);
      if (Array.isArray(message)) {
        return jsonRpcError(null, -32600, "batch requests are not supported");
      }
      if (!message || typeof message.method !== "string") {
        return jsonRpcError(message?.id ?? null, -32600, "Invalid JSON-RPC request");
      }
      const method = message.method;
      const headerMethod = request.headers.get("mcp-method");
      if (headerMethod !== null && headerMethod !== method) {
        return jsonRpcError(message.id ?? null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "boundary/evaluate" || method === "boundary/benchmark") {
        return message
          ? handleBoundaryRequest(message, request.headers, env, ctx)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "boundary/session.start") {
        return message
          ? handleSessionStart(message, request.headers, env, ctx)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "boundary/approval.read" || method === "boundary/approval.decide") {
        return handleApproval(message, request.headers, env);
      }

      if (method === "boundary/session.export") {
        return handleSessionExport(message, request.headers, env);
      }

      if (method === "boundary/deferred.resume") {
        return message
          ? handleDeferredResume(message, request.headers, env, ctx)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "tools/call") {
        return message
          ? handleToolCall(message, request.headers, env, ctx)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "tools/list") {
        return message
          ? handleToolList(message, request.headers, request, env, ctx)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }

      if (method === "server/discover") {
        return message
          ? handleServerDiscover(message, request.headers, env)
          : jsonRpcError(null, -32600, "Invalid JSON-RPC request");
      }
      if (method === "initialize" || method === "ping" || method.startsWith("notifications/")) {
        // Forward the parsed message, never the original bytes, so the upstream reads exactly what was routed.
        return proxyMcpRequest(new Request(request.url, { method: "POST", headers: request.headers, body: JSON.stringify(message) }), env, { method });
      }
      return jsonRpcError(message.id ?? null, -32601, "Method not found", { reason: "ungoverned_method" });
    }

    if (request.method === "DELETE") {
      // MCP session termination: forwarded without a body or routing headers.
      const headers = new Headers(request.headers);
      headers.delete("mcp-method");
      headers.delete("mcp-name");
      return proxyMcpRequest(new Request(request.url, { method: "DELETE", headers }), env);
    }
    return withCors(new Response(JSON.stringify({ error: "Method not allowed" }), { status: 405, headers: { "content-type": "application/json; charset=utf-8", allow: "GET, POST, DELETE, OPTIONS" } }));
}

async function handleBoundaryRequest(message, headers, env, ctx) {
  if (message.method === "boundary/benchmark") {
    return jsonRpcResult(message.id, await benchmarkBoundary(message.params?.iterations));
  }

  const identityId = headers.get("boundary-agent-id") ?? "";
  const action = message.params?.action ?? {};
  const sessionId = headers.get("mcp-session-id") ?? undefined;
  const { result, audit, auditChain, receipt, agentAuth, envelopeContext } = await evaluateAndAudit(identityId, action, env, sessionId, headers, ctx);
  if (!await storeDecision(env, sessionId, agentAuth, receipt, result))
    return proofError(message.id);
  return jsonRpcResult(message.id, {
    ...result,
    audit,
    receipt,
    ...(auditChain ? { audit_chain: auditChain } : {})
  }, undefined, subjectExplanation(result, envelopeContext));
}

async function handleSessionStart(message, headers, env, ctx) {
  const identityId = headers.get("boundary-agent-id") ?? "";
  const identity = identityRecord(identityId);
  const sessionId = headers.get("mcp-session-id") ?? message.params?.intent_envelope?.session_id;
  if (!sessionId) return jsonRpcError(message.id ?? null, -32602, "boundary/session.start requires mcp-session-id");
  if (!env?.INTENT_SESSIONS) return jsonRpcError(message.id ?? null, -32603, "intent session storage is unavailable");

  const envelope = message.params?.intent_envelope;
  const agentAuth = await authenticateAgentAction(identity, { type: "session.start" }, headers, env, sessionId);
  const ownerProof = headers.get("boundary-owner-proof");
  const expectedOwnerProof = env?.INTENT_ENVELOPE_BOOTSTRAP_KEY && envelope
    ? await hmacSha256Hex(env.INTENT_ENVELOPE_BOOTSTRAP_KEY, await hashIntentEnvelope(envelope))
    : null;
  const started = !agentAuth.ok
    ? { ok: false, reason: agentAuth.reason }
    : !expectedOwnerProof
    ? { ok: false, reason: "owner_proof_unavailable" }
    : !timingSafeEqual(ownerProof, expectedOwnerProof)
      ? { ok: false, reason: "owner_proof_invalid" }
      : await intentSession(env, sessionId).start({ identity, sessionId, envelope,
        openingTicket: env[ADMISSION_TICKET] });
  const result = started.ok
    ? {
        decision: "allow",
        rule_id: "R2",
        reason: "intent_envelope_frozen",
        obligations: [],
        obligation: null,
        effective_tier: identity?.autonomy_tier ?? null,
        egress_tier_seen: null,
        detector_id: null,
        in_envelope: true,
        envelope_failing_dimension: null
      }
    : authOrEnvelopeFailure(identity, started.reason);
  const policyHash = await policyArtifactHash(policyData);
  const receipt = await createReceipt(identity, { type: "session.start" }, result, policyHash, env, sessionId, started.ok ? started : null, agentAuth);
  const audit = receipt.events[1];
  if (!await storeDecision(env, sessionId, agentAuth, receipt, result))
    return proofError(message.id);
  emitAudit(env, audit, receipt, ctx);
  return jsonRpcResult(message.id ?? null, {
    ...result,
    audit,
    receipt,
    ...(started.ok ? {
      envelope_hash: started.envelope_hash,
      prior_action_trace: started.prior_action_trace,
      envelope_drift_review: started.envelope_drift_review
    } : {})
  });
}

async function handleSessionExport(message, headers, env) {
  const { owner, nonce, timestamp } = message.params ?? {};
  const session_id = headers.get("mcp-session-id");
  const request = { session_id, owner, nonce, timestamp };
  const refused = () => jsonRpcError(message.id ?? null, -32001, "Record export refused", { reason: "export_refused" });
  const key = gatewayKeyMaterial(env);
  if (!session_id || typeof owner !== "string" || !key || !env?.INTENT_SESSIONS || !freshExport(request))
    return refused();
  let ownerKeys;
  try {
    ownerKeys = JSON.parse(env.BOUNDARY_OWNER_EXPORT_KEYS ?? "{}");
  } catch {
    return refused();
  }
  const secret = ownerKeys && Object.hasOwn(ownerKeys, owner) && ownerKeys[owner];
  if (typeof secret !== "string" || !secret || !timingSafeEqual(headers.get("boundary-owner-proof"), await exportProof(secret, request)))
    return refused();
  const snapshot = await intentSession(env, session_id).exportProof(request);
  if (!snapshot) return refused();
  return jsonRpcResult(message.id ?? null, await sealExport(snapshot, key));
}

async function storeDecision(env, sessionId, agentAuth, receipt, result) {
  if (!agentAuth?.ok) return true;
  try {
    const kind = ["allow", "modify"].includes(result.decision) ? "decision" : "stopped";
    await intentSession(env, sessionId).appendProof({ kind, receipt });
    return true;
  } catch {
    return false;
  }
}

function proofError(id, outcomeUnknown = false, stage) {
  return jsonRpcError(id ?? null, -32004, "Session record unavailable",
    { reason: outcomeUnknown ? "outcome_unknown" : "record_unavailable" }, stage);
}

async function handleApproval(message, headers, env) {
  const receivedAt = Date.now();
  const sessionId = headers.get("mcp-session-id");
  const statement = message.params;
  const purpose = message.method === "boundary/approval.read" ? APPROVAL_READ : APPROVAL_DECIDE;
  const refused = () => jsonRpcError(message.id, -32001, "Approval request refused", { reason: "approval_refused" });
  if (!sessionId || !env?.INTENT_SESSIONS || statement?.purpose !== purpose || Array.isArray(statement)
    || typeof statement.request_id !== "string" || !/^[0-9a-f-]{36}$/u.test(statement.request_id)) return refused();
  let result;
  try {
    result = await intentSession(env, sessionId).approvalAccess({ statement, sessionId, receivedAt });
  } catch {
    return proofError(message.id);
  }
  if (result?.status === "clock_skew") return jsonRpcError(message.id, -32001, "Approval clock differs", { reason: "approval_clock_skew" });
  return result ? jsonRpcResult(message.id, result) : refused();
}

function approverName(role, env) {
  try {
    const names = JSON.parse(env.BOUNDARY_APPROVER_NAMES ?? "{}");
    if (Object.hasOwn(names, role) && typeof names[role] === "string" && names[role]) return names[role];
  } catch {}
  return role.replace(/^role:/u, "").replaceAll(/[-_:]/gu, " ");
}

function approvalExplanation({ request, waiting, declined, earlier, role, subject }, env, code) {
  const who = approverName(role, env);
  if (declined) return { code, text: who + " declined this call. It was not sent. Do not send it again." };
  if (!request) return { code, text: "This call was held and not sent. The session has too many open approval requests." };
  const number = request.request_id;
  if (request.step_rules?.length) return { code, text: "This call was held and not sent. The policy asks for approval for this step. "
    + who + " must approve it. Request " + number + ". Wait for the approval, then send the same call once." };
  const cause = subject ? earlier + " was recently allowed for the same " + subject
    : earlier + " was already allowed in this session";
  const text = waiting
    ? "This call is still waiting for " + who + " and was not sent. Request " + number + ". Sending it again does not speed it up."
    : "This call was held and not sent. " + cause + ", and the two together can be risky. "
      + who + " must approve it. Request " + number + ". Wait for the approval, then send the same call once.";
  return { code, text };
}

function subjectExplanation(result, context) {
  const label = context?.subjectLabel;
  if (!label) return undefined;
  if (result.reason === "envelope_violation:target") return {
    code: result.reason,
    text: "This call was not sent. The job card does not allow this " + label + ". Ask the owner of the session."
  };
  if (result.reason === "subject_unreadable") return {
    code: result.reason, text: "The gateway could not tell which " + label
      + " this call is about, so it was not sent. Ask your support lead to check the request."
  };
  if (result.reason === "subject_record_unavailable") return {
    code: result.reason, text: "The gateway could not check earlier actions on this " + label
      + ", so the call was not sent. Try again later or ask your support lead."
  };
  if (result.reason === "subject_sequence") return {
    code: result.reason, text: "The call was not sent. " + context.subjectTrigger.capability
      + " was recently allowed for the same " + label
      + ", and the two together can be risky. Ask your support lead to check the request."
  };
  return undefined;
}

function subjectUnavailable(identity) {
  return { ...closedEnvelopeResult(identity, "subject_record_unavailable"), reason: "subject_record_unavailable" };
}

async function handleDeferredResume(message, headers, env, ctx) {
  const identityId = headers.get("boundary-agent-id") ?? "";
  const identity = identityRecord(identityId);
  const sessionId = headers.get("mcp-session-id") ?? undefined;
  const resumeToken = message.params?.resume_token;
  const condition = message.params?.condition;
  if (!sessionId || typeof resumeToken !== "string") return jsonRpcError(message.id ?? null, -32602, "boundary/deferred.resume requires mcp-session-id and resume_token");
  const signedAction = { type: "deferred.resume", resume_token: resumeToken, condition_id: condition?.id ?? null };
  const agentAuth = await authenticateAgentAction(identity, signedAction, headers, env, sessionId);
  let result;
  let envelopeContext = null;
  let r4Context = { resume_token: resumeToken };
  if (!agentAuth.ok) {
    result = authOrEnvelopeFailure(identity, agentAuth.reason);
  } else {
    const session = intentSession(env, sessionId);
    const parameters = { resumeToken, identityId, condition };
    const tracked = policyData.subject_rules?.length || policyData.approval_rules?.some(rule => rule.when !== "always");
    const deferred = tracked ? await session.readDeferred(parameters) : null;
    const resumed = deferred ? await coordinateSubject(env, sessionId, parameters, deferred.action, deferred.originalAction)
      : await session.resume(parameters);
    r4Context = resumed.r4Context ?? r4Context;
    if (resumed.subjectWriteFailed) {
      result = { ...subjectUnavailable(identity), resume_token: resumeToken };
      envelopeContext = { subjectLabel: namedSubjects(policyData, deferred.originalAction)[0]?.label
        ?? namedSubjects(policyData, deferred.action)[0]?.label };
      r4Context.resulting_action_hash = await sha256Hex(canonicalize(deferred.action));
    } else if (resumed.ok) {
      result = { ...resumed.result, session_trace: resumed.prior_action_trace };
      envelopeContext = resumed;
    } else {
      result = { ...closedEnvelopeResult(identity, resumed.reason),
        rule_id: resumed.reason === "subject_record_unavailable" ? "R3" : "R4",
        reason: resumed.reason, resume_token: resumeToken };
    }
  }
  const policyHash = await policyArtifactHash(policyData);
  const receipt = await createReceipt(identity, signedAction, result, policyHash, env, sessionId, envelopeContext, agentAuth, r4Context);
  const audit = receipt.events[1];
  if (!await storeDecision(env, sessionId, agentAuth, receipt, result))
    return proofError(message.id);
  emitAudit(env, audit, receipt, ctx);
  return jsonRpcResult(message.id ?? null, { ...result, audit, receipt }, undefined, subjectExplanation(result, envelopeContext));
}

async function handleToolCall(message, headers, env, ctx) {
  const identityId = headers.get("boundary-agent-id") ?? "";
  const capability = message.params?.name;
  if (typeof capability !== "string" || !capability) {
    return jsonRpcError(message.id ?? null, -32602, "tools/call requires params.name", undefined, "before-send");
  }

  const action = {
    type: "invoke",
    capability,
    payload: message.params?.arguments ?? {}
  };
  const sessionId = headers.get("mcp-session-id") ?? undefined;
  const invoke = await evaluateAndAudit(identityId, action, env, sessionId, headers, ctx, false, true);
  if (invoke.approvalSpent) {
    if (invoke.result.spentApproval) {
      await storeDecision(env, sessionId, invoke.agentAuth, invoke.receipt, invoke.result);
      emitAudit(env, invoke.audit, invoke.receipt, ctx);
    }
    return jsonRpcError(message.id, -32004, "Subject record unavailable", { reason: "approval_spent_not_sent" }, "before-send");
  }
  if (!["allow", "modify"].includes(invoke.result.decision)) {
    let approval;
    const { approvalHold, approvalDeclined } = invoke.envelopeContext ?? {};
    if (approvalHold && !approvalDeclined) {
      const role = invoke.result.obligation.approver_role;
      const earlier = (invoke.envelopeContext.sessionTrigger ?? invoke.envelopeContext.subjectTrigger)?.capability;
      const subject = invoke.envelopeContext.subjectLabel;
      try {
        const recorded = await intentSession(env, sessionId).recordApprovalHold({
          request: { ...approvalHold, role, session_id: sessionId, agent_id: identityId, tool: capability, ...(earlier ? { earlier } : {}),
            action_hash: invoke.receipt.events[1].action.action_hash }, receipt: invoke.receipt
        });
        approval = { ...recorded, earlier, role, subject };
      } catch {
        return proofError(message.id, false, "before-send");
      }
    } else {
      if (!await storeDecision(env, sessionId, invoke.agentAuth, invoke.receipt, invoke.result))
        return proofError(message.id, false, "before-send");
      if (approvalDeclined) approval = { declined: true, role: approvalDeclined };
    }
    const incomplete = invoke.result.decision === "step_up" && invoke.envelopeContext?.incompleteApproval;
    const formatted = incomplete ? {
      code: invoke.result.reason,
      text: "This call was held and not sent. It is not complete yet. Send it again when it is ready. Then "
        + approverName(invoke.result.obligation.approver_role, env) + " must approve it."
    } : subjectExplanation(invoke.result, invoke.envelopeContext) ?? (!approval && invoke.result.obligation?.approver_role
      && (invoke.result.approval_rule_id || policyData.session_rules?.some(rule => rule.approvable === true))
      ? explain({ ...invoke.result, audit: invoke.audit }, policyData, "before-send") : undefined);
    if (formatted && invoke.result.obligation?.approver_role) {
      const role = invoke.result.obligation.approver_role;
      formatted.text = formatted.text.replace("Approver role: " + role, "Approver role: " + approverName(role, env));
    }
    emitAudit(env, invoke.audit, invoke.receipt, ctx);
    return jsonRpcResult(message.id ?? null, { ...invoke.result, audit: invoke.audit, receipt: invoke.receipt,
      ...(approval?.request ? { approval_request: { id: approval.request.request_id, role: approval.role } } : {})
    }, "before-send", approval ? approvalExplanation(approval, env, invoke.receipt.events[1].reason) : formatted);
  }

  const forwarded = invoke.executionAction ?? action;
  let authorisation;
  try {
    authorisation = await intentSession(env, sessionId).appendProof({ kind: "authorisation", receipt: invoke.receipt });
  } catch {
    if (invoke.result.approval) return jsonRpcError(message.id, -32004, "Session record unavailable",
      { reason: "approval_spent_not_sent" });
    return proofError(message.id, false, "before-send");
  }

  let upstream;
  try {
    upstream = await proxyMcpRequest(new Request("https://gateway.invalid/mcp", {
      method: "POST",
      headers,
      body: JSON.stringify({ ...message, params: { ...message.params, name: forwarded.capability, arguments: forwarded.payload ?? {} } })
    }), env, { method: "tools/call", name: forwarded.capability });
  } catch (error) {
    if (error instanceof ExpiredStopTicket) {
      await intentSession(env, sessionId).recordUnsent(authorisation);
      return jsonRpcError(message.id, -32004, "The admission expired.", { reason: "admission_expired" });
    }
    return proofError(message.id, true);
  }
  const learning = invoke.envelopeContext?.pendingLearn;
  if (learning) {
    try {
      await env.INTENT_SUBJECTS.getByName(learning.key).commitLearn(learning.eventId);
    } catch {
      // The call was dispatched under its exact approval. A failed promotion
      // leaves only an expiring, non-authorising reservation.
      console.error("known_target_promotion_unavailable");
    }
  }
  let upstreamMessage;
  try {
    upstreamMessage = await upstream.clone().json();
  } catch {
    // Unparseable upstream bytes are never returned or recorded.
  }
  const validRecord = upstreamMessage && typeof upstreamMessage === "object" && !Array.isArray(upstreamMessage)
    && upstreamMessage.jsonrpc === "2.0" && upstreamMessage.id === message.id;
  const validError = validRecord && Object.hasOwn(upstreamMessage, "error") && !Object.hasOwn(upstreamMessage, "result")
    && Object.keys(upstreamMessage).every(key => ["jsonrpc", "id", "error"].includes(key))
    && upstreamMessage.error && typeof upstreamMessage.error === "object" && !Array.isArray(upstreamMessage.error)
    && Number.isInteger(upstreamMessage.error.code) && typeof upstreamMessage.error.message === "string";
  const validResult = validRecord && Object.hasOwn(upstreamMessage, "result") && !Object.hasOwn(upstreamMessage, "error")
    && Object.keys(upstreamMessage).every(key => ["jsonrpc", "id", "result"].includes(key));
  const responseField = validError ? "error" : validResult ? "result" : null;
  const identity = identityRecord(identityId);
  const egressAction = { type: "egress", capability, payload: responseField ? upstreamMessage[responseField] : null };
  let egress;
  if (!responseField) {
    // Treat malformed or ambiguous upstream content as unclassifiable (Tier I); deny regardless of ceiling.
    const detector = policyData.egress_detectors.find(d => d.min_tier === "I");
    egress = {
      result: { decision: "deny", rule_id: "R4", reason: "egress_violation", obligations: [], obligation: null,
        effective_tier: identity?.autonomy_tier ?? null, egress_tier_seen: "I", detector_id: detector?.id ?? null },
      executionAction: egressAction, envelopeContext: invoke.envelopeContext, r4Context: null
    };
  } else {
    // The invoke's frozen envelope is already authenticated. Its derived response does not
    // consume another action, append trace state, or initiate a deferred action.
    egress = await evaluateDerivedEgress(identityId, egressAction, invoke.envelopeContext);
  }
  const receipt = await createReceipt(identity, action, invoke.result, await policyArtifactHash(policyData), env, sessionId,
    invoke.envelopeContext, invoke.agentAuth, invoke.r4Context, { action: egressAction, result: egress.result, r4Context: egress.r4Context });
  const audit = receipt.events[2];
  try {
    await intentSession(env, sessionId).appendProof({ kind: "outcome", receipt,
      authorisation_index: authorisation.index, authorisation_hash: authorisation.hash });
  } catch {
    return proofError(message.id, true);
  }
  emitAudit(env, receipt.events[1], null, ctx);
  emitAudit(env, audit, receipt, ctx);
  if (egress.result.decision === "allow") return withReceipt(upstream, receipt, validError);
  if (egress.result.decision === "modify")
    return withReceipt(jsonResponse({ jsonrpc: "2.0", id: message.id ?? null, [responseField]: egress.executionAction.payload }), receipt, validError);
  return jsonRpcResult(message.id ?? null, { ...egress.result, audit, receipt },
    responseField ? "withheld-answer" : "unreadable-answer");
}

// Derived egress is a distinct decision over the response, but not an additional agent action.
// Reuse base R4 and the existing envelope egress-tier semantics, without session mutation.
async function evaluateDerivedEgress(identityId, action, envelopeContext) {
  const envelope = envelopeContext?.envelope;
  async function classify(candidate) {
    const base = await evaluateBoundary(identityId, candidate, envelopeContext ?? {});
    if (base.decision !== "allow")
      return { ...base, decision: "deny", in_envelope: false, envelope_failing_dimension: "base_policy" };
    const authorized = envelope?.authorized;
    const endpoint = candidate.endpoint ?? identityRecord(identityId)?.endpoint;
    const violation = !allowsEgressEndpoint(authorized, endpoint) ? "endpoint"
      : !allowsEgressTier(base.egress_tier_seen, authorized.egress_tier_ceiling) ? "egress" : null;
    if (violation)
      return { ...base, decision: "deny", rule_id: "R3", reason: `envelope_violation:${violation}`,
        obligations: [], obligation: null, in_envelope: false, envelope_failing_dimension: violation };
    return { ...base, in_envelope: true, envelope_failing_dimension: null };
  }
  const result = await classify(action);
  if (result.decision === "deny" && envelope) {
    for (const transform of declaredTransforms(result)) {
      const transformed = await applyDeclaredTransform(action, transform);
      if (!transformed) continue;
      const candidate = await classify(transformed.action);
      if (candidate.decision === "allow")
        return { result: { ...candidate, decision: "modify", rule_id: "R4", reason: "transform_applied",
          transform_id: transformed.transform_id, original_action_hash: transformed.original_action_hash,
          resulting_action_hash: transformed.resulting_action_hash },
          executionAction: transformed.action, envelopeContext, r4Context: transformed };
    }
  }
  return { result, executionAction: action, envelopeContext, r4Context: null };
}

async function handleToolList(message, headers, request, env, ctx) {
  const identityId = headers.get("boundary-agent-id") ?? "";
  const identity = identityRecord(identityId);
  if (!identity) {
    const { result, audit } = await evaluateAndAudit(identityId, { type: "discover" }, env, headers.get("mcp-session-id") ?? undefined, headers, ctx);
    return jsonRpcResult(message.id ?? null, { ...result, audit, tools: [] });
  }

  const discoveryAudit = await evaluateAndAudit(identityId, { type: "discover" }, env, headers.get("mcp-session-id") ?? undefined, headers, ctx);
  const discovery = discoveryAudit.result;
  if (!await storeDecision(env, headers.get("mcp-session-id"), discoveryAudit.agentAuth, discoveryAudit.receipt, discovery))
    return proofError(message.id);
  if (discovery.decision !== "allow") {
    return jsonRpcResult(message.id ?? null, { ...discovery, audit: discoveryAudit.audit, tools: [] });
  }

  const upstreamResponse = await proxyMcpRequest(request, env, { method: "tools/list" });
  let upstreamMessage;
  try {
    upstreamMessage = await upstreamResponse.json();
  } catch {
    return jsonRpcError(message.id ?? null, -32603, "Upstream tools/list response was not JSON");
  }

  const permitted = new Set(discovery.capabilities ?? []);
  const envelopeCapabilities = discoveryAudit.envelopeContext?.envelope?.authorized?.capabilities;
  const envelopeSources = discoveryAudit.envelopeContext?.envelope?.authorized?.sources;
  const tools = Array.isArray(upstreamMessage?.result?.tools) ? upstreamMessage.result.tools : [];
  return jsonResponse({
    ...upstreamMessage,
    result: {
      ...(upstreamMessage.result ?? {}),
      tools: tools.filter((tool) => {
        if (!permitted.has(tool?.name)) return false;
        if (!envelopeCapabilities) return true;
        const capability = capabilityRecord(tool?.name);
        return envelopeCapabilities.includes(tool?.name) && envelopeSources?.includes(capability?.source);
      })
    }
  });
}

async function handleServerDiscover(message, headers, env) {
  let capabilityIds = [];
  try {
    capabilityIds = await authorizedDiscoveryCapabilities(headers, env);
  } catch {
    capabilityIds = [];
  }

  return jsonRpcResult(message.id ?? null, {
    resultType: "complete",
    supportedVersions: SUPPORTED_MCP_VERSIONS,
    capabilities: {
      tools: Object.fromEntries(capabilityIds.map((capability) => [capability, {}]))
    },
    _meta: {
      "io.modelcontextprotocol/serverInfo": GATEWAY_SERVER_INFO
    },
    instructions: "Capabilities are filtered by the caller's registered identity and frozen intent envelope."
  });
}

async function authorizedDiscoveryCapabilities(headers, env) {
  const identityId = headers.get("boundary-agent-id") ?? "";
  const identity = identityRecord(identityId);
  const sessionId = headers.get("mcp-session-id") ?? undefined;
  if (!identity || !sessionId || !env?.INTENT_SESSIONS || !env?.AGENT_KEY_REGISTRY) return [];

  const agentAuth = await authenticateAgentAction(identity, { type: "discover" }, headers, env, sessionId);
  if (!agentAuth.ok) return [];

  const sessionContext = await intentSession(env, sessionId).snapshot();
  if (!sessionContext.ok) return [];
  const discovery = await evaluateBoundary(identityId, { type: "discover" }, sessionContext);
  if (discovery.decision !== "allow") return [];

  const envelopeCapabilities = new Set(sessionContext.envelope?.authorized?.capabilities ?? []);
  const envelopeSources = new Set(sessionContext.envelope?.authorized?.sources ?? []);
  return (discovery.capabilities ?? []).filter((capabilityId) => {
    const capability = capabilityRecord(capabilityId);
    return envelopeCapabilities.has(capabilityId) && envelopeSources.has(capability?.source);
  });
}

async function evaluateAndAudit(identityId, action, env, sessionId, headers, ctx, emit = true, toolCall = false) {
  const identity = identityRecord(identityId);
  const agentAuth = await authenticateAgentAction(identity, action, headers, env, sessionId);
  let result;
  let envelopeContext = null;
  let executionAction = action;
  let r4Context = null;
  if (!agentAuth.ok) {
    result = authOrEnvelopeFailure(identity, agentAuth.reason);
  } else {
    const decided = await coordinateSubject(env, sessionId, { identityId, action,
      ...(toolCall ? { toolSession: sessionId, deferLearning: stopEnabled(env), admissionTicket: env[ADMISSION_TICKET] } : {}) }, action);
    if (decided.subjectWriteFailed) {
      result = subjectUnavailable(identity);
      envelopeContext = { subjectLabel: namedSubjects(policyData, action)[0]?.label, approvalSpent: decided.approvalSpent };
      if (decided.spentApproval) {
        result = { ...result, reason: "approval_spent_not_sent", spentApproval: decided.spentApproval };
        envelopeContext.approvalDecidedAt = decided.approvalDecidedAt;
      }
    } else if (!decided.ok) result = closedEnvelopeResult(identity, decided.reason);
    else {
      result = { ...decided.result, session_trace: decided.prior_action_trace, envelope_drift_review: decided.envelope_drift_review };
      envelopeContext = decided;
      executionAction = decided.executionAction ?? action;
      r4Context = decided.r4Context ?? null;
    }
  }
  const policyHash = await policyArtifactHash(policyData);
  const auditChain = result.audit_steps
    ? await Promise.all(result.audit_steps.map(async (step) => (await createReceipt(identity, step.action, step.result, policyHash, env, sessionId, envelopeContext, agentAuth)).events[1]))
    : null;
  const receipt = await createReceipt(identity, action, result, policyHash, env, sessionId, envelopeContext, agentAuth, r4Context);
  const audit = auditChain?.at(-1) ?? receipt.events[1];

  if (emit) for (const record of auditChain ?? [audit]) emitAudit(env, record, receipt, ctx);
  return { result, audit, auditChain, receipt, envelopeContext, executionAction, agentAuth, r4Context, approvalSpent: envelopeContext?.approvalSpent };
}

async function createReceipt(identity, action, result, policyHash, env, sessionId, envelopeContext = null, agentAuth = null, r4Context = null, derivedEgress = null) {
  const days = Math.max(1, Number(env?.AUDIT_RETENTION_DAYS ?? 30));
  return createSealedReceipt({
    sessionId,
    identity,
    action,
    result,
    policyHash,
    retention: {
      policy: env?.AUDIT_RETENTION_POLICY ?? "retention-30d",
      expires_at: new Date(Date.now() + days * 86_400_000).toISOString()
    },
    gatewayKey: gatewayKeyMaterial(env),
    envelopeContext,
    agentAuth,
    r4Context,
    derivedEgress
  });
}

function intentSession(env, sessionId) {
  return env.INTENT_SESSIONS.getByName(sessionId);
}

function closedEnvelopeResult(identity, reason) {
  return {
    decision: "deny",
    rule_id: "R3",
    reason: reason === "no_envelope" ? "no_envelope" : `invalid_envelope:${reason}`,
    obligations: [],
    obligation: null,
    effective_tier: identity?.autonomy_tier ?? null,
    egress_tier_seen: null,
    detector_id: null,
    in_envelope: false,
    envelope_failing_dimension: reason
  };
}

function authOrEnvelopeFailure(identity, reason) {
  if (reason === "identity_unverified" || reason === "replay_detected") {
    return {
      decision: "deny", rule_id: "E1", reason, obligations: [], obligation: null,
      effective_tier: identity?.autonomy_tier ?? null, egress_tier_seen: null, detector_id: null,
      in_envelope: false, envelope_failing_dimension: null
    };
  }
  return closedEnvelopeResult(identity, reason);
}

function verifyRequestAgent(identity, action, headers, env, sessionId) {
  return verifyAgentSignature({
    identity,
    action,
    sessionId,
    keyId: headers.get("boundary-agent-key-id"),
    signature: headers.get("boundary-agent-signature"),
    nonce: headers.get("boundary-agent-nonce"),
    timestamp: headers.get("boundary-agent-timestamp"),
    seq: Number(headers.get("boundary-agent-seq")),
    env
  });
}

async function authenticateAgentAction(identity, action, headers, env, sessionId) {
  const agentAuth = await verifyRequestAgent(identity, action, headers, env, sessionId);
  if (!agentAuth.ok) return agentAuth;
  const nonce = await intentSession(env, sessionId).consumeNonce({ nonce: agentAuth.nonce, timestamp: agentAuth.timestamp });
  return nonce.ok ? agentAuth : { ok: false, reason: nonce.reason };
}

function timingSafeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

function emitAudit(env, audit, receipt = null, ctx = null) {
  if (env?.AUDIT) {
    env.AUDIT.writeDataPoint({
      indexes: [audit.agent_id ?? "unbound"],
      blobs: [
        audit.accountable_owner ?? "",
        audit.tier_in_force ?? "",
        JSON.stringify(audit.action),
        audit.decision,
        audit.rule_id,
        audit.egress_tier_seen ?? "",
        audit.detector_id ?? "",
        JSON.stringify(audit.obligation),
        audit.timestamp
      ],
      doubles: []
    });
  }
  if (receipt && ctx?.waitUntil) ctx.waitUntil(exportOtlpReceipt(receipt, env));
}

async function proxyMcpRequest(request, env, routing = null) {
  const upstream = upstreamUrl(env);
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("content-length");
  if (routing) {
    headers.set("mcp-method", routing.method);
    headers.delete("mcp-name");
    if (routing.name !== undefined) headers.set("mcp-name", routing.name);
  }
  for (const header of ["boundary-agent-id", "boundary-agent-key-id", "boundary-agent-signature", "boundary-agent-nonce", "boundary-agent-timestamp", "boundary-agent-seq", "boundary-owner-proof"]) headers.delete(header);

  const upstreamRequest = new Request(upstream, {
    method: request.method,
    headers,
    body: request.body,
    redirect: "manual"
  });

  return withCors(await (stopEnabled(env) ? env[ADMISSION_HANDOFF](upstreamRequest) : fetch(upstreamRequest)));
}

function upstreamUrl(env) {
  return new URL(env?.UPSTREAM_MCP_URL || DEFAULT_UPSTREAM_MCP_URL);
}

// Preserve the upstream response bytes; deliver the privacy-safe receipt separately.
function withReceipt(response, receipt, toolError) {
  const headers = new Headers(response.headers);
  headers.delete("boundary-explanation");
  if (toolError) headers.set("boundary-explanation", "tool-error");
  headers.set("boundary-receipt", toBase64Url(new TextEncoder().encode(JSON.stringify(receipt))));
  return withCors(new Response(response.body, { status: response.status, statusText: response.statusText, headers }));
}

function jsonResponse(body, init = {}) {
  return withCors(new Response(JSON.stringify(body, null, 2), {
    status: init.status ?? 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...(init.headers ?? {})
    }
  }));
}

function jsonRpcResult(id, result, stage, suppliedExplanation) {
  const explanation = suppliedExplanation ?? explain(result, policyData, stage);
  return jsonResponse({ jsonrpc: "2.0", id, result: explanation ? { ...result, explanation } : result },
    explanation ? { headers: { "boundary-explanation": "1" } } : undefined);
}

function jsonRpcError(id, code, message, data, stage) {
  const explanation = explain({ reason: data?.reason ?? "protocol_error" }, policyData, stage);
  return jsonResponse({ jsonrpc: "2.0", id, error: { code, message, ...(data === undefined ? {} : { data }), explanation } },
    { headers: { "boundary-explanation": "1" } });
}

async function readJsonRpcMessage(request) {
  try {
    const message = await request.clone().json();
    return message && typeof message === "object" ? message : null;
  } catch {
    return null;
  }
}

function withCors(response) {
  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", "*");
  headers.set("access-control-allow-methods", "GET,POST,OPTIONS");
  headers.set("access-control-allow-headers", "authorization, boundary-agent-id, boundary-agent-key-id, boundary-agent-signature, boundary-agent-nonce, boundary-agent-timestamp, boundary-agent-seq, boundary-owner-proof, content-type, mcp-method, mcp-name, mcp-protocol-version, mcp-session-id");
  headers.set("access-control-expose-headers", "mcp-protocol-version, boundary-receipt");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
