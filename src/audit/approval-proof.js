import { canonicalize } from "../intent/canonical.js";
import { fromBase64Url, toBase64Url } from "../identity/signatures.js";
import { verifyGatewaySeal } from "../identity/gateway-key.js";

export const APPROVAL_READ = "contextboundary-approval/read/v1";
export const APPROVAL_DECIDE = "contextboundary-approval/decide/v1";
export const approvalWindow = 900_000;
const clockWindow = 300_000;

function canonicalKey(value) {
  if (typeof value !== "string") return null;
  try {
    const bytes = fromBase64Url(value);
    return bytes.length === 32 ? toBase64Url(bytes) : null;
  } catch {
    return null;
  }
}

export function approvalKey(registry, role, id) {
  if (!registry || !Object.hasOwn(registry, role) || !Array.isArray(registry[role])) return null;
  const entries = registry[role].filter(entry => entry?.key_id === id);
  const key = entries.length === 1 ? entries[0].public_jwk : null;
  return key?.kty === "OKP" && key.crv === "Ed25519" && typeof key.x === "string" && canonicalKey(key.x) === key.x && !Object.hasOwn(key, "d") ? key : null;
}

export function keyForGateway(env, policy, role, id) {
  try {
    const key = approvalKey(JSON.parse(env.BOUNDARY_APPROVER_KEYS ?? "{}"), role, id);
    const agents = JSON.parse(env.AGENT_KEY_REGISTRY ?? "{}");
    const registered = [...Object.values(agents), ...Object.values(policy.identities).map(identity => identity.agent_keys)];
    return key && !registered.some(list => Array.isArray(list) && list.some(entry => canonicalKey(entry.public_jwk?.x) === key.x)) ? key : null;
  } catch {
    return null;
  }
}

export function readFresh(statement, now = Date.now()) {
  const time = Date.parse(statement.time);
  if (!Number.isFinite(time) || new Date(time).toISOString() !== statement.time) return false;
  return Number.isFinite(time) && time <= now && now - time <= clockWindow;
}

export function decisionFresh(statement, now = Date.now()) {
  const end = Date.parse(statement.end_time);
  return Number.isFinite(end) && new Date(end).toISOString() === statement.end_time && readFresh(statement, now) && end > now && end <= Date.parse(statement.time) + approvalWindow;
}

export async function verifyStatement(statement, key) {
  if (!key || !statement) return false;
  const { signature, ...signed } = statement;
  return typeof signature === "string" && await verifyGatewaySeal(key, signed, signature);
}

export function boundTo(statement, request) {
  return ["session_id", "request_id", "action_hash", "agent_id", "role", "policy_hash"].every(key => statement[key] === request[key])
    && canonicalize(statement.rules) === canonicalize(request.rules);
}


export function matchesApprovedEvent(statement, event) {
  const occurred = Date.parse(event.timestamp);
  const time = Date.parse(statement?.time);
  const end = Date.parse(statement?.end_time);
  return statement?.purpose === APPROVAL_DECIDE && statement.decision === "approve"
    && event.decision === "allow" && event.rule_id === "R3" && event.action?.type === "invoke"
    && statement.session_id === event.session_id && statement.agent_id === event.agent_id
    && statement.action_hash === event.action.action_hash && statement.policy_hash === event.policy_hash
    && statement.role === event.accountable_owner && time <= occurred && occurred < end && end <= time + approvalWindow
    && Array.isArray(statement.rules) && statement.rules.length > 0 && new Set(statement.rules).size === statement.rules.length;
}
