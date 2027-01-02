import { gatewayKeyMaterial, verifyGatewaySeal } from "../identity/gateway-key.js";
import { fromBase64Url, toBase64Url } from "../identity/signatures.js";

export const STOP_PATH = "/.well-known/contextboundary-stop";
export const stopEnabled = env => env.BOUNDARY_STOP_ENABLED === "true";
const opaque = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9:_-]{0,95}$/u.test(value);
const uuid = value => typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(value);
const keyValue = value => {
  try {
    const bytes = fromBase64Url(value);
    return bytes.length === 32 ? toBase64Url(bytes) : null;
  } catch { return null; }
};
const safeError = () => Response.json({ error: "Control unavailable" }, { status: 503 });

export function coordinator(env) {
  return env.BOUNDARY_STOP.getByName("admission-v1");
}

export function solutionFor(env, agent) {
  const map = JSON.parse(env.BOUNDARY_STOP_SOLUTIONS ?? "{}");
  return Object.hasOwn(map, agent) && opaque(map[agent]) ? map[agent] : null;
}

export function validJob(id) {
  return uuid(id);
}

function validCommand(command, env) {
  return command && Object.keys(command).sort().join() === "generation,installation,operation,operation_id,reach,target,time"
    && opaque(env.BOUNDARY_STOP_INSTALLATION) && command.installation === env.BOUNDARY_STOP_INSTALLATION
    && ["stop", "lift", "status", "list"].includes(command.operation) && ["all", "job", "agent", "solution"].includes(command.reach)
    && (command.reach === "all" ? command.target === null : command.reach === "job" ? uuid(command.target) : opaque(command.target))
    && uuid(command.operation_id) && (["stop", "list"].includes(command.operation) ? command.generation === null : uuid(command.generation))
    && (command.operation !== "list" || command.reach === "all") && typeof command.time === "string";
}

export function enrolledStopKeys(env, policy) {
  const registry = JSON.parse(env.BOUNDARY_STOP_KEYS ?? "{}");
  const runtimeAgentKeys = JSON.parse(env.AGENT_KEY_REGISTRY ?? "{}");
  const approvers = JSON.parse(env.BOUNDARY_APPROVER_KEYS ?? "{}");
  const callKeys = new Set([...Object.values(runtimeAgentKeys).flat(), ...Object.values(approvers).flat(),
    ...Object.values(policy.identities).flatMap(identity => identity.agent_keys ?? [])]
    .map(key => keyValue(key?.public_jwk?.x)));
  callKeys.add(keyValue(gatewayKeyMaterial(env)?.public_jwk.x));
  const controlKeys = Object.values(registry);
  return new Map(Object.entries(registry).filter(([, entry]) => {
    const key = keyValue(entry?.public_jwk?.x);
    return key && opaque(entry.person) && !callKeys.has(key)
      && controlKeys.filter(item => keyValue(item?.public_jwk?.x) === key).length === 1;
  }));
}

export async function handleStopControl(request, env, policy) {
  if (!stopEnabled(env)) return Response.json({ error: "Not found" }, { status: 404 });
  try {
    const store = coordinator(env);
    const refuse = async (reason, people = []) => {
      if (people.length) await store.refused(reason, { operation: "control", people });
      else await store.countRefusal(reason);
      return Response.json({ error: "Control refused" }, { status: 403 });
    };
    if (request.method !== "POST") return await refuse("unauthorised_control");
    const { command, signatures } = await request.json().catch(() => ({})) ?? {};
    if (!command || typeof command !== "object" || !Array.isArray(signatures) || signatures.length < 1 || signatures.length > 2
      || signatures.some(item => !item || !opaque(item.key_id) || typeof item.signature !== "string")) {
      return await refuse("invalid_control");
    }

    const registry = enrolledStopKeys(env, policy);
    const verified = [];
    for (const { key_id, signature } of signatures) {
      const entry = registry.get(key_id);
      if (entry && await verifyGatewaySeal(entry.public_jwk, command, signature)) verified.push(entry);
    }
    const people = [...new Set(verified.map(entry => entry.person))];
    if (!validCommand(command, env)) return await refuse("invalid_control", people);
    const purpose = ["status", "list"].includes(command.operation) ? "stop" : command.operation;
    const agentHeaders = [...request.headers.keys()].some(name => name.startsWith("boundary-agent-"));
    if (agentHeaders || verified.length !== signatures.length || verified.some(entry =>
      entry.purpose !== purpose || !Array.isArray(entry.reaches)
      || (command.operation !== "list" && !entry.reaches.includes(command.reach)))) {
      return await refuse("unauthorised_control", people);
    }
    if (command.operation === "lift" && people.length !== 2) return await refuse("two_people_required", people);
    if (command.operation !== "lift" && signatures.length !== 1) return await refuse("one_stopper_required", people);
    if (!(Math.abs(Date.now() - Date.parse(command.time)) <= 60_000)) return await refuse("control_clock_skew", people);
    const result = command.operation === "list" ? await store.list(verified[0].reaches)
      : command.operation === "status" ? await store.status(command) : await store.control(command, people);
    const status = { listed: 200, stop_pending: 202, stopped: 200, already_stopped: 200, lifted: 200 }[result.status] ?? 409;
    return Response.json(result, { status });
  } catch {
    console.error("stop_control_unavailable");
    return safeError();
  }
}
