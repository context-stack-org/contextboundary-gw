import { actionCommitment } from "../identity/signatures.js";
import { canonicalize } from "./canonical.js";
import { appendInTransaction } from "../audit/session-record.js";
import { APPROVAL_READ, APPROVAL_DECIDE, approvalWindow, boundTo, decisionFresh, keyForGateway, readFresh, verifyStatement } from "../audit/approval-proof.js";

const prefix = "approval:request:";
const key = id => prefix + id;
const matchedIds = matches => matches.map(({ rule }) => rule.id);
const eligible = matches => matches.length && matches.every(({ rule }) => rule.approvable === true && rule.outcome === "step_up");
const sameRules = (a, b) => canonicalize(a) === canonicalize(b);
const sameCall = (a, b) => a.agent_id === b.agent_id && a.action_hash === b.action_hash;
const previous = async txn => [...(await txn.list({ prefix })).values()];
const current = (row, hash, matches) => row.policy_hash === hash && eligible(matches) && sameRules(row.rules, matchedIds(matches));
const reviewable = (row, hash, matchesFor) => row.reasons || row.step_rules ? row.policy_hash === hash : current(row, hash, matchesFor(row.tool));

export async function approvalFor(txn, context, action, evaluated, env, policy) {
  const { session_id, agent_id, policy_hash, admissionTicket, endpointAllowed } = context;
  const { action_hash } = await actionCommitment(action);
  const rows = (await previous(txn)).filter(row => sameCall(row, { agent_id, action_hash }));
  const declined = rows.find(row => row.statement?.decision === "decline");
  if (declined) return { declined };
  if (!eligible(evaluated.matches) || evaluated.ordinary?.decision !== "allow") return {};
  for (const row of rows) {
    const statement = row.statement;
    if (statement?.decision !== "approve" || row.used || row.session_id !== session_id
      || row.closed_by_stop || !current(row, policy_hash, evaluated.matches)) continue;
    const approver = keyForGateway(env, policy, row.role, statement.key_id);
    if (!await verifyStatement(statement, approver)) continue;
    const now = Date.now();
    if (now >= Date.parse(statement.end_time)) continue;
    const decidedAt = evaluated.subjectDecidedAt ? Date.parse(evaluated.subjectDecidedAt) : now;
    // The recorded approval establishes order. The approver clock may differ.
    if (evaluated.subjectDecidedAt && decidedAt >= Date.parse(statement.end_time)) continue;
    if (!endpointAllowed) return { endpointBlocked: true };
    if (admissionTicket) row.admission_ticket = admissionTicket;
    await txn.put(key(row.request_id), { ...row, used: true });
    return { approval: statement, approvalDecidedAt: new Date(decidedAt).toISOString() };
  }
  return {};
}

export async function recordHold(txn, request, receipt, hash, matchesFor) {
  const rows = await previous(txn);
  const open = rows.filter(row => !row.statement && reviewable(row, hash, matchesFor));
  const existing = open.find(row => sameCall(row, request) && row.session_id === request.session_id
    && (!row.reasons && !request.reasons && !row.step_rules && !request.step_rules || sameRules(row.rules, request.rules)));
  const row = existing ?? (open.length < 10 ? {
    ...request, request_id: crypto.randomUUID(), held_time: new Date().toISOString()
  } : null);
  await appendInTransaction(txn, { kind: "stopped", receipt, ...(row ? { request_id: row.request_id, rules: row.rules } : {}) });
  if (row && !existing) await txn.put(key(row.request_id), row);
  return { request: row, waiting: Boolean(existing) };
}

export async function approverAccess(txn, statement, sessionId, receivedAt, env, policy, hash, matchesFor) {
  const fields = statement.purpose === APPROVAL_READ
    ? ["purpose", "session_id", "request_id", "role", "key_id", "time", "signature"]
    : ["purpose", "session_id", "request_id", "action_hash", "agent_id", "rules", "policy_hash",
      "decision", "role", "key_id", "time", "end_time", "signature"];
  if (!fields.every(field => Object.hasOwn(statement, field)) || Object.keys(statement).length !== fields.length
    || fields.some(field => field !== "rules" && typeof statement[field] !== "string")
    || (statement.purpose === APPROVAL_DECIDE && (!Array.isArray(statement.rules) || !statement.rules.every(rule => typeof rule === "string"))))
    return null;
  const row = await txn.get(key(statement.request_id));
  if (!row || row.session_id !== sessionId || row.role !== statement.role || statement.session_id !== sessionId) return null;
  const approver = keyForGateway(env, policy, row.role, statement.key_id);
  if (!await verifyStatement(statement, approver)) return null;
  const now = Date.now();
  if (!readFresh(statement, receivedAt)) return { status: "clock_skew" };
  const state = await txn.get("state");
  const end = state?.envelope?.limits?.expires_at;
  const actions_left = Math.max(0, (state?.envelope?.limits?.max_actions ?? 0) - (state?.prior_action_trace?.length ?? 0));
  const usable = actions_left > 0 && now < Date.parse(end);
  const upToDate = reviewable(row, hash, tool => matchesFor(state, tool));
  if (statement.purpose === APPROVAL_READ) {
    const entries = [...(await txn.list({ prefix: "proof:entry:" })).values()];
    const outcomes = new Map(entries.filter(entry => entry.kind === "outcome").map(entry => [entry.authorisation_index, entry.receipt.events.at(-2)]));
    const unsent = new Set(entries.filter(entry => entry.kind === "not-dispatched").map(entry => entry.authorisation_index));
    const earlier_calls = entries.filter(entry => entry.kind === "authorisation" && !unsent.has(entry.index)
      && entry.receipt.events[1].agent_id === row.agent_id
      && entry.receipt.events[1].action.action_hash === row.action_hash)
      .map(entry => {
        const outcome = outcomes.get(entry.index);
        return { index: entry.index, time: entry.receipt.events[1].timestamp, outcome: outcome ? { decision: outcome.decision, reason: outcome.reason } : "authorised, outcome unknown" };
      });
    const { admission_ticket, ...visible } = row;
    return { ...visible, task_ref: state?.envelope?.task_ref, actions_left, session_end: end, earlier_calls, gateway_time: new Date(now).toISOString(),
      status: row.statement ? row.used ? "used" : row.statement.decision : !usable ? "session_ended" : upToDate ? "waiting" : "outdated" };
  }
  if (statement.purpose !== APPROVAL_DECIDE || !boundTo(statement, row) || !["approve", "decline"].includes(statement.decision))
    return null;
  if (row.statement) return row.statement.decision === statement.decision ? { statement: row.statement } : null;
  if (!usable || !upToDate) return { status: !usable ? "session_ended" : "outdated" };
  const ends = Date.parse(statement.end_time);
  if (ends > receivedAt + approvalWindow) return { status: "clock_skew" };
  if (!decisionFresh(statement, receivedAt) || ends <= now || ends > Date.parse(end)) return null;
  await appendInTransaction(txn, { kind: "approval-decision", statement });
  await txn.put(key(row.request_id), { ...row, statement });
  return { statement };
}
