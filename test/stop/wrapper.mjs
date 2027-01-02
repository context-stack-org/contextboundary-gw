import gateway, { StopCoordinator as Coordinator, IntentSession as Session } from "./worker.js";
export { IntentSubject } from "./worker.js";
export class IntentSession extends Session {
  stopped() { return this.ctx.storage.get("emergency_stop"); }
  opened() { return this.ctx.storage.get("state").then(Boolean); }

  async pauseNextAuthorisation() {
    this.proofGate = Promise.withResolvers();
  }

  async appendProof(entry) {
    const gate = this.proofGate;
    if (gate && entry.kind === "authorisation") {
      this.proofWaiting = true;
      await gate.promise;
      this.proofGate = null;
      this.proofWaiting = false;
    }
    return super.appendProof(entry);
  }

  isProofWaiting() { return !!this.proofWaiting; }
  resumeProof() { this.proofGate?.resolve(); }
  approvalClosure(id) {
    return this.ctx.storage.get("approval:request:" + id).then(row => row?.closed_by_stop ?? null);
  }
}

export class StopCoordinator extends Coordinator {
  constructor(ctx, env) { super(ctx, { ...env }); }
  expiresNext;
  refuseOpening = false;
  lastRefusedOpening = null;

  setSolution(solution) {
    const map = JSON.parse(this.env.BOUNDARY_STOP_SOLUTIONS);
    map["agent:run-l3"] = solution;
    this.env.BOUNDARY_STOP_SOLUTIONS = JSON.stringify(map);
  }

  async finish(ticket, openedUntil = null) {
    if (!this.refuseOpening || openedUntil === null) return super.finish(ticket, openedUntil);
    this.refuseOpening = false;
    this.lastRefusedOpening = this.sql.exec("SELECT job FROM tickets WHERE id = ?", ticket).one().job;
    const saved = this.env.BOUNDARY_STOP_SOLUTIONS;
    this.setSolution("solution-b");
    try {
      return await super.finish(ticket, openedUntil);
    } finally { this.env.BOUNDARY_STOP_SOLUTIONS = saved; }
  }

  refuseNextOpening() { this.refuseOpening = true; }
  refusedOpening() { return this.lastRefusedOpening; }
  expireJobTicket(job) {
    return this.sql.exec("UPDATE tickets SET ends = ? WHERE job = ? RETURNING id", Date.now() - 1, job).toArray().length;
  }

  expireBeforeDispatch(job) { this.expiresNext = job; }

  dispatch(ticket, request) {
    if (this.expiresNext) {
      const expired = this.sql.exec("UPDATE tickets SET ends = ? WHERE id = ? AND job = ? RETURNING id",
        Date.now() - 1, ticket, this.expiresNext).toArray();
      if (expired.length) this.expiresNext = null;
    }
    return super.dispatch(ticket, request);
  }

  auditRows() {
    return this.sql.exec("SELECT signed FROM stop_audit").toArray().map(row => JSON.parse(row.signed));
  }

  stats() {
    const jobs = this.sql.exec("SELECT count(*) AS count FROM jobs").one().count;
    const expired = this.sql.exec("SELECT count(*) AS count FROM jobs WHERE expires <= ?", Date.now()).one().count;
    const expiredTickets = this.sql.exec("SELECT count(*) AS count FROM tickets WHERE ends <= ?", Date.now()).one().count;
    return { jobs, expired, expiredTickets, bytes: this.sql.databaseSize,
      refusals: Object.fromEntries(this.sql.exec("SELECT reason, count FROM refusal_counts").toArray()
        .map(row => [row.reason, row.count])) };
  }

  injectLoss(kind) {
    if (kind === "missing") this.ctx.storage.kv.delete("stop-ready-v2");
    else this.ctx.storage.kv.put("stop-ready-v2", "unreadable");
  }

  async seed({ open, finished, offset }) {
    for (const [prefix, count, start, until] of [
      ["fixture-open-", open, 0, Date.now() + 300_000], ["fixture-finished-", finished, offset, Date.now() - 1]
    ]) {
      if (!count) continue;
      this.sql.exec(`WITH RECURSIVE fixture(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM fixture WHERE n < ?)
        INSERT INTO jobs SELECT ? || (n + ?), 'agent:run-l3', 'solution-a', ? FROM fixture`,
      count, prefix, start, until);
    }
    await this.ctx.storage.setAlarm(Date.now() + 30_000);
    return this.stats();
  }

  async tryExpiredDispatch(ticket) {
    const response = await this.dispatch(ticket, new Request(this.env.UPSTREAM_MCP_URL, {
      method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "view-status" } })
    }));
    return response === null;
  }
}

export default {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    if (!path.startsWith("/__stop-test/")) return gateway.fetch(request, env, ctx);
    const store = env.BOUNDARY_STOP.getByName("admission-v1");
    if (path.endsWith("/audit")) return Response.json(await store.auditRows());
    if (path.endsWith("/stats")) return Response.json(await store.stats());
    if (path.endsWith("/loss")) {
      await store.injectLoss(await request.text());
      return new Response(null, { status: 204 });
    }
    if (path.endsWith("/seed")) return Response.json(await store.seed(await request.json()));
    if (path.endsWith("/finish")) return Response.json(await store.finish(await request.text()));
    if (path.endsWith("/abandon")) return Response.json(await store.admit({
      job: await request.text(), agent: "agent:run-l3", start: false, approval: false
    }));
    if (path.endsWith("/seed-refusal")) {
      await store.refused("generation_not_confirmed", { operation: "control", people: ["operator-a"] });
      return Response.json(true);
    }
    if (path.endsWith("/opening")) return Response.json(await store.admit({
      job: await request.text(), agent: "agent:run-l3", solution: "solution-a", start: true, approval: false
    }));
    if (path.endsWith("/move")) return Response.json(await store.admit({
      job: await request.text(), agent: "agent:run-l3", solution: "solution-b", start: true, approval: false
    }));
    if (path.endsWith("/closed")) {
      return Response.json(await env.INTENT_SESSIONS.getByName(await request.text()).stopped() ?? null);
    }
    if (path.endsWith("/expire-approval")) {
      await store.expireBeforeDispatch(await request.text());
      return Response.json(true);
    }
    if (path.endsWith("/late-hold")) {
      const session = env.INTENT_SESSIONS.getByName(await request.text());
      return Response.json(await session.recordApprovalHold({ request: {}, receipt: null }));
    }
    if (path.endsWith("/refuse-opening")) { await store.refuseNextOpening(); return Response.json(true); }
    if (path.endsWith("/refused-opening")) return Response.json(await store.refusedOpening());
    if (path.endsWith("/set-solution")) { await store.setSolution(await request.text()); return Response.json(true); }
    if (path.endsWith("/expire-job-ticket")) return Response.json(await store.expireJobTicket(await request.text()));
    if (path.endsWith("/opened")) return Response.json(await env.INTENT_SESSIONS.getByName(await request.text()).opened());
    if (path.endsWith("/pause-proof")) {
      await env.INTENT_SESSIONS.getByName(await request.text()).pauseNextAuthorisation();
      return Response.json(true);
    }
    if (path.endsWith("/proof-waiting")) return Response.json(await env.INTENT_SESSIONS.getByName(await request.text()).isProofWaiting());
    if (path.endsWith("/resume-proof")) {
      await env.INTENT_SESSIONS.getByName(await request.text()).resumeProof();
      return Response.json(true);
    }
    if (path.endsWith("/approval-closure")) {
      const { job, approval } = await request.json();
      return Response.json(await env.INTENT_SESSIONS.getByName(job).approvalClosure(approval));
    }
    if (path.endsWith("/expired-dispatch")) return Response.json(await store.tryExpiredDispatch(await request.text()));
    return new Response(null, { status: 404 });
  }
};
