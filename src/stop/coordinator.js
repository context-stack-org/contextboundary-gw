import { DurableObject } from "cloudflare:workers";
import { gatewayKeyMaterial, signGatewaySeal } from "../identity/gateway-key.js";
import { solutionFor } from "./control.js";

export const TICKET_MS = 5_000;
const MAINTENANCE_MS = 60_000;
const BOOTSTRAP = "stop-ready-v2";
const closureLimit = 16;
export const PREEMPTIVE_JOB_LIMIT = 16;
const limitation = [
  "Calls already sent may still complete. Check the target system.",
  "This stops only work routed through this gateway."
];
const scopes = ({ job, agent, solution }) => ["all", "job:" + job, "agent:" + agent, "solution:" + solution];
const scope = ({ reach, target }) => reach === "all" ? "all" : reach + ":" + target;
const filter = ({ reach, target }) => {
  if (reach === "all") return ["1", []];
  if (reach === "job") return ["job = ?", [target]];
  if (reach === "agent") return ["agent = ?", [target]];
  if (reach === "solution") return ["solution = ?", [target]];
  throw new Error("Invalid reach");
};

export class StopCoordinator extends DurableObject {
  #advancing = new Set();

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS jobs (job TEXT PRIMARY KEY, agent TEXT NOT NULL, solution TEXT NOT NULL,
        expires INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS jobs_expiry ON jobs(expires);
      CREATE INDEX IF NOT EXISTS jobs_agent ON jobs(agent);
      CREATE INDEX IF NOT EXISTS jobs_solution ON jobs(solution);
      CREATE TABLE IF NOT EXISTS tickets (id TEXT PRIMARY KEY, job TEXT NOT NULL, agent TEXT NOT NULL,
        solution TEXT NOT NULL, ends INTEGER NOT NULL, retain INTEGER NOT NULL, opening INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS ticket_job ON tickets(job, ends);
      CREATE INDEX IF NOT EXISTS ticket_agent ON tickets(agent, ends);
      CREATE INDEX IF NOT EXISTS ticket_solution ON tickets(solution, ends);
      CREATE INDEX IF NOT EXISTS ticket_deadline ON tickets(ends);
      CREATE INDEX IF NOT EXISTS ticket_retention ON tickets(retain);
      CREATE TABLE IF NOT EXISTS stops (scope TEXT PRIMARY KEY, generation TEXT NOT NULL UNIQUE,
        reach TEXT NOT NULL, target TEXT, people TEXT NOT NULL, requested_at TEXT NOT NULL,
        jobs INTEGER NOT NULL DEFAULT 0, approvals INTEGER NOT NULL DEFAULT 0,
        uncertain INTEGER NOT NULL DEFAULT 0, confirmation TEXT);
      CREATE TABLE IF NOT EXISTS used (id TEXT PRIMARY KEY, retain INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS used_retention ON used(retain);
      CREATE TABLE IF NOT EXISTS refusal_counts (reason TEXT PRIMARY KEY, count INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS stop_audit (id TEXT PRIMARY KEY, signed TEXT NOT NULL);
    `);
    const stopColumns = this.sql.exec("PRAGMA table_info(stops)").toArray().map(row => row.name);
    if (!stopColumns.includes("preemptive")) this.sql.exec("ALTER TABLE stops ADD COLUMN preemptive INTEGER NOT NULL DEFAULT 0");
    if (!stopColumns.includes("ancestors")) this.sql.exec("ALTER TABLE stops ADD COLUMN ancestors TEXT NOT NULL DEFAULT '[]'");
  }

  #ready() {
    return this.ctx.storage.kv.get(BOOTSTRAP) === 2;
  }

  #first(query, ...args) {
    return this.sql.exec(query, ...args).toArray()[0];
  }

  admit({ job, agent, solution, start, approval }) {
    return this.ctx.storage.transactionSync(() => {
      if (!this.#ready()) return { reason: "stop_state_unavailable" };
      const now = Date.now();
      const existing = this.#first("SELECT * FROM jobs WHERE job = ?", job);
      if (existing && existing.expires <= now) return { reason: "job_closed" };
      const row = existing ?? { job, agent, solution };
      if (this.#first("SELECT 1 FROM stops WHERE scope IN (?, ?, ?, ?) LIMIT 1", ...scopes(row))) {
        return { reason: "reach_stopped" };
      }
      if (!start && !existing) return { reason: "job_closed" };
      const moved = start
        ? this.#first("SELECT 1 FROM jobs WHERE agent = ? AND solution != ? AND expires > ? LIMIT 1", agent, solution, now)
          || this.#first("SELECT 1 FROM tickets WHERE agent = ? AND solution != ? AND opening = 1 AND ends > ? LIMIT 1",
            agent, solution, now)
        : solutionFor(this.env, row.agent) !== row.solution;
      if (moved) return { reason: "solution_change_requires_closed_jobs" };
      if (start ? existing || !solution || !agent
        || this.#first("SELECT 1 FROM tickets WHERE job = ? AND opening = 1", job)
        : !approval && agent !== row.agent) {
        return { reason: "session_not_registered" };
      }
      const ticket = crypto.randomUUID();
      this.sql.exec("INSERT INTO tickets VALUES (?, ?, ?, ?, ?, ?, ?)",
        ticket, job, row.agent, row.solution, now + TICKET_MS, Math.max(existing?.expires ?? 0, now + MAINTENANCE_MS), Number(start));
      return { ticket };
    });
  }

  finish(ticket, openedUntil = null) {
    return this.ctx.storage.transactionSync(() => {
      if (!this.#ready()) return false;
      const row = this.#first("SELECT * FROM tickets WHERE id = ?", ticket);
      if (!row || row.ends <= Date.now()) return false;
      if (row.opening && openedUntil !== null) {
        if (!Number.isFinite(openedUntil) || openedUntil <= Date.now()
          || solutionFor(this.env, row.agent) !== row.solution) return false;
        this.sql.exec("INSERT INTO jobs VALUES (?, ?, ?, ?)", row.job, row.agent, row.solution, openedUntil);
      }
      this.sql.exec("DELETE FROM tickets WHERE id = ?", ticket);
      return true;
    });
  }

  dispatch(ticket, request) {
    // Check and hand off in the same turn, using the coordinator clock. The
    // outgoing request has no stop-specific deadline and retains its stream.
    if (!this.#ready()) return null;
    const row = this.#first("SELECT ends, opening FROM tickets WHERE id = ?", ticket);
    if (!row || row.opening || row.ends <= Date.now()) return null;
    const response = fetch(request);
    this.sql.exec("DELETE FROM tickets WHERE id = ?", ticket);
    return response;
  }

  countRefusal(reason) {
    this.sql.exec(`INSERT INTO refusal_counts VALUES (?, 1)
      ON CONFLICT(reason) DO UPDATE SET count = count + 1`, reason);
  }

  async refused(reason, request) {
    const record = await this.#sign(reason, request);
    this.#save(record);
    return record;
  }

  status(command) {
    if (!this.#ready()) return { status: "stop_state_unavailable" };
    const row = this.#first("SELECT generation, confirmation FROM stops WHERE scope = ?", scope(command));
    return row?.generation === command.generation ? this.#result(row) : { status: "generation_not_found" };
  }

  async control(command, people) {
    const { operation, reach, target, operation_id, generation } = command;
    const key = scope(command);
    const request = { operation, reach, target, operation_id, people };
    if (operation === "lift") return this.#lift(key, generation, request);

    const step = this.ctx.storage.transactionSync(() => {
      if (!this.#ready()) {
        // Only an empty installation can bootstrap. Previously running or
        // corrupted installations stay closed rather than losing their stops.
        if (reach !== "all" || this.ctx.storage.kv.get(BOOTSTRAP) !== undefined
          || this.ctx.storage.kv.get("admission-v1") !== undefined
          || this.#first("SELECT 1 FROM stops LIMIT 1") || this.#first("SELECT 1 FROM used LIMIT 1")
          || this.#first("SELECT 1 FROM jobs LIMIT 1") || this.#first("SELECT 1 FROM tickets LIMIT 1")
          || this.#first("SELECT 1 FROM stop_audit WHERE json_extract(signed, '$.status') IN ('stopped','lifted') LIMIT 1")) {
          return { refusal: "stop_state_unavailable" };
        }
        this.ctx.storage.kv.put(BOOTSTRAP, 2);
      }
      const existing = this.#first("SELECT generation, confirmation FROM stops WHERE scope = ?", key);
      if (existing) return { row: existing };
      if (this.#first("SELECT 1 FROM used WHERE id = ?", operation_id)) return { refusal: "operation_replayed" };
      const job = reach === "job"
        ? this.#first("SELECT job, agent, solution FROM jobs WHERE job = ? AND expires > ?", target, Date.now())
          ?? this.#first("SELECT job, agent, solution FROM tickets WHERE job = ? AND opening = 1 LIMIT 1", target)
        : null;
      const preemptive = reach === "job" && !job;
      if (preemptive && this.#first("SELECT count(*) AS count FROM stops WHERE preemptive = 1").count >= PREEMPTIVE_JOB_LIMIT) {
        return { refusal: "preemptive_job_limit" };
      }
      const ancestors = job ? scopes(job).filter(parent => parent !== key) : reach === "all" ? [] : ["all"];
      if (reach === "agent") {
        const solution = solutionFor(this.env, target);
        const existingSolutions = this.sql.exec("SELECT DISTINCT solution FROM jobs WHERE agent = ?", target).toArray();
        for (const id of new Set([solution, ...existingSolutions.map(row => row.solution)])) {
          if (id) ancestors.push("solution:" + id);
        }
      }
      this.sql.exec("INSERT INTO used VALUES (?, ?)", operation_id, Date.parse(command.time) + MAINTENANCE_MS + 1);
      this.sql.exec(`INSERT INTO stops (scope, generation, reach, target, people, requested_at, preemptive, ancestors)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, key, operation_id, reach, target, JSON.stringify(people),
        new Date().toISOString(), Number(preemptive), JSON.stringify(ancestors));
      return {};
    });
    if (step.refusal) return this.refused(step.refusal, request);
    if (step.row) {
      const result = this.#result(step.row);
      await this.refused(step.row.confirmation ? "already_stopped" : "duplicate_stop_pending",
        { ...request, generation: step.row.generation });
      return step.row.confirmation ? { ...result, status: "already_stopped" } : result;
    }
    // Schedule in the same turn as the latch, before awaiting external work.
    await this.ctx.storage.setAlarm(Date.now() + 10);
    await this.#advance(key, operation_id);
    return this.status({ ...command, generation: operation_id });
  }

  async #lift(key, generation, request) {
    const record = await this.#sign("lifted", { ...request, generation });
    const lifted = this.ctx.storage.transactionSync(() => {
      if (!this.#ready()) return false;
      const row = this.#first("SELECT * FROM stops WHERE scope = ? AND generation = ?", key, generation);
      if (!row?.confirmation) return false;
      this.#save(record);
      this.sql.exec("DELETE FROM stops WHERE scope = ?", key);
      return this.#widerStops(row);
    });
    return lifted ? { ...record, still_held_by: lifted } : this.refused("generation_not_confirmed", request);
  }

  #result(row) {
    return row.confirmation ? JSON.parse(row.confirmation) : { status: "stop_pending", generation: row.generation };
  }

  async alarm() {
    if (!this.#ready()) return;
    this.#maintain();
    const pending = this.sql.exec("SELECT scope, generation FROM stops WHERE confirmation IS NULL").toArray();
    // Rearm before cross-object cleanup. A failed cleanup is retried independently of the requester.
    await this.ctx.storage.setAlarm(Date.now() + (pending.length ? 100 : MAINTENANCE_MS));
    for (const row of pending) await this.#advance(row.scope, row.generation);
  }

  #maintain() {
    this.ctx.storage.transactionSync(() => {
      const now = Date.now();
      this.sql.exec(`DELETE FROM tickets WHERE retain <= ? AND NOT EXISTS (
        SELECT 1 FROM stops WHERE confirmation IS NULL AND scope IN (
          'all', 'job:' || tickets.job, 'agent:' || tickets.agent, 'solution:' || tickets.solution
        )
      )`, now);
      this.sql.exec("DELETE FROM jobs WHERE expires <= ? AND NOT EXISTS (SELECT 1 FROM tickets WHERE tickets.job = jobs.job)", now);
      this.sql.exec("DELETE FROM used WHERE retain <= ?", now);
    });
  }

  async #advance(key, generation) {
    if (this.#advancing.has(generation)) return;
    this.#advancing.add(generation);
    try {
      if (!this.#ready()) return;
      const stop = this.#first("SELECT * FROM stops WHERE scope = ? AND generation = ?", key, generation);
      if (!stop || stop.confirmation) return;
      const [where, params] = filter(stop);
      if (this.#first(`SELECT 1 FROM tickets WHERE ends > ? AND (${where}) LIMIT 1`, Date.now(), ...params)) return;
      const expired = this.sql.exec(`SELECT DISTINCT job FROM tickets WHERE (${where}) LIMIT ?`,
        ...params, closureLimit).toArray();
      await Promise.all(expired.map(async ({ job }) => {
        const tickets = this.sql.exec("SELECT id, job, agent, solution FROM tickets WHERE job = ?", job).toArray();
        const closure = await this.env.INTENT_SESSIONS.getByName(job).closeForStop(generation, tickets.map(row => row.id));
        this.ctx.storage.transactionSync(() => {
          let counted = false;
          for (const row of tickets) {
            if (!this.#first("DELETE FROM tickets WHERE id = ? RETURNING id", row.id)) continue;
            counted = true;
            this.sql.exec("UPDATE stops SET uncertain = uncertain + 1 WHERE confirmation IS NULL AND scope IN (?, ?, ?, ?)", ...scopes(row));
          }
          if (counted) {
            const registered = this.#first("DELETE FROM jobs WHERE job = ? RETURNING job, agent, solution", job);
            if (registered || closure.opened) this.#credit(registered ?? tickets[0], closure);
          }
        });
      }));
      if (this.#first(`SELECT 1 FROM tickets WHERE ${where} LIMIT 1`, ...params)) return;

      const jobs = this.sql.exec(`SELECT job FROM jobs WHERE expires > ? AND (${where}) LIMIT ?`,
        Date.now(), ...params, closureLimit).toArray();
      await Promise.all(jobs.map(async ({ job }) => {
        const closure = await this.env.INTENT_SESSIONS.getByName(job).closeForStop(generation);
        this.ctx.storage.transactionSync(() => {
          const removed = this.#first("DELETE FROM jobs WHERE job = ? RETURNING job, agent, solution", job);
          if (removed) this.#credit(removed, closure);
        });
      }));
      if (!this.#ready() || this.#first(`SELECT 1 FROM jobs WHERE expires > ? AND (${where}) LIMIT 1`,
        Date.now(), ...params)) return;

      const { jobs: closed, approvals, uncertain } = this.#first("SELECT jobs, approvals, uncertain FROM stops WHERE scope = ?", key);
      const signed = await this.#sign("stopped", { operation: "stop", reach: stop.reach, target: stop.target,
        operation_id: generation, people: JSON.parse(stop.people), requested_at: stop.requested_at, generation,
        jobs_closed: closed, approvals_closed: approvals, uncertain_tickets: uncertain });
      this.ctx.storage.transactionSync(() => {
        if (!this.#ready()) return;
        this.#save(signed);
        this.sql.exec("UPDATE stops SET confirmation = ? WHERE scope = ? AND generation = ?",
          JSON.stringify({ ...signed, limitation }), key, generation);
      });
    } finally {
      this.#advancing.delete(generation);
    }
  }

  #credit(row, closure) {
    this.sql.exec(`UPDATE stops SET jobs = jobs + 1, approvals = approvals + ?
      WHERE confirmation IS NULL AND scope IN (?, ?, ?, ?)`, closure.approvals, ...scopes(row));
  }

  #widerStops(row) {
    const parents = new Set(["all", ...JSON.parse(row.ancestors)]);
    const agent = row.reach === "agent" ? row.target
      : row.reach === "job" ? [...parents].find(parent => parent.startsWith("agent:"))?.slice(6) : null;
    const current = agent ? solutionFor(this.env, agent) : null;
    if (current) parents.add("solution:" + current);
    parents.delete(row.scope);
    return [...parents].map(parent => this.#first("SELECT reach, target FROM stops WHERE scope = ?", parent)).filter(Boolean);
  }

  list(reaches) {
    if (!this.#ready()) return { status: "stop_state_unavailable" };
    const allowed = new Set(reaches);
    const rows = this.sql.exec(`SELECT scope, ancestors, reach, target, generation, jobs,
      approvals, uncertain, confirmation IS NOT NULL AS confirmed FROM stops ORDER BY requested_at, generation`).toArray();
    return { status: "listed", stops: rows.filter(row => allowed.has(row.reach)).map(row => {
      const { scope, ancestors, confirmed, ...details } = row;
      return { ...details, confirmed: Boolean(confirmed),
        hidden_wider_stop: this.#widerStops(row).some(parent => !allowed.has(parent.reach)) };
    }) };
  }

  async #sign(status, fields) {
    const key = gatewayKeyMaterial(this.env);
    if (!key) throw new Error("Stop audit key unavailable");
    const entry = { type: "contextboundary-stop/v1", id: crypto.randomUUID(), time: new Date().toISOString(),
      status, ...fields, key_id: key.key_id };
    return { status, entry, signature: await signGatewaySeal(key, entry) };
  }

  #save(record) {
    this.sql.exec("INSERT INTO stop_audit VALUES (?, ?)", record.entry.id, JSON.stringify(record));
  }
}
