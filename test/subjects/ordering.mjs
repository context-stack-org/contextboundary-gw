import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const temp = await mkdtemp(resolve(tmpdir(), "subject-order-"));
const ledger = await readFile(new URL("../../src/intent/subject-ledger.js", import.meta.url), "utf8");
const fixture = `
import { DurableObject } from "cloudflare:workers";
import { SubjectLedger, findSubjectTrigger } from "./subject-ledger.js";

const pair = { first: ["first"], then: ["second"], any_order: true, within_hours: 1 };

export class Session extends DurableObject {
  async record(event) {
    if (event.pause) await new Promise(resolve => setTimeout(resolve, event.pause));
    await this.ctx.storage.put("decision", event);
    return event;
  }
}

export class SubjectCoordinator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ledger = new SubjectLedger({
      transaction: fn => {
        if (this.failCompletion) {
          this.failCompletion = false;
          throw new Error("Fixture completion failure");
        }
        return ctx.storage.transaction(fn);
      },
      delete: key => {
        if (this.failRemoval) {
          this.failRemoval = false;
          throw new Error("Fixture removal failure");
        }
        return ctx.storage.delete(key);
      }
    }, () => this.clock ?? Date.now());
  }

  async alarm() {
    await this.ledger.expire();
  }

  async inspect(expireAt) {
    if (expireAt !== undefined) {
      this.clock = expireAt;
      await this.ledger.expire();
    }
    return { object: this.ctx.id.toString(), held: Boolean(this.held),
      rows: [...(await this.ctx.storage.list()).values()] };
  }

  async release() {
    this.held?.resolve();
  }

  async run(input) {
    return this.ledger.decide(input, async ({ eventId, decidedAt, history }) => {
      if (input.stop === "prepared") throw new Error("Test interrupted before session storage");
      if (input.hold) {
        this.held = Promise.withResolvers();
        await this.held.promise;
        this.held = null;
      }
      const trigger = findSubjectTrigger(pair, history, input.capability, decidedAt);
      const decision = input.denied ? "deny" : trigger ? "step_up" : "allow";
      const result = await this.env.SESSIONS.getByName(input.sessionTag).record({
        decision, eventId, decidedAt, pause: input.pause
      });
      if (input.stop === "committed") throw new Error("Test interrupted after session storage");
      this.failCompletion = input.stop === "completion";
      this.failRemoval = input.stop === "removal";
      return result;
    });
  }
}

export default {
  async fetch(request, env) {
    const input = await request.json();
    if (input.stop === "before") return new Response(null, { status: 503 });
    try {
      const subject = env.SUBJECTS.getByName(input.key);
      if (input.inspect) return Response.json(await subject.inspect(input.expireAt));
      if (input.release) {
        await subject.release();
        return new Response(null, { status: 204 });
      }
      const result = await subject.run(input);
      if (result.subjectWriteFailed) return new Response(null, { status: 503 });
      return Response.json({ decision: result.decision, forwarded: result.decision === "allow" });
    } catch (error) {
      return new Response(error.message, { status: 503 });
    }
  }
};
`;

let runtime;
function start() {
  return new Miniflare(convertV4MiniflareOptions({
    host: "127.0.0.1", port: 0, modulesRoot: temp, resourcePersistencePath: temp,
    compatibilityDate: "2026-07-08",
    modules: [
      { type: "ESModule", path: resolve(temp, "worker.mjs"), contents: fixture },
      { type: "ESModule", path: resolve(temp, "subject-ledger.js"), contents: ledger }
    ],
    durableObjects: {
      SUBJECTS: { className: "SubjectCoordinator", useSQLite: true },
      SESSIONS: { className: "Session", useSQLite: true }
    }
  }));
}
const scope = () => ({ key: randomUUID(), windowMs: 3_600_000 });
const run = (subject, capability, options = {}) => runtime.dispatchFetch("http://localhost/", {
  method: "POST", body: JSON.stringify({
    ...subject, capability, sessionTag: randomUUID(), identityTag: randomUUID(), ...options
  })
});
const result = async (...args) => {
  const response = await run(...args);
  assert.equal(response.status, 200, response.ok ? undefined : await response.text());
  return response.json();
};

try {
  runtime = start();
  for (let trial = 0; trial < 12; trial++) {
    const common = scope();
    const [one, two] = trial % 2 ? ["second", "first"] : ["first", "second"];
    const outcomes = await Promise.all([result(common, one, { pause: 15 }), result(common, two)]);
    assert.deepEqual(outcomes.map(({ decision }) => decision).sort(), ["allow", "step_up"]);
    assert.equal(outcomes.filter(({ forwarded }) => forwarded).length, 1);
  }
  console.log("PASS same-subject ordering across two session objects in both directions");

  const blocked = scope();
  const waiting = result(blocked, "first", { hold: true });
  while (!(await result(blocked, null, { inspect: true })).held) {
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  try {
    const subjects = Array.from({ length: 200 }, scope);
    const outcomes = await Promise.all(subjects.map(subject => result(subject, "first")));
    assert.ok(outcomes.every(({ forwarded }) => forwarded));
    const inspected = await Promise.all(subjects.map(subject => result(subject, null, { inspect: true })));
    assert.equal(new Set(inspected.map(value => value.object)).size, 200);
    assert.ok(inspected.every(value => value.rows.length === 1));
    const cleared = await result(subjects[0], null, { inspect: true, expireAt: inspected[0].rows[0].expiresAt });
    assert.equal(cleared.rows.length, 0);
    assert.equal((await result(subjects[1], null, { inspect: true })).rows.length, 1);
  } finally {
    await run(blocked, null, { release: true });
    assert.equal((await waiting).forwarded, true);
  }
  console.log("PASS 200 independent subjects during a blocked decision, with isolated expiration");

  const busy = scope();
  const burst = await Promise.all(Array.from({ length: 50 }, (_, index) =>
    result(busy, index % 2 === 0 ? "first" : "second")));
  const accepted = burst.map((outcome, index) => outcome.forwarded ? index % 2 : null).filter(value => value !== null);
  assert.equal(accepted.length, 25);
  assert.equal(new Set(accepted).size, 1);
  assert.equal((await result(busy, null, { inspect: true })).rows.length, 25);
  console.log("PASS 50 concurrent calls on the same subject");

  const refused = scope();
  assert.equal((await result(refused, "first", { denied: true })).forwarded, false);
  assert.equal((await result(refused, "second")).forwarded, true);
  console.log("PASS ordinary denial leaves no counted entry");

  for (const restart of [false, true]) {
    const subject = scope();
    assert.equal((await run(subject, "first", { stop: "completion" })).status, 503);
    if (restart) {
      await runtime.dispose();
      runtime = start();
    }
    assert.equal((await result(subject, "second")).decision, "step_up");
    assert.equal((await result(subject, null, { inspect: true })).rows[0].pending, true);
  }
  const refusedWithFailure = scope();
  assert.equal((await run(refusedWithFailure, "first", { stop: "removal", denied: true })).status, 503);
  assert.equal((await result(refusedWithFailure, "second")).forwarded, true);
  console.log("PASS permitted entry counts after completion failure, with and without restart");

  for (const stop of ["before", "prepared", "committed"]) {
    const subjects = scope();
    const interrupted = await run(subjects, "first", { stop });
    assert.equal(interrupted.status, 503);
    await runtime.dispose();
    runtime = start();
    const after = await result(subjects, "second");
    assert.equal(after.decision, stop === "before" ? "allow" : "step_up");
  }
  console.log("PASS process restart counts uncertain entries and never dispatches interrupted calls");
} finally {
  await runtime?.dispose();
  await rm(temp, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
