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
    this.ledger = new SubjectLedger(ctx.storage);
  }

  async alarm() {
    await this.ledger.expire();
  }

  async run(input) {
    return this.ledger.decide(input, async ({ eventId, decidedAt, history }) => {
      if (input.stop === "prepared") throw new Error("Test interrupted before session storage");
      const trigger = Object.values(history).some(entries => findSubjectTrigger(pair, entries, input.capability, decidedAt));
      const decision = input.denied ? "deny" : trigger ? "step_up" : "allow";
      const result = await this.env.SESSIONS.getByName(input.sessionTag).record({
        decision, eventId, decidedAt, pause: input.pause
      });
      if (input.stop === "committed") throw new Error("Test interrupted after session storage");
      return result;
    });
  }
}

export default {
  async fetch(request, env) {
    const input = await request.json();
    if (input.stop === "before") return new Response(null, { status: 503 });
    try {
      const result = await env.SUBJECTS.getByName("gateway").run(input);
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
const scope = () => [{ key: randomUUID(), windowMs: 3_600_000 }];
const run = (subjects, capability, options = {}) => runtime.dispatchFetch("http://localhost/", {
  method: "POST", body: JSON.stringify({
    subjects, capability, sessionTag: randomUUID(), identityTag: randomUUID(), ...options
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

  const left = scope(), right = scope();
  const unrelated = await Promise.all([result(left, "first"), result(right, "second")]);
  assert.ok(unrelated.every(({ decision }) => decision === "allow"));
  const shared = scope();
  const partial = await Promise.all([result([...scope(), ...shared], "second"), result([...shared, ...scope()], "first")]);
  assert.equal(partial.filter(({ forwarded }) => forwarded).length, 1);
  console.log("PASS separate subjects and overlapping multi-subject decisions");

  const refused = scope();
  assert.equal((await result(refused, "first", { denied: true })).forwarded, false);
  assert.equal((await result(refused, "second")).forwarded, true);
  console.log("PASS ordinary denial leaves no counted entry");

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
