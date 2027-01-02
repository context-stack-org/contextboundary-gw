
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { compiledWorker, fakeSupport, owner } from "../stage-one/demo.mjs";
import { createEphemeralR6Fixtures } from "../helpers/r6.mjs";
import { signGatewaySeal, verifyGatewaySeal } from "../../src/identity/gateway-key.js";
import { STOP_PATH, enrolledStopKeys } from "../../src/stop/control.js";
import { verifyExport } from "../../src/audit/session-record.js";
import { gatewayClient } from "../../connector/http.mjs";
import { openSession, exportSession } from "../../connector/owner.mjs";
import { reviewApproval } from "../../connector/approver.mjs";

const measure = process.argv.includes("--measure");
const root = fileURLToPath(new URL("../..", import.meta.url));
const scratch = await mkdtemp(resolve(tmpdir(), "gateway-stop-"));
const enabled = await compiledWorker(scratch, process.env.STOP_ACCOUNTING_SOURCE ?? root, false, false, "p-step.yaml", "test/stop/wrapper.mjs", policy => {
  policy.identities.push({ ...policy.identities[0], id: "agent:other-solution" });
});
const fixtures = await createEphemeralR6Fixtures();
async function key(key_id) {
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  return { key_id, private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey),
    public_jwk: await crypto.subtle.exportKey("jwk", pair.publicKey) };
}
const [stopper, first, second, alias, approver, agentB, agentC, jobStopper] = await Promise.all(
  ["stopper", "lift-a", "lift-b", "lift-a-alias", "approval", "agent-b", "agent-c", "job-stopper"].map(key));
const agents = {
  "agent:run-l3": { agent_id: "agent:run-l3", key_id: fixtures.keyId,
    public_jwk: fixtures.agent.public_jwk, private_jwk: fixtures.agent.private_jwk },
  "agent:run-l3-other": { ...agentB, agent_id: "agent:run-l3-other" },
  "agent:other-solution": { ...agentC, agent_id: "agent:other-solution" }
};
const reaches = ["all", "solution", "agent", "job"];
const registry = Object.fromEntries([
  [stopper, "stop", "operator-stop"], [first, "lift", "operator-a"],
  [second, "lift", "operator-b"], [alias, "lift", "operator-a"],
  // An accidentally enrolled agent key must still be refused.
  [agents["agent:run-l3"], "stop", "operator-bad"]
].map(([item, purpose, person]) => [item.key_id, { purpose, person, reaches, public_jwk: item.public_jwk }]));
registry[jobStopper.key_id] = { person: "operator-job", purpose: "stop", reaches: ["job"], public_jwk: jobStopper.public_jwk };
const statusTool = "view-status";
const heldTool = "send-external-message";
const resetTool = "reset-user-password";
const learningTool = "send-first-mail";
const counts = new Map([[statusTool, 0], [heldTool, 0], [resetTool, 0], [learningTool, 0]]);
let holdNext;
const fake = fakeSupport(undefined, counts, async () => {
  const hold = holdNext;
  if (hold) { holdNext = null; await hold(); }
});
fake.listen(0, "127.0.0.1");
await once(fake, "listening");
const configuration = {
  host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: enabled.modules,
  compatibilityDate: "2026-07-08",
  durableObjects: {
    INTENT_SESSIONS: { className: "IntentSession", useSQLite: true },
    INTENT_SUBJECTS: { className: "IntentSubject", useSQLite: true },
    BOUNDARY_STOP: { className: "StopCoordinator", useSQLite: true }
  },
  bindings: {
    UPSTREAM_MCP_URL: "http://127.0.0.1:" + fake.address().port + "/mcp",
    GATEWAY_ED25519_KEY_ID: fixtures.gatewayKeyId,
    GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(fixtures.gateway.private_jwk),
    AGENT_KEY_REGISTRY: JSON.stringify(Object.fromEntries(Object.entries(agents)
      .map(([id, config]) => [id, [{ key_id: config.key_id, public_jwk: config.public_jwk }]]))),
    INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
    BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }),
    BOUNDARY_APPROVER_KEYS: JSON.stringify({ [owner.role]: [{ key_id: approver.key_id, public_jwk: approver.public_jwk }] }),
    BOUNDARY_SUBJECT_KEY: "local-subject-key",
    BOUNDARY_STOP_ENABLED: "true", BOUNDARY_STOP_INSTALLATION: "stop-loopback",
    BOUNDARY_STOP_KEYS: JSON.stringify(registry),
    BOUNDARY_STOP_SOLUTIONS: JSON.stringify({
      "agent:run-l3": "solution-a", "agent:run-l3-other": "solution-a", "agent:other-solution": "solution-b"
    })
  }
};
const runtime = new Miniflare(convertV4MiniflareOptions(configuration));
const independentConfig = convertV4MiniflareOptions({
  ...configuration, bindings: { ...configuration.bindings, BOUNDARY_STOP_INSTALLATION: "stop-neighbour" }
});
independentConfig.resourcePersistencePath = resolve(scratch, "neighbour-persistence");
let independent = new Miniflare(independentConfig);
try {
  const base = await runtime.ready;
  const gateway = new URL("/mcp", base).href;
  const controls = new URL(STOP_PATH, base);
  const draft = (operation, reach, target, generation = null, time = new Date().toISOString()) => ({
    installation: "stop-loopback", operation, reach, target, generation, time, operation_id: crypto.randomUUID()
  });
  async function submit(command, signers, extra = {}, endpoint = controls) {
    const signatures = await Promise.all(signers.map(async credential =>
      ({ key_id: credential.key_id, signature: await signGatewaySeal(credential, command) })));
    const response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json", ...extra },
      body: JSON.stringify({ command, signatures }) });
    return { code: response.status, body: await response.json() };
  }
  async function confirmation(command, result, endpoint = controls) {
    const deadline = Date.now() + 50_000;
    const generation = result.body.generation;
    while (result.code === 202 && Date.now() < deadline) {
      await sleep(30);
      const query = { ...draft("status", command.reach, command.target, generation), installation: command.installation };
      result = await submit(query, [stopper], {}, endpoint);
    }
    assert.equal(result.code, 200, JSON.stringify(result));
    assert.ok(await verifyGatewaySeal(fixtures.gateway.public_jwk, result.body.entry, result.body.signature));
    return result.body;
  }
  async function press(command, endpoint = controls) {
    return confirmation(command, await submit(command, [stopper], {}, endpoint), endpoint);
  }
  async function lift(stopped, endpoint = controls, installation = "stop-loopback") {
    const { reach, target, generation } = stopped.entry;
    const result = await submit({ ...draft("lift", reach, target, generation), installation }, [first, second], {}, endpoint);
    assert.equal(result.body.status, "lifted", JSON.stringify(result));
  }
  function job(id = "agent:run-l3", options = {}) {
    return openSession({ ...agents[id], gateway },
      id === "agent:run-l3-other" ? { ...owner, role: "role:run-lead-other" } : owner, {
        task_ref: "STOP-LOCAL", allowed_tools: [statusTool, heldTool], action_limit: 500,
        expiry: new Date(Date.now() + 300_000).toISOString(), ...options
      });
  }
  function invoke(session, tool = statusTool, payload = {}) {
    return gatewayClient(session, 30_000)("tools/call", { name: tool, arguments: payload },
      { action: { type: "invoke", capability: tool, payload } });
  }
  const allowed = result => !result.error && !result.result?.isError && !!result.result?.content;
  const unavailable = result => result.error?.data?.reason === "gateway_unavailable";
  await assert.rejects(job(), /did not open/);
  const seeded = await fetch(new URL("/__stop-test/seed-refusal", base), { method: "POST", body: "" });
  assert.equal(await seeded.json(), true);
  const init = await press(draft("stop", "all", null));
  console.log("PASS bootstrap after a prior diagnostic");
  assert.equal(init.entry.jobs_closed, 0);
  await lift(init);

  async function fixture(baseUrl, action, body) {
    const response = await fetch(new URL("/__stop-test/" + action, baseUrl),
      body === undefined ? {} : { method: "POST", body });
    return response.json();
  }

  const focused = process.env.STOP_ACCOUNTING_CASE;
  if (focused) {
    await testAccounting(focused);
  } else {
    for (const check of ["1", "2", "3", "4", "5"]) await testAccounting(check);
  }

  async function testAccounting(check) {
    if (check === "1") {
      const id = crypto.randomUUID();
      assert.ok((await fixture(base, "opening", id)).ticket);
      assert.equal(await fixture(base, "expire-job-ticket", id), 1);
      const stopped = await press(draft("stop", "job", id));
      assert.equal(stopped.entry.jobs_closed, 0, "never-opened job count");
      assert.equal(stopped.entry.uncertain_tickets, 1);
      assert.ok((await fixture(base, "closed", id)).generation);
      await lift(stopped);
    } else if (check === "2") {
      const card = await job();
      const args = { to: "approval-accounting@example.invalid", ready: true };
      const held = await invoke(card, heldTool, args);
      const approval = held.result.approval_request.id;
      await reviewApproval({ ...approver, role: owner.role }, {
        gateway, session_id: card.session_id, request_id: approval, tool: heldTool, arguments: args
      }, { show() {}, ask: () => "approve" });
      await fixture(base, "pause-proof", card.session_id);
      const awaiting = invoke(card, heldTool, args);
      try {
        let waiting = false;
        for (let tries = 0; tries < 60 && !waiting; tries += 1) {
          waiting = await fixture(base, "proof-waiting", card.session_id);
          if (!waiting) await sleep(20);
        }
        assert.ok(waiting, "Fixture should pause approved work before dispatch");
        assert.equal(await fixture(base, "expire-job-ticket", card.session_id), 1);
        const stopped = await press(draft("stop", "job", card.session_id));
        assert.equal(stopped.entry.approvals_closed, 1, "no-send approval count");
        assert.equal(stopped.entry.jobs_closed, 1);
        await fixture(base, "resume-proof", card.session_id);
        assert.equal((await awaiting).error?.data?.reason, "admission_expired");
        assert.equal(await fixture(base, "approval-closure", JSON.stringify({ job: card.session_id, approval })),
          stopped.entry.generation);
        await lift(stopped);
      } finally {
        await fixture(base, "resume-proof", card.session_id);
        await awaiting;
      }
    } else if (check === "3") {
      await fixture(base, "refuse-opening", "");
      await assert.rejects(job(), /did not open/);
      const id = await fixture(base, "refused-opening");
      assert.ok(id);
      assert.equal(await fixture(base, "opened", id), false, "staged session cleared after refusal");
    } else if (check === "4") {
      const card = await job();
      const narrow = await press(draft("stop", "job", card.session_id));
      await fixture(base, "set-solution", "solution-b");
      try {
        const wide = await press(draft("stop", "solution", "solution-b"));
        const lifted = await submit(draft("lift", "job", card.session_id, narrow.entry.generation), [first, second]);
        assert.deepEqual(lifted.body.still_held_by, [{ reach: "solution", target: "solution-b" }],
          "lift uses current assignment");
        await lift(wide);
      } finally { await fixture(base, "set-solution", "solution-a"); }
    } else if (check === "5") {
      // The regular job stop is visible to this key, but the installation-wide stop is not.
      const jobId = crypto.randomUUID();
      assert.ok((await fixture(base, "opening", jobId)).ticket);
      const all = draft("stop", "all", null);
      const allAccepted = await submit(all, [stopper]);
      assert.equal(allAccepted.code, 202);
      const pending = draft("stop", "job", jobId);
      const accepted = await submit(pending, [stopper]);
      assert.equal(accepted.code, 202);
      const narrow = await press(draft("stop", "job", crypto.randomUUID()));
      const listing = await submit(draft("list", "all", null), [jobStopper]);
      assert.deepEqual(listing.body.stops.map(row => row.confirmed).sort(), [false, true]);
      assert.ok(listing.body.stops.every(row => row.reach === "job" && row.hidden_wider_stop === true));
      assert.deepEqual(Object.keys(listing.body).sort(), ["status", "stops"]);
      await fixture(base, "expire-job-ticket", jobId);
      await lift(await confirmation(pending, accepted));
      await lift(narrow);
      await lift(await confirmation(all, allAccepted));
    } else {
      throw new Error("Unknown accounting test " + check);
    }
    console.log("PASS stop accounting case " + check);
  }

  if (!focused) {
  const independentBase = await independent.ready;
  const independentControl = new URL(STOP_PATH, independentBase);
  const independentGateway = new URL("/mcp", independentBase).href;
  const separateStop = draft("stop", "all", null);
  separateStop.installation = "stop-neighbour";
  const independentStop = await submit(separateStop, [stopper], {}, independentControl);
  assert.equal(independentStop.body.status, "stopped");
  const separateLift = draft("lift", "all", null, independentStop.body.entry.generation);
  separateLift.installation = "stop-neighbour";
  assert.equal((await submit(separateLift, [first, second], {}, independentControl)).body.status, "lifted");
  const independentJob = await openSession({ ...agents["agent:run-l3"], gateway: independentGateway }, owner,
    { task_ref: "STOP-NEIGHBOUR", allowed_tools: [statusTool], action_limit: 10,
      expiry: new Date(Date.now() + 300_000).toISOString() });

  const one = await job(undefined, { allowed_tools: [statusTool, heldTool, resetTool] });
  const otherJob = await job();
  const reserved = await job("agent:run-l3-other");
  const otherSolution = await job("agent:other-solution");
  const args = { to: "case-fixture@example.invalid", ready: true };
  const awaitingArgs = { to: "waiting-fixture@example.invalid", ready: true };
  const held = await invoke(one, heldTool, args);
  const waiting = await invoke(one, heldTool, awaitingArgs);
  const deferred = await invoke(one, resetTool, { user: "fixture-account", ready: false });
  assert.ok(deferred.result?.resume_token);
  assert.ok(waiting.result?.approval_request);
  assert.ok(held.result?.approval_request);
  await reviewApproval({ ...approver, role: owner.role }, {
    gateway, session_id: one.session_id, request_id: held.result.approval_request.id, tool: heldTool, arguments: args
  }, { show() {}, ask: () => "approve" });

  const trusted = {
    gateway_keys: { [fixtures.gatewayKeyId]: fixtures.gateway.public_jwk },
    agent_keys: { "agent:run-l3": [{ key_id: fixtures.keyId, public_jwk: fixtures.agent.public_jwk }] },
    approver_keys: { [owner.role]: [{ key_id: approver.key_id, public_jwk: approver.public_jwk }] }
  };
  const activeExport = await exportSession(owner, gateway, one.session_id);
  assert.equal(activeExport.session_state, "active");
  assert.ok((await verifyExport(activeExport, trusted)).valid);

  const checks = [
    ["job", one.session_id, [one], otherJob],
    ["agent", "agent:run-l3", [otherJob], reserved],
    ["solution", "solution-a", [reserved], otherSolution],
    ["all", null, [otherSolution], null]
  ];
  for (const [reach, target, stoppedJobs, neighbour] of checks) {
    const command = draft("stop", reach, target);
    const stopped = await press(command);
    assert.equal(stopped.status, "stopped");
    assert.equal(stopped.entry.jobs_closed, stoppedJobs.length);
    for (const session of stoppedJobs) assert.ok(unavailable(await invoke(session)));
    if (neighbour) assert.ok(allowed(await invoke(neighbour)));
    if (reach === "job") {
      assert.equal(stopped.entry.approvals_closed, 2);
      const stoppedExport = await exportSession(owner, gateway, one.session_id);
      assert.equal(stoppedExport.session_state, "stopped");
      assert.equal(stoppedExport.emergency_stop.generation, stopped.entry.generation);
      assert.ok(Number.isFinite(Date.parse(stoppedExport.emergency_stop.stopped_at)));
      assert.ok((await verifyExport(stoppedExport, trusted)).valid && (await verifyExport(activeExport, trusted)).valid);
      console.log("PASS signed stopped export and retained old export verification");
      const late = await fetch(new URL("/__stop-test/late-hold", base), { method: "POST", body: one.session_id });
      assert.deepEqual(await late.json(), { request: null, waiting: false });
      assert.ok(unavailable(await invoke(one, heldTool, args)));
      const pendingLift = draft("lift", reach, target, stopped.entry.generation);
      assert.equal((await submit(pendingLift, [first])).code, 403);
      assert.equal((await submit(pendingLift, [first, first])).code, 403);
      assert.equal((await submit(pendingLift, [first, alias])).code, 403);
      assert.equal((await submit(pendingLift, [stopper, second])).code, 403);
      assert.equal((await submit(pendingLift, [agents["agent:run-l3"], second])).code, 403);
      assert.equal((await submit(command, [stopper])).body.status, "already_stopped");
    }
    if (reach === "all") {
      await assert.rejects(job(), /did not open/);
      assert.ok(allowed(await invoke(independentJob)));
      assert.equal((await fetch(new URL("/health", base))).status, 200);
    }
    await lift(stopped);
    for (const session of stoppedJobs) assert.ok(unavailable(await invoke(session)));
    if (reach === "job") {
      assert.ok(unavailable(await invoke(one, heldTool, args)));
      const token = deferred.result.resume_token;
      const condition = { id: "reset-ready", satisfied: true };
      const resumed = await gatewayClient(one)("boundary/deferred.resume", { resume_token: token, condition },
        { action: { type: "deferred.resume", resume_token: token, condition_id: condition.id } });
      assert.ok(unavailable(resumed));
    }
    const replacement = await job();
    assert.ok(allowed(await invoke(replacement)));
    await lift(await press(draft("stop", "job", replacement.session_id)));
    console.log(JSON.stringify({ reach, jobs_closed: stopped.entry.jobs_closed, approvals_closed: stopped.entry.approvals_closed,
      neighbour: neighbour ? "allowed" : "independent gateway installation allowed" }));
  }
  assert.equal((await submit(draft("stop", "all", null), [agents["agent:run-l3"]])).code, 403);
  assert.equal((await submit(draft("stop", "all", null), [stopper], { "boundary-agent-id": "agent:run-l3" })).code, 403);
  assert.equal((await submit(draft("stop", "all", null, null, "2000-01-01T00:00:00.000Z"), [stopper])).code, 403);
  console.log("PASS control and closed-card refusal cases");

  const times = [];
  const trials = measure ? 10 : 1;
  const parallel = measure ? 200 : 4;
  for (let trial = 1; trial <= trials; trial += 1) {
    const session = await job();
    const arrival = Promise.withResolvers();
    const release = Promise.withResolvers();
    holdNext = async () => { arrival.resolve(); await release.promise; };
    const dispatched = invoke(session);
    await arrival.promise;
    const started = performance.now();
    const command = draft("stop", "job", session.session_id);
    const wave = Promise.all(Array.from({ length: parallel }, () => invoke(session)));
    const stopped = await press(command);
    const elapsed = performance.now() - started;
    release.resolve();
    assert.ok(allowed(await dispatched));
    times.push(elapsed);
    const arrivedBefore = counts.get(statusTool);
    const after = await Promise.all(Array.from({ length: parallel }, () => invoke(session)));
    assert.equal(after.filter(allowed).length, 0);
    assert.equal(counts.get(statusTool), arrivedBefore);
    assert.ok(after.every(unavailable));
    const overlapping = await wave;
    assert.ok(overlapping.every(result => unavailable(result) || allowed(result)));
    if (measure) console.log(JSON.stringify({ trial, parallel: overlapping.length, early_allowed: overlapping.filter(allowed).length,
      post_confirmation: after.length, post_confirmation_allowed: after.filter(allowed).length, confirmation_ms: Math.round(elapsed) }));
    await lift(stopped);
  }
  if (measure) {
    times.sort((a, b) => a - b);
    console.log(JSON.stringify({ median_ms: Math.round((times[4] + times[5]) / 2), slowest_ms: Math.round(times.at(-1)) }));
  }
  console.log("PASS parallel calls before and after confirmation");

  async function checkArrivals(size, tool, target, expected) {
    const before = counts.get(tool);
    let accepted = 0;
    for (let offset = 0; offset < size; offset += 80) {
      const card = await job(undefined, { allowed_tools: [resetTool], action_limit: 80,
        targets: { [resetTool]: { subject: "account", values: ["fixture-account"] } } });
      for (let index = offset; index < Math.min(size, offset + 80); index += 1) {
        const response = await invoke(card, tool, { user: target, fixture_number: index });
        if (allowed(response)) accepted += 1;
      }
    }
    assert.equal(accepted, expected);
    assert.equal(counts.get(tool) - before, expected);
    return accepted;
  }
  const offToolCount = measure ? 1272 : 1;
  const targetCount = measure ? 529 : 1;
  const offTool = await checkArrivals(offToolCount, statusTool, "fixture-account", 0);
  const offTarget = await checkArrivals(targetCount, resetTool, "other-fixture-account", 0);
  const right = await checkArrivals(targetCount, resetTool, "fixture-account", targetCount);
  console.log(JSON.stringify({ fixture: "scope-lock-counts", off_tool: [offTool, offToolCount],
    off_target: [offTarget, targetCount], right: [right, targetCount] }));

  if (measure) {
    const slow = await job();
    holdNext = () => sleep(15_000);
    const slowStarted = performance.now();
    assert.ok(allowed(await invoke(slow)));
    const slowElapsed = Math.round(performance.now() - slowStarted);
    assert.ok(slowElapsed >= 14_950);
    console.log(JSON.stringify({ slow_target_delay_ms: 15000, elapsed_ms: slowElapsed, allowed: 1 }));
  }

  const overlap = await job();
  for (const to of ["overlap-one@example.invalid", "overlap-two@example.invalid"]) {
    assert.ok((await invoke(overlap, heldTool, { to, ready: true })).result?.approval_request);
  }
  const ordinary = () => gatewayClient({ gateway, session_id: overlap.session_id })("tools/call", { name: statusTool, arguments: {} });
  const unauthenticated = await ordinary();
  const reservation = await fixture(base, "abandon", overlap.session_id);
  const narrow = draft("stop", "job", overlap.session_id);
  const wide = draft("stop", "agent", "agent:run-l3");
  const requests = await Promise.all([submit(narrow, [stopper]), submit(wide, [stopper])]);
  assert.ok(requests.every(row => row.code === 202));
  assert.equal(await fixture(base, "finish", reservation.ticket), true);
  const [narrowStop, wideStop] = await Promise.all([confirmation(narrow, requests[0]), confirmation(wide, requests[1])]);
  assert.equal(narrowStop.entry.jobs_closed, 1);
  assert.equal(narrowStop.entry.approvals_closed, 2);
  assert.ok(wideStop.entry.jobs_closed >= 1);
  assert.equal(wideStop.entry.approvals_closed, 2);
  console.log("PASS overlapping confirmations count the shared job and approvals");
  const noCredentials = await ordinary();
  assert.deepEqual(noCredentials.error, unauthenticated.error);
  console.log("PASS absent credentials receive the same refusal in each state");
  const narrowLift = await submit(draft("lift", "job", overlap.session_id, narrowStop.entry.generation), [first, second]);
  assert.deepEqual(narrowLift.body.still_held_by, [{ reach: "agent", target: "agent:run-l3" }]);
  await lift(wideStop);
  console.log("PASS lift identifies the wider stop");

  const openingId = crypto.randomUUID();
  assert.ok((await fixture(base, "opening", openingId)).ticket);
  const openingStop = await press(draft("stop", "job", openingId));
  assert.equal(openingStop.entry.jobs_closed, 0);
  assert.equal(openingStop.entry.uncertain_tickets, 1);
  assert.equal((await fixture(base, "closed", openingId)).generation, openingStop.entry.generation);
  await lift(openingStop);
  console.log("PASS expired opening closed inside and recorded as uncertain");

  const retry = await job();
  const retryArgs = { to: "retry-fixture@example.invalid", ready: true };
  const retryHeld = await invoke(retry, heldTool, retryArgs);
  await reviewApproval({ ...approver, role: owner.role }, {
    gateway, session_id: retry.session_id, request_id: retryHeld.result.approval_request.id, tool: heldTool, arguments: retryArgs
  }, { show() {}, ask: () => "approve" });
  await fixture(base, "expire-approval", retry.session_id);
  const unsent = await invoke(retry, heldTool, retryArgs);
  assert.equal(unsent.error?.data?.reason, "admission_expired");
  assert.match(unsent.error.explanation.text, /Nothing was sent/u);
  assert.equal((JSON.stringify(unsent.error).match(/Nothing was sent/gu) ?? []).length, 1);
  assert.doesNotMatch(unsent.error.explanation.text, /The call was not sent/u);
  const unsentRecord = await exportSession(owner, gateway, retry.session_id);
  const unsentVerification = await verifyExport(unsentRecord, trusted);
  assert.ok(unsentVerification.valid && unsentVerification.outcome_unknown.length === 0);
  assert.equal(unsentVerification.approvals_without_use.length, 1);
  assert.ok(allowed(await invoke(retry, heldTool, retryArgs)));
  assert.ok((await verifyExport(await exportSession(owner, gateway, retry.session_id), trusted)).valid);
  console.log("PASS expired admission is recorded unsent and its approval works on a fresh admission");

  const learner = await job(undefined, { allowed_tools: [learningTool] });
  const learnedArgs = { to: "learn-fixture@example.invalid", ready: true };
  const teachHold = await invoke(learner, learningTool, learnedArgs);
  assert.ok(teachHold.result?.approval_request);
  await reviewApproval({ ...approver, role: owner.role }, {
    gateway, session_id: learner.session_id, request_id: teachHold.result.approval_request.id,
    tool: learningTool, arguments: learnedArgs
  }, { show() {}, ask: () => "approve" });
  await fixture(base, "expire-approval", learner.session_id);
  assert.equal((await invoke(learner, learningTool, learnedArgs)).error.data.reason, "admission_expired");
  const peer = await job(undefined, { allowed_tools: [learningTool] });
  assert.ok((await invoke(peer, learningTool, learnedArgs)).result?.approval_request);
  assert.ok(allowed(await invoke(learner, learningTool, learnedArgs)));
  const next = await job(undefined, { allowed_tools: [learningTool] });
  assert.ok(allowed(await invoke(next, learningTool, learnedArgs)));
  console.log("PASS target learning follows a dispatched approval only");

  const gatewayRegistry = { bad: { person: "operator-gateway", purpose: "stop", reaches: ["all"],
    public_jwk: fixtures.gateway.public_jwk }, stopper: registry.stopper };
  assert.deepEqual([...enrolledStopKeys({ BOUNDARY_STOP_KEYS: JSON.stringify(gatewayRegistry),
    GATEWAY_ED25519_KEY_ID: fixtures.gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: fixtures.gateway.private_jwk },
  { identities: {} }).keys()], ["stopper"]);
  console.log("PASS gateway signing key excluded from enrollment");

  const assignment = await fixture(base, "move", crypto.randomUUID());
  assert.equal(assignment.reason, "solution_change_requires_closed_jobs");
  console.log("PASS reassignment refused while a job remains open");

  const capped = [];
  for (let index = 0; index < 16; index += 1) capped.push(await press(draft("stop", "job", crypto.randomUUID())));
  const listed = await submit(draft("list", "all", null), [stopper]);
  assert.equal(listed.body.stops.filter(row => row.reach === "job").length, 16);
  assert.equal(listed.body.stops.every(row => row.confirmed && row.jobs === 0), true);
  assert.equal((await submit(draft("stop", "job", crypto.randomUUID()), [stopper])).body.status, "preemptive_job_limit");
  for (const item of capped) await lift(item);
  console.log("PASS authenticated listing and finite nonexistent-job stop budget");

  const auditBefore = (await fixture(base, "audit")).length;
  const countBefore = (await fixture(base, "stats")).refusals.unauthorised_control ?? 0;
  const unverifiable = draft("stop", "all", null);
  for (let index = 0; index < 120; index += 1) {
    const invalid = { ...stopper, private_jwk: index % 2 ? agentC.private_jwk : agentB.private_jwk };
    assert.equal((await submit(unverifiable, [invalid])).code, 403);
  }
  assert.equal((await fixture(base, "stats")).refusals.unauthorised_control - countBefore, 120);
  assert.equal((await fixture(base, "audit")).length - auditBefore, 0);
  assert.equal((await submit(draft("stop", "all", null, null, "2000-01-01T00:00:00.000Z"), [stopper])).code, 403);
  assert.equal((await submit({ ...unverifiable, reach: "invalid" }, [stopper])).code, 403);
  assert.equal((await fixture(base, "audit")).length - auditBefore, 2);
  console.log(JSON.stringify({ unauthenticated_count: 120, unauthenticated_new_rows: 0, known_new_rows: 2 }));

  const lost = await fixture(independentBase, "abandon", independentJob.session_id);
  assert.ok(lost.ticket);
  // Tear down the runtime with an admitted ticket and no call to finish.
  await independent.dispose();
  independent = new Miniflare(independentConfig);
  const recoveredBase = await independent.ready;
  const recoveredControl = new URL(STOP_PATH, recoveredBase);
  const lossCommand = { ...draft("stop", "all", null), installation: "stop-neighbour" };
  const initial = await submit(lossCommand, [stopper], {}, recoveredControl);
  assert.equal(initial.code, 202);
  const statusQuery = { ...draft("status", "all", null, initial.body.generation), installation: "stop-neighbour" };
  const beforeReads = (await fixture(recoveredBase, "audit")).length;
  for (let index = 0; index < 3; index += 1) assert.equal((await submit(statusQuery, [stopper], {}, recoveredControl)).code, 202);
  assert.equal((await fixture(recoveredBase, "audit")).length, beforeReads);
  let auto;
  for (let index = 0; index < 100 && !auto; index += 1) {
    await sleep(100);
    auto = (await fixture(recoveredBase, "audit")).find(row => row.entry.operation_id === lossCommand.operation_id && row.status === "stopped");
  }
  assert.equal(auto?.entry.uncertain_tickets, 1);
  assert.equal(auto.entry.jobs_closed, 1);
  assert.equal(await fixture(recoveredBase, "expired-dispatch", lost.ticket), true);
  const recovered = await confirmation(lossCommand, await submit(statusQuery, [stopper], {}, recoveredControl), recoveredControl);
  await lift(recovered, recoveredControl, "stop-neighbour");
  console.log(JSON.stringify({ recovered_after_runtime_restart: true, uncertain_tickets: 1,
    late_dispatches: 0, further_presses: 0, status_reads_without_audit_writes: 3, lifted: true }));

  const recoveredGateway = new URL("/mcp", recoveredBase).href;
  const capacityJob = await openSession({ ...agents["agent:run-l3"], gateway: recoveredGateway }, owner, {
    task_ref: "STOP-CAPACITY", allowed_tools: [statusTool], action_limit: 500,
    expiry: new Date(Date.now() + 300_000).toISOString()
  });
  const expiredJob = await fixture(recoveredBase, "abandon", capacityJob.session_id);
  assert.ok(expiredJob.ticket);
  await sleep(5_050);
  const arrivals = counts.get(statusTool);
  assert.equal((await fixture(recoveredBase, "stats")).expiredTickets, 1);
  assert.equal(await fixture(recoveredBase, "expired-dispatch", expiredJob.ticket), true);
  assert.equal(counts.get(statusTool), arrivals);
  console.log("PASS an expired ticket still present in storage could not dispatch");
  const finishedCounts = measure ? [0, 1000, 100000] : [0, 2];
  const openJobs = measure ? 1000 : 3;
  const samples = measure ? 21 : 1;
  let previous = 0;
  for (const finished of finishedCounts) {
    const stats = await fixture(recoveredBase, "seed", JSON.stringify({
      open: finished === 0 ? openJobs - 1 : 0, finished: finished - previous, offset: previous
    }));
    assert.equal(stats.expired, finished);
    assert.equal(stats.jobs - stats.expired, openJobs);
    const starts = [];
    for (let index = 0; index < samples; index += 1) {
      const started = performance.now();
      const admission = await fixture(recoveredBase, "abandon", capacityJob.session_id);
      starts.push(performance.now() - started);
      assert.ok(admission.ticket);
      assert.equal(await fixture(recoveredBase, "finish", admission.ticket), true);
    }
    starts.sort((a, b) => a - b);
    assert.ok(allowed(await invoke(capacityJob)));
    if (measure) console.log(JSON.stringify({ finished, open: openJobs, per_admission_ms: Number(starts[10].toFixed(3)),
      samples: starts.length, sqlite_bytes: stats.bytes }));
    previous = finished;
  }
  assert.equal((await fixture(recoveredBase, "stats")).expired, finishedCounts.at(-1));
  const capacityStop = { ...draft("stop", "all", null), installation: "stop-neighbour" };
  const loadStopped = await press(capacityStop, recoveredControl);
  assert.equal(loadStopped.entry.jobs_closed, openJobs);
  assert.equal(loadStopped.entry.uncertain_tickets, 1);
  assert.ok(unavailable(await invoke(capacityJob)));
  await lift(loadStopped, recoveredControl, "stop-neighbour");
  const cleaned = await fixture(recoveredBase, "stats");
  assert.equal(cleaned.expired, 0);
  assert.equal(cleaned.jobs, 0);
  console.log(JSON.stringify({ finished_rows_retained: cleaned.expired, jobs_closed_under_load: openJobs,
    jobs_after_stop: cleaned.jobs, sqlite_bytes_after_prune: cleaned.bytes }));

  const probe = await job();
  for (const loss of ["missing", "unreadable"]) {
    const response = await fetch(new URL("/__stop-test/loss", base), { method: "POST", body: loss });
    assert.equal(response.status, 204);
    assert.ok(unavailable(await invoke(probe)));
    const restart = await submit(draft("stop", "all", null), [stopper]);
    assert.equal(restart.body.status, "stop_state_unavailable");
    console.log("PASS state " + loss + " fails closed");
  }
  const audit = await (await fetch(new URL("/__stop-test/audit", base))).json();
  for (const status of ["unauthorised_control", "two_people_required", "already_stopped", "control_clock_skew"]) {
    assert.ok(audit.some(row => row.entry.status === status), status);
  }
  const totals = (await fixture(base, "stats")).refusals;
  for (const reason of ["job_closed", "reach_stopped", "stop_state_unavailable"]) assert.ok(totals[reason] > 0, reason);
  for (const item of audit) assert.ok(await verifyGatewaySeal(fixtures.gateway.public_jwk, item.entry, item.signature));
  assert.ok(!JSON.stringify(audit).includes(args.to));
  console.log("PASS verified " + audit.length + " signed control and refusal records");
  }
} finally {
  await independent.dispose();
  await runtime.dispose();
  await new Promise(done => fake.close(done));
}
