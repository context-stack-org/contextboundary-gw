import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);
const root = fileURLToPath(new URL("../..", import.meta.url));
const launcher = "examples/ams-ticket-change/run-local.mjs";
const options = { cwd: root, env: { ...process.env, WRANGLER_SEND_METRICS: "false" }, timeout: 60_000 };

test("the local example runs with today’s date and a context date one year later", async () => {
  const nextYear = new Date();
  nextYear.setUTCFullYear(nextYear.getUTCFullYear() + 1);
  for (const flags of [[], ["--context-date", nextYear.toISOString()]]) {
    const { stdout } = await exec(process.execPath, [launcher, ...flags], options);
    assert.match(stdout, /Local fixture validation time: .+; maximum age: 72h/);
    if (flags.length) assert.ok(stdout.includes(nextYear.toISOString()));
    assert.match(stdout, /\[PASS\].*context fresh/);
    assert.match(stdout, /\[ALLOW\] Flow A/);
    assert.match(stdout, /\[APPROVE\] Flow B/);
    assert.match(stdout, /\[DENY\] Flow C/);
    assert.equal(stdout.match(/^\[VERIFY\]/gm)?.length, 4);
  }
});

test("the local example stops before session start when the context is stale", async () => {
  await assert.rejects(exec(process.execPath, [launcher, "--stale"], options), error => {
    assert.equal(error.code, 2);
    assert.match(error.stdout, /\[BLOCK\] freshness: 720h old, max 72h/);
    assert.doesNotMatch(error.stdout, /Session start|\[VERIFY\]/);
    return true;
  });
});
