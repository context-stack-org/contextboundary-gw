import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const scratch = await mkdtemp(resolve(tmpdir(), "subject-guards-"));
const run = fileURLToPath(new URL("./run.mjs", import.meta.url));
const guards = [
  ["subject ignored", 3, "src/intent/subject.js", [
    ["env.INTENT_SUBJECTS.getByName(key).decide", 'env.INTENT_SUBJECTS.getByName("all-subjects").decide']
  ]],
  ["foreign session ignored", 2, "src/intent/session.js", [
    ["findSubjectTrigger(rule, subject.history, action.capability, subject.decidedAt)",
      "findSubjectTrigger(rule, subject.history.filter(entry => entry.sessionTag === subject.sessionTag), action.capability, subject.decidedAt)"]
  ]],
  ["window ignored", 6, "src/intent/subject-ledger.js", [
    ["entry.decidedAt < since || entry.decidedAt > decidedAt", "entry.decidedAt > decidedAt"]
  ]],
  ["reverse order ignored", 5, "src/intent/subject-ledger.js", [
    ["\n    || rule.any_order === true && rule.then.includes(previous) && rule.first.includes(current)", ""]
  ]],
  ["unreadable subject allowed", 8, "src/intent/session.js", [
    ['if (subject?.reason && !sessionMatches', 'if (subject?.reason && subject.reason !== "subject_unreadable" && !sessionMatches']
  ]],
  ["held action counted", 11, "src/intent/subject-ledger.js", [
    ['result.decision === "allow" || result.decision === "modify"', 'result.decision === "allow" || result.decision === "modify" || result.decision === "step_up"']
  ]],
  ["read and write separated without ordering", 13, "src/intent/subject-ledger.js", [
    ["      await earlier;", ""],
    ["        await txn.put(key, row);", ""],
    ['            if (!await txn.get(key)) throw new Error("Subject reservation expired before completion");', ""]
  ]],
  ["session-only approval accepted for mixed match", 17, "src/intent/approvals.js", [
    ["sameRules(row.rules, matchedIds(matches));", "sameRules(row.rules, matchedIds(matches.filter(match => !match.subject)));"]
  ]],
  ["verifier only accepts then", 25, "src/audit/replay.js", [
    ["(subject.then.includes(capability) || subject.any_order === true && subject.first.includes(capability))",
      "subject.then.includes(capability)"]
  ]]
];

try {
  for (const [label, number, path, changes] of guards) {
    const isolated = resolve(scratch, String(number));
    for (const part of ["src", "scripts/compile-policy.mjs", "policy/egress-detectors.json"]) {
      await mkdir(resolve(isolated, part, ".."), { recursive: true });
      await cp(resolve(root, part), resolve(isolated, part), { recursive: true });
    }
    const file = resolve(isolated, path);
    let code = (await readFile(file, "utf8")).replaceAll("\r\n", "\n");
    for (const [before, after] of changes) {
      assert.equal(code.split(before).length, 2, "Guard target changed: " + label);
      code = code.replace(before, after);
    }
    await writeFile(file, code);
    const result = spawnSync(process.execPath, [run, String(number)], {
      env: { ...process.env, SUBJECT_GUARDS_SOURCE: isolated }, encoding: "utf8", timeout: 45000, windowsHide: true
    });
    const id = "S-SUB-" + String(number).padStart(2, "0");
    assert.equal(result.status, 1, label + "\n" + result.stdout + result.stderr);
    assert.match(result.stderr, new RegExp(id + " "));
    assert.match(result.stderr, /AssertionError/);
    assert.ok(!result.stdout.includes(id + " PASS"));
    console.log("PASS " + id + " caught " + label);
  }
} finally {
  await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}
