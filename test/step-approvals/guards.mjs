import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = fileURLToPath(new URL("../..", import.meta.url));

const guards = [
  ["empty declaration", "subject-policy", 'if (hasApprovals && !policy.approval_rules.length && !hasSubjects)', 'if (false)', true],
  ["unique rule IDs", "subject-policy", 'if (!nonEmptyString(rule?.id) || ruleIds.has(rule.id))\n      throw new Error("Approval', 'if (!nonEmptyString(rule?.id))\n      throw new Error("Approval', true],
  ["one rule subject per tool", "subject-policy", 'for (const capability of rule.capabilities) assignSubject(subjectForCapability, capability, subject.id);', '/* isolated guard mutation */', true],
  ["always matches", "step-approval", 'rule.when === "always" ? "step_approval"', 'false ? "step_approval"', false],
  ["deny precedence", "session", 'earlierMatches.find(({ rule }) => rule.outcome === "deny") ?? matches[0]', 'stepMatches[0] ?? earlierMatches.find(({ rule }) => rule.outcome === "deny") ?? matches[0]', false],
  ["approval deferred until ready", "session", 'evaluated.ordinary.decision === "allow" && !deferredCondition(action)', 'evaluated.ordinary.decision === "allow"', false],
  ["all matching rules in approval", "session", 'rules: evaluated.matches.map(({ rule }) => rule.id)', 'rules: evaluated.matches.filter(match => !match.step).map(({ rule }) => rule.id)', false],
  ["authorized card capability", "targets", '!envelope.authorized.capabilities.includes(capability) || !subject', '!subject', false],
  ["card and rules use one subject", "targets", '(expected && expected !== subject.id) || !Object', '!Object', false],
  ["target membership", "targets", 'onCard: list.tags.includes(digest)', 'onCard: true', false],
  ["no implicit card amendment", "session", 'decision: "deny", rule_id: "R3", reason, obligation: null, obligations: [],\n      ...(reason === "envelope_violation:target"', 'decision: current.envelope.amendment_policy ? "approve" : "deny", rule_id: "R3", reason, obligation: null, obligations: [],\n      ...(reason === "envelope_violation:target"', false],
  ["explicit off-card exception", "session", '&& policyData.approval_rules?.some(rule => offCardMatches(rule, candidate, target))', '&& false', false],
  ["declared target shape", "subject-values", '|| outsideWhitespace.test(raw)', '', false],
  ["alternate recipient absent", "subject-values", ' || !absentPathsClear(action, subject)', '', false],
  ["invisible format character", "subject-values", ' || (managed && formatCharacters.test(raw))', '', false],
  ["new-target approval requirement", "step-approval", 'rule.when === "new_target" && !knownAt(subject, rule)', 'false', false],
  ["knowledge isolated by role", "subject", 'canonicalize(["known", capability, role])', 'canonicalize(["known", capability])', false],
  ["knowledge isolated by tool", "subject", 'canonicalize(["known", capability, role])', 'canonicalize(["known", role])', false],
  ["only matching new-target approval learns", "subject", 'learnedAt: teachesTarget ? Date.parse(approval.time) : undefined', 'learnedAt: approval ? Date.parse(approval.time) : undefined', false],
  ["inclusive known window", "step-approval", 'subject.decidedAt <= subject.lastApprovedAt', 'subject.decidedAt < subject.lastApprovedAt', false],
  ["known write failure stops dispatch", "subject-ledger", 'return { subjectWriteFailed: true, approvalSpent: Boolean(result.approval),', 'return { ...result, ignoredFailure: true,', false],
  ["targets excluded from frozen state", "targets", 'envelope.authorized.targets = { commitment };', 'envelope.authorized.targets = { commitment, lists };', false],
  ["empty target values", "targets", ' || !entry.values.length', '', false],
  ["known read failure denies", "subject-ledger", 'await txn.get(knownKey) : undefined', 'await (async () => txn.get(knownKey))().catch(() => undefined) : undefined', false],
  ["deferred target arguments protected at rest", "session", '? { sealed_action: await sealDeferred(action, this.env.BOUNDARY_SUBJECT_KEY, state.envelope.session_id, token) }', '? { action }', false],
  ["target case follows the subject", "subject-values", 'match === "ascii_case_insensitive" ? raw.replace', 'false ? raw.replace', false],
  ["Unicode target visibly marked", "../connector/approver.mjs", 'return code <= 0x7f ? character : character +', 'return true ? character : character +', false]
];

async function test(name, file, before, after, compiler) {
  const temp = await mkdtemp(resolve(tmpdir(), "step-guard-"));
  try {
    const paths = ["src", "connector", "scripts", "policy"];
    if (compiler) paths.push("test/step-approvals");
    for (const folder of paths) await cp(resolve(root, folder), resolve(temp, folder), { recursive: true });
    const path = file.startsWith("../") ? resolve(temp, file.slice(3)) : resolve(temp, "src/intent", file + ".js");
    const source = await readFile(path, "utf8");
    assert.equal(source.split(before).length, 2, name + " expected exactly one isolated change");
    await writeFile(path, source.replace(before, after));
    try {
      await run(process.execPath, [resolve(compiler ? temp : root, "test/step-approvals",
        compiler ? "compiler.mjs" : "run.mjs")], {
        cwd: root, windowsHide: true, timeout: 65_000, env: { ...process.env, STEP_GUARDS_SOURCE: temp }
      });
    } catch (error) {
      assert.match(error.stderr, /AssertionError/u, name + " failed outside an assertion: " + error.stderr);
      return "PASS caught " + name;
    }
    assert.fail("Test did not catch " + name);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

await run(process.execPath, [resolve(root, "test/step-approvals/compiler.mjs")], { cwd: root });
await run(process.execPath, [resolve(root, "test/step-approvals/run.mjs")], { cwd: root });
console.log("PASS unmodified compiler and integration scenarios");
for (let index = 0; index < guards.length; index += 4) {
  const results = await Promise.allSettled(guards.slice(index, index + 4).map(args => test(...args)));
  for (const result of results) {
    if (result.status === "rejected") throw result.reason;
    console.log(result.value);
  }
}
console.log(guards.length + " isolated mutations caught.");
