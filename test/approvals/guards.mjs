import { spawn } from "node:child_process";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const runScript = resolve(root, "test/approvals/run.mjs");
const GUARD_TIMEOUT_MS = 90_000;

async function replaceExact(filePath, target, replacement, guardName) {
  const source = await readFile(filePath, "utf8");
  const first = source.indexOf(target);
  if (first === -1) {
    throw new Error(`Guard "${guardName}": expected source text not found in ${filePath}:\n${target}`);
  }
  if (source.indexOf(target, first + 1) !== -1) {
    throw new Error(`Guard "${guardName}": expected source text matched more than once in ${filePath}:\n${target}`);
  }
  await writeFile(filePath, source.slice(0, first) + replacement + source.slice(first + target.length));
}

const formatScenario = id => "S-APR-" + String(id).padStart(2, "0");

async function exposeSharedApprovalStorage(dir) {
  const file = resolve(dir, "src/intent/approvals.js");
  await replaceExact(
    file,
    "const previous = async txn => [...(await txn.list({ prefix })).values()];",
    "const sharedApprovals = new Map();\nconst previous = async txn => [...sharedApprovals.values(), ...(await txn.list({ prefix })).values()];",
    "another-session"
  );
  await replaceExact(
    file,
    "await txn.put(key(row.request_id), { ...row, statement });",
    "{ const updated = { ...row, statement }; sharedApprovals.set(row.request_id, updated); await txn.put(key(row.request_id), updated); }",
    "another-session"
  );
  await replaceExact(
    file,
    "await txn.put(key(row.request_id), { ...row, used: true });",
    "{ const usedRow = { ...row, used: true }; sharedApprovals.set(row.request_id, usedRow); await txn.put(key(row.request_id), usedRow); }",
    "another-session"
  );
}

const guards = [
  {
    name: "reuse",
    expectedScenario: 2,
    description: "Approval can be reused (row.used check and write removed)",
    async mutate(dir) {
      const file = resolve(dir, "src/intent/approvals.js");
      await replaceExact(
        file,
        'if (statement?.decision !== "approve" || row.used || row.session_id !== session_id',
        'if (statement?.decision !== "approve" || row.session_id !== session_id',
        "reuse"
      );
      await replaceExact(
        file,
        "await txn.put(key(row.request_id), { ...row, used: true });",
        "/* guard: reuse */",
        "reuse"
      );
    }
  },
  {
    name: "changed-arguments",
    expectedScenario: 3,
    description: "Changed arguments accepted (action_hash ignored in sameCall)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/approvals.js"),
        "const sameCall = (a, b) => a.agent_id === b.agent_id && a.action_hash === b.action_hash;",
        "const sameCall = (a, b) => a.agent_id === b.agent_id;",
        "changed-arguments"
      );
    }
  },
  {
    name: "another-session",
    expectedScenario: 5,
    description: "Approval leaks across sessions (session_id check removed and shared map simulates cross-session storage)",
    async mutate(dir) {
      await exposeSharedApprovalStorage(dir);
      const file = resolve(dir, "src/intent/approvals.js");
      await replaceExact(
        file,
        'if (statement?.decision !== "approve" || row.used || row.session_id !== session_id',
        'if (statement?.decision !== "approve" || row.used',
        "another-session"
      );
    }
  },
  {
    name: "expiry",
    expectedScenario: 6,
    description: "Expired approval accepted (end_time check removed)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/approvals.js"),
        "if (now >= Date.parse(statement.end_time)) continue;",
        "/* guard: expiry */",
        "expiry"
      );
    }
  },
  {
    name: "agent-key-approver",
    expectedScenario: 10,
    description: "Agent key accepted as approver (exclusion removed in keyForGateway)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/audit/approval-proof.js"),
        "return key && !registered.some(list => Array.isArray(list) && list.some(entry => canonicalKey(entry.public_jwk?.x) === key.x)) ? key : null;",
        "return key;",
        "agent-key-approver"
      );
    }
  },
  {
    name: "unnamed-rule",
    expectedScenario: 12,
    description: "Approval covers an unnamed extra rule (sameRules check removed)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/approvals.js"),
        "const current = (row, hash, matches) => row.policy_hash === hash && eligible(matches) && sameRules(row.rules, matchedIds(matches));",
        "const current = (row, hash, matches) => row.policy_hash === hash && eligible(matches);",
        "unnamed-rule"
      );
    }
  },
  {
    name: "deny-rule-ignored",
    expectedScenario: 13,
    description: "Deny session rule ignored when a step_up rule also matches",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/session.js"),
        'function matchSessionRule(rules, trace, capability) {\n  const matches = collectSessionRules(rules, trace, capability);\n  const match = matches.find(({ rule }) => rule.outcome === "deny") ?? matches[0];\n  return match ? { ...match, matches } : null;\n}',
        'function matchSessionRule(rules, trace, capability) {\n  const all = collectSessionRules(rules, trace, capability);\n  const nonDeny = all.filter(({ rule }) => rule.outcome !== "deny");\n  const matches = nonDeny.length ? nonDeny : all;\n  const match = matches[0];\n  return match ? { ...match, matches } : null;\n}',
        "deny-rule-ignored"
      );
    }
  },
  {
    name: "another-agent",
    expectedScenario: 17,
    description: "Approval used by another agent (agent_id check removed in sameCall)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/approvals.js"),
        "const sameCall = (a, b) => a.agent_id === b.agent_id && a.action_hash === b.action_hash;",
        "const sameCall = (a, b) => a.action_hash === b.action_hash;",
        "another-agent"
      );
    }
  },
  {
    name: "changed-policy",
    expectedScenario: 18,
    description: "Approval survives a policy change (policy_hash check removed in current)",
    async mutate(dir) {
      await replaceExact(
        resolve(dir, "src/intent/approvals.js"),
        "const current = (row, hash, matches) => row.policy_hash === hash && eligible(matches) && sameRules(row.rules, matchedIds(matches));",
        "const current = (row, hash, matches) => eligible(matches) && sameRules(row.rules, matchedIds(matches));",
        "changed-policy"
      );
    }
  }
];

async function copySource(targetDir) {
  await mkdir(targetDir, { recursive: true });
  for (const part of ["src", "scripts/compile-policy.mjs", "policy/egress-detectors.json"]) {
    await mkdir(resolve(targetDir, part, ".."), { recursive: true });
    await cp(resolve(root, part), resolve(targetDir, part), { recursive: true });
  }
}

function runApprovalSuite(sourceDir) {
  return new Promise(resolvePromise => {
    const started = Date.now();
    const child = spawn(process.execPath, [runScript], {
      cwd: root,
      env: { ...process.env, APPROVAL_GUARDS_SOURCE: sourceDir },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, GUARD_TIMEOUT_MS);
    child.once("error", error => { stderr += error.message + "\n"; });
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolvePromise({ code: code ?? 1, signal, timedOut, ms: Date.now() - started, stdout, stderr });
    });
  });
}

function parsePassedScenarios(stdout) {
  return [...stdout.matchAll(/^S-APR-(\d{2}) PASS$/gm)].map(match => Number(match[1]));
}

function checkGuardResult(entry, result) {
  const expectedScenario = formatScenario(entry.expectedScenario);
  const expectedPassed = Array.from({ length: entry.expectedScenario - 1 }, (_, i) => i + 1);
  const actualPassed = parsePassedScenarios(result.stdout);
  const markedAssertion = result.stderr.split(/\r?\n/u).includes(expectedScenario + " ASSERTION FAILED");
  const hasLaterOutput = /Approval storage, concurrency, command and export checks passed\./u.test(result.stdout);
  const earlierMatched =
    actualPassed.length === expectedPassed.length &&
    expectedPassed.every((id, idx) => actualPassed[idx] === id);

  if (!result.timedOut && result.code !== 0 && markedAssertion && earlierMatched && !hasLaterOutput) {
    return { ok: true };
  }

  let actualSummary;
  if (result.timedOut) {
    actualSummary = `timed out after ${GUARD_TIMEOUT_MS}ms`;
  } else if (result.code === 0) {
    actualSummary = `suite unexpectedly passed (exit 0)`;
  } else {
    const failedAt = actualPassed.length === 0
      ? "before S-APR-01"
      : hasLaterOutput
        ? "after S-APR-18"
        : `at ${formatScenario(actualPassed.at(-1) + 1)}`;
    const firstErr = result.stderr.trim().split(/\r?\n/u).find(line => line.trim()) ?? "(no stderr)";
    actualSummary = `exit ${result.code}, failed ${failedAt}, expectedAssertion=${markedAssertion}, firstError=${firstErr}`;
  }

  return {
    ok: false,
    expected: `non-zero exit with AssertionError at ${expectedScenario} after ${expectedPassed.length ? expectedPassed.map(formatScenario).join(", ") : "none"} passed`,
    actual: actualSummary
  };
}

const workDir = resolve(tmpdir(), "approval-guards-" + crypto.randomUUID());
let failed = false;

try {
  await mkdir(workDir, { recursive: true });

  // 1. Validate every mutation target before running tests so stale snippets fail clearly.
  const entries = [
    { name: "unbroken" },
    { name: "shared-storage control", setup: exposeSharedApprovalStorage },
    ...guards
  ];
  const prepared = [];
  for (const entry of entries) {
    const dir = resolve(workDir, entry.name);
    await copySource(dir);
    if (entry.setup) await entry.setup(dir);
    if (entry.mutate) await entry.mutate(dir);
    prepared.push({ ...entry, dir });
  }

  // 2. Run unbroken control first, then all broken copies.
  const startedAll = Date.now();
  for (const entry of prepared) {
    const result = await runApprovalSuite(entry.dir);
    const secs = (result.ms / 1000).toFixed(1);
    if (!entry.mutate) {
      if (!result.timedOut && result.code === 0) {
        console.log(`PASS ${entry.name} (${secs}s)`);
      } else {
        failed = true;
        console.error(`FAIL ${entry.name} unexpectedly failed (exit ${result.code}, timedOut=${result.timedOut}, ${secs}s):\n${result.stderr || result.stdout}`);
      }
      continue;
    }
    const check = checkGuardResult(entry, result);
    if (check.ok) {
      console.log(`PASS guard caught ${entry.name} at ${formatScenario(entry.expectedScenario)} (${secs}s)`);
    } else {
      failed = true;
      console.error(`FAIL guard ${entry.name} (${secs}s)\n  expected: ${check.expected}\n  actual:   ${check.actual}`);
    }
  }
  console.log(`Total approval-guards time: ${((Date.now() - startedAll) / 1000).toFixed(1)}s`);
} finally {
  await rm(workDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
}

if (failed) process.exitCode = 1;
