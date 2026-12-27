import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";

const [major, minor] = process.versions.node.split(".").map(Number);
const require = createRequire(import.meta.url);
if (major < 22 || major === 22 && minor < 19) {
  console.error("Node.js 22.19.0 or later is required. Install it from nodejs.org and reopen PowerShell.");
  process.exitCode = 1;
} else {
  const missing = ["@modelcontextprotocol/sdk/client/index.js", "esbuild", "miniflare", "yaml", "@open-policy-agent/opa-wasm"]
    .filter(name => { try { require.resolve(name); return false; } catch { return true; } });
  const opa = spawnSync(process.env.OPA_BIN ?? "opa", ["version"], { stdio: "ignore", windowsHide: true });
  if (missing.length) console.error("Missing installed packages: " + missing.join(", ") + ". Run npm.cmd ci from the checkout on Windows.");
  if (opa.status !== 0) console.error("OPA is unavailable. Install the OPA command-line tool from openpolicyagent.org and add it to PATH, or set OPA_BIN.");
  if (missing.length || opa.status !== 0) process.exitCode = 1;
  else await (await import("../test/approvals/demo.mjs")).demo();
}
