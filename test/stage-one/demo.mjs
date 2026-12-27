import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { parse, stringify } from "yaml";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { verifyExport } from "../../src/audit/session-record.js";
import { policyArtifactHash } from "../../src/audit/receipts.js";
import { exportSession, openSession, setup } from "../../connector/owner.mjs";
import { makePrivateDirectory, privateJson, writePrivate } from "../../connector/private-files.mjs";
import { createEphemeralR6Fixtures, thirdPartyPublicKeys } from "../helpers/r6.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
export const owner = {
  role: "role:run-lead-apac", bootstrap_key: randomUUID(), export_key: randomUUID(),
  sources: ["mcp:self"], endpoints: ["primary"], egress_tier: "II", autonomy_tier: "T3"
};
const reset = "reset-user-password";
const mfa = "change-mfa-device";
export const tools = [reset, mfa];
const fakeUser = "example-account-only";
export const toolErrorFixture = { isError: true, content: [{ type: "text", text: "Tool rejected the fake request." }] };
export const privateAnswerFixture = "token_fixture_only_123456";
const calls = new Map(tools.map(tool => [tool, 0]));

export function fakeSupport(mode, counter = calls, beforeReply) {
  return createServer(async (req, res) => {
    const parts = [];
    for await (const part of req) parts.push(part);
    const { id, method, params } = JSON.parse(Buffer.concat(parts).toString());
    res.setHeader("content-type", "application/json");
    let result;
    if (method === "tools/list") {
      result = { tools: tools.map(name => ({ name, inputSchema: { type: "object", properties: { user: { type: "string" } } } })) };
    } else if (method === "tools/call" && counter.has(params.name)) {
      counter.set(params.name, counter.get(params.name) + 1);
      if (beforeReply) await beforeReply(params.name);
      if (mode === "no-response") { req.socket.destroy(); return; }
      if (mode === "unreadable") { res.end("<html>Unreadable tool answer</html>"); return; }
      if (mode === "cut-off") {
        res.writeHead(200, { "content-length": 100, connection: "close" });
        res.end('{"jsonrpc":');
        return;
      }
      if (mode === "rpc-error") {
        res.writeHead(502);
        res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: "private tool error fixture" } }));
        return;
      }
      if (mode === "tool-error") result = toolErrorFixture;
      else if (mode === "private-answer") result = { content: [{ type: "text", text: privateAnswerFixture }] };
      else result = { content: [{ type: "text", text: params.name === reset ? "Password reset completed." : "MFA device changed." }] };
    } else { res.writeHead(400).end(); return; }
    res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
  });
}

export async function compiledWorker(scratch, source, adapter = false, answerDetector = false, policyFixture = "p-session.yaml", wrapper = null, editPolicy = null) {
  for (const part of ["src", "scripts/compile-policy.mjs", "policy/egress-detectors.json"]) {
    await mkdir(resolve(scratch, part, ".."), { recursive: true });
    await cp(resolve(source, part), resolve(scratch, part), { recursive: true });
  }
  const policyPath = resolve(scratch, "policy/boundary-policy.yaml");
  await cp(resolve(root, "test/conformance/fixtures", policyFixture), policyPath);
  if (answerDetector || editPolicy) {
    const policy = parse(await readFile(policyPath, "utf8"));
    if (answerDetector) policy.egress_detectors = [{ id: "det:test-answer", match: "credential-patterns", min_tier: "I" }];
    editPolicy?.(policy);
    await writeFile(policyPath, stringify(policy));
  }
  const yaml = import.meta.resolve("yaml");
  const compiler = resolve(scratch, "scripts/compile-policy.mjs");
  const script = (await readFile(compiler, "utf8")).replace('"yaml"', JSON.stringify(yaml));
  await writeFile(compiler, script);
  execFileSync(process.execPath, [compiler], { cwd: scratch, stdio: "pipe", windowsHide: true });
  const wasmName = "policy.wasm";
  if (adapter) await cp(resolve(root, "test/stage-one/adapter.mjs"), resolve(scratch, "src/adapter.mjs"));
  if (wrapper) await cp(resolve(root, wrapper), resolve(scratch, "src/adapter.mjs"));
  const output = await build({
    absWorkingDir: root, entryPoints: [resolve(scratch, (adapter || wrapper) ? "src/adapter.mjs" : "src/worker.js")], bundle: true, write: false, format: "esm", external: ["cloudflare:workers"],
    nodePaths: [resolve(root, "node_modules")], plugins: [{ name: "policy-wasm", setup(builder) {
      builder.onResolve({ filter: /policy[.]wasm$/ }, () => ({ path: "./" + wasmName, external: true }));
    } }]
  });
  return {
    modules: [
      { type: "ESModule", path: resolve(scratch, "worker.mjs"), contents: output.outputFiles[0].text },
      { type: "CompiledWasm", path: resolve(scratch, wasmName), contents: await readFile(resolve(scratch, "src/policy/generated/policy.wasm")) }
    ],
    policy: JSON.parse(await readFile(resolve(scratch, "src/policy/generated/data.json"), "utf8"))
  };
}

async function runDemo() {
  const scratch = await makePrivateDirectory(resolve(tmpdir(), "boundary-demo-" + randomUUID()));
  let mf, fake, client;
  try {
    const fixture = await compiledWorker(scratch, root);
    assert.equal(await policyArtifactHash(fixture.policy), "4bf50a1d135cd07cf96bee0a57b3e5982239375458e1ce5f575c92282033b2ca");
    const keys = await createEphemeralR6Fixtures();
    fake = fakeSupport();
    fake.listen(0, "127.0.0.1");
    await once(fake, "listening");
    const agentDir = resolve(scratch, "agent");
    const agent_id = "agent:run-l3";
    const pub = await setup(agentDir, { gateway: "http://127.0.0.1/mcp", agent_id, key_id: "demo-agent" });
    mf = new Miniflare(convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: fixture.modules,
      compatibilityDate: "2026-07-02", durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
      bindings: { UPSTREAM_MCP_URL: "http://127.0.0.1:" + fake.address().port + "/mcp",
        GATEWAY_ED25519_KEY_ID: keys.gatewayKeyId, GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(keys.gateway.private_jwk),
        AGENT_KEY_REGISTRY: JSON.stringify({ [agent_id]: [pub] }),
        INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key, BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }) }
    }));
    const gateway = new URL("/mcp", await mf.ready).href;
    const session = await openSession({ ...await privateJson(resolve(agentDir, "agent.json")), gateway }, owner,
      { task_ref: "DEMO-100", allowed_tools: tools, action_limit: 10, expiry: new Date(Date.now() + 300_000).toISOString() });
    const path = resolve(agentDir, "session.json");
    await writePrivate(path, session);
    if (process.argv.includes("--inspect")) {
      console.log("Connector: " + resolve(root, "connector/connector.mjs"));
      console.log("Session configuration: " + path);
      console.log("The fake tools are available for five minutes.");
      await delay(300_000);
      return;
    }
    client = new Client({ name: "support-demo-client", version: "1.0.0" });
    await client.connect(new StdioClientTransport({ command: process.execPath, args: [resolve(root, "connector/connector.mjs"), path], stderr: "pipe" }));
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), tools);
    const allowed = await client.callTool({ name: reset, arguments: { user: fakeUser } });
    assert.notEqual(allowed.isError, true);
    const held = await client.callTool({ name: mfa, arguments: { user: fakeUser } });
    assert.equal(held.isError, true);
    assert.equal(held._meta["contextboundary/reasonCode"], "session_sequence");
    assert.match(held.content[0].text, /reset-user-password.*role:run-lead-apac/u);
    assert.deepEqual([...calls.values()], [1, 0]);
    const record = await exportSession(owner, gateway, session.session_id);
    const publicKeys = { ...thirdPartyPublicKeys(keys), agent_keys: { [agent_id]: [pub] } };
    await client.close();
    client = null;
    await mf.dispose();
    mf = null;
    const verdict = await verifyExport(JSON.parse(JSON.stringify(record)), publicKeys);
    assert.deepEqual(verdict, { valid: true, status: "up to this point", outcome_unknown: [] });
    assert.deepEqual(record.entries.map(entry => entry.kind), ["decision", "decision", "authorisation", "outcome", "stopped"]);
    const output = [
      "Tools visible: reset-user-password, change-mfa-device",
      "Password reset: " + allowed.content[0].text,
      "MFA change: " + held.content[0].text,
      "Fake support server calls: password reset 1, MFA change 0.",
      "Owner exported the session record up to this point.",
      "Offline verification passed. 5 entries. No unknown outcomes."
    ];
    for (const secret of [owner.bootstrap_key, owner.export_key, keys.gateway.private_jwk.d, session.private_jwk.d, fakeUser])
      assert.ok(!JSON.stringify([output, record]).includes(secret), "Private material appeared in the demo or export");
    console.log(output.join("\n"));
  } finally {
    if (client) await client.close();
    if (mf) await mf.dispose();
    if (fake) await new Promise(resolveClose => fake.close(resolveClose));
    await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  }
}

if (import.meta.main) await runDemo();
