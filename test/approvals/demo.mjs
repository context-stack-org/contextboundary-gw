import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFile, rm, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { verifyExport } from "../../src/audit/session-record.js";
import { decisionMessage, reviewApproval, setupApprover } from "../../connector/approver.mjs";
import { exportSession, openSession, setup } from "../../connector/owner.mjs";
import { makePrivateDirectory, privateJson, writePrivate } from "../../connector/private-files.mjs";
import { createEphemeralR6Fixtures, thirdPartyPublicKeys } from "../helpers/r6.mjs";
import { compiledWorker, fakeSupport, owner, tools } from "../stage-one/demo.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const [reset, mfa] = tools;

export async function demo() {
  const scratch = await makePrivateDirectory(resolve(tmpdir(), "boundary-approvals-" + randomUUID()));
  const fakeCount = new Map(tools.map(tool => [tool, 0]));
  let runtime, upstream, client;
  try {
    const fixture = await compiledWorker(scratch, root, false, false, "p-approval.yaml");
    const gatewayKey = await createEphemeralR6Fixtures();
    const agentDir = resolve(scratch, "agent");
    const approverDir = resolve(scratch, "approver");
    const agent_id = "agent:run-l3";
    const pub = await setup(agentDir, { gateway: "http://127.0.0.1/mcp", agent_id, key_id: "demo-agent" });
    const approverPub = await setupApprover(approverDir, owner.role, "demo-approver");
    upstream = fakeSupport(null, fakeCount);
    upstream.listen(0, "127.0.0.1");
    await once(upstream, "listening");
    runtime = new Miniflare(convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, modulesRoot: scratch, modules: fixture.modules,
      compatibilityDate: "2026-07-02", durableObjects: { INTENT_SESSIONS: { className: "IntentSession", useSQLite: true } },
      bindings: {
        UPSTREAM_MCP_URL: "http://127.0.0.1:" + upstream.address().port + "/mcp",
        GATEWAY_ED25519_KEY_ID: gatewayKey.gatewayKeyId,
        GATEWAY_ED25519_PRIVATE_JWK: JSON.stringify(gatewayKey.gateway.private_jwk),
        AGENT_KEY_REGISTRY: JSON.stringify({ [agent_id]: [pub] }),
        INTENT_ENVELOPE_BOOTSTRAP_KEY: owner.bootstrap_key,
        BOUNDARY_OWNER_EXPORT_KEYS: JSON.stringify({ [owner.role]: owner.export_key }),
        BOUNDARY_APPROVER_KEYS: JSON.stringify({ [owner.role]: [approverPub] }),
        BOUNDARY_APPROVER_NAMES: JSON.stringify({ [owner.role]: "Run Lead, APAC" })
      }
    }));
    const gateway = new URL("/mcp", await runtime.ready).href;
    const session = await openSession({ ...await privateJson(resolve(agentDir, "agent.json")), gateway }, owner,
      { task_ref: "DEMO-APR-1", allowed_tools: tools, action_limit: 12, expiry: new Date(Date.now() + 300_000).toISOString() });
    const sessionPath = resolve(agentDir, "session.json");
    await writePrivate(sessionPath, session);
    client = new Client({ name: "approval-demo", version: "1.0.0" });
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: [resolve(root, "connector/connector.mjs"), sessionPath], stderr: "pipe" }));
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), tools);
    const args = { user: "example-approval-user" };
    const call = name => client.callTool({ name, arguments: args });
    const resetResult = await call(reset);
    assert.notEqual(resetResult.isError, true);
    const held = await call(mfa);
    assert.equal(held.isError, true);
    const [requestFile] = (await readdir(agentDir)).filter(file => file.startsWith("approval-"));
    assert.ok(requestFile);
    const local = JSON.parse(await readFile(resolve(agentDir, requestFile), "utf8"));
    assert.deepEqual([...fakeCount.values()], [1, 0]);
    const approver = await privateJson(resolve(approverDir, "approver.json"));
    let reviewScreen;
    const decision = await reviewApproval(approver, local, {
      show: text => { assert.ok(text.includes(args.user)); reviewScreen = text; },
      ask: () => { assert.ok(reviewScreen); return "approve"; }
    });
    assert.equal(decision.decision, "approve");
    assert.deepEqual([...fakeCount.values()], [1, 0]);
    const approvedResult = await call(mfa);
    assert.notEqual(approvedResult.isError, true);
    const repeated = await call(mfa);
    assert.equal(repeated.isError, true);
    assert.deepEqual([...fakeCount.values()], [1, 1]);
    const record = await exportSession(owner, gateway, session.session_id);
    await client.close();
    client = null;
    await runtime.dispose();
    runtime = null;
    const publicKeys = { ...thirdPartyPublicKeys(gatewayKey), agent_keys: { [agent_id]: [pub] },
      approver_keys: { [owner.role]: [approverPub] } };
    const verified = await verifyExport(record, publicKeys);
    assert.equal(verified.valid, true, JSON.stringify(verified));
    assert.deepEqual(verified.approvals_without_use, []);
    const output = [
      "Demo user: example-approval-user (made up).",
      "Password reset: " + resetResult.content[0].text,
      "MFA change: " + held.content[0].text,
      "Approver review (the user and the approval are made up for this demo):",
      reviewScreen,
      "Type approve or decline: approve (entered by the demo)",
      decisionMessage(decision),
      "MFA change resent: " + approvedResult.content[0].text,
      "MFA change sent a third time: " + repeated.content[0].text,
      "Fake support server calls: password reset 1, MFA change 1.",
      "Owner export verified offline."
    ].join("\n");
    assert.ok(!JSON.stringify(record).includes(args.user));
    for (const secret of [approver.private_jwk.d, session.private_jwk.d, gatewayKey.gateway.private_jwk.d,
      owner.bootstrap_key, owner.export_key]) {
      assert.ok(!JSON.stringify([output, record]).includes(secret), "The demo or export contains private material.");
    }
    console.log(output);
  } finally {
    if (client) await client.close();
    if (runtime) await runtime.dispose();
    if (upstream) await new Promise(done => upstream.close(done));
    await rm(scratch, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  }
}
if (import.meta.main) await demo();
