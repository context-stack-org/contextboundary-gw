import { once } from "node:events";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createEphemeralR6Fixtures, workerEnvFile, workerR6Vars } from "../helpers/r6.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..", "..");
const port = await availablePort();
const wrangler = findWrangler();
const testSealKey = process.env.TEST_AUDIT_SEAL_KEY;
if (!testSealKey) throw new Error("TEST_AUDIT_SEAL_KEY is required for the local conformance test");
const ownerBootstrapKey = process.env.TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY;
if (!ownerBootstrapKey) throw new Error("TEST_INTENT_ENVELOPE_BOOTSTRAP_KEY is required for the local conformance test");
const r6 = await createEphemeralR6Fixtures();
const calls = [];
const spy = createServer(async (request,response)=>{
  response.setHeader("content-type","application/json");
  if(request.method==="GET" && request.url==="/recording"){response.end(JSON.stringify(calls));return;}
  const chunks=[];for await(const chunk of request)chunks.push(chunk);
  const rawBody=Buffer.concat(chunks);
  const observed={http_method:request.method,body_raw:rawBody.toString("utf8"),body_base64:rawBody.toString("base64"),headers:{"mcp-method":request.headers["mcp-method"]??null,"mcp-name":request.headers["mcp-name"]??null}};
  // Record every upstream request before attempting to parse it.
  const entry={...observed};
  calls.push(entry);
  let message;
  try {message=JSON.parse(observed.body_raw);} catch {
    response.end(JSON.stringify({jsonrpc:"2.0",id:null,result:{reached_upstream:true}}));return;
  }
  message=message??{};
  const result=message.id==="S-AUD-08" ? {message:"synthetic ordinary note"}
    : message.id==="S-AUD-09" ? {message:'api_secret = "credential-value-12345"',label:"synthetic restricted-content marker"}
    : {reached_upstream:true};
  const raw=JSON.stringify({jsonrpc:"2.0",id:message.id,result});
  Object.assign(entry,message,observed,{stub_result:result,stub_response:raw});
  response.end(raw);
});
spy.listen(0,"127.0.0.1"); await once(spy,"listening");
const spyUrl="http://127.0.0.1:"+spy.address().port+"/mcp";
const bindings = await workerEnvFile(["INTENT_ENVELOPE_BOOTSTRAP_KEY:" + ownerBootstrapKey, ...workerR6Vars(r6), "UPSTREAM_MCP_URL:" + spyUrl]);
const workerArgs = [wrangler, "dev", "--local", "--port", String(port), "--compatibility-date", "2026-07-02", "--env-file", bindings.path];
const worker = spawn(process.execPath, workerArgs, {
  cwd: repoRoot,
  stdio: ["ignore", "pipe", "pipe"]
});
let workerOutput = "";
worker.stdout.on("data", (chunk) => { workerOutput += chunk; });
worker.stderr.on("data", (chunk) => { workerOutput += chunk; });

try {
  const target = `http://127.0.0.1:${port}/mcp`;
  await waitForGateway(target, worker);
  const suite = spawn(process.execPath, [resolve(__dirname, "run.mjs"), "--target", target, ...process.argv.slice(2)], {
    cwd: repoRoot,
    stdio: "inherit",
    env: { ...process.env, TEST_R6_AGENT_PRIVATE_JWK: JSON.stringify(r6.agent.private_jwk), TEST_R6_AGENT_KEY_ID: r6.keyId, TEST_R6_OWNER_BOOTSTRAP_KEY: ownerBootstrapKey, TEST_G3_GATEWAY_PRIVATE_JWK: JSON.stringify(r6.gateway.private_jwk), TEST_G3_SPY_URL:spyUrl.replace(/\/mcp$/, "/recording") }
  });
  const [code] = await once(suite, "exit");
  process.exitCode = code ?? 1;
} finally {
  worker.kill();
  worker.stdout.destroy();
  worker.stderr.destroy();
  worker.unref();
  await new Promise(resolveClose=>spy.close(resolveClose));
  await bindings.cleanup();
}


if (process.exitCode === 0) {
  const sessionSuite = spawn(process.execPath, [resolve(__dirname, "session.mjs")], {
    cwd: repoRoot, stdio: "inherit"
  });
  const [code] = await once(sessionSuite, "exit");
  process.exitCode = code ?? 1;
}

async function waitForGateway(target, child) {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (child.exitCode !== null) throw new Error(`Wrangler exited before starting:\n${workerOutput}`);
    try {
      const response = await fetch(target.replace(/\/mcp$/, "/health"), { signal: AbortSignal.timeout(1_000) });
      const body = await response.json();
      if (response.ok && body?.status === "ok") return;
    } catch {
      // The local Worker is still starting.
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 250));
  }
  throw new Error(`Timed out starting the local Worker:\n${workerOutput}`);
}

async function availablePort() {
  const probe = createServer();
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  await new Promise((resolveClose) => probe.close(resolveClose));
  return port;
}

function findWrangler() {
  const local = resolve(repoRoot, "node_modules", "wrangler", "bin", "wrangler.js");
  if (existsSync(local)) return local;
  const global = process.env.APPDATA
    ? resolve(process.env.APPDATA, "npm", "node_modules", "wrangler", "bin", "wrangler.js")
    : null;
  if (global && existsSync(global)) return global;
  throw new Error("Wrangler is required for the local conformance test. Run npm ci first.");
}
