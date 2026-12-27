import { readdir, unlink } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, CallToolResultSchema, ErrorCode, ListToolsRequestSchema, ListToolsResultSchema, McpError } from "@modelcontextprotocol/sdk/types.js";
import { toolServerError, unreadableAnswer } from "../src/reasons.js";
import { gatewayClient } from "./http.mjs";
import { privateJson, writePrivate } from "./private-files.mjs";

const failed = (message, code) => ({
  isError: true, content: [{ type: "text", text: message }],
  ...(code ? { _meta: { "contextboundary/reasonCode": code } } : {})
});
const noSession = "No session is configured. Ask the session owner to open one and provide its ID.";
const notSent = "The gateway could not be reached. The call was not sent. Check the gateway before trying again.";
const uncertain = "The gateway connection or response could not be verified. The call may have run. Check the target system before trying again.";
const fallback = "The gateway could not complete the request. Ask your support lead to check the gateway.";
function explanation(reply) {
  const message = (reply.error ?? reply.result)?.explanation;
  return reply.gatewayExplanation && typeof message?.text === "string"
    ? { text: message.text, code: message.code }
    : { text: fallback };
}

export function connector(config, timeout, requestFolder) {
  const request = gatewayClient(config, timeout);
  const server = new Server({ name: "contextboundary-connector", version: "1.0.0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    if (!config.session_id) throw new Error(noSession);
    const reply = await request("tools/list", {}, { action: { type: "discover" } }).catch(() => { throw new Error(fallback); });
    if (reply.error || reply.gatewayExplanation && reply.result?.decision !== "allow") {
      const { text, code } = explanation(reply);
      throw new McpError(ErrorCode.InternalError, text, code ? { reason: code } : undefined);
    }
    const list = ListToolsResultSchema.safeParse(reply.result);
    if (!list.success) throw new Error(fallback);
    return { tools: list.data.tools };
  });
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    if (!config.session_id) return failed(noSession + " The call was not sent.");
    const { name, arguments: supplied = {} } = params;
    try {
      const reply = await request("tools/call", { name, arguments: supplied },
        { action: { type: "invoke", capability: name, payload: supplied } });
      if (reply.error && reply.toolServerError) return failed(toolServerError);
      if (reply.error || reply.gatewayExplanation && !["allow", "modify"].includes(reply.result?.decision)) {
        const { text, code } = explanation(reply);
        const id = reply.gatewayExplanation && reply.result?.approval_request?.id;
        if (id && requestFolder && /^[0-9a-f-]{36}$/u.test(id)) {
          try {
            await writePrivate(resolve(requestFolder, "approval-" + id + ".json"), {
              request_id: id, gateway: config.gateway, session_id: config.session_id, tool: name, arguments: supplied
            });
          } catch (error) {
            if (error.code !== "EEXIST") return failed("This call was not sent. The local approval file could not be saved.", code);
          }
        }
        return failed(reply.gatewayExplanation ? text : uncertain, code);
      }
      const result = CallToolResultSchema.safeParse(reply.result);
      return result.success ? result.data : failed(unreadableAnswer);
    } catch (error) {
      const cause = error.cause;
      const refused = cause?.code === "ECONNREFUSED" || cause?.errors?.length
        && cause.errors.every(attempt => attempt.code === "ECONNREFUSED");
      return failed(refused ? notSent : uncertain);
    }
  });
  return server;
}

if (process.argv[1] && import.meta.main) {
  try {
    const config = await privateJson(process.argv[2]);
    const folder = dirname(resolve(process.argv[2]));
    for (const name of await readdir(folder)) {
      if (/^approval-[0-9a-f-]{36}[.]json$/u.test(name)) await unlink(resolve(folder, name));
    }
    await connector(config, undefined, folder).connect(new StdioServerTransport());
  } catch {
    console.error("The connector could not read its private configuration or start.");
    process.exitCode = 1;
  }
}
