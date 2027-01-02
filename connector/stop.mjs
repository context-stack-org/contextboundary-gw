
import { randomUUID } from "node:crypto";
import { resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { gatewayUrl } from "./http.mjs";
import { makePrivateDirectory, privateJson, readJson, writePrivate } from "./private-files.mjs";
import { signGatewaySeal } from "../src/identity/gateway-key.js";
import { STOP_PATH } from "../src/stop/control.js";

const read = readJson;
const emit = value => process.stdout.write(JSON.stringify(value, null, 2) + "\n");
const command = (operation, installation, reach, target, generation = null) => ({
  operation, installation, reach, target: reach === "all" ? null : target ?? null,
  operation_id: randomUUID(), generation, time: new Date().toISOString()
});
async function signed(value, file) {
  const credential = await privateJson(resolve(file));
  if (credential.purpose !== (["status", "list"].includes(value.operation) ? "stop" : value.operation)) throw new Error("Credential purpose does not match the command");
  return { key_id: credential.key_id, signature: await signGatewaySeal(credential, value) };
}

async function send(gateway, value, signatures) {
  const endpoint = new URL(STOP_PATH, gatewayUrl(gateway));
  const response = await fetch(endpoint, { method: "POST", redirect: "error", signal: AbortSignal.timeout(15_000),
    headers: { "content-type": "application/json" }, body: JSON.stringify({ command: value, signatures }) });
  return { status: response.status, body: await response.json() };
}

try {
  const [action, ...args] = process.argv.slice(2);
  if (action === "setup" && args.length === 5) {
    const [directory, key_id, person, purpose, scopeList] = args;
    const reaches = [...new Set(scopeList.split(","))];
    const ids = /^[A-Za-z0-9][A-Za-z0-9:_-]{0,95}$/u;
    if (!ids.test(key_id) || !ids.test(person) || !["stop", "lift"].includes(purpose)
      || reaches.some(reach => !["job", "agent", "solution", "all"].includes(reach))) {
      throw new Error("Invalid operator ID, purpose or reaches");
    }
    const folder = await makePrivateDirectory(resolve(directory));
    const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    await writePrivate(resolve(folder, "operator.json"), {
      key_id, purpose, private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey)
    });
    emit({ [key_id]: { person, purpose, reaches, public_jwk: await crypto.subtle.exportKey("jwk", pair.publicKey) } });
  } else if (action === "list" && args.length === 3) {
    const [gateway, installation, key] = args;
    const value = command("list", installation, "all", null);
    const reply = await send(gateway, value, [await signed(value, key)]);
    emit(reply.body);
    if (reply.status !== 200) process.exitCode = 1;
  } else if (action === "press" && args.length === 5) {
    const [gateway, installation, reach, target, key] = args;
    const value = command("stop", installation, reach, target);
    let result = await send(gateway, value, [await signed(value, key)]);
    if (result.status === 202) {
      const generation = result.body.generation;
      const deadline = Date.now() + 50_000;
      while (result.status === 202 && Date.now() < deadline) {
        await delay(150);
        const query = command("status", installation, reach, target, generation);
        result = await send(gateway, query, [await signed(query, key)]);
      }
    }
    emit(result.body);
    if (result.status !== 200) process.exitCode = result.status === 202 ? 2 : 1;
  } else if (action === "status" && args.length === 6) {
    const [gateway, installation, reach, target, generation, key] = args;
    const value = command("status", installation, reach, target, generation);
    const result = await send(gateway, value, [await signed(value, key)]);
    emit(result.body);
    if (result.status !== 200) process.exitCode = result.status === 202 ? 2 : 1;
  } else if (action === "prepare-lift" && args.length === 4) {
    emit(command("lift", ...args));
  } else if (action === "sign" && args.length === 2) {
    emit(await signed(await read(args[0]), args[1]));
  } else if (action === "lift" && args.length === 4) {
    const [gateway, file, first, second] = args;
    const value = await read(file);
    if (value.operation !== "lift") throw new Error("Expected a lift command");
    const result = await send(gateway, value, [await read(first), await read(second)]);
    emit(result.body);
    if (result.status !== 200) process.exitCode = 1;
    if (result.body.still_held_by?.length) {
      const wider = result.body.still_held_by.map(({ reach, target }) => target ? reach + " " + target : reach);
      process.stderr.write("A wider stop still holds: " + wider.join(", ") + "\n");
    }
  } else {
    throw new Error("Use setup, press, status, list, prepare-lift, sign, or lift. See STOP.md.");
  }
} catch (error) {
  process.stderr.write(error.message + "\n");
  process.exitCode = 1;
}
