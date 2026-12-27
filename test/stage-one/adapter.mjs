import worker from "./worker.js";
export { IntentSession } from "./worker.js";

export default {
  async fetch(request, env, ctx) {
    const binding = env.INTENT_SESSIONS;
    const mode = env.STORAGE_TEST;
    const sessions = {
      getByName(session) {
        const stub = binding.getByName(session);
        return {
          consumeNonce: input => stub.consumeNonce(input),
          decide: input => stub.decide(input),
          start: input => stub.start(input),
          exportProof: input => stub.exportProof(input),
          async appendProof(entry) {
            if (mode === "first-write" && entry.kind === "authorisation") throw new Error("Simulated failed authorisation write");
            if (mode === "second-write" && entry.kind === "outcome") throw new Error("Simulated failed outcome write");
            const result = await stub.appendProof(entry);
            if (mode === "after-first-write" && entry.kind === "authorisation")
              await env.CHECKPOINT.fetch("http://checkpoint.invalid/persisted");
            return result;
          }
        };
      }
    };
    return worker.fetch(request, { ...env, INTENT_SESSIONS: sessions }, ctx);
  }
};
