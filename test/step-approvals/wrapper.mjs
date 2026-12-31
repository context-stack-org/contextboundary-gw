import gateway, { IntentSession as Session, IntentSubject as Subject } from "./worker.js";

const audit = [];

export class IntentSession extends Session {
  async fixtureStorage() {
    return Object.fromEntries(await this.ctx.storage.list());
  }
}

export class IntentSubject extends Subject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ledger.storage = {
      delete: key => ctx.storage.delete(key),
      transaction: fn => ctx.storage.transaction(txn => fn(new Proxy(txn, {
        get: (store, field) => {
          if (field === "get" || field === "put") return (key, ...args) => {
            if (key.startsWith("known:") && this.failKnown === field) throw new Error("Fixture known store failure");
            return store[field](key, ...args);
          };
          return typeof store[field] === "function" ? store[field].bind(store) : store[field];
        }
      })))
    };
  }

  setKnownFailure(mode) {
    this.failKnown = mode;
  }

  setClock(now) {
    this.ledger.now = () => now;
  }

  async knownState() {
    return [...(await this.ctx.storage.list({ prefix: "known:" })).values()];
  }
}

export default {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname === "/__step-fixture") {
      const { subjectKey, mode, read, clock, sessionId } = await request.json();
      if (sessionId) return Response.json({
        state: await env.INTENT_SESSIONS.getByName(sessionId).fixtureStorage(), audit
      });
      const subject = env.INTENT_SUBJECTS.getByName(subjectKey);
      if (read) return Response.json(await subject.knownState());
      if (clock !== undefined) await subject.setClock(clock);
      else await subject.setKnownFailure(mode);
      return new Response(null, { status: 204 });
    }
    return gateway.fetch(request, { ...env, AUDIT: { writeDataPoint: data => audit.push(data) } }, ctx);
  }
};
