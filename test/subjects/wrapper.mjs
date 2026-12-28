import gateway, { IntentSession as Session, IntentSubject as Subject } from "./worker.js";

export class IntentSession extends Session {
  async modifyDeferred(token) {
    const records = await this.ctx.storage.get("deferred");
    records[token].defer_rule.resume_path = ["payload", "user"];
    await this.ctx.storage.put("deferred", records);
  }
}

export class IntentSubject extends Subject {
  constructor(ctx, env) {
    super(ctx, env);
    const decide = this.ledger.decide.bind(this.ledger);
    this.ledger.decide = async (input, commit) => {
      const failure = input.capability === "reset-user-password" ? env.TEST_FAILURE : "";
      if (failure === "before") throw new Error("Fixture interruption before reservation");
      return decide(input, async reservation => {
        if (failure === "prepared") throw new Error("Fixture interruption before session decision");
        if (env.TEST_RACE && (input.capability === "reset-user-password" || input.capability === "change-mfa-device"))
          await new Promise(resolve => setTimeout(resolve, 40));
        const result = await commit(reservation);
        if (failure === "committed") throw new Error("Fixture interruption after session decision");
        return result;
      });
    };
  }
  async decide(input) {
    const result = await super.decide(input);
    if (input.capability === "reset-user-password" && this.env.TEST_FAILURE === "finalised")
      throw new Error("Fixture interruption after subject completion");
    if (input.capability === "change-mfa-device" && this.env.TEST_SLOW_RECEIPT)
      await new Promise(resolve => setTimeout(resolve, 1200));
    return result;
  }
  async age(ms) {
    for (const [key, row] of await this.ctx.storage.list()) {
      await this.ctx.storage.put(key, { ...row, decidedAt: row.decidedAt - ms, expiresAt: row.expiresAt - ms });
    }
  }
  async expireNow() {
    await this.alarm();
    return (await this.ctx.storage.list()).size;
  }
}

const audit = [];

export default {
  async fetch(request, env, ctx) {
    const route = new URL(request.url).pathname;
    if (route === "/__subject-test") {
      const { kind, key, ms, token } = await request.json();
      if (kind === "legacy") await env.INTENT_SESSIONS.getByName(key).modifyDeferred(token);
      if (kind === "audit") return Response.json(audit);
      if (kind === "age") await env.INTENT_SUBJECTS.getByName(key).age(ms);
      if (kind === "clear") return Response.json(await env.INTENT_SUBJECTS.getByName(key).expireNow());
      return new Response(null, { status: 204 });
    }
    return gateway.fetch(request, { ...env, AUDIT: { writeDataPoint: data => audit.push(data) } }, ctx);
  }
};
