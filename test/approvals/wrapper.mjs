import worker, { IntentSession as Session } from "./worker.js";

const RealDate = Date;
let offset = 0;
globalThis.Date = class extends RealDate {
  constructor(...args) { super(...(args.length ? args : [RealDate.now() + offset])); }
  static now() { return RealDate.now() + offset; }
};

export class IntentSession extends Session {
  async shiftTestClock(ms) { offset = ms; }
  async testStorage() { return Object.fromEntries(await this.ctx.storage.list()); }
  async recordApprovalHold(input) {
    if (this.env.TEST_FAILURE === "hold") throw new Error("Fixture hold failure");
    return super.recordApprovalHold(input);
  }
  async approvalAccess(input) {
    if (this.env.TEST_FAILURE === "decision" && input.statement.decision) throw new Error("Fixture decision failure");
    return super.approvalAccess(input);
  }
  async appendProof(entry) {
    if (this.env.TEST_FAILURE === "authorisation" && entry.kind === "authorisation" && entry.receipt.events[1].approval)
      throw new Error("Fixture authorisation failure");
    if (this.env.TEST_FAILURE === "outcome" && entry.kind === "outcome" && entry.receipt.events[1].approval)
      throw new Error("Fixture outcome failure");
    return super.appendProof(entry);
  }
}

export default {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname === "/__test-clock") {
      const { sessionId, ms } = await request.json();
      offset = ms;
      await env.INTENT_SESSIONS.getByName(sessionId).shiftTestClock(ms);
      return new Response(null, { status: 204 });
    }
    if (new URL(request.url).pathname === "/__test-storage") {
      const { sessionId } = await request.json();
      return Response.json(await env.INTENT_SESSIONS.getByName(sessionId).testStorage());
    }
    return worker.fetch(request, env, ctx);
  }
};
