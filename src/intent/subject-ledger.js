const recordPrefix = "subject:";

export function subjectMatches(rule, previous, current) {
  return rule.first.includes(previous) && rule.then.includes(current)
    || rule.any_order === true && rule.then.includes(previous) && rule.first.includes(current);
}

export function findSubjectTrigger(rule, history, capability, decidedAt) {
  const since = decidedAt - rule.within_hours * 3_600_000;
  let earliest;
  for (const entry of history) {
    if (entry.decidedAt < since || entry.decidedAt > decidedAt
      || !subjectMatches(rule, entry.capability, capability)) continue;
    if (!earliest || entry.decidedAt < earliest.decidedAt
      || entry.decidedAt === earliest.decidedAt && entry.order < earliest.order) earliest = entry;
  }
  return earliest;
}

// Each ledger belongs to one Durable Object named by a keyed subject identifier.
export class SubjectLedger {
  #inFlight = Promise.resolve();
  #rejected = new Set();

  constructor(storage, now = Date.now) {
    this.storage = storage;
    this.now = now;
  }

  async decide(input, commitSessionDecision) {
    const earlier = this.#inFlight;
    const current = Promise.withResolvers();
    this.#inFlight = current.promise;

    try {
      await earlier;
      const eventId = crypto.randomUUID();
      const key = recordPrefix + eventId;
      const startedAt = this.now();
      const rejected = [...this.#rejected];
      const { row, history } = await this.storage.transaction(async txn => {
        if (rejected.length) await txn.delete(rejected);
        const history = [...(await txn.list({ prefix: recordPrefix })).values()];
        const decidedAt = history.reduce((latest, entry) => Math.max(latest, entry.decidedAt), startedAt);
        const order = 1 + history.reduce((latest, entry) => Math.max(latest, entry.order), 0);
        const row = {
          eventId, capability: input.capability, decidedAt, order,
          expiresAt: decidedAt + input.windowMs + 1,
          sessionTag: input.sessionTag, identityTag: input.identityTag, pending: true
        };
        await txn.put(key, row);
        const alarm = await txn.getAlarm();
        if (alarm === null || row.expiresAt < alarm) await txn.setAlarm(row.expiresAt);
        return { row, history };
      });
      for (const removed of rejected) this.#rejected.delete(removed);

      // Loss of the session response leaves a durable, conservatively counted entry.
      const result = await commitSessionDecision({ eventId, decidedAt: row.decidedAt, history });
      try {
        if (result.decision === "allow" || result.decision === "modify") {
          await this.storage.transaction(async txn => {
            if (!await txn.get(key)) throw new Error("Subject reservation expired before completion");
            await txn.put(key, { ...row, pending: false });
          });
        } else {
          this.#rejected.add(key);
          await this.storage.delete(key);
          this.#rejected.delete(key);
        }
      } catch {
        // A permitted call still counts if completion fails. Only known
        // rejections can be removed by a later decision. Do not dispatch.
        return { subjectWriteFailed: true, approvalSpent: Boolean(result.approval) };
      }

      return result;
    } finally {
      current.resolve();
    }
  }

  async expire() {
    const now = this.now();
    await this.storage.transaction(async txn => {
      const rows = await txn.list({ prefix: recordPrefix });
      const expired = [];
      let next = Infinity;
      for (const [key, row] of rows) {
        if (row.expiresAt <= now) expired.push(key);
        else next = Math.min(next, row.expiresAt);
      }
      if (expired.length) await txn.delete(expired);
      if (Number.isFinite(next)) await txn.setAlarm(next);
      else await txn.deleteAlarm();
    });
  }
}
