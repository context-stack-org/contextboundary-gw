const recordPrefix = "subject:";
const knownPrefix = "known:";
const pendingLearnPrefix = "pending-learn:";
const knownRecheckMs = 43_200_000;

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

  constructor(storage, now = Date.now, knownWindows = new Map()) {
    this.storage = storage;
    this.now = now;
    this.knownWindows = knownWindows;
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
      const knownKey = input.knownTag ? knownPrefix + input.knownTag : null;
      const { row, history, lastApprovedAt } = await this.storage.transaction(async txn => {
        const known = knownKey ? await txn.get(knownKey) : undefined;
        if (known && (!Number.isFinite(known.approvedAt) || known.capability !== input.capability))
          throw new Error("Known target record is invalid");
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
        return { row, history, lastApprovedAt: known?.approvedAt };
      });
      for (const removed of rejected) this.#rejected.delete(removed);

      // Loss of the session response leaves a durable, conservatively counted entry.
      const result = await commitSessionDecision({ eventId, decidedAt: row.decidedAt, history, lastApprovedAt });
      try {
        if (result.decision === "allow" || result.decision === "modify") {
          await this.storage.transaction(async txn => {
            if (!await txn.get(key)) throw new Error("Subject reservation expired before completion");
            await txn.put(key, { ...row, pending: false });
            if (knownKey && result.decision === "allow" && Number.isFinite(result.learnedAt)) {
              const approvedAt = Math.max(lastApprovedAt ?? -Infinity, result.learnedAt);
              const expiresAt = approvedAt + input.knownWindowMs + 1;
              const pending = this.now() + 900_000;
              if (input.deferLearning) {
                await txn.put(pendingLearnPrefix + eventId, { knownKey, approvedAt, capability: input.capability,
                  expiresAt, pending });
              } else {
                await txn.put(knownKey, { approvedAt, capability: input.capability });
              }
              const nextCheck = Math.min(expiresAt, input.deferLearning ? pending : this.now() + knownRecheckMs);
              const alarm = await txn.getAlarm();
              if (alarm === null || nextCheck < alarm) await txn.setAlarm(nextCheck);
            }
          });
        } else {
          this.#rejected.add(key);
          await this.storage.delete(key);
          this.#rejected.delete(key);
        }
      } catch {
        // A permitted call still counts if completion fails. Only known
        // rejections can be removed by a later decision. Do not dispatch.
        return { subjectWriteFailed: true, approvalSpent: Boolean(result.approval),
          ...(knownKey && result.approval ? { spentApproval: result.approval,
            approvalDecidedAt: result.response?.approvalDecidedAt } : {}) };
      }

      return input.deferLearning && knownKey && result.decision === "allow" && Number.isFinite(result.learnedAt)
        ? { ...result, pendingLearn: eventId } : result;
    } finally {
      current.resolve();
    }
  }

  async commitLearn(eventId) {
    const key = pendingLearnPrefix + eventId;
    await this.storage.transaction(async txn => {
      const row = await txn.get(key);
      if (!row || row.expiresAt <= this.now() || row.pending <= this.now()) return;
      const known = await txn.get(row.knownKey);
      if (!known || known.approvedAt < row.approvedAt) {
        await txn.put(row.knownKey, { approvedAt: row.approvedAt, capability: row.capability });
      }
      await txn.delete(key);
      const next = Math.min(row.expiresAt, this.now() + knownRecheckMs);
      const alarm = await txn.getAlarm();
      if (alarm === null || next < alarm) await txn.setAlarm(next);
    });
  }

  async expire() {
    const now = this.now();
    await this.storage.transaction(async txn => {
      const rows = [...(await txn.list({ prefix: recordPrefix })), ...(await txn.list({ prefix: knownPrefix })), ...(await txn.list({ prefix: pendingLearnPrefix }))];
      const expired = [];
      let next = Infinity;
      for (const [key, row] of rows) {
        const window = this.knownWindows.get(row.capability);
        const known = key.startsWith(knownPrefix);
        const expiry = known ? (window ? row.approvedAt + window + 1 : now)
          : key.startsWith(pendingLearnPrefix) ? Math.min(row.expiresAt, row.pending) : row.expiresAt;
        if (expiry <= now) expired.push(key);
        else next = Math.min(next, expiry, known ? now + knownRecheckMs : Infinity);
      }
      if (expired.length) await txn.delete(expired);
      if (Number.isFinite(next)) await txn.setAlarm(next);
      else await txn.deleteAlarm();
    });
  }
}
