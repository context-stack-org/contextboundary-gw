const recordPrefix = "subject:";
const prefixFor = key => recordPrefix + key + ":";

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

// One ledger per gateway. Entries and in-flight work are partitioned by keyed
// subject identifier. Acquiring all keys together also covers actions with
// more than one declared subject without taking locks in an inconsistent order.
export class SubjectLedger {
  #inFlight = new Map();
  #rejectedWrites = new Map();

  constructor(storage, now = Date.now) {
    this.storage = storage;
    this.now = now;
  }

  async decide(input, commitSessionDecision) {
    const subjects = [...new Map(input.subjects.map(entry => [entry.key, entry])).values()];
    if (!subjects.length) throw new Error("A subject decision requires at least one subject");
    const keys = subjects.map(({ key }) => key);
    const earlier = keys.map(key => this.#inFlight.get(key));
    const current = Promise.withResolvers();
    for (const key of keys) this.#inFlight.set(key, current.promise);

    try {
      await Promise.all(earlier);
      const eventId = crypto.randomUUID();
      const startedAt = this.now();
      const rowKeys = keys.map(key => prefixFor(key) + eventId);
      const rejected = keys.flatMap(key => this.#rejectedWrites.get(key) ?? []);
      const prepared = await this.storage.transaction(async txn => {
        if (rejected.length) await txn.delete(rejected);
        const rows = await Promise.all(keys.map(key => txn.list({ prefix: prefixFor(key) })));
        const history = rows.map(entries => [...entries.values()]);
        const decidedAt = history.reduce((latest, entries) =>
          entries.reduce((time, entry) => Math.max(time, entry.decidedAt), latest), startedAt);
        const order = 1 + history.reduce((latest, entries) =>
          entries.reduce((value, entry) => Math.max(value, entry.order), latest), 0);
        const entries = subjects.map(({ windowMs }, index) => [rowKeys[index], {
          eventId, capability: input.capability, decidedAt, order, expiresAt: decidedAt + windowMs + 1,
          sessionTag: input.sessionTag, identityTag: input.identityTag, pending: true
        }]);
        await txn.put(Object.fromEntries(entries));
        const expiry = Math.min(...entries.map(([, row]) => row.expiresAt));
        const alarm = await txn.getAlarm();
        if (alarm === null || expiry < alarm) await txn.setAlarm(expiry);
        return { decidedAt, history, entries };
      });
      for (const key of keys) this.#rejectedWrites.delete(key);

      // An interrupted session response leaves the durable reservation in
      // place. The next decision must count it, even without a receipt.
      const result = await commitSessionDecision({
        eventId, decidedAt: prepared.decidedAt,
        history: Object.fromEntries(keys.map((key, index) => [key, prepared.history[index]]))
      });

      const permitted = result.decision === "allow" || result.decision === "modify";
      try {
        await this.storage.transaction(async txn => {
          if (permitted) {
            const completed = prepared.entries.map(([key, row]) => [key, { ...row, pending: false }]);
            await txn.put(Object.fromEntries(completed));
          } else {
            await txn.delete(rowKeys);
          }
        });
      } catch (error) {
        // Retry cleanup before another decision on these subjects. A process
        // loss before cleanup leaves the result uncertain to its replacement.
        for (let i = 0; i < keys.length; i++) this.#rejectedWrites.set(keys[i], [rowKeys[i]]);
        throw error;
      }

      return result;
    } finally {
      for (const key of keys) {
        if (this.#inFlight.get(key) === current.promise) this.#inFlight.delete(key);
      }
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
