export const EGRESS_PROTECTION = Object.freeze({ I: 3, II: 2, III: 1 });

export function lookupName(table, name) {
  if (table != null && typeof name === "string" && Object.hasOwn(table, name)) return table[name];
  return undefined;
}

export function ordinalFor(table, name) {
  const value = lookupName(table, name);
  return Number.isInteger(value) ? value : undefined;
}
