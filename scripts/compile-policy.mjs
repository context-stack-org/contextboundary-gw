import { execFileSync } from "node:child_process";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { EGRESS_PROTECTION, lookupName, ordinalFor } from "../src/policy/catalog.js";
import { validateSubjectRules } from "../src/intent/subject-policy.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const inputPath = resolve(root, process.argv[2] ?? "policy/boundary-policy.yaml");
const generatedDir = resolve(root, "src/policy/generated");
const buildDir = resolve(root, ".policy-build");
const regoPath = resolve(root, "src/policy/compile/boundary.rego");
const regoBuildPath = relative(root, regoPath).replaceAll("\\", "/");
const detectorSetsPath = resolve(root, "policy/egress-detectors.json");
const opaBin = process.env.OPA_BIN ?? "opa";

const policy = parse(await readFile(inputPath, "utf8"));
const detectorSets = JSON.parse(await readFile(detectorSetsPath, "utf8"));
validatePolicy(policy);
validateSubjectRules(policy);

const tierOrdinals = Object.fromEntries(policy.tiers.map((tier, index) => [tier.id, index]));
const data = {
  metadata: policy.metadata,
  tiers: tierOrdinals,
  egress_protection: EGRESS_PROTECTION,
  egress_detectors: policy.egress_detectors.map((detector) => ({
    ...detector,
    min_protection: requiredOrdinal(EGRESS_PROTECTION, detector.min_tier, `detector ${detector.id}`),
    pattern_set: lookupName(detectorSets, detector.match) ?? fail(`Detector ${detector.id} references unknown pattern set ${detector.match}`)
  })),
  remediation: policy.remediation ?? { transforms: [], rules: [], defer_rules: [] },
  identities: Object.fromEntries(policy.identities.map((identity) => [
    identity.id,
    {
      ...identity,
      tier_ordinal: requiredOrdinal(tierOrdinals, identity.autonomy_tier, `identity ${identity.id}`)
    }
  ])),
  capabilities: Object.fromEntries(policy.capabilities.map((capability) => [
    capability.id,
    {
      ...capability,
      required_tier_ordinal: requiredOrdinal(tierOrdinals, capability.required_tier, `capability ${capability.id}`),
      discover_min_tier_ordinal: requiredOrdinal(tierOrdinals, capability.discover_min_tier, `capability ${capability.id}`),
      egress_protection: requiredOrdinal(EGRESS_PROTECTION, capability.egress_tier, `capability ${capability.id}`)
    }
  ])),
  endpoints: Object.fromEntries(policy.endpoints.map((endpoint) => [
    endpoint.id,
    {
      ...endpoint,
      zone_protection: requiredOrdinal(EGRESS_PROTECTION, endpoint.zone, `endpoint ${endpoint.id}`)
    }
  ])),
  audit: policy.audit,
  ...(policy.session_rules ? { session_rules: policy.session_rules } : {}),
  ...(policy.subjects ? { subjects: policy.subjects } : {}),
  ...(policy.subject_rules ? { subject_rules: policy.subject_rules } : {}),
  ...(Object.hasOwn(policy, "approval_rules") ? { approval_rules: policy.approval_rules } : {})
};

await rm(buildDir, { recursive: true, force: true });
await mkdir(generatedDir, { recursive: true });
await mkdir(buildDir, { recursive: true });
await writeFile(resolve(generatedDir, "data.json"), `${JSON.stringify(data, null, 2)}\n`);
await copyFile(regoPath, resolve(generatedDir, "boundary.rego"));

execFileSync(opaBin, [
  "build",
  "-t", "wasm",
  "-e", "boundary/decision",
  regoBuildPath,
  "-o", resolve(buildDir, "bundle.tar.gz")
], { cwd: root, stdio: "inherit" });

execFileSync("tar", [
  "-xzf", resolve(buildDir, "bundle.tar.gz"),
  "-C", buildDir,
  "/policy.wasm"
], { stdio: "inherit" });

await copyFile(resolve(buildDir, "policy.wasm"), resolve(generatedDir, "policy.wasm"));
await rm(buildDir, { recursive: true, force: true });
console.log(`Compiled ${inputPath} to ${generatedDir}`);

function validatePolicy(value) {
  for (const key of ["tiers", "egress_tiers", "egress_detectors", "identities", "capabilities", "endpoints", "audit"]) {
    if (value?.[key] === undefined) throw new Error(`Policy is missing ${key}`);
  }
  const autonomyLevels = ["T0", "T1", "T2", "T3"];
  let previous = -1;
  for (const tier of value.tiers) {
    const index = autonomyLevels.indexOf(tier?.id);
    if (index < 0) throw new Error(`Policy declares unknown tier ${tier?.id}`);
    if (Object.hasOwn(tier, "domain")) throw new Error(`Tier ${tier.id} declares the reserved domain field`);
    if (index <= previous) throw new Error("Autonomy tiers must be unique and ordered from T0 to T3");
    previous = index;
  }
  for (const tier of value.egress_tiers) requiredOrdinal(EGRESS_PROTECTION, tier?.id, "egress_tiers");
  if (!["deny", "step_up", "approve"].includes(value.metadata?.default_decision)) throw new Error("Invalid default_decision");
  if (value.metadata.default_decision === "approve") value.metadata.default_decision = "step_up";
  if (value.metadata.default_decision === "step_up" && (typeof value.metadata.default_approver_role !== "string" || !value.metadata.default_approver_role.trim()))
    throw new Error("step_up default requires metadata.default_approver_role");
  const endpointIds = new Set(value.endpoints.map((endpoint) => endpoint.id));
  for (const identity of value.identities) {
    if (!Array.isArray(identity.trusted_sources) || identity.trusted_sources.some(source =>
      typeof source !== "string" || !source.trim() || /[*?]/.test(source))) {
      throw new Error(`Identity ${identity.id} trusted_sources must contain exact non-empty names without wildcards`);
    }
    if (!identity.trusted_sources.length) console.warn(`Identity ${identity.id} has empty trusted_sources`);
    if (!identity.accountable_owner) throw new Error(`Identity ${identity.id} has no accountable_owner`);
    if (typeof identity.endpoint !== "string" || identity.endpoint.length === 0) {
      throw new Error(`Identity ${identity.id} has no endpoint`);
    }
    if (!endpointIds.has(identity.endpoint)) {
      throw new Error(`Identity ${identity.id} references unknown endpoint ${identity.endpoint}`);
    }
    if (!Array.isArray(identity.agent_keys) || identity.agent_keys.length === 0) throw new Error(`Identity ${identity.id} has no registered agent public key`);
    for (const key of identity.agent_keys) {
      if (!key?.key_id || key?.public_jwk?.kty !== "OKP" || key?.public_jwk?.crv !== "Ed25519" || typeof key?.public_jwk?.x !== "string" || Object.hasOwn(key.public_jwk, "d")) {
        throw new Error(`Identity ${identity.id} has an invalid Ed25519 public key record`);
      }
    }
  }
  if (Object.hasOwn(value, "session_rules")) {
    if (!Array.isArray(value.session_rules)) throw new Error("session_rules must be an array");
    const ids = new Set();
    const capabilities = new Set(value.capabilities.map(({ id }) => id));
    for (const rule of value.session_rules) {
      if (typeof rule?.id !== "string" || !rule.id.trim() || ids.has(rule.id))
        throw new Error("session_rules requires unique non-empty rule IDs");
      ids.add(rule.id);
      for (const field of ["first", "then"]) {
        if (!Array.isArray(rule[field]) || !rule[field].length || rule[field].some(id => !capabilities.has(id)))
          throw new Error("session_rules requires non-empty lists of declared capabilities");
      }
      if (!Object.hasOwn(rule, "outcome")) rule.outcome = "step_up";
      if (!["step_up", "deny"].includes(rule.outcome)) throw new Error("session_rules outcome must be step_up or deny");
      if (Object.hasOwn(rule, "approvable") && typeof rule.approvable !== "boolean")
        throw new Error("session_rules approvable must be a boolean");
      if (rule.approvable && rule.outcome === "deny") throw new Error("A deny session rule cannot be approvable");
      if (rule.approvable === false) delete rule.approvable;
    }
  }
  const transforms = value.remediation?.transforms ?? [];
  const transformIds = new Set(transforms.map((transform) => transform?.id));
  if (transformIds.size !== transforms.length || transforms.some((transform) => !["strip_field", "clamp_tier", "redact_match"].includes(transform?.id) || !Array.isArray(transform?.path))) {
    throw new Error("Remediation transforms must be a unique closed allowlist of named deterministic transforms");
  }
  for (const transform of transforms) {
    if (transform.id === "clamp_tier") requiredOrdinal(EGRESS_PROTECTION, transform.ceiling, "clamp_tier");
  }
  for (const rule of value.remediation?.rules ?? []) {
    if (!rule?.rule_id || !rule?.reason || !Array.isArray(rule.transforms) || rule.transforms.some((id) => !transformIds.has(id))) {
      throw new Error("Remediation rules must name only declared transforms");
    }
  }
  for (const rule of value.remediation?.defer_rules ?? []) {
    if (!rule?.id || !rule?.action_type || !rule?.capability || !Array.isArray(rule?.when?.path) || !rule?.resume_condition || !Array.isArray(rule?.resume_path)) {
      throw new Error("Deferred rules must be declared with a deterministic condition and resume path");
    }
  }
}

function fail(message) {
  throw new Error(message);
}

function requiredOrdinal(ordinals, id, context) {
  const ordinal = ordinalFor(ordinals, id);
  if (ordinal === undefined) throw new Error(`${context} references unknown tier ${id}`);
  return ordinal;
}
