import { lookupName } from "../policy/catalog.js";
import { DurableObject } from "cloudflare:workers";
import { hmacSha256Hex, canonicalize } from "./canonical.js";
import { knownWindow } from "./step-approval.js";
import { SubjectLedger } from "./subject-ledger.js";
import { namedSubjects, subjectKeys } from "./subject-values.js";
import policyData from "../policy/generated/data.json";

const knownWindows = new Map();
for (const rule of policyData.approval_rules ?? []) {
  if (rule.when !== "new_target") continue;
  for (const capability of rule.capabilities)
    knownWindows.set(capability, Math.max(knownWindows.get(capability) ?? 0, knownWindow(rule)));
}

export class IntentSubject extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ledger = new SubjectLedger(ctx.storage, Date.now, knownWindows);
  }

  async alarm() {
    await this.ledger.expire();
  }

  async commitLearn(eventId) {
    return this.ledger.commitLearn(eventId);
  }

  async decide({ sessionId, parameters, resume, subject, sessionTag, identityTag, capability }) {
    const session = this.env.INTENT_SESSIONS.getByName(sessionId);
    const decide = context => resume ? session.resume(context) : session.decide(context);
    let started = false;
    try {
      const role = lookupName(policyData.identities, parameters.identityId)?.accountable_owner;
      const knownTag = subject.knownWindowMs ? await hmacSha256Hex(this.env.BOUNDARY_SUBJECT_KEY,
        canonicalize(["known", capability, role])) : undefined;
      const outcome = await this.ledger.decide({ windowMs: subject.windowMs, capability, sessionTag, identityTag,
        knownTag, knownWindowMs: subject.knownWindowMs, deferLearning: parameters.deferLearning },
        async reservation => {
          started = true;
          const response = await decide({ ...parameters, subject: {
            ...reservation, id: subject.id, label: subject.label, target: subject.target, sessionTag, identityTag
          } });
          const approval = response.result?.approval;
          const teachesTarget = approval?.rules.some(id => policyData.approval_rules?.some(rule =>
            rule.id === id && rule.when === "new_target" && rule.capabilities.includes(capability)));
          return { decision: response.result?.decision, approval, response,
            learnedAt: teachesTarget ? Date.parse(approval.time) : undefined };
        });
      return outcome.subjectWriteFailed ? outcome : outcome.pendingLearn
        ? { ...outcome.response, pendingLearn: outcome.pendingLearn } : outcome.response;
    } catch {
      if (started) return { subjectWriteFailed: true };
      return decide({ ...parameters, subject: { reason: "subject_record_unavailable", label: subject.label } });
    }
  }
}

export async function coordinateSubject(env, sessionId, parameters, action, originalAction = null) {
  const session = env.INTENT_SESSIONS.getByName(sessionId);
  const resume = Object.hasOwn(parameters, "resumeToken");
  const decide = context => resume ? session.resume(context) : session.decide(context);
  const originalSubjects = originalAction ? namedSubjects(policyData, originalAction) : [];
  const subjects = originalSubjects.length ? originalSubjects : namedSubjects(policyData, action);
  if (!subjects.length) return decide(parameters);
  if (originalAction && action.capability !== originalAction.capability)
    return decide({ ...parameters, subject: { reason: "subject_unreadable", label: subjects[0].label } });
  let keys;
  try {
    keys = await subjectKeys(subjects, action, originalAction, env.BOUNDARY_SUBJECT_KEY, sessionId, parameters.identityId);
  } catch {
    keys = { reason: "subject_record_unavailable", label: subjects[0].label };
  }
  if (keys.reason) return decide({ ...parameters, subject: keys });
  const [{ key, ...subject }] = keys.subjects;
  if (!env.INTENT_SUBJECTS) return decide({ ...parameters, subject: {
    reason: "subject_record_unavailable", label: subject.label
  } });
  try {
    const outcome = await env.INTENT_SUBJECTS.getByName(key).decide({
      sessionId, parameters, resume, subject, sessionTag: keys.sessionTag,
      identityTag: keys.identityTag, capability: action.capability
    });
    return outcome?.pendingLearn ? { ...outcome, pendingLearn: { key, eventId: outcome.pendingLearn } } : outcome;
  } catch {
    // The remote decision may already have been recorded. Do not try again.
    return { subjectWriteFailed: true };
  }
}
