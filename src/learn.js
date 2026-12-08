/**
 * Offline aggregation for the learning loop. Reads the audit JSONL (decision
 * lines + reply lines) and produces a report with policy proposals. It never
 * writes policy: the caller prints the block and the human decides.
 *
 * A proposal only covers what the observed prompts can justify:
 * - allow: one command granted at least 3 times, never rejected, with one
 *   known intention/environment, and a risk the environment cap accepts;
 * - deny: two or more rejections of the same intention in one environment.
 */

import { maxRiskFor, riskAllowed } from "./policy/policy.js";

export const GRANT_THRESHOLD = 3;
export const REJECT_THRESHOLD = 2;

const RISK_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

/**
 * @param {unknown} value
 * @returns {value is Record<string, any>}
 */
const isRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * @param {unknown} value
 * @returns {string[]}
 */
const stringList = (value) =>
  Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : [];

/**
 * @param {Record<string, any>} line
 * @returns {string}
 */
const commandKey = (line) =>
  `${String(line.action ?? "")}\u0000${stringList(line.resources).join("\u0000")}`;

/**
 * @param {Record<string, any>} line
 */
const isReply = (line) => line.type === "reply" || typeof line.requestID === "string";

/**
 * Risk ordering, so several observations keep the worst one.
 *
 * @param {unknown} left
 * @param {unknown} right
 * @returns {string}
 */
const worstRisk = (left, right) => {
  const a = typeof left === "string" ? left : "unknown";
  const b = typeof right === "string" ? right : "unknown";
  return (RISK_RANK[b] ?? -1) > (RISK_RANK[a] ?? -1) ? b : a;
};

/**
 * @param {Record<string, any>} policy
 * @param {string} environment
 * @param {string} field
 * @returns {string[]}
 */
const blockList = (policy, environment, field) => {
  const environments = isRecord(policy.environments) ? policy.environments : {};
  const block = isRecord(environments[environment]) ? environments[environment] : null;
  return stringList(block?.[field]);
};

/**
 * @param {object} input
 * @param {unknown[]} input.lines parsed audit lines
 * @param {Record<string, any> | null} [input.policy] current policy, for the cap
 *   and the "already allowed" check
 * @returns {Record<string, any>}
 */
export const buildReport = ({ lines, policy = null }) => {
  const totals = { replies: 0, once: 0, always: 0, reject: 0 };
  /** @type {Map<string, Record<string, any>>} */
  const groups = new Map();

  // Latest decision line per command, replayed in file order so a reply binds
  // to the decision that preceded it.
  /** @type {Map<string, Record<string, any>>} */
  const lastDecision = new Map();

  for (const raw of lines) {
    if (!isRecord(raw)) continue;
    if (!isReply(raw)) {
      lastDecision.set(commandKey(raw), raw);
      continue;
    }
    if (!["once", "always", "reject"].includes(raw.reply)) continue;
    totals.replies += 1;
    totals[raw.reply] += 1;

    const key = commandKey(raw);
    const decision = lastDecision.get(key) ?? null;
    const group = groups.get(key) ?? {
      action: typeof raw.action === "string" ? raw.action : null,
      resources: stringList(raw.resources),
      once: 0,
      always: 0,
      reject: 0,
      environments: new Set(),
      intentions: new Set(),
      risks: new Set(),
      decisions: new Set(),
    };
    group[raw.reply] += 1;
    if (decision) {
      if (typeof decision.environment === "string") {
        group.environments.add(decision.environment);
      }
      if (typeof decision.intention === "string") {
        group.intentions.add(decision.intention);
      }
      if (typeof decision.risk === "string") {
        group.risks.add(decision.risk);
      }
      if (typeof decision.reason === "string") {
        group.decisions.add(decision.reason);
      }
    }
    groups.set(key, group);
  }

  const allow = [];
  const deny = [];
  const blocked = [];
  const ignored = [];
  const review = [];

  const grants = (group) => group.once + group.always;

  /** @type {Map<string, { environment: string, intention: string, reject: number, commands: Set<string>, risks: Set<string> }>} */
  const rejectTypes = new Map();

  for (const group of groups.values()) {
    const command = group.resources.join(" ");
    const grantCount = grants(group);
    const environments = [...group.environments];
    const intentions = [...group.intentions];
    const risks = [...group.risks];
    const risk = risks.reduce(worstRisk, "unknown");

    if (group.reject >= REJECT_THRESHOLD && intentions.length === 1) {
      const environment = environments.length === 1 ? environments[0] : "unknown";
      const typeKey = `${environment}\u0000${intentions[0]}`;
      const type = rejectTypes.get(typeKey) ?? {
        environment,
        intention: intentions[0],
        reject: 0,
        commands: new Set(),
        risks: new Set(),
      };
      type.reject += group.reject;
      type.commands.add(command);
      if (risk !== "unknown") type.risks.add(risk);
      rejectTypes.set(typeKey, type);
      continue;
    }

    if (grantCount < GRANT_THRESHOLD) {
      if (grantCount > 0 || group.reject > 0) {
        ignored.push({
          command,
          action: group.action,
          once: group.once,
          always: group.always,
          reject: group.reject,
          reason: `moins de ${GRANT_THRESHOLD} accords et moins de ${REJECT_THRESHOLD} refus`,
        });
      }
      continue;
    }

    if (group.reject > 0) {
      review.push({
        command,
        action: group.action,
        once: group.once,
        always: group.always,
        reject: group.reject,
        reason: "à la fois accordée et refusée : règle instable",
      });
      continue;
    }

    if (intentions.length !== 1 || environments.length !== 1) {
      review.push({
        command,
        action: group.action,
        once: group.once,
        always: group.always,
        reject: group.reject,
        reason:
          intentions.length === 0 || environments.length === 0
            ? "aucune décision corrélée : intention ou environnement inconnu"
            : "plusieurs intentions ou environnements observés",
      });
      continue;
    }

    const environment = environments[0];
    const intention = intentions[0];
    const candidate = {
      command,
      action: group.action,
      environment,
      intention,
      risk,
      once: group.once,
      always: group.always,
      reject: group.reject,
    };

    if (!["dev", "staging", "prod", "learn"].includes(environment)) {
      blocked.push({ ...candidate, reason: "environnement non résolu" });
      continue;
    }
    if (policy && blockList(policy, environment, "deny").includes(intention)) {
      blocked.push({
        ...candidate,
        reason: `deny existant sur ${intention} : la policy ne peut pas l'ouvrir`,
      });
      continue;
    }
    if (policy && blockList(policy, environment, "allow").includes(intention)) {
      const cap = maxRiskFor(policy, environment);
      if (riskAllowed(risk, cap)) {
        blocked.push({
          ...candidate,
          reason: `déjà autorisé (${intention}) : le prompt vient d'une autre cause`,
        });
      } else {
        blocked.push({
          ...candidate,
          reason: `risque ${risk} > max_risk ${cap} : une règle allow ne suffit pas`,
        });
      }
      continue;
    }
    if (policy) {
      const cap = maxRiskFor(policy, environment);
      if (!riskAllowed(risk, cap)) {
        blocked.push({
          ...candidate,
          reason: `risque ${risk} > max_risk ${cap} : une règle allow ne suffit pas`,
        });
        continue;
      }
    }
    allow.push(candidate);
  }

  for (const type of rejectTypes.values()) {
    const candidate = {
      environment: type.environment,
      intention: type.intention,
      commands: [...type.commands],
      reject: type.reject,
      risk: [...type.risks].reduce(worstRisk, "unknown"),
    };
    if (!["dev", "staging", "prod", "learn"].includes(type.environment)) {
      blocked.push({ ...candidate, reason: "environnement non résolu" });
      continue;
    }
    if (policy && blockList(policy, type.environment, "deny").includes(type.intention)) {
      blocked.push({ ...candidate, reason: `deny déjà présent sur ${type.intention}` });
      continue;
    }
    deny.push(candidate);
  }

  const proposals = buildProposals({ policy, allow, deny });

  return { totals, allow, deny, blocked, ignored, review, proposals };
};

/**
 * Merge accepted candidates into the current environments block. Only the
 * touched environments are returned; the caller prints them as a replacement
 * to paste by hand.
 *
 * @param {object} input
 * @param {Record<string, any> | null} input.policy
 * @param {Array<Record<string, any>>} input.allow
 * @param {Array<Record<string, any>>} input.deny
 * @returns {{ environments: Record<string, Record<string, unknown>> }}
 */
const buildProposals = ({ policy, allow, deny }) => {
  const source = policy && isRecord(policy.environments) ? policy.environments : {};
  /** @type {Record<string, Record<string, unknown>>} */
  const environments = {};

  /** @param {string} environment @returns {Record<string, unknown>} */
  const blockFor = (environment) => {
    if (!environments[environment]) {
      const original = isRecord(source[environment]) ? source[environment] : {};
      environments[environment] = {
        ...original,
        allow: [...stringList(original.allow)],
        ask: [...stringList(original.ask)],
        deny: [...stringList(original.deny)],
      };
    }
    return environments[environment];
  };

  for (const candidate of allow) {
    const block = blockFor(candidate.environment);
    const allowList = /** @type {string[]} */ (block.allow);
    const askList = /** @type {string[]} */ (block.ask);
    if (!allowList.includes(candidate.intention)) allowList.push(candidate.intention);
    // `ask` wins over `allow`, so the intention must leave it to stop prompts.
    block.ask = askList.filter((entry) => entry !== candidate.intention);
  }

  for (const candidate of deny) {
    const block = blockFor(candidate.environment);
    const denyList = /** @type {string[]} */ (block.deny);
    block.allow = /** @type {string[]} */ (block.allow).filter(
      (entry) => entry !== candidate.intention,
    );
    block.ask = /** @type {string[]} */ (block.ask).filter(
      (entry) => entry !== candidate.intention,
    );
    if (!denyList.includes(candidate.intention)) denyList.push(candidate.intention);
  }

  return { environments };
};

/**
 * @param {Record<string, any>} report
 * @returns {string}
 */
export const formatReport = (report) => {
  const lines = [];
  const { totals } = report;

  lines.push(
    `Audit: ${totals.replies} réponse(s) · once ${totals.once} · always ${totals.always} · reject ${totals.reject}`,
  );
  lines.push("");

  lines.push("RETENIR (candidat allow)");
  if (report.allow.length === 0) lines.push("- aucune commande au-dessus du seuil");
  for (const item of report.allow) {
    lines.push(
      `- [${item.environment}] ${JSON.stringify(item.command)} — once ${item.once}, always ${item.always} · ${item.intention} · risque ${item.risk}`,
    );
    lines.push(`  → ajouter "${item.intention}" à environments.${item.environment}.allow`);
  }
  lines.push("");

  lines.push("RESSERRER (candidat deny)");
  if (report.deny.length === 0) lines.push("- aucun refus répété");
  for (const item of report.deny) {
    lines.push(
      `- [${item.environment}] ${item.intention} — ${item.reject} refus · ${item.commands.map((entry) => JSON.stringify(entry)).join(", ")}`,
    );
    lines.push(`  → ajouter "${item.intention}" à environments.${item.environment}.deny`);
  }
  lines.push("");

  if (report.blocked.length > 0) {
    lines.push("CAS BLOQUÉS (proposition impossible)");
    for (const item of report.blocked) {
      const what = item.command ? JSON.stringify(item.command) : item.intention;
      lines.push(`- [${item.environment}] ${what} : ${item.reason}`);
    }
    lines.push("");
  }

  if (report.review.length > 0) {
    lines.push("À VÉRIFIER");
    for (const item of report.review) {
      lines.push(`- ${JSON.stringify(item.command)} : ${item.reason}`);
    }
    lines.push("");
  }

  if (report.ignored.length > 0) {
    lines.push("SOUS LE SEUIL (rien proposé)");
    for (const item of report.ignored) {
      lines.push(
        `- ${JSON.stringify(item.command)} — once ${item.once}, always ${item.always}, reject ${item.reject}`,
      );
    }
    lines.push("");
  }

  const proposedEnvironments = report.proposals.environments;
  lines.push("PROPOSITION policy.json — remplacer le bloc environments (jamais écrite automatiquement)");
  if (Object.keys(proposedEnvironments).length === 0) {
    lines.push("- aucune modification proposée");
  } else {
    lines.push("```json");
    lines.push(JSON.stringify({ environments: proposedEnvironments }, null, 2));
    lines.push("```");
  }

  return lines.join("\n");
};
