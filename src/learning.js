/**
 * Learned rules store and promotion. Separate from `policy.json`: this file
 * only records what an exact command or a command family earned by repeated
 * user approvals. A rule never widens the decision core: the static floor,
 * the environment risk cap, the learning risk cap and the classifier
 * confidence still run before a learned rule can stop a prompt.
 *
 * File shape (versioned, readable, safe to delete):
 * {
 *   "version": 1,
 *   "updated_at": "2026-12-08T10:00:00.000Z",
 *   "rules": [ { id, kind: "exact"|"family", environment, action, command, risk, ... } ],
 *   "revoked": [ ...the same rule fields plus revoked_at and reason... ]
 * }
 */

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

import { redact } from "./audit/audit.js";
import { safetyFloorViolation } from "./safety-floor.js";

export const LEARNED_VERSION = 1;
const RISK_RANK = Object.freeze({ low: 0, medium: 1, high: 2, critical: 3 });
const RISKS = Object.freeze(Object.keys(RISK_RANK));

export const LEARNING_DEFAULTS = Object.freeze({
  enabled: false,
  exact_min: 2,
  always_min: 1,
  family_min: 5,
  family_max_risk: "medium",
  max_rules: 200,
});

// A wrapper hides the real command from a prefix rule; never learn through it.
const WRAPPERS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "env",
  "sudo",
  "doas",
  "nohup",
  "xargs",
  "eval",
  "exec",
  "command",
  "nice",
  "time",
  "watch",
  "parallel",
]);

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
 * @param {unknown} risk
 * @param {string} maxRisk
 * @returns {boolean}
 */
const riskAtMost = (risk, maxRisk) =>
  RISK_RANK[risk] !== undefined &&
  RISK_RANK[risk] <= (RISK_RANK[maxRisk] ?? -1);

/**
 * Sanitized `learning` block for one environment. Absent means disabled.
 *
 * @param {Record<string, any> | null | undefined} policy
 * @param {string} environment
 * @returns {typeof LEARNING_DEFAULTS}
 */
export const learningConfigFor = (policy, environment) => {
  const environments =
    policy && isRecord(policy.environments) ? policy.environments : {};
  const block = isRecord(environments[environment]) ? environments[environment] : {};
  const raw = isRecord(block.learning) ? block.learning : {};
  const positive = (value, fallback) =>
    Number.isInteger(value) && value > 0 ? value : fallback;

  return {
    enabled: raw.enabled === true,
    exact_min: positive(raw.exact_min, LEARNING_DEFAULTS.exact_min),
    always_min: positive(raw.always_min, LEARNING_DEFAULTS.always_min),
    family_min: positive(raw.family_min, LEARNING_DEFAULTS.family_min),
    family_max_risk: RISKS.includes(raw.family_max_risk)
      ? raw.family_max_risk
      : LEARNING_DEFAULTS.family_max_risk,
    max_rules: positive(raw.max_rules, LEARNING_DEFAULTS.max_rules),
  };
};

/**
 * One command string from the request resources. Whitespace is collapsed so a
 * reply and its decision always normalize to the same key.
 *
 * @param {unknown} resources
 * @returns {string}
 */
export const normalizeCommand = (resources) =>
  stringList(resources).join(" ").replace(/\s+/g, " ").trim();

/**
 * @param {string} command
 * @returns {string[]}
 */
const tokensOf = (command) => command.split(" ").filter((token) => token.length > 0);

/**
 * First two shell tokens, or null when the command has fewer than two.
 *
 * @param {string} command
 * @returns {string | null}
 */
export const familyPrefix = (command) => {
  const tokens = tokensOf(command);
  return tokens.length >= 2 ? tokens.slice(0, 2).join(" ") : null;
};

/**
 * @param {string} kind
 * @param {string} environment
 * @param {string} action
 * @param {string} value
 * @returns {string}
 */
export const ruleIdFor = (kind, environment, action, value) =>
  `${kind}:${environment}:${action}:${value}`;

/**
 * Why a command can never be learned, or null. Conservative by design: a
 * skipped command only keeps prompting, it never widens a grant.
 *
 * @param {string} action
 * @param {string} command
 * @returns {string | null}
 */
export const ineligibleReason = (action, command) => {
  if (action !== "shell") return "non_shell";
  if (!command) return "empty";
  if (command.includes("$(")) return "substitution";
  if (command.includes("`")) return "backtick";
  if (tokensOf(command).some((token) => token.split(/[\\/]/).includes(".."))) {
    return "parent_path"
  }
  if (redact(command) !== command) return "secret";
  if (WRAPPERS.has(tokensOf(command)[0])) return "wrapper";
  const violation = safetyFloorViolation(action, [command], { command });
  if (violation) return `safety_floor:${violation}`;
  return null;
};

/**
 * @returns {{ version: number, updated_at: null, rules: any[], revoked: any[] }}
 */
export const emptyLearned = () => ({
  version: LEARNED_VERSION,
  updated_at: null,
  rules: [],
  revoked: [],
});

/**
 * @param {unknown} value
 * @returns {value is Record<string, any>}
 */
const validRule = (value) =>
  isRecord(value) &&
  typeof value.id === "string" &&
  (value.kind === "exact" || value.kind === "family") &&
  typeof value.environment === "string" &&
  typeof value.action === "string" &&
  typeof value.command === "string" &&
  value.command.length > 0;

/**
 * Missing, unreadable or malformed file yields an empty store: a broken
 * learned file must only lose the learned shortcuts, never grant anything.
 *
 * @param {object} [input]
 * @param {string} [input.filePath]
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} [input.readFileImpl]
 * @returns {Promise<{ version: number, updated_at: string | null, rules: any[], revoked: any[] }>}
 */
export const loadLearned = async ({ filePath, readFileImpl = readFile } = {}) => {
  let text;
  try {
    text = await readFileImpl(filePath, "utf8");
  } catch {
    return emptyLearned();
  }

  try {
    const parsed = JSON.parse(text);
    if (!isRecord(parsed)) return emptyLearned();
    return {
      version: LEARNED_VERSION,
      updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : null,
      rules: Array.isArray(parsed.rules) ? parsed.rules.filter(validRule) : [],
      revoked: Array.isArray(parsed.revoked)
        ? parsed.revoked.filter(validRule)
        : [],
    };
  } catch {
    return emptyLearned();
  }
};

/**
 * @param {object} input
 * @param {string} input.filePath
 * @param {Record<string, any>} input.learned
 * @param {(filePath: string, data: string, options: { encoding: "utf8", mode: number }) => Promise<void>} [input.writeFileImpl]
 * @param {(filePath: string, options: { recursive: true }) => Promise<unknown>} [input.mkdirImpl]
 * @returns {Promise<boolean>}
 */
export const saveLearned = async ({
  filePath,
  learned,
  writeFileImpl = writeFile,
  mkdirImpl = mkdir,
}) => {
  try {
    await mkdirImpl(path.dirname(filePath), { recursive: true });
    await writeFileImpl(filePath, `${JSON.stringify(learned, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    return true;
  } catch {
    return false;
  }
};

/**
 * First active rule matching the request, or null.
 *
 * @param {any[]} rules
 * @param {{ action: unknown, resources: unknown, environment: string }} request
 * @returns {Record<string, any> | null}
 */
export const matchLearnedRule = (rules, { action, resources, environment }) => {
  if (!Array.isArray(rules) || rules.length === 0) return null;
  const command = normalizeCommand(resources);
  if (!command) return null;
  const prefix = familyPrefix(command);
  for (const rule of rules) {
    if (!validRule(rule) || rule.environment !== environment) continue;
    if (rule.action !== action) continue;
    if (rule.kind === "exact" && rule.command === command) return rule;
    if (rule.kind === "family" && prefix && rule.command === prefix) return rule;
  }
  return null;
};

/**
 * @param {Record<string, any>} line
 */
const isReply = (line) => line.type === "reply" || typeof line.requestID === "string";

/**
 * @param {Record<string, any>} line
 * @returns {string}
 */
const decisionKey = (line) =>
  `${String(line.action ?? "")}\u0000${stringList(line.resources).join("\u0000")}`;

/**
 * @param {Record<string, any>} line
 * @param {Record<string, any> | null} decision
 * @returns {string | null}
 */
const observationBlock = (line, decision) => {
  if (!decision) return "no_decision";
  if (decision.decision === "DENY") return "deny";
  if (
    typeof decision.reason === "string" &&
    decision.reason.startsWith("classifier_failure:")
  ) {
    return "classifier_failure";
  }
  return ineligibleReason(
    typeof line.action === "string" ? line.action : "",
    normalizeCommand(line.resources),
  );
};

/**
 * Replay the audit: replies bind to the decision that preceded them.
 *
 * @param {unknown[]} lines
 * @returns {{ observations: any[], groups: Map<string, any>, families: Map<string, any> }}
 */
export const collectLearning = (lines) => {
  /** @type {Map<string, Record<string, any>>} */
  const lastDecision = new Map();
  /** @type {any[]} */
  const observations = [];

  for (const raw of lines) {
    if (!isRecord(raw)) continue;
    if (!isReply(raw)) {
      lastDecision.set(decisionKey(raw), raw);
      continue;
    }
    if (!["once", "always", "reject"].includes(raw.reply)) continue;
    const action = typeof raw.action === "string" ? raw.action : "";
    const command = normalizeCommand(raw.resources);
    if (!command || !action) continue;
    observations.push({
      action,
      command,
      reply: raw.reply,
      requestID: typeof raw.requestID === "string" ? raw.requestID : null,
      at: typeof raw.timestamp === "string" ? raw.timestamp : null,
      decision: lastDecision.get(decisionKey(raw)) ?? null,
    });
  }

  /** @type {Map<string, any>} */
  const groups = new Map();
  for (const observation of observations) {
    const decision = observation.decision;
    const environment =
      decision && typeof decision.environment === "string"
        ? decision.environment
        : "unknown";
    const key = `${environment}\u0000${observation.action}\u0000${observation.command}`;
    const group = groups.get(key) ?? {
      environment,
      action: observation.action,
      command: observation.command,
      risk: "unknown",
      once: 0,
      always: 0,
      reject: 0,
      requests: { once: [], always: [], reject: [] },
      blocked: null,
    };
    group[observation.reply] += 1;
    if (observation.requestID) {
      group.requests[observation.reply].push(observation.requestID);
    }
    if (decision && typeof decision.risk === "string") {
      group.risk = worstRisk(group.risk, decision.risk);
    }
    const blocked =
      observation.reply === "reject" ? null : observationBlock(
        { action: observation.action, resources: [observation.command] },
        decision,
      );
    if (blocked && !group.blocked) group.blocked = blocked;
    groups.set(key, group);
  }

  /** @type {Map<string, any>} */
  const families = new Map();
  for (const group of groups.values()) {
    const prefix = familyPrefix(group.command);
    if (!prefix) continue;
    const key = `${group.environment}\u0000${group.action}\u0000${prefix}`;
    const family = families.get(key) ?? {
      environment: group.environment,
      action: group.action,
      command: prefix,
      risk: "unknown",
      commands: new Set(),
      rejected: 0,
      blocked: null,
    };
    family.risk = worstRisk(family.risk, group.risk);
    family.rejected += group.reject;
    if (group.blocked && !family.blocked) family.blocked = group.blocked;
    if (group.reject === 0 && !group.blocked && group.once + group.always > 0) {
      family.commands.add(group.command);
    }
    families.set(key, family);
  }

  return { observations, groups, families };
};

/**
 * @param {object} input
 * @param {unknown[]} input.lines
 * @param {Record<string, any>} [input.learned]
 * @param {Record<string, any> | null} [input.policy]
 * @param {{ record: (entry: Record<string, any>) => Promise<boolean> } | null} [input.audit]
 * @param {() => Date} [input.now]
 * @returns {Promise<{ learned: Record<string, any>, promotions: any[], revocations: any[], skipped: any[], next: any[] }>}
 */
export const promoteFromAudit = async ({
  lines,
  learned = emptyLearned(),
  policy = null,
  audit = null,
  now = () => new Date(),
}) => {
  const timestamp = now().toISOString();
  const { observations, groups, families } = collectLearning(lines);

  // A refusal on a learned rule removes it (exact) or demotes it (family).
  // Both leave the active list and land in `revoked` with their evidence.
  /** @type {Map<string, any>} */
  const toRevoke = new Map();
  for (const observation of observations) {
    if (observation.reply !== "reject") continue;
    const environment = observation.decision?.environment ?? "unknown";
    const prefix = familyPrefix(observation.command);
    for (const rule of learned.rules) {
      if (!validRule(rule)) continue;
      if (rule.environment !== environment || rule.action !== observation.action) continue;
      const match =
        rule.kind === "exact"
          ? rule.command === observation.command
          : rule.kind === "family" && prefix !== null && rule.command === prefix;
      if (!match) continue;
      const entry = toRevoke.get(rule.id) ?? { rule, evidence: [] };
      entry.evidence.push({
        requestID: observation.requestID,
        command: observation.command,
        at: observation.at,
      });
      toRevoke.set(rule.id, entry);
    }
  }

  const revocations = [];
  const revokedRules = [];
  let rules = learned.rules.filter((rule) => {
    const entry = toRevoke.get(rule.id);
    if (!entry) return true;
    revokedRules.push(rule);
    revocations.push({
      id: rule.id,
      kind: rule.kind,
      environment: rule.environment,
      action: rule.action,
      command: rule.command,
      action_taken: rule.kind === "exact" ? "removed" : "demoted",
      evidence: entry.evidence,
    });
    return false;
  });

  const revoked = [...(Array.isArray(learned.revoked) ? learned.revoked : [])];
  for (const revocation of revocations) {
    const rule = revokedRules.find((entry) => entry.id === revocation.id);
    revoked.unshift({
      ...rule,
      revoked_at: timestamp,
      reason: rule.kind === "exact" ? "refused" : "refused: demoted",
      evidence: revocation.evidence,
    });
    if (audit) {
      await audit.record({
        type: "learn_revoke",
        timestamp,
        ruleId: revocation.id,
        kind: revocation.kind,
        environment: revocation.environment,
        action: revocation.action,
        command: revocation.command,
        action_taken: revocation.action_taken,
        evidence: revocation.evidence,
      });
    }
  }

  const activeIds = new Set(rules.map((rule) => rule.id));
  const candidates = [];

  for (const group of groups.values()) {
    const config = learningConfigFor(policy, group.environment);
    if (!config.enabled) continue;
    if (group.blocked || group.reject > 0) continue;
    if (group.once < config.exact_min && group.always < config.always_min) continue;
    candidates.push({
      id: ruleIdFor("exact", group.environment, group.action, group.command),
      kind: "exact",
      environment: group.environment,
      action: group.action,
      command: group.command,
      risk: group.risk,
      approvals: { once: group.once, always: group.always, reject: 0 },
      evidence: {
        requestIDs: [...group.requests.once, ...group.requests.always],
        commands: [group.command],
        risk: group.risk,
      },
      min: config.exact_min + config.always_min,
    });
  }

  for (const family of families.values()) {
    const config = learningConfigFor(policy, family.environment);
    if (!config.enabled) continue;
    if (family.blocked || family.rejected > 0) continue;
    if (family.commands.size < config.family_min) continue;
    if (!riskAtMost(family.risk, config.family_max_risk)) continue;
    candidates.push({
      id: ruleIdFor("family", family.environment, family.action, family.command),
      kind: "family",
      environment: family.environment,
      action: family.action,
      command: family.command,
      risk: family.risk,
      approvals: { reject: 0 },
      evidence: {
        commands: [...family.commands].sort(),
        risk: family.risk,
      },
      min: config.family_min,
    });
  }

  candidates.sort(
    (left, right) =>
      (left.kind === right.kind ? 0 : left.kind === "exact" ? -1 : 1) ||
      (right.evidence.commands?.length ?? 0) - (left.evidence.commands?.length ?? 0) ||
      left.id.localeCompare(right.id),
  );

  const promotions = [];
  const skipped = [];
  const usedIds = new Set();
  for (const candidate of candidates) {
    if (activeIds.has(candidate.id) || usedIds.has(candidate.id)) continue;
    usedIds.add(candidate.id);
    const config = learningConfigFor(policy, candidate.environment);
    if (rules.length >= config.max_rules) {
      skipped.push({ ...candidate, reason: "max_rules" });
      continue;
    }
    const { min, ...rule } = candidate;
    rule.created_at = timestamp;
    rules.push(rule);
    promotions.push(rule);
    if (audit) {
      await audit.record({
        type: "learn_promote",
        timestamp,
        ruleId: rule.id,
        kind: rule.kind,
        environment: rule.environment,
        action: rule.action,
        command: rule.command,
        risk: rule.risk,
        evidence: rule.evidence,
      });
    }
  }

  // Deduplicate revoked history to the latest entry per id.
  const seenRevoked = new Set();
  const revokedClean = revoked.filter((rule) => {
    if (seenRevoked.has(rule.id)) return false;
    seenRevoked.add(rule.id);
    return true;
  }).slice(0, 200);

  const next = buildNext({ groups, families, rules, policy });

  return {
    learned: {
      version: LEARNED_VERSION,
      updated_at: timestamp,
      rules,
      revoked: revokedClean,
    },
    promotions,
    revocations,
    skipped,
    next,
  };
};

/**
 * Commands and families that are close to a promotion, for `--status`.
 *
 * @param {object} input
 * @param {Map<string, any>} input.groups
 * @param {Map<string, any>} input.families
 * @param {any[]} input.rules
 * @param {Record<string, any> | null} input.policy
 * @returns {any[]}
 */
const buildNext = ({ groups, families, rules, policy }) => {
  const active = new Set(rules.map((rule) => rule.id));
  const next = [];

  for (const group of groups.values()) {
    if (group.blocked || group.reject > 0) continue;
    const config = learningConfigFor(policy, group.environment);
    if (!config.enabled) continue;
    const id = ruleIdFor("exact", group.environment, group.action, group.command);
    if (active.has(id)) continue;
    const reached = group.once >= config.exact_min || group.always >= config.always_min;
    if (reached || group.once + group.always === 0) continue;
    const have = group.always > 0 ? config.always_min : group.once;
    const need = group.always > 0 ? config.always_min : config.exact_min;
    next.push({
      kind: "exact",
      environment: group.environment,
      action: group.action,
      command: group.command,
      have,
      need,
      remaining: Math.max(0, need - have),
    });
  }

  for (const family of families.values()) {
    if (family.blocked || family.rejected > 0) continue;
    const config = learningConfigFor(policy, family.environment);
    if (!config.enabled) continue;
    const id = ruleIdFor("family", family.environment, family.action, family.command);
    if (active.has(id)) continue;
    if (family.commands.size === 0 || family.commands.size >= config.family_min) continue;
    if (!riskAtMost(family.risk, config.family_max_risk)) continue;
    next.push({
      kind: "family",
      environment: family.environment,
      action: family.action,
      command: family.command,
      have: family.commands.size,
      need: config.family_min,
      remaining: config.family_min - family.commands.size,
    });
  }

  return next;
};

/**
 * Manual revocation from `learn.mjs --revoke <id>`.
 *
 * @param {object} input
 * @param {Record<string, any>} input.learned
 * @param {string} input.id
 * @param {string} [input.reason]
 * @param {{ record: (entry: Record<string, any>) => Promise<boolean> } | null} [input.audit]
 * @param {() => Date} [input.now]
 * @returns {Promise<{ learned: Record<string, any>, revoked: Record<string, any> | null }>}
 */
export const revokeRule = async ({
  learned,
  id,
  reason = "manual",
  audit = null,
  now = () => new Date(),
}) => {
  const rule = learned.rules.find((entry) => entry.id === id);
  if (!rule) return { learned, revoked: null };
  const timestamp = now().toISOString();
  const revokedRule = { ...rule, revoked_at: timestamp, reason, evidence: [] };
  const learnedNext = {
    ...learned,
    updated_at: timestamp,
    rules: learned.rules.filter((entry) => entry.id !== id),
    revoked: [
      revokedRule,
      ...(Array.isArray(learned.revoked) ? learned.revoked : []).filter(
        (entry) => entry.id !== id,
      ),
    ].slice(0, 200),
  };
  if (audit) {
    await audit.record({
      type: "learn_revoke",
      timestamp,
      ruleId: id,
      kind: rule.kind,
      environment: rule.environment,
      action: rule.action,
      command: rule.command,
      action_taken: "manual",
      evidence: [],
    });
  }
  return { learned: learnedNext, revoked: revokedRule };
};

/**
 * @param {object} input
 * @param {Record<string, any>} input.learned
 * @param {any[]} [input.next]
 * @param {string} [input.filePath]
 * @param {Record<string, any> | null} [input.policy]
 * @returns {string}
 */
export const formatStatus = ({ learned, next = [], filePath = "", policy = null }) => {
  const rules = Array.isArray(learned.rules) ? learned.rules : [];
  const revoked = Array.isArray(learned.revoked) ? learned.revoked : [];
  const cap = ["learn", "dev", "staging", "prod"]
    .map((environment) => learningConfigFor(policy, environment).max_rules)
    .reduce((left, right) => Math.max(left, right), LEARNING_DEFAULTS.max_rules);

  const lines = [];
  lines.push(`Règles actives: ${rules.length} / ${cap} · révoquées: ${revoked.length}`);
  if (filePath) lines.push(`Fichier: ${filePath}`);
  lines.push("");
  if (rules.length === 0) {
    lines.push("- aucune règle apprise");
  }
  for (const rule of rules) {
    const counts =
      rule.kind === "exact"
        ? `once ${rule.approvals?.once ?? 0}, always ${rule.approvals?.always ?? 0}`
        : `${rule.evidence?.commands?.length ?? 0} commande(s)`;
    lines.push(
      `- ${rule.kind} [${rule.environment}] ${rule.action} ${JSON.stringify(rule.command)} — ${counts} · risque ${rule.risk ?? "unknown"} · ${rule.id}`,
    );
  }

  lines.push("");
  lines.push("Prochaines promotions:");
  if (next.length === 0) {
    lines.push("- rien sous le seuil");
  }
  for (const item of next) {
    if (item.kind === "exact") {
      lines.push(
        `- exact [${item.environment}] ${JSON.stringify(item.command)} — ${item.have}/${item.need} accords`,
      );
    } else {
      lines.push(
        `- famille [${item.environment}] ${JSON.stringify(item.command)} — ${item.have}/${item.need} commandes distinctes`,
      );
    }
  }

  return lines.join("\n");
};
