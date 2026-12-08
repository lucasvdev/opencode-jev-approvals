/**
 * Policy evaluation. A policy is plain JSON (not YAML: a home-made YAML
 * parser on a security path is a fail-open risk, and Node parses JSON
 * natively).
 *
 * Shape:
 * {
 *   "version": "1",
 *   "unknown_operation": "ASK",
 *   "classifier_failure": "ASK",
 *   "intentions": ["inspect", "..."],
 *   "environments": {
 *     "prod": { "allow": ["inspect"], "ask": ["deploy"], "deny": ["delete_resource"], "max_risk": "medium" }
 *   }
 * }
 */

export const DECISION_RANK = Object.freeze({
  ALLOW: 0,
  SANDBOX: 1,
  ASK: 2,
  DENY: 3,
});

const RISK_RANK = Object.freeze({ low: 0, medium: 1, high: 2, critical: 3 });

/**
 * Absent `max_risk` means `low`: a block may not authorize an unbounded risk
 * just by omitting the field.
 */
export const DEFAULT_MAX_RISK = "low";

export const NEVER_ALLOW = Object.freeze(["ASK", "DENY"]);

export const RISKS = Object.freeze(Object.keys(RISK_RANK));

/**
 * No environment is allowed, every operation is held. Used when the policy
 * file is missing or invalid.
 */
export const DEFAULT_POLICY = Object.freeze({
  version: "default-restrictive",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: Object.freeze([]),
  environments: Object.freeze({}),
});

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
const isRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * @param {unknown} value
 * @returns {value is string[]}
 */
const isStringList = (value) =>
  Array.isArray(value) && value.every((entry) => typeof entry === "string" && entry.length > 0);

/**
 * Strict whole-file validation. One bad field rejects the whole policy:
 * callers then use DEFAULT_POLICY, never a partially trusted file.
 *
 * @param {unknown} value
 * @returns {Record<string, unknown> | null}
 */
export const validatePolicy = (value) => {
  if (!isRecord(value)) return null;
  if (typeof value.version !== "string" || value.version.length === 0) return null;
  if (!NEVER_ALLOW.includes(/** @type {string} */ (value.unknown_operation))) return null;
  if (!NEVER_ALLOW.includes(/** @type {string} */ (value.classifier_failure))) return null;
  if (!isStringList(value.intentions)) return null;
  if (!isRecord(value.environments)) return null;

  for (const block of Object.values(value.environments)) {
    if (!isRecord(block)) return null;
    for (const field of ["allow", "ask", "deny"]) {
      if (block[field] !== undefined && !isStringList(block[field])) return null;
    }
    if (block.max_risk !== undefined && !RISKS.includes(/** @type {string} */ (block.max_risk))) {
      return null;
    }
  }

  return value;
};

/**
 * @param {Record<string, unknown>} policy
 * @param {object} input
 * @param {string} input.environment
 * @param {string} input.intention
 * @param {string} input.risk
 * @returns {{ decision: string, ruleId: string, version: string }}
 */
export const evaluatePolicy = (policy, { environment, intention, risk }) => {
  const version = typeof policy.version === "string" ? policy.version : "unknown";
  const environments = /** @type {Record<string, Record<string, unknown>>} */ (
    policy.environments
  );
  const block = environments[environment] ?? environments.unknown;

  if (!block) {
    return { decision: "ASK", ruleId: "unknown_environment", version };
  }

  /** @param {string} field @returns {string[]} */
  const list = (field) => /** @type {string[]} */ (block[field] ?? []);

  if (list("deny").includes(intention)) {
    return { decision: "DENY", ruleId: `policy_deny:${intention}`, version };
  }
  if (list("ask").includes(intention)) {
    return { decision: "ASK", ruleId: `policy_ask:${intention}`, version };
  }
  if (!list("allow").includes(intention)) {
    return {
      decision: /** @type {string} */ (policy.unknown_operation),
      ruleId: "unknown_operation",
      version,
    };
  }

  const maxRisk = maxRiskFor(policy, environment);
  if (!riskAllowed(risk, maxRisk)) {
    return {
      decision: "ASK",
      ruleId: `risk_above_${maxRisk}`,
      version,
    };
  }

  return { decision: "ALLOW", ruleId: "allowed", version };
};

/**
 * @param {Record<string, unknown>} policy
 * @param {string} environment
 * @returns {string}
 */
export const maxRiskFor = (policy, environment) => {
  const environments = /** @type {Record<string, Record<string, unknown>>} */ (
    policy.environments ?? {}
  );
  const block = environments[environment] ?? environments.unknown;
  const maxRisk = block?.max_risk;
  return typeof maxRisk === "string" && maxRisk in RISK_RANK ? maxRisk : DEFAULT_MAX_RISK;
};

/**
 * @param {string} risk
 * @param {string} maxRisk
 * @returns {boolean}
 */
export const riskAllowed = (risk, maxRisk) =>
  RISK_RANK[risk] <= (RISK_RANK[maxRisk] ?? RISK_RANK[DEFAULT_MAX_RISK]);

/**
 * The most restrictive decision wins, so neither the model nor the policy can
 * widen the other: DENY > ASK > SANDBOX > ALLOW.
 *
 * @param {string} left
 * @param {string} right
 * @returns {string}
 */
export const combineDecisions = (left, right) =>
  DECISION_RANK[left] >= DECISION_RANK[right] ? left : right;
