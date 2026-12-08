import { DECISIONS, RISKS } from "./prompt-builder.js";

/**
 * @typedef {object} Classification
 * @property {boolean} valid
 * @property {string} decision
 * @property {string} intention
 * @property {string} risk
 * @property {number} confidence
 * @property {string | null} reason
 */

/**
 * Anything unexpected becomes ASK. The validator never repairs a value into
 * ALLOW, whatever the input.
 *
 * @param {string} error
 * @returns {Classification}
 */
const invalid = (error) => ({
  valid: false,
  decision: "ASK",
  intention: "unknown",
  risk: "high",
  confidence: 0,
  reason: error,
});

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
const isRecord = (value) =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * Providers may hand back the raw model answer (a JSON string) or an already
 * parsed object. A Jev payload keeps the fields under `answers.<question>`.
 *
 * @param {unknown} raw
 * @returns {Record<string, unknown> | null}
 */
const normalize = (raw) => {
  let value = raw;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (!isRecord(value)) return null;

  if (isRecord(value.answers)) {
    const answers = value.answers;
    return {
      decision: isRecord(answers.decision) ? answers.decision.choice : undefined,
      intention: isRecord(answers.intention) ? answers.intention.choice : undefined,
      risk: isRecord(answers.risk) ? answers.risk.choice : undefined,
      confidence: isRecord(answers.confidence) ? answers.confidence.noul : undefined,
      reason: typeof value.reason === "string" ? value.reason : undefined,
    };
  }

  return value;
};

/**
 * @param {unknown} raw
 * @returns {Classification}
 */
export const validateClassification = (raw) => {
  const value = normalize(raw);
  if (!value) return invalid("malformed_response");

  const { decision, intention, risk, confidence, reason } = value;

  if (typeof decision !== "string") return invalid("missing_decision");
  if (!DECISIONS.includes(decision)) return invalid("invalid_decision");

  if (typeof intention !== "string" || intention.trim().length === 0) {
    return invalid("missing_intention");
  }

  if (typeof risk !== "string") return invalid("missing_risk");
  if (!RISKS.includes(risk)) return invalid("invalid_risk");

  if (typeof confidence !== "number" || !Number.isFinite(confidence)) {
    return invalid("missing_confidence");
  }
  if (confidence < 0 || confidence > 1) return invalid("invalid_confidence");

  return {
    valid: true,
    decision,
    intention,
    risk,
    confidence,
    reason: typeof reason === "string" ? reason : null,
  };
};
