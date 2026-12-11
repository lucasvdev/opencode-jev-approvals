import { validateClassification } from "./classifier/response-validator.js";
import { decideByRules, DEFAULT_RULES } from "./rules.js";

/**
 * @param {unknown} error
 * @returns {string}
 */
const failureLabel = (error) => {
  if (error && typeof error === "object") {
    const value = /** @type {Record<string, unknown>} */ (error);
    const code = value.code;
    if (typeof code === "string" && code.length > 0 && code.length <= 40) return code;
    const name = value.name;
    if (typeof name === "string" && name.length > 0 && name.length <= 40) return name;
  }
  return "error";
};

/**
 * @param {string} reason
 * @returns {{ valid: false, decision: "ASK", intention: "unknown", risk: "high", confidence: 0, reason: string }}
 */
const failedClassification = (reason) => ({
  valid: false,
  decision: "ASK",
  intention: "unknown",
  risk: "high",
  confidence: 0,
  reason,
});

/**
 * @param {unknown} request
 * @returns {string | null}
 */
const requestError = (request) => {
  if (!request || typeof request !== "object") return "invalid_request";
  const typed = /** @type {Record<string, unknown>} */ (request);
  if (typeof typed.action !== "string" || typed.action.length === 0) return "invalid_action";
  if (!Array.isArray(typed.resources) || typed.resources.length === 0) return "invalid_resources";
  return null;
};

/**
 * Decide one operation from the classifier alone.
 *
 * - classifier DENY -> deny
 * - classifier SANDBOX -> ask
 * - risk high/critical -> ask
 * - anything else -> allow
 *
 * A request remembered by the session memory skips the classifier.
 *
 * Invalid input, classifier failure, or an audit write failure -> ask.
 *
 * @param {import("./types.js").OperationRequest} request
 * @param {object} options
 * @param {{ classify: (request: import("./types.js").OperationRequest) => Promise<unknown> } | undefined} options.classifier
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} [options.audit]
 * @param {string} [options.modelVersion]
 * @param {import("./rules.js").RuleSet} [options.rules]
 * @param {{ allows: (request: unknown) => boolean }} [options.memory]
 * @param {() => number} [options.now]
 * @returns {Promise<Record<string, any>>}
 */
export const evaluateOperation = async (
  request,
  {
    classifier,
    audit,
    modelVersion = "unknown",
    rules = DEFAULT_RULES,
    now = Date.now,
    memory,
  } = {},
) => {
  const startedAt = now();

  const invalidRequest = requestError(request);
  const remembered =
    !invalidRequest && memory && typeof memory.allows === "function"
      ? memory.allows(request) === true
      : false;
  let classification;
  if (invalidRequest) {
    classification = failedClassification(invalidRequest);
  } else if (remembered) {
    classification = {
      valid: true,
      decision: "ALLOW",
      intention: "session",
      risk: "unknown",
      confidence: 1,
    };
  } else if (!classifier || typeof classifier.classify !== "function") {
    classification = failedClassification("no_classifier");
  } else {
    try {
      classification = validateClassification(await classifier.classify(request));
    } catch (error) {
      classification = failedClassification(failureLabel(error));
    }
  }

  let decision;
  let reason;
  if (!classification.valid) {
    decision = "ASK";
    reason = `classifier_failure:${classification.reason}`;
  } else if (remembered) {
    decision = "ALLOW";
    reason = "session:script";
  } else if (classification.decision === "DENY") {
    decision = "ASK";
    reason = "classifier:deny";
  } else if (classification.decision === "SANDBOX") {
    decision = "ASK";
    reason = "classifier:sandbox";
  } else {
    ({ decision, reason } = decideByRules(rules, classification));
  }

  const result = {
    decision,
    reason,
    intention: classification.intention,
    risk: classification.risk,
    confidence: classification.confidence,
  };

  if (audit) {
    const written = await audit.record({
      timestamp: new Date().toISOString(),
      session: request?.sessionID ?? null,
      action: request?.action ?? null,
      resources: request?.resources ?? [],
      intention: result.intention,
      risk: result.risk,
      confidence: result.confidence,
      decision: result.decision,
      reason: result.reason,
      modelVersion,
      durationMs: Math.max(0, now() - startedAt),
    });
    // The audit is part of the trust boundary: an unwritten ALLOW becomes ask.
    if (!written && result.decision === "ALLOW") {
      result.decision = "ASK";
      result.reason = "not_audited";
    }
    result.audit = { written };
  }

  return result;
};
