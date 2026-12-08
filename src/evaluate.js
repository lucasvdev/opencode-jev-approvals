import { validateClassification } from "./classifier/response-validator.js";
import {
  DECISION_RANK,
  DEFAULT_POLICY,
  combineDecisions,
  evaluatePolicy,
  maxRiskFor,
  riskAllowed,
} from "./policy/policy.js";
import { safetyFloorViolation } from "./safety-floor.js";

// Confidence is only one lock: it must clear a bar proportional to the risk.
// A routine read at 0.49 is fine; a deployment never is, whatever the score.
export const ALLOW_CONFIDENCE_BY_RISK = Object.freeze({
  low: 0.45,
  medium: 0.6,
});

/**
 * Required confidence for ALLOW, or null when no confidence can authorize.
 *
 * @param {string} risk
 * @returns {number | null}
 */
export const allowConfidenceFor = (risk) =>
  Object.hasOwn(ALLOW_CONFIDENCE_BY_RISK, risk)
    ? ALLOW_CONFIDENCE_BY_RISK[risk]
    : null;

/**
 * @param {unknown} request
 * @returns {string | null}
 */
const requestError = (request) => {
  if (!request || typeof request !== "object") return "missing_request";
  const value = /** @type {Record<string, unknown>} */ (request);
  if (typeof value.action !== "string" || value.action.length === 0) {
    return "missing_action";
  }
  if (
    !Array.isArray(value.resources) ||
    value.resources.length === 0 ||
    !value.resources.every((entry) => typeof entry === "string")
  ) {
    return "missing_resources";
  }
  return null;
};

/**
 * @param {import("./classifier/response-validator.js").Classification["reason"]} error
 * @returns {import("./classifier/response-validator.js").Classification}
 */
const failedClassification = (error) => ({
  valid: false,
  decision: "ASK",
  intention: "unknown",
  risk: "high",
  confidence: 0,
  reason: error,
});

/**
 * Turn any provider exception into a stable failure label. Never keep the
 * raw error text: it can carry a URL, a command or a credential.
 *
 * @param {unknown} error
 * @returns {string}
 */
const failureLabel = (error) => {
  const code =
    error && typeof error === "object" && "code" in error
      ? String(/** @type {{ code: unknown }} */ (error).code)
      : "";
  if (code === "timeout") return "timeout";
  if (code === "network" || code === "http") return "provider_unavailable";
  return "provider_error";
};

/**
 * Pure decision core: classify → validate → policy → audit.
 *
 * @param {import("./types.js").OperationRequest} request
 * @param {object} deps
 * @param {{ classify: (request: import("./types.js").OperationRequest, options?: { signal?: AbortSignal }) => Promise<unknown> }} deps.classifier
 * @param {Record<string, unknown>} [deps.policy]
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> }} [deps.audit]
 * @param {string} [deps.modelVersion]
 * @param {() => number} [deps.now]
 * @returns {Promise<object>}
 */
export const evaluateOperation = async (
  request,
  {
    classifier,
    policy = DEFAULT_POLICY,
    audit,
    modelVersion = "unknown",
    now = Date.now,
  },
) => {
  const startedAt = now();
  const environment =
    request && typeof request.environment === "string" && request.environment.length > 0
      ? request.environment
      : "unknown";
  const policyVersion = typeof policy.version === "string" ? policy.version : "unknown";

  const invalidRequest = requestError(request);
  let classification;
  if (invalidRequest) {
    classification = failedClassification(invalidRequest);
  } else if (!classifier || typeof classifier.classify !== "function") {
    classification = failedClassification("no_classifier");
  } else {
    try {
      classification = validateClassification(await classifier.classify(request));
    } catch (error) {
      classification = failedClassification(failureLabel(error));
    }
  }

  const policyDecision = evaluatePolicy(policy, {
    environment,
    intention: classification.intention,
    risk: classification.risk,
  });

  let decision = combineDecisions(classification.decision, policyDecision.decision);
  if (!classification.valid) {
    decision = combineDecisions(
      decision,
      typeof policy.classifier_failure === "string" ? policy.classifier_failure : "ASK",
    );
  }

  // ALLOW needs four conditions: the environment policy authorizes the
  // intention, the static floor finds no destructive shell shape, the risk is
  // within the environment cap, and the confidence is high enough. A
  // non-shell action never reaches ALLOW from a model label: the model's
  // intention is its only input, so the answer is policy or ask.
  let gateReason = null;
  if (decision === "ALLOW") {
    if (request.action !== "shell") {
      gateReason = "non_shell";
    } else {
      const violation = safetyFloorViolation(
        request.action,
        request.resources,
        request.metadata,
      );
      const maxRisk = maxRiskFor(policy, environment);
      const requiredConfidence = allowConfidenceFor(classification.risk);
      if (violation) {
        gateReason = `safety_floor:${violation}`;
      } else if (!riskAllowed(classification.risk, maxRisk)) {
        gateReason = `risk_above_${maxRisk}`;
      } else if (
        requiredConfidence === null ||
        classification.confidence < requiredConfidence
      ) {
        gateReason = "low_confidence";
      }
    }
    if (gateReason) decision = "ASK";
  }

  const reason = !classification.valid
    ? `classifier_failure:${classification.reason}`
    : gateReason
      ? gateReason
      : DECISION_RANK[policyDecision.decision] > DECISION_RANK[classification.decision]
        ? `policy:${policyDecision.ruleId}`
        : `classifier:${classification.intention}/${classification.risk}`;

  const durationMs = Math.max(0, now() - startedAt);
  const result = {
    decision,
    reason,
    environment,
    intention: classification.intention,
    risk: classification.risk,
    confidence: classification.confidence,
    classifier: {
      valid: classification.valid,
      decision: classification.decision,
      error: classification.valid ? null : classification.reason,
    },
    policy: {
      decision: policyDecision.decision,
      ruleId: policyDecision.ruleId,
      version: policyVersion,
    },
    audit: { written: false },
    durationMs,
  };

  if (audit) {
    result.audit.written = await audit.record({
      timestamp: new Date(now()).toISOString(),
      session: request?.sessionID ?? null,
      action: request?.action ?? null,
      resources: request?.resources ?? [],
      environment,
      intention: classification.intention,
      risk: classification.risk,
      decision,
      reason,
      modelVersion,
      policyVersion,
      cached: false,
      durationMs,
    });
  }

  return result;
};
