import {
  decisionMessage,
  isReviewable,
  permissionCacheKey,
  decide,
} from "./decision.js";
import { allowConfidenceFor, evaluateOperation } from "./evaluate.js";
import { learningConfigFor, matchLearnedRule } from "./learning.js";
import { evaluatePolicy } from "./policy/policy.js";
import { isReadonlyEvent } from "./readonly.js";

const ENVIRONMENTS = new Set(["dev", "staging", "prod", "learn"]);

/**
 * Short policy label: the rule id alone is not readable in a prompt.
 *
 * @param {string} ruleId
 * @param {string} environment
 * @param {string} intention
 * @param {string} risk
 * @returns {string}
 */
const policyLabel = (ruleId, environment, intention, risk) => {
  if (ruleId.startsWith("policy_deny:")) {
    return `${environment} denies ${ruleId.slice("policy_deny:".length)}`;
  }
  if (ruleId.startsWith("policy_ask:")) {
    return `${environment} holds ${ruleId.slice("policy_ask:".length)}`;
  }
  if (ruleId === "unknown_operation") {
    return `${environment} has no rule for ${intention}`;
  }
  if (ruleId === "unknown_environment") return `env ${environment} unknown`;
  if (ruleId.startsWith("risk_above_")) {
    return `risk ${risk} > ${ruleId.slice("risk_above_".length)}`;
  }
  if (ruleId === "allowed") return `intent ${intention}`;
  return ruleId || "policy";
};

/**
 * Decision-core reason to (source, short reason). Covers every reason the
 * evaluator produces plus the readonly fast path.
 *
 * @param {Record<string, any>} result
 * @param {string} environment
 * @returns {{ source: string, reason: string }}
 */
const describeCore = (result, environment) => {
  const reason = typeof result.reason === "string" ? result.reason : "";
  const intention =
    typeof result.intention === "string" ? result.intention : "unknown";
  const risk = typeof result.risk === "string" ? result.risk : "unknown";
  const ruleId = typeof result.policy?.ruleId === "string" ? result.policy.ruleId : "";

  if (reason.startsWith("classifier_failure:")) {
    return {
      source: "classifier",
      reason: `classifier failed: ${reason.slice("classifier_failure:".length)}`,
    };
  }
  if (reason.startsWith("safety_floor:")) {
    return {
      source: "classifier",
      reason: `safety floor: ${reason.slice("safety_floor:".length)}`,
    };
  }
  if (reason === "low_confidence") {
    // The bar depends on the risk: low 0.45, medium 0.60, high/critical never.
    const required = allowConfidenceFor(risk);
    return {
      source: "classifier",
      reason: `confidence ${Number(result.confidence ?? 0).toFixed(2)} < ${
        required === null ? "never" : required.toFixed(2)
      }`,
    };
  }
  if (reason === "non_shell") {
    return { source: "classifier", reason: "non-shell action" };
  }
  if (reason.startsWith("risk_above_")) {
    return {
      source: "classifier",
      reason: `risk ${risk} > ${reason.slice("risk_above_".length)}`,
    };
  }
  if (result.decision === "SANDBOX") {
    return { source: "classifier", reason: "sandbox required, no isolation" };
  }
  // A policy deny/ask wins the label even when the classifier agreed: the
  // environment rule is what the user can change.
  if (ruleId.startsWith("policy_deny:") || ruleId.startsWith("policy_ask:")) {
    return {
      source: "policy",
      reason: policyLabel(ruleId, environment, intention, risk),
    };
  }
  if (
    reason.startsWith("policy:") ||
    reason === "unknown_operation" ||
    reason === "unknown_environment"
  ) {
    const id = ruleId || reason.replace(/^policy:/, "");
    return {
      source: "policy",
      reason: policyLabel(id, environment, intention, risk),
    };
  }
  if (reason.startsWith("classifier:")) {
    return { source: "classifier", reason: `intent ${intention} · risk ${risk}` };
  }
  if (reason === "readonly") return { source: "readonly", reason: "readonly" };
  return { source: "classifier", reason: reason || "held" };
};

/**
 * Permission hook. Two mutually exclusive paths:
 *
 * - Decision core (`policy` supplied): readonly → cache → evaluateOperation.
 *   A configured but invalid policy arrives as DEFAULT_POLICY, so this path
 *   never falls back to the Jev score when a policy was configured.
 * - Legacy threshold path (no policy): unchanged Jev score behaviour.
 *
 * @param {object} input
 * @param {{ ask: (event: import("./types.js").PermissionEvent) => Promise<import("./types.js").JevVerdict> }} input.client
 * @param {{ get: (key: string) => unknown, set: (key: string, value: unknown) => void }} input.cache
 * @param {number} input.threshold
 * @param {Set<string>} input.actions
 * @param {boolean} [input.readonly]
 * @param {boolean} [input.debug]
 * @param {{ classify: (request: import("./types.js").OperationRequest) => Promise<unknown> } | undefined} [input.classifier]
 * @param {Record<string, unknown>} [input.policy]
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} [input.audit]
 * @param {string | null} [input.auditPath]
 * @param {string} [input.environment]
 * @param {string} [input.modelVersion]
 * @param {{ get: (sessionID: string) => Promise<unknown> } | undefined} [input.contextManager]
 * @param {string[]} [input.readRoots] project cwd roots; [] means none known
 * @param {any[]} [input.learned] active learned rules for the learn environment
 * @param {Pick<Console, "info" | "warn">} [input.logger]
 * @returns {(event: import("./types.js").PermissionEvent) => Promise<void>}
 */
export const createPermissionHandler = ({
  client,
  cache,
  threshold,
  actions,
  readonly = true,
  debug = false,
  classifier,
  policy,
  audit,
  auditPath = null,
  environment = "unknown",
  modelVersion = "unknown",
  contextManager,
  readRoots,
  learned = [],
  logger = console,
}) => {
  const coreActive = Boolean(policy);
  const explicitEnvironment = ENVIRONMENTS.has(environment) ? environment : null;
  const legacyEnvironment = explicitEnvironment ?? "unknown";

  /**
   * @param {Record<string, any>} result
   * @param {string} decision
   * @param {{ environment?: string, contextUnavailable?: boolean }} [meta]
   * @param {string} [reasonOverride]
   * @returns {string}
   */
  const coreMessage = (result, decision, meta = {}, reasonOverride) => {
    const environment = meta.environment ?? "unknown";
    const effect = decision === "DENY" ? "deny" : "ask";
    // An unresolved context is the useful cause when the environment is still
    // unknown: it explains both the environment and the hold.
    if (meta.contextUnavailable && environment === "unknown") {
      return decisionMessage({
        effect,
        source: "context",
        reason: "unavailable",
        environment,
        auditPath,
      });
    }
    const described = describeCore(result, environment);
    return decisionMessage({
      effect,
      source: described.source,
      reason: reasonOverride ?? described.reason,
      environment,
      auditPath,
    });
  };

  /**
   * Map a decision core result onto the OpenCode permission event.
   *
   * @param {import("./types.js").PermissionEvent} event
   * @param {Record<string, any>} result
   * @param {{ environment?: string, contextUnavailable?: boolean }} [meta]
   * @param {string} [reasonOverride]
   */
  const applyCoreDecision = (event, result, meta, reasonOverride) => {
    if (result.decision === "ALLOW") {
      event.effect = "allow";
      delete event.message;
      return;
    }
    event.effect = result.decision === "DENY" ? "deny" : "ask";
    event.message = coreMessage(result, result.decision, meta, reasonOverride);
  };

  /**
   * Explicit environment wins and the context manager is not called. An
   * unknown environment may be filled by the session context; a null context
   * stays unknown and never authorizes.
   *
   * @param {import("./types.js").PermissionEvent} event
   * @returns {Promise<{ environment: string, contextVersion: number | null, contextUnavailable: boolean }>}
   */
  const resolveEnvironment = async (event) => {
    if (explicitEnvironment) {
      return {
        environment: explicitEnvironment,
        contextVersion: null,
        contextUnavailable: false,
      };
    }
    if (!contextManager || typeof contextManager.get !== "function") {
      return { environment: "unknown", contextVersion: null, contextUnavailable: false };
    }
    let context = null;
    try {
      context = await contextManager.get(event.sessionID);
    } catch {
      context = null;
    }
    const inferred =
      context && typeof context === "object"
        ? /** @type {{ environment?: unknown, version?: unknown }} */ (context)
        : null;
    const environment =
      typeof inferred?.environment === "string" && ENVIRONMENTS.has(inferred.environment)
        ? inferred.environment
        : "unknown";
    return {
      environment,
      contextVersion:
        typeof inferred?.version === "number" ? inferred.version : null,
      contextUnavailable: environment === "unknown",
    };
  };

  /**
   * @param {import("./types.js").PermissionEvent} event
   * @param {object} result
   * @param {{ cached: boolean, environment: string, contextVersion: number | null, startedAt: number }} meta
   */
  const recordCoreAudit = async (event, result, meta) => {
    if (!audit) return true;
    return audit.record({
      timestamp: new Date().toISOString(),
      session: event.sessionID ?? null,
      action: event.action ?? null,
      resources: event.resources ?? [],
      environment: meta.environment,
      intention: result.intention ?? null,
      risk: result.risk ?? null,
      decision: result.decision,
      reason: result.reason,
      modelVersion,
      policyVersion:
        typeof policy.version === "string" ? policy.version : "unknown",
      cached: meta.cached,
      durationMs: Math.max(0, Date.now() - meta.startedAt),
    });
  };

  /**
   * @param {import("./types.js").PermissionEvent} event
   * @param {unknown} value
   */
  const applyLegacyDecision = (event, value) => {
    const cached = /** @type {import("./types.js").CachedDecision} */ (value);
    event.effect = cached.effect;
    if (cached.effect === "allow") {
      delete event.message;
    } else {
      event.message =
        cached.message ??
        decisionMessage({
          effect: cached.effect,
          source: "threshold",
          reason: cached.kind ?? undefined,
          score: cached.score,
          threshold,
          environment: legacyEnvironment,
          policy: false,
          auditPath,
        });
    }
  };

  /** @param {import("./types.js").PermissionEvent} event */
  const runCore = async (event) => {
    const startedAt = Date.now();
    const resolved = await resolveEnvironment(event);

    // Read-only fast path, subject to the environment policy: a block that
    // denies (or does not allow) `inspect` disables the static allow.
    if (readonly && isReadonlyEvent(event, readRoots)) {
      const policyDecision = evaluatePolicy(policy, {
        environment: resolved.environment,
        intention: "inspect",
        risk: "low",
      });
      if (policyDecision.decision === "ALLOW") {
        const result = {
          decision: "ALLOW",
          reason: "readonly",
          intention: null,
          risk: null,
        };
        event.effect = "allow";
        delete event.message;
        const written = await recordCoreAudit(event, result, {
          ...resolved,
          cached: false,
          startedAt,
        });
        if (!written) {
          event.effect = "ask";
          event.message = coreMessage(result, "ASK", resolved, "not audited");
        }
        // Deliberately no cache.set: the fast path is not a cached decision.
        return;
      }
    }

    // A learned rule must be re-evaluated, never served from cache: the
    // classifier and every control still run on every learned decision.
    const learning = learningConfigFor(policy, resolved.environment);
    const learnedMatch = learning.enabled
      ? matchLearnedRule(learned, {
          action: event.action,
          resources: event.resources,
          environment: resolved.environment,
        })
      : null;

    const key = permissionCacheKey(event, {
      environment: resolved.environment,
      policyVersion:
        typeof policy.version === "string" ? policy.version : "unknown",
      modelVersion,
      contextVersion: resolved.contextVersion,
    });

    const cached = learnedMatch
      ? undefined
      : /** @type {object | undefined} */ (cache.get(key));
    if (cached) {
      let decision = /** @type {string} */ (cached.decision);
      const written = await recordCoreAudit(event, cached, {
        ...resolved,
        cached: true,
        startedAt,
      });
      // An audit failure never turns a DENY into ask; only ALLOW is withheld.
      if (!written && decision === "ALLOW") {
        applyCoreDecision(event, { ...cached, decision: "ASK" }, resolved, "not audited");
        return;
      }
      applyCoreDecision(event, { ...cached, decision }, resolved);
      return;
    }

    const request = {
      sessionID: event.sessionID,
      action: event.action,
      resources: event.resources,
      metadata: event.metadata,
      environment: resolved.environment,
    };
    const result = await evaluateOperation(request, {
      classifier,
      policy,
      audit,
      modelVersion,
      learned,
    });

    let decision = result.decision;
    // Only an unaudited ALLOW falls back; a DENY stays a DENY.
    if (audit && !result.audit?.written && decision === "ALLOW") {
      decision = "ASK";
      applyCoreDecision(event, { ...result, decision }, resolved, "not audited");
      return;
    }

    applyCoreDecision(event, { ...result, decision }, resolved);

    // A learned ALLOW is never cached, so Jev keeps being asked.
    if ((!audit || result.audit?.written) && !result.learned) {
      cache.set(key, { ...result, decision });
    }

    if (debug && logger && typeof logger.info === "function") {
      logger.info(
        `[jev-approvals] ${event.action}: ${decision} (${result.reason})`,
      );
    }
  };

  /** @param {import("./types.js").PermissionEvent} event */
  const runLegacy = async (event) => {
    const key = permissionCacheKey(event);
    const cached = /** @type {import("./types.js").CachedDecision | undefined} */ (
      cache.get(key)
    );
    if (cached) {
      applyLegacyDecision(event, cached);
      return;
    }

    let verdict;
    try {
      verdict = await client.ask(event);
    } catch {
      event.effect = "ask";
      event.message = decisionMessage({
        effect: "ask",
        source: "threshold",
        reason: "Jev unavailable",
        environment: legacyEnvironment,
        policy: false,
        auditPath,
      });
      return;
    }

    const effect = decide(verdict.score, threshold);
    const entry = {
      effect,
      kind: verdict.kind ?? null,
      score: verdict.score,
      message:
        effect === "allow"
          ? undefined
          : decisionMessage({
              effect,
              source: "threshold",
              reason: verdict.kind ?? undefined,
              score: verdict.score,
              threshold,
              environment: legacyEnvironment,
              policy: false,
              auditPath,
            }),
    };
    cache.set(key, entry);
    applyLegacyDecision(event, entry);
  };

  return async (event) => {
    if (!isReviewable(event, actions)) return;

    try {
      if (coreActive) {
        await runCore(event);
      } else {
        if (readonly && isReadonlyEvent(event, readRoots)) {
          event.effect = "allow";
          delete event.message;
          return;
        }
        await runLegacy(event);
      }
    } catch {
      event.effect = "ask";
      event.message = coreActive
        ? decisionMessage({
            effect: "ask",
            source: "policy",
            reason: "decision failed",
            environment: legacyEnvironment,
            auditPath,
          })
        : decisionMessage({
            effect: "ask",
            source: "threshold",
            reason: "Jev check failed",
            environment: legacyEnvironment,
            policy: false,
            auditPath,
          });
    }
  };
};
