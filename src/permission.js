import {
  holdMessage,
  isReviewable,
  permissionCacheKey,
  decide,
} from "./decision.js";
import { evaluateOperation } from "./evaluate.js";
import { evaluatePolicy } from "./policy/policy.js";
import { isReadonlyShellEvent } from "./readonly.js";

const ENVIRONMENTS = new Set(["dev", "staging", "prod"]);

const CORE_MESSAGES = {
  ALLOW: null,
  ASK: (reason) => `Held by policy · ${reason}`,
  DENY: (reason) => `Denied by policy · ${reason}`,
  SANDBOX: () =>
    "Sandbox required but no isolation is available; confirmation required",
};

const NOT_AUDITED = "Decision not audited; confirmation required";

/**
 * Map a decision core result onto the OpenCode permission event.
 *
 * @param {import("./types.js").PermissionEvent} event
 * @param {{ decision: string, reason: string }} result
 */
const applyCoreDecision = (event, result) => {
  if (result.decision === "ALLOW") {
    event.effect = "allow";
    delete event.message;
    return;
  }
  if (result.decision === "DENY") {
    event.effect = "deny";
    event.message = CORE_MESSAGES.DENY(result.reason);
    return;
  }
  event.effect = "ask";
  event.message =
    result.decision === "SANDBOX"
      ? CORE_MESSAGES.SANDBOX()
      : CORE_MESSAGES.ASK(result.reason);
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
 * @param {string} [input.environment]
 * @param {string} [input.modelVersion]
 * @param {{ get: (sessionID: string) => Promise<unknown> } | undefined} [input.contextManager]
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
  environment = "unknown",
  modelVersion = "unknown",
  contextManager,
  logger = console,
}) => {
  const coreActive = Boolean(policy);
  const explicitEnvironment = ENVIRONMENTS.has(environment) ? environment : null;

  /**
   * Explicit environment wins and the context manager is not called. An
   * unknown environment may be filled by the session context; a null context
   * stays unknown and never authorizes.
   *
   * @param {import("./types.js").PermissionEvent} event
   * @returns {Promise<{ environment: string, contextVersion: number | null }>}
   */
  const resolveEnvironment = async (event) => {
    if (explicitEnvironment) {
      return { environment: explicitEnvironment, contextVersion: null };
    }
    if (!contextManager || typeof contextManager.get !== "function") {
      return { environment: "unknown", contextVersion: null };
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
    return {
      environment:
        typeof inferred?.environment === "string" && ENVIRONMENTS.has(inferred.environment)
          ? inferred.environment
          : "unknown",
      contextVersion:
        typeof inferred?.version === "number" ? inferred.version : null,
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
      event.message = cached.message ?? holdMessage(cached.kind);
    }
  };

  /** @param {import("./types.js").PermissionEvent} event */
  const runCore = async (event) => {
    const startedAt = Date.now();
    const resolved = await resolveEnvironment(event);

    // Read-only fast path, subject to the environment policy: a block that
    // denies (or does not allow) `inspect` disables the static allow.
    if (readonly && isReadonlyShellEvent(event)) {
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
          event.message = NOT_AUDITED;
        }
        // Deliberately no cache.set: the fast path is not a cached decision.
        return;
      }
    }

    const key = permissionCacheKey(event, {
      environment: resolved.environment,
      policyVersion:
        typeof policy.version === "string" ? policy.version : "unknown",
      modelVersion,
      contextVersion: resolved.contextVersion,
    });

    const cached = /** @type {object | undefined} */ (cache.get(key));
    if (cached) {
      let decision = /** @type {string} */ (cached.decision);
      const written = await recordCoreAudit(event, cached, {
        ...resolved,
        cached: true,
        startedAt,
      });
      // An audit failure never turns a DENY into ask; only ALLOW is withheld.
      if (!written && decision === "ALLOW") {
        applyCoreDecision(event, { decision: "ASK", reason: cached.reason });
        event.message = NOT_AUDITED;
        return;
      }
      applyCoreDecision(event, { decision, reason: cached.reason });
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
    });

    let decision = result.decision;
    // Only an unaudited ALLOW falls back; a DENY stays a DENY.
    if (audit && !result.audit?.written && decision === "ALLOW") {
      decision = "ASK";
      applyCoreDecision(event, { decision, reason: result.reason });
      event.message = NOT_AUDITED;
      return;
    }

    applyCoreDecision(event, { ...result, decision });

    if (!audit || result.audit?.written) {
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
      event.message = "Jev unavailable; confirmation required";
      return;
    }

    const effect = decide(verdict.score, threshold);
    const entry = {
      effect,
      kind: verdict.kind ?? null,
      score: verdict.score,
      message: effect === "allow" ? undefined : holdMessage(verdict.kind ?? null),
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
        if (readonly && isReadonlyShellEvent(event)) {
          event.effect = "allow";
          delete event.message;
          return;
        }
        await runLegacy(event);
      }
    } catch {
      event.effect = "ask";
      event.message = coreActive
        ? "Jev decision failed; confirmation required"
        : "Jev check failed; confirmation required";
    }
  };
};
