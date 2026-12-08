import { ENVIRONMENTS } from "../config.js";

/**
 * The session context is a small, versioned inference built from the session
 * conversation. It is memory only for this MVP: no conversation summary and no
 * context entry is written to disk. SQLite/JSON persistence is out of scope.
 *
 * Fail-closed rule: anything unexpected (no session API, provider failure,
 * invalid JSON, missing field, confidence below threshold, expired TTL) yields
 * `null`. A null context never carries an environment and never authorizes.
 */

export const DEFAULT_CONTEXT_TTL_MS = 300000;
export const DEFAULT_CONTEXT_MIN_MESSAGES = 6;
export const DEFAULT_CONTEXT_CONFIDENCE = 0.6;
export const DEFAULT_CONTEXT_TIMEOUT_MS = 5000;

const MAX_OBJECTIVE_CHARS = 500;
const INTENT_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * @param {unknown} raw
 * @param {number} confidenceThreshold
 * @returns {{ objective: string, intent: string, environment: string, confidence: number } | null}
 */
export const validateContextValue = (raw, confidenceThreshold) => {
  let value = raw;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;

  const record = /** @type {Record<string, unknown>} */ (value);
  const objective =
    typeof record.objective === "string" ? record.objective.trim() : "";
  const intent = typeof record.intent === "string" ? record.intent.trim() : "";
  const environment =
    typeof record.environment === "string"
      ? record.environment.trim().toLowerCase()
      : "";
  const confidence = record.confidence;

  if (objective.length === 0) return null;
  if (!INTENT_PATTERN.test(intent)) return null;
  if (!ENVIRONMENTS.includes(environment)) return null;
  if (typeof confidence !== "number" || !Number.isFinite(confidence)) return null;
  if (confidence < 0 || confidence > 1) return null;
  if (confidence < confidenceThreshold) return null;

  return {
    objective: objective.slice(0, MAX_OBJECTIVE_CHARS),
    intent,
    environment,
    confidence,
  };
};

/**
 * The session API is an external call: a hook that never settles would hang
 * the permission prompt. A timeout yields the same fail-closed result as any
 * other session error.
 *
 * @template T
 * @param {Promise<T>} promise
 * @param {number} timeoutMs
 * @returns {Promise<T>}
 */
const withTimeout = (promise, timeoutMs) =>
  new Promise((resolve, reject) => {
    if (!(timeoutMs > 0)) {
      promise.then(resolve, reject);
      return;
    }
    const timer = setTimeout(
      () => reject(Object.assign(new Error("context_timeout"), { code: "timeout" })),
      timeoutMs,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });

/**
 * @param {object} input
 * @param {{ extract: (sessionContext: { system?: unknown, messages?: unknown }) => Promise<unknown> }} input.provider
 * @param {{ context?: (request: { sessionID: string }) => Promise<unknown> } | undefined} input.session
 * @param {number} [input.ttlMs]
 * @param {number} [input.minNewMessages]
 * @param {number} [input.confidenceThreshold]
 * @param {number} [input.timeoutMs]
 * @param {() => number} [input.now]
 */
export const createContextManager = ({
  provider,
  session,
  ttlMs = DEFAULT_CONTEXT_TTL_MS,
  minNewMessages = DEFAULT_CONTEXT_MIN_MESSAGES,
  confidenceThreshold = DEFAULT_CONTEXT_CONFIDENCE,
  timeoutMs = DEFAULT_CONTEXT_TIMEOUT_MS,
  now = Date.now,
}) => {
  /**
   * @type {Map<string, {
   *   context: { objective: string, intent: string, environment: string, confidence: number, version: number, updatedAt: string } | null,
   *   version: number,
   *   messageCount: number,
   *   expiresAt: number,
   * }>}
   */
  const entries = new Map();

  /**
   * Record a failed extraction. The version still moves forward so a cache
   * entry built from an earlier context can never be reused.
   *
   * @param {string} sessionID
   * @param {number} version
   * @param {number} messageCount
   * @returns {null}
   */
  const fail = (sessionID, version, messageCount) => {
    entries.set(sessionID, {
      context: null,
      version,
      messageCount,
      expiresAt: now() + ttlMs,
    });
    return null;
  };

  /**
   * @param {string} sessionID
   * @returns {Promise<{ objective: string, intent: string, environment: string, confidence: number, version: number, updatedAt: string } | null>}
   */
  const get = async (sessionID) => {
    if (typeof sessionID !== "string" || sessionID.length === 0) return null;
    if (!session || typeof session.context !== "function") return null;
    if (!provider || typeof provider.extract !== "function") return null;

    const previous = entries.get(sessionID);
    const nextVersion = (previous?.version ?? 0) + 1;

    let snapshot;
    try {
      snapshot = await withTimeout(session.context({ sessionID }), timeoutMs);
    } catch {
      return fail(sessionID, nextVersion, previous?.messageCount ?? 0);
    }

    const messages = Array.isArray(snapshot?.messages) ? snapshot.messages : [];
    const messageCount = messages.length;
    const current = now();

    // A cached null context backs off until its TTL: no LLM call on every
    // permission event while the provider is down.
    if (previous && current < previous.expiresAt) {
      if (!previous.context) return null;
      // Reuse until the TTL expires or the session has moved far enough.
      if (messageCount - previous.messageCount < minNewMessages) {
        return previous.context;
      }
    }

    let validated;
    try {
      validated = validateContextValue(
        await provider.extract(snapshot),
        confidenceThreshold,
      );
    } catch {
      validated = null;
    }

    if (!validated) return fail(sessionID, nextVersion, messageCount);

    // A new intent must never inherit the previous context: a fresh object is
    // built from this answer and the version moves on, so the cache key
    // changes and every cached decision is abandoned.
    const context = {
      objective: validated.objective,
      intent: validated.intent,
      environment: validated.environment,
      confidence: validated.confidence,
      version: nextVersion,
      updatedAt: new Date(now()).toISOString(),
    };
    entries.set(sessionID, {
      context,
      version: nextVersion,
      messageCount,
      expiresAt: now() + ttlMs,
    });
    return context;
  };

  return { get };
};
