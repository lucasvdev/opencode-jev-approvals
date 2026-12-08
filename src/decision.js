import { createHash } from "node:crypto";

/**
 * JSON with object keys sorted recursively, so equivalent permission events
 * always produce the same cache key.
 *
 * @param {unknown} value
 * @returns {string}
 */
export const stableStringify = (value) => {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((entry) => stableStringify(entry)).join(",")}]`;
  }
  const record = /** @type {Record<string, unknown>} */ (value);
  const keys = Object.keys(record).sort();
  const fields = keys.map(
    (key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`,
  );
  return `{${fields.join(",")}}`;
};

/**
 * A cached decision is bound to the policy, environment and model that
 * produced it: any change yields a different key, so a stale ALLOW can never
 * survive a hardening of the policy or a move to another environment.
 *
 * @param {import("./types.js").PermissionEvent} event
 * @param {{ environment?: string, policyVersion?: string, modelVersion?: string, contextVersion?: number | null }} [context]
 * @returns {string}
 */
export const permissionCacheKey = (event, context = {}) =>
  createHash("sha256")
    .update(
      stableStringify({
        action: event.action,
        resources: event.resources,
        metadata: event.metadata ?? null,
        environment: context.environment ?? "unknown",
        policyVersion: context.policyVersion ?? "unknown",
        modelVersion: context.modelVersion ?? "unknown",
        contextVersion: context.contextVersion ?? null,
      }),
    )
    .digest("hex");

/**
 * @param {import("./types.js").PermissionEvent} event
 * @param {Set<string>} actions
 * @returns {boolean}
 */
export const isReviewable = (event, actions) =>
  event.effect === "ask" &&
  Array.isArray(event.resources) &&
  event.resources.length > 0 &&
  (actions.has("*") || actions.has(event.action));

/**
 * @param {number} score
 * @param {number} threshold
 * @returns {"allow" | "ask"}
 */
export const decide = (score, threshold) => (score < threshold ? "allow" : "ask");

/**
 * @param {string | null} kind
 * @returns {string}
 */
export const holdMessage = (kind) =>
  kind ? `Held by Jev · ${kind}` : "Held by Jev";
