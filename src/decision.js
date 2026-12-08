import { createHash } from "node:crypto";
import os from "node:os";
import path from "node:path";

import { redact } from "./audit/audit.js";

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

export const MAX_DECISION_MESSAGE_LENGTH = 140;

const SEPARATOR = " · ";

/**
 * Home-relative paths keep the audit hint short enough to fit.
 *
 * @param {string} value
 * @returns {string}
 */
const shortPath = (value) => {
  const home = os.homedir();
  return value.startsWith(`${home}${path.sep}`) ? `~${value.slice(home.length)}` : value;
};

/**
 * One message format for every ask/deny path: source, short reason, score
 * comparison when the legacy threshold decided, environment, policy state,
 * then the audit file when the whole line still fits. Redacted last so the
 * reason or a path can never echo a command secret.
 *
 * @param {object} input
 * @param {"ask" | "deny"} [input.effect]
 * @param {string} [input.source]
 * @param {string} [input.reason]
 * @param {number} [input.score]
 * @param {number} [input.threshold]
 * @param {string} [input.environment]
 * @param {boolean} [input.policy]
 * @param {string | null} [input.auditPath]
 * @returns {string}
 */
export const decisionMessage = ({
  effect = "ask",
  source,
  reason,
  score,
  threshold,
  environment = "unknown",
  policy = true,
  auditPath,
} = {}) => {
  const fields = [];
  if (source) fields.push(source);
  if (reason) fields.push(reason);
  if (Number.isFinite(score) && Number.isFinite(threshold)) {
    // Same relation as decide(): a low score allows, so a held score is >=.
    const relation = score < threshold ? "<" : "≥";
    fields.push(
      `risque ${score.toFixed(2)} ${relation} seuil ${threshold.toFixed(2)}`,
    );
  }
  fields.push(`env ${environment}`);
  if (!policy) fields.push("no policy");

  const head = redact(
    [effect === "deny" ? "Denied" : "Held", ...fields].join(SEPARATOR),
  );
  const audit = auditPath ? `${SEPARATOR}audit: ${shortPath(auditPath)}` : "";
  const full = `${head}${audit}`;
  const message = full.length <= MAX_DECISION_MESSAGE_LENGTH ? full : head;
  return message.length <= MAX_DECISION_MESSAGE_LENGTH
    ? message
    : `${message.slice(0, MAX_DECISION_MESSAGE_LENGTH - 1)}…`;
};
