import {
  decide,
  holdMessage,
  isReviewable,
  permissionCacheKey,
} from "./decision.js";
import { isReadonlyShellEvent } from "./readonly.js";

/**
 * @param {import("./types.js").PermissionEvent} event
 * @param {import("./types.js").CachedDecision} decision
 */
const applyDecision = (event, decision) => {
  if (decision.effect === "allow") {
    event.effect = "allow";
    return;
  }
  event.effect = "ask";
  event.message = holdMessage(decision.kind);
};

/**
 * @param {object} input
 * @param {{ ask: (event: import("./types.js").PermissionEvent) => Promise<import("./types.js").JevVerdict> }} input.client
 * @param {{ get: (key: string) => import("./types.js").CachedDecision | undefined, set: (key: string, value: import("./types.js").CachedDecision) => void }} input.cache
 * @param {number} input.threshold
 * @param {Set<string>} input.actions
 * @param {boolean} [input.debug]
 * @param {boolean} [input.readonly]
 * @param {Pick<Console, "info" | "warn">} [input.logger]
 */
export const createPermissionHandler = ({
  client,
  cache,
  threshold,
  actions,
  debug = false,
  readonly = true,
  logger = console,
}) => {
  /**
   * @param {import("./types.js").PermissionEvent} event
   * @returns {Promise<void>}
   */
  const handle = async (event) => {
    if (debug) {
      logger.info(
        `[jev-approvals] event ${event.action} effect=${event.effect} resources=${event.resources?.length ?? 0}`,
      );
    }
    if (!isReviewable(event, actions)) return;

    const key = permissionCacheKey(event);
    if (readonly && isReadonlyShellEvent(event)) {
      /** @type {import("./types.js").CachedDecision} */
      const decision = { effect: "allow", kind: "read_only", score: 0 };
      cache.set(key, decision);
      applyDecision(event, decision);
      if (debug) {
        logger.info(`[jev-approvals] readonly allow ${event.action}`);
      }
      return;
    }

    const cached = cache.get(key);
    if (cached) {
      applyDecision(event, cached);
      if (debug) {
        logger.info(`[jev-approvals] cache ${cached.effect} ${event.action}`);
      }
      return;
    }

    let verdict;
    try {
      verdict = await client.ask(event);
    } catch (error) {
      if (debug) {
        const message = error instanceof Error ? error.message : String(error);
        logger.warn(`[jev-approvals] Jev unavailable: ${message}`);
      }
      // Fail closed to the human: never silently allow an unchecked action.
      event.effect = "ask";
      event.message = "Jev unavailable; confirmation required";
      return;
    }

    const decision = {
      effect: decide(verdict.score, threshold),
      kind: verdict.kind,
      score: verdict.score,
    };
    cache.set(key, decision);
    applyDecision(event, decision);

    if (debug) {
      logger.info(
        `[jev-approvals] ${event.action} score=${verdict.score.toFixed(2)} -> ${decision.effect}`,
      );
    }
  };

  /**
   * A permission hook must never throw: an unexpected failure should leave the
   * request at the human prompt, not break the agent turn.
   *
   * @param {import("./types.js").PermissionEvent} event
   * @returns {Promise<void>}
   */
  return async (event) => {
    try {
      await handle(event);
    } catch (error) {
      if (debug) {
        const message = error instanceof Error ? error.message : String(error);
        logger.warn(`[jev-approvals] permission check failed: ${message}`);
      }
      event.effect = "ask";
      event.message = "Jev check failed; confirmation required";
    }
  };
};
