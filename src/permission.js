import { decisionMessage } from "./decision.js";
import { evaluateOperation } from "./evaluate.js";

/**
 * Human label for a decision reason. Type and risk are separate fields, so
 * this only explains why the decision was not an allow.
 *
 * @param {string} reason
 * @returns {string}
 */
export const describeReason = (reason) => {
  const value = typeof reason === "string" ? reason : "";
  if (value === "not_audited") return "not audited";
  if (value === "classifier:deny") return "classifier refuses";
  if (value === "classifier:sandbox") return "sandbox required, no isolation";
  if (value.startsWith("classifier:risk_")) return "needs confirmation";
  if (value.startsWith("classifier_failure:")) {
    return `classifier failed: ${value.slice("classifier_failure:".length)}`;
  }
  if (value.startsWith("safety_floor:")) {
    return `safety floor: ${value.slice("safety_floor:".length)}`;
  }
  return value || "held";
};

/**
 * Permission hook. Only events OpenCode resolved to `ask` are reviewed; an
 * `allow` or `deny` is never rewritten. Every reviewed operation goes through
 * the Jev classifier; its risk decides, except for a classifier deny/sandbox
 * and the static shell floor.
 *
 * @param {object} input
 * @param {{ classify: (request: import("./types.js").OperationRequest) => Promise<unknown> } | undefined} input.classifier
 * @param {Set<string>} input.actions
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} [input.audit]
 * @param {string | null} [input.auditPath]
 * @param {string} [input.modelVersion]
 * @param {boolean} [input.debug]
 * @param {Pick<Console, "info" | "warn">} [input.logger]
 * @returns {(event: import("./types.js").PermissionEvent) => Promise<void>}
 */
export const createPermissionHandler = ({
  classifier,
  actions,
  audit,
  auditPath = null,
  modelVersion = "unknown",
  debug = false,
  logger = console,
}) => {
  /** @param {import("./types.js").PermissionEvent} event */
  const apply = (event, result) => {
    if (result.decision === "ALLOW") {
      event.effect = "allow";
      delete event.message;
      return;
    }
    event.effect = "ask";
    event.message = decisionMessage({
      effect: event.effect,
      source: "classifier",
      reason: describeReason(result.reason),
      intention: result.intention,
      risk: result.risk,
      auditPath,
    });
  };

  /** @param {import("./types.js").PermissionEvent} event */
  return async (event) => {
    try {
      if (!event || event.effect !== "ask") return;
      if (!actions || !actions.has(event.action)) return;
      if (!Array.isArray(event.resources) || event.resources.length === 0) return;

      const result = await evaluateOperation(
        {
          sessionID: event.sessionID,
          action: event.action,
          resources: event.resources,
          metadata: event.metadata,
        },
        { classifier, audit, modelVersion },
      );

      apply(event, result);

      if (debug && typeof logger?.info === "function") {
        logger.info(`${event.action}: ${result.decision} (${result.reason})`);
      }
    } catch {
      // A plugin error must never escape into the agent turn: hold the action.
      event.effect = "ask";
      event.message = decisionMessage({
        effect: "ask",
        source: "classifier",
        reason: "failed",
        auditPath,
      });
    }
  };
};
