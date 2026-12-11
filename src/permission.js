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
  if (value === "rule:low_confidence") return "low confidence";
  if (value === "rule:ask" || value === "rule:default_ask") return "needs confirmation";
  if (value === "session:script") return "script approved this session";
  if (value.startsWith("rule:")) return "rules file";
  return value || "held";
};

/**
 * Permission hook. Only events OpenCode resolved to `ask` are reviewed; an
 * `allow` or `deny` is never rewritten. Every reviewed operation goes through
 * the Jev classifier; its risk decides, except for a classifier deny/sandbox.
 *
 * @param {object} input
 * @param {{ classify: (request: import("./types.js").OperationRequest) => Promise<unknown> } | undefined} input.classifier
 * @param {Set<string>} input.actions
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} [input.audit]
 * @param {((sessionID: string | undefined) => Promise<import("./types.js").OperationWorkspace | null>) | undefined} [input.resolveWorkspace]
 * @param {import("./rules.js").RuleSet} [input.rules]
 * @param {{ allows: (request: unknown) => boolean }} [input.memory]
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
  resolveWorkspace,
  rules,
  memory,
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

      let workspace = null;
      if (typeof resolveWorkspace === "function") {
        try {
          workspace = await resolveWorkspace(event.sessionID);
        } catch {
          workspace = null;
        }
      }

      const result = await evaluateOperation(
        {
          sessionID: event.sessionID,
          agent: event.agent,
          action: event.action,
          resources: event.resources,
          metadata: event.metadata,
          workspace,
        },
        { classifier, audit, modelVersion, rules, memory },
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
