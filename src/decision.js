import { redact } from "./audit/audit.js";

export const MAX_DECISION_MESSAGE_LENGTH = 140;
const SEPARATOR = " · ";

/**
 * One-line prompt message: source, action type, risk level, short reason,
 * then the audit path when it still fits. Type and risk come first so
 * truncation cannot hide them.
 *
 * @param {object} input
 * @param {"ask" | "deny"} [input.effect]
 * @param {string} [input.source]
 * @param {string} [input.reason]
 * @param {string} [input.intention]
 * @param {string} [input.risk]
 * @param {string} [input.auditPath]
 * @returns {string}
 */
export const decisionMessage = ({
  effect = "ask",
  source,
  reason,
  intention,
  risk,
  auditPath,
} = {}) => {
  const fields = [];
  if (source) fields.push(source);
  if (typeof intention === "string" && intention) fields.push(`intent ${intention}`);
  if (typeof risk === "string" && risk) fields.push(`risk ${risk}`);
  if (reason) fields.push(reason);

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

/**
 * @param {string} filePath
 * @returns {string}
 */
const shortPath = (filePath) => {
  const home = typeof process !== "undefined" ? process.env?.HOME : "";
  if (home && filePath.startsWith(`${home}/`)) return `~/${filePath.slice(home.length + 1)}`;
  return filePath;
};
