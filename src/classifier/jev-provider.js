import { buildClassifierRequest } from "./prompt-builder.js";

/**
 * Provider contract (spec §4.2). Any implementation only has to classify:
 * policy, validation, audit and the final decision live outside it.
 *
 * @typedef {object} ClassifierProvider
 * @property {(request: import("../types.js").OperationRequest, options?: { signal?: AbortSignal }) => Promise<unknown>} classify
 */

/**
 * Stable short label for a failure, without the raw message (it can carry a
 * URL or a command).
 *
 * @param {unknown} error
 * @returns {string}
 */
const failureLabel = (error) => {
  const candidate =
    error && typeof error === "object"
      ? /** @type {{ code?: unknown, name?: unknown }} */ (error)
      : {};
  const label =
    typeof candidate.code === "string"
      ? candidate.code
      : typeof candidate.name === "string"
        ? candidate.name
        : "error";
  return label.length > 0 && label.length <= 40 ? label : "error";
};

/**
 * Jev implementation. It reuses the existing Jev client (`request`) instead
 * of growing a second HTTP layer. When `log` is set, every call and answer is
 * appended to the classifier dataset for later learning.
 *
 * @param {object} input
 * @param {{ request: (body: Record<string, unknown>, options?: { signal?: AbortSignal }) => Promise<unknown> }} input.client
 * @param {string} input.model
 * @param {readonly string[]} [input.intentions]
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} [input.log]
 * @param {() => number} [input.now]
 * @returns {ClassifierProvider}
 */
export const createJevClassifier = ({
  client,
  model,
  intentions,
  log,
  now = Date.now,
}) => {
  /** @param {Record<string, unknown>} entry */
  const record = async (entry) => {
    if (!log) return;
    try {
      await log.record(entry);
    } catch {
      // Logging never breaks a classification.
    }
  };

  return {
    async classify(request, { signal } = {}) {
      const body = buildClassifierRequest(request, { model, intentions });
      const startedAt = now();
      const base = {
        timestamp: new Date(startedAt).toISOString(),
        session: request?.sessionID ?? null,
        action: request?.action ?? null,
        agent: request?.agent ?? null,
        workspace: request?.workspace?.directory ?? null,
        model,
        request: body,
      };

      let payload;
      try {
        payload = await client.request(body, { signal });
      } catch (error) {
        await record({
          ...base,
          type: "classifier_error",
          error: failureLabel(error),
          durationMs: Math.max(0, now() - startedAt),
        });
        throw error;
      }

      const answers =
        payload && typeof payload === "object"
          ? /** @type {Record<string, unknown>} */ (payload).answers
          : null;
      if (!answers || typeof answers !== "object") {
        await record({
          ...base,
          type: "classifier_error",
          error: "no_answers",
          durationMs: Math.max(0, now() - startedAt),
        });
        throw new Error("Jev classifier response has no answers");
      }

      /** @param {string} name */
      const choice = (name) => {
        const answer = /** @type {Record<string, unknown>} */ (answers)[name];
        return answer && typeof answer === "object"
          ? /** @type {Record<string, unknown>} */ (answer).choice
          : undefined;
      };
      /** @param {string} name */
      const noul = (name) => {
        const answer = /** @type {Record<string, unknown>} */ (answers)[name];
        return answer && typeof answer === "object"
          ? /** @type {Record<string, unknown>} */ (answer).noul
          : undefined;
      };

      const classification = {
        decision: choice("decision"),
        intention: choice("intention"),
        risk: choice("risk"),
        confidence: noul("confidence"),
      };

      await record({
        ...base,
        type: "classifier_call",
        response: answers,
        classification,
        durationMs: Math.max(0, now() - startedAt),
      });

      return classification;
    },
  };
};
