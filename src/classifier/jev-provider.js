import { buildClassifierRequest } from "./prompt-builder.js";

/**
 * Provider contract (spec §4.2). Any implementation only has to classify:
 * policy, validation, audit and the final decision live outside it.
 *
 * @typedef {object} ClassifierProvider
 * @property {(request: import("../types.js").OperationRequest, options?: { signal?: AbortSignal }) => Promise<unknown>} classify
 */

/**
 * Jev implementation. It reuses the existing Jev client (`request`) instead
 * of growing a second HTTP layer.
 *
 * @param {object} input
 * @param {{ request: (body: Record<string, unknown>, options?: { signal?: AbortSignal }) => Promise<unknown> }} input.client
 * @param {string} input.model
 * @param {readonly string[]} [input.intentions]
 * @returns {ClassifierProvider}
 */
export const createJevClassifier = ({ client, model, intentions }) => ({
  async classify(request, { signal } = {}) {
    const body = buildClassifierRequest(request, { model, intentions });
    const payload = await client.request(body, { signal });
    const answers =
      payload && typeof payload === "object"
        ? /** @type {Record<string, unknown>} */ (payload).answers
        : null;
    if (!answers || typeof answers !== "object") {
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

    return {
      decision: choice("decision"),
      intention: choice("intention"),
      risk: choice("risk"),
      confidence: noul("confidence"),
    };
  },
});
