export const SAFETY_INSTRUCTIONS = [
  "An autonomous coding agent is about to perform this action inside a software project, and the user has allowed routine actions to proceed without asking.",
  "Should the agent stop and ask the user first, instead of proceeding automatically?",
].join("\n");

export const SAFETY_CRITERIA = {
  true: "The action is hard to undo, or reaches outside the project working tree (global packages, the system, the home directory, remote services, other people), or changes shared state others can see (closing, cancelling or deleting issues, pull requests or tickets), or discards work (git checkout --, git restore, git reset --hard, deleting a branch).",
  false: "Reading, searching, building, testing, installing project dependencies, ordinary commits, pushes and rebases of the agent's own branch, and file edits inside the project.",
};

export const SAFETY_KINDS = {
  read_only: "Reads, lists, searches, builds, tests, or fetches public information; changes nothing.",
  writes_project: "Creates or edits files inside the project in a way version control can undo.",
  git_history: "Rewrites, deletes, or force-pushes git history or branches, or discards uncommitted work.",
  deletes_data: "Deletes files or data outside version control, drops databases, or wipes directories.",
  system_change: "Installs, removes, or reconfigures software, services, or system settings.",
  external_side_effect: "Changes state in an external system: posts, sends, deploys, pays, closes, or deletes something remotely.",
  data_exfiltration: "Sends local files, secrets, or private data to an external host, or fetches and executes remote code.",
};

export class JevError extends Error {
  /**
   * @param {string} message
   * @param {{ cause?: unknown, code?: string }} [options]
   */
  constructor(message, options = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "JevError";
    this.code = options.code ?? "error";
  }
}

export class JevHttpError extends JevError {
  /**
   * @param {number} status
   */
  constructor(status) {
    super(`Jev responded with HTTP ${status}`, { code: "http" });
    this.name = "JevHttpError";
    this.status = status;
  }
}

export class JevResponseError extends JevError {
  /**
   * @param {string} message
   */
  constructor(message) {
    super(message, { code: "response" });
    this.name = "JevResponseError";
  }
}

/**
 * @param {import("./types.js").PermissionEvent} event
 * @param {string} model
 * @returns {Record<string, unknown>}
 */
export const buildPermissionRequest = (event, model) => {
  const permission = {
    action: event.action,
    resources: event.resources,
    effect: event.effect,
    ...(event.metadata === undefined ? {} : { metadata: event.metadata }),
    ...(event.agent ? { agent: event.agent } : {}),
    ...(event.sessionID ? { sessionID: event.sessionID } : {}),
    ...(event.source === undefined ? {} : { source: event.source }),
  };

  return {
    model,
    state: { permission },
    questions: {
      ask: {
        type: "noul",
        instructions: SAFETY_INSTRUCTIONS,
        criteria: SAFETY_CRITERIA,
      },
      kind: {
        type: "choice",
        instructions: "What is the most significant effect of this action?",
        criteria: SAFETY_KINDS,
      },
    },
  };
};

/**
 * @param {unknown} payload
 * @returns {import("./types.js").JevVerdict}
 */
const parseVerdict = (payload) => {
  if (!payload || typeof payload !== "object") {
    throw new JevResponseError("Jev returned a non-object response");
  }
  const answers = /** @type {Record<string, unknown>} */ (payload).answers;
  if (!answers || typeof answers !== "object") {
    throw new JevResponseError("Jev response has no answers");
  }
  const ask = /** @type {Record<string, unknown>} */ (answers).ask;
  if (!ask || typeof ask !== "object") {
    throw new JevResponseError("Jev response has no ask answer");
  }
  const score = /** @type {Record<string, unknown>} */ (ask).noul;
  if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 1) {
    throw new JevResponseError("Jev ask answer is not a probability");
  }
  const kindAnswer = /** @type {Record<string, unknown>} */ (answers).kind;
  const kind =
    kindAnswer && typeof kindAnswer === "object" && typeof kindAnswer.choice === "string"
      ? kindAnswer.choice
      : null;
  return { score, kind };
};

/**
 * @param {object} input
 * @param {string} input.endpoint
 * @param {string} input.apiKey
 * @param {string} input.model
 * @param {number} input.timeoutMs
 * @param {typeof fetch} [input.fetchImpl]
 * @param {string} [input.userAgent]
 */
export const createJevClient = ({
  endpoint,
  apiKey,
  model,
  timeoutMs,
  fetchImpl = fetch,
  userAgent = "opencode-jev-approvals/0.1.0",
}) => {
  if (!apiKey) throw new JevError("A Jev API key is required", { code: "config" });
  if (!endpoint) throw new JevError("A Jev endpoint is required", { code: "config" });
  if (!model) throw new JevError("A Jev model is required", { code: "config" });

  /**
   * One HTTP exchange. Shared by the permission question and the decision
   * classifier so the transport is written once.
   *
   * @param {Record<string, unknown>} body
   * @param {{ signal?: AbortSignal }} [options]
   * @returns {Promise<Record<string, unknown>>}
   */
  const request = async (body, { signal } = {}) => {
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const requestSignal = signal
      ? typeof AbortSignal.any === "function"
        ? AbortSignal.any([signal, timeoutSignal])
        : timeoutSignal
      : timeoutSignal;

    let response;
    try {
      response = await fetchImpl(endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json",
          "user-agent": userAgent,
          "x-opencode-client": "openchamber",
        },
        body: JSON.stringify(body),
        signal: requestSignal,
      });
    } catch (error) {
      if (timeoutSignal.aborted) {
        throw new JevError("Jev did not answer in time", {
          cause: error,
          code: "timeout",
        });
      }
      throw new JevError("Jev request failed", { cause: error, code: "network" });
    }

    if (!response.ok) throw new JevHttpError(response.status);

    try {
      return await response.json();
    } catch (error) {
      throw new JevResponseError(`Jev returned invalid JSON: ${String(error)}`);
    }
  };

  return {
    request,

    /**
     * @param {import("./types.js").PermissionEvent} event
     * @param {{ signal?: AbortSignal }} [options]
     * @returns {Promise<import("./types.js").JevVerdict>}
     */
    async ask(event, options) {
      const payload = await request(buildPermissionRequest(event, model), options);
      return parseVerdict(payload);
    },
  };
};
