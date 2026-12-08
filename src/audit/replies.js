/**
 * Learning loop, read-only side: capture the user's answer on every prompt so
 * scripts/learn.mjs can propose policy rules. A reply line carries the
 * requestID plus the action and resources of the request that prompted it.
 *
 * Correlation: the `evaluate` hook has no permission request id (the runtime
 * creates it after the hook, see docs/integration-opencode.md Q1/Q4), and
 * `source.id` is the tool-call id. The `permission.asked` event carries both
 * the new request id and the full request, so the listener remembers asked
 * requests in memory and joins them with `permission.replied.requestID`.
 * Nothing here changes a decision: audit write failures are swallowed.
 */

const MAX_PENDING = 256;
const MAX_REPLIED = 1024;

/**
 * @param {object} input
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} input.audit
 * @param {() => Date} [input.now]
 * @returns {{ handle: (event: unknown) => Promise<void>, pending: Map<string, object> }}
 */
export const createReplyRecorder = ({ audit, now = () => new Date() }) => {
  /** @type {Map<string, { session: string | null, action: string | null, resources: string[] }>} */
  const pending = new Map();
  // The runtime can deliver the same permission.replied several times (4
  // identical lines for one click were observed). One click = one line.
  /** @type {Set<string>} */
  const replied = new Set();

  /** @param {Record<string, unknown>} entry */
  const record = async (entry) => {
    if (!audit) return;
    try {
      await audit.record(entry);
    } catch {
      // Auditing never breaks the permission flow.
    }
  };

  /** @param {unknown} event */
  const handle = async (event) => {
    if (!event || typeof event !== "object") return;
    const typed = /** @type {{ type?: unknown, data?: unknown }} */ (event);
    if (!typed.data || typeof typed.data !== "object") return;
    const data = /** @type {Record<string, unknown>} */ (typed.data);

    if (typed.type === "permission.asked") {
      if (typeof data.id !== "string" || data.id.length === 0) return;
      pending.set(data.id, {
        session: typeof data.sessionID === "string" ? data.sessionID : null,
        action: typeof data.action === "string" ? data.action : null,
        resources: Array.isArray(data.resources)
          ? data.resources.filter((entry) => typeof entry === "string")
          : [],
      });
      // Bounded: an unanswered request must not grow the process forever.
      while (pending.size > MAX_PENDING) {
        pending.delete(pending.keys().next().value);
      }
      return;
    }

    if (typed.type !== "permission.replied") return;
    if (typeof data.requestID !== "string" || data.requestID.length === 0) return;
    if (replied.has(data.requestID)) return;
    replied.add(data.requestID);
    // Bounded: the process must not remember every request forever.
    while (replied.size > MAX_REPLIED) {
      replied.delete(replied.values().next().value);
    }

    const known = pending.get(data.requestID) ?? null;
    pending.delete(data.requestID);
    await record({
      type: "reply",
      timestamp: now().toISOString(),
      session:
        typeof data.sessionID === "string"
          ? data.sessionID
          : (known?.session ?? null),
      requestID: data.requestID,
      action: known?.action ?? null,
      resources: known?.resources ?? [],
      reply: typeof data.reply === "string" ? data.reply : null,
    });
  };

  return { handle, pending };
};

/**
 * Drain an async event stream. Exported so tests can drive a fake stream and
 * end it deterministically.
 *
 * @param {AsyncIterable<unknown> | undefined} events
 * @param {{ handle: (event: unknown) => Promise<void> }} recorder
 * @returns {Promise<number>}
 */
export const consumeReplies = async (events, recorder) => {
  if (!events || typeof events[Symbol.asyncIterator] !== "function") return 0;
  let count = 0;
  for await (const event of events) {
    await recorder.handle(event);
    count += 1;
  }
  return count;
};

const SUBSCRIBED = new WeakSet();

/**
 * Subscribe and consume in the background. Returns the running promise (or
 * null when the runtime exposes no event stream) so a caller can stop it.
 *
 * @param {object} input
 * @param {{ subscribe: () => AsyncIterable<unknown> }} [input.events]
 * @param {{ record: (entry: Record<string, unknown>) => Promise<boolean> } | undefined} input.audit
 * @param {Pick<Console, "warn">} [input.logger]
 * @returns {Promise<number> | null}
 */
export const startReplyListener = ({ events, audit, logger = console }) => {
  if (!events || typeof events.subscribe !== "function") return null;
  // setup() may run more than once for the same runtime; one stream only,
  // or every reply is written once per subscription.
  if (SUBSCRIBED.has(events)) return null;
  SUBSCRIBED.add(events);
  const recorder = createReplyRecorder({ audit });
  let stream;
  try {
    stream = events.subscribe();
  } catch {
    return null;
  }
  // shortcut: a stream that ends (runtime shutdown) is not resubscribed.
  return consumeReplies(stream, recorder).catch(() => {
    try {
      logger.warn?.("[jev-approvals] reply listener stopped");
    } catch {
      // A logging failure must never crash the plugin.
    }
    return 0;
  });
};
