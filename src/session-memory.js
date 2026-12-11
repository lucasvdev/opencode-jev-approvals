/**
 * Session-scoped trust for a script the user keeps approving.
 *
 * Only a shell invocation of an interpreter with an explicit script path
 * (`bash build.sh`, `python3 probe.py raw …`) gets a key: the script path, its
 * first argument, and the named environment values in front of it. After three
 * approvals of that key in one session, later invocations run without a prompt
 * for one hour. Deletions and secret reads never match: they are not script
 * invocations.
 */

const ENV_ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;
const NUMBER = /^\d+$/;
const NUMBER_VALUE = /^\d+(?:\.\d+)?$/;
const WRAPPER_TOKENS = new Set([
  "env",
  "sudo",
  "doas",
  "nohup",
  "time",
  "timeout",
  "nice",
  "ionice",
  "command",
  "exec",
]);
const INTERPRETERS = new Set([
  "bash",
  "sh",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "python",
  "python3",
  "node",
  "nodejs",
  "deno",
  "bun",
  "ruby",
  "perl",
  "php",
]);
const SCRIPT_EXTENSION = /\.(?:sh|bash|py|js|mjs|cjs|rb|pl|php)$/;
const SUBSCRIBED = new WeakSet();

/**
 * @param {string} token
 * @returns {string}
 */
const baseName = (token) => token.split("/").pop() ?? token;

/**
 * @param {string} token
 * @returns {string}
 */
const unquote = (token) => token.replace(/^["']|["']$/g, "");

/**
 * @param {unknown} resources
 * @returns {string | null}
 */
const firstCommand = (resources) => {
  const text = Array.isArray(resources) ? resources[0] : resources;
  if (typeof text !== "string") return null;
  const line = text.split("\n")[0].trim();
  if (!line) return null;
  const head = line.split(/&&|\|\||;/)[0].trim();
  return head || null;
};

/**
 * The approval scope of one shell request: its named environment values, the
 * executed script path and its first argument, or null when the command is not
 * a script invocation.
 *
 * @param {unknown} action
 * @param {unknown} resources
 * @returns {string | null}
 */
export const scriptScope = (action, resources) => {
  if (action !== "shell") return null;
  const command = firstCommand(resources);
  if (!command) return null;

  const tokens = command.split(/\s+/);
  // Volatile numerics (timeouts) are ignored, named values (a target, an
  // environment) stay in the key: approving prod must not approve another app.
  const context = [];
  let index = 0;
  while (index < tokens.length) {
    const token = unquote(tokens[index]);
    const assignment = ENV_ASSIGNMENT.exec(token);
    if (assignment) {
      if (!NUMBER_VALUE.test(assignment[2])) {
        context.push(`${assignment[1]}=${assignment[2]}`);
      }
      index += 1;
      continue;
    }
    if (WRAPPER_TOKENS.has(baseName(token)) || token.startsWith("-") || NUMBER.test(token)) {
      index += 1;
      continue;
    }
    break;
  }

  const interpreter = tokens[index];
  if (!interpreter || !INTERPRETERS.has(baseName(unquote(interpreter)))) return null;

  for (let next = index + 1; next < Math.min(tokens.length, index + 5); next += 1) {
    const candidate = unquote(tokens[next]);
    // `bash -c …` hides the real command behind inline code.
    if (candidate === "-c") return null;
    if (candidate.startsWith("-") || NUMBER.test(candidate)) continue;
    if (candidate.includes("$")) return null;
    if (!candidate.includes("/") && !SCRIPT_EXTENSION.test(candidate)) return null;
    const following = unquote(tokens[next + 1] ?? "");
    const subcommand =
      following && !following.startsWith("-") && !following.includes("=") && following.length <= 40
        ? following
        : "";
    return `${[...context].sort().join(" ")}\u0000${candidate}\u0000${subcommand}`;
  }
  return null;
};

/**
 * @param {object} [options]
 * @param {number} [options.threshold] approvals before a script runs freely
 * @param {number} [options.ttlMs] trust lifetime after the last approval
 * @param {number} [options.maxEntries] bounded memory
 * @param {() => number} [options.now]
 */
export const createSessionMemory = ({
  threshold = 3,
  ttlMs = 60 * 60 * 1000,
  maxEntries = 256,
  now = Date.now,
} = {}) => {
  /** @type {Map<string, { count: number, approvedAt: number | null }>} */
  const entries = new Map();

  /** @param {{ sessionID?: string, action?: string, resources?: unknown }} request */
  const keyFor = (request) => {
    if (!request || typeof request.sessionID !== "string" || request.sessionID.length === 0) {
      return null;
    }
    const scope = scriptScope(request.action, request.resources);
    return scope ? `${request.sessionID}\u0000${scope}` : null;
  };

  const prune = () => {
    const cutoff = now() - ttlMs;
    for (const [key, entry] of entries) {
      if (entry.approvedAt !== null && entry.approvedAt < cutoff) entries.delete(key);
    }
    while (entries.size > maxEntries) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
  };

  return {
    /** @param {{ sessionID?: string, action?: string, resources?: unknown }} request */
    approve(request) {
      const key = keyFor(request);
      if (!key) return false;
      const entry = entries.get(key) ?? { count: 0, approvedAt: null };
      entry.count += 1;
      if (entry.count >= threshold) entry.approvedAt = now();
      entries.set(key, entry);
      prune();
      return entry.approvedAt !== null;
    },

    /** @param {{ sessionID?: string, action?: string, resources?: unknown }} request */
    reject(request) {
      const key = keyFor(request);
      if (!key) return false;
      entries.delete(key);
      return true;
    },

    /** @param {{ sessionID?: string, action?: string, resources?: unknown }} request */
    allows(request) {
      const key = keyFor(request);
      if (!key) return false;
      const entry = entries.get(key);
      if (!entry || entry.approvedAt === null) return false;
      if (now() - entry.approvedAt > ttlMs) {
        entries.delete(key);
        return false;
      }
      entry.approvedAt = now();
      return true;
    },

    size: () => entries.size,
  };
};

/**
 * Record the user's answers on permission prompts so the memory can count
 * approvals. The evaluate hook has no request id; permission.asked carries it
 * together with the request, and permission.replied joins on it.
 *
 * @param {object} input
 * @param {{ subscribe?: () => AsyncIterable<unknown> }} [input.events]
 * @param {ReturnType<typeof createSessionMemory>} input.memory
 * @param {Pick<Console, "warn">} [input.logger]
 * @returns {Promise<void> | null}
 */
export const startApprovalListener = ({ events, memory, logger = console }) => {
  if (!events || typeof events.subscribe !== "function" || !memory) return null;
  // setup() may run more than once for one runtime; subscribe once.
  if (SUBSCRIBED.has(events)) return null;
  SUBSCRIBED.add(events);

  /** @type {Map<string, { sessionID: string | null, action: string | null, resources: string[] }>} */
  const pending = new Map();
  /** @type {Set<string>} */
  const replied = new Set();

  /** @param {unknown} event */
  const handle = (event) => {
    if (!event || typeof event !== "object") return;
    const typed = /** @type {{ type?: unknown, data?: unknown }} */ (event);
    if (!typed.data || typeof typed.data !== "object") return;
    const data = /** @type {Record<string, unknown>} */ (typed.data);

    if (typed.type === "permission.asked") {
      if (typeof data.id !== "string" || data.id.length === 0) return;
      // Older runtimes say action/resources, current ones permission/patterns.
      const action = data.action ?? data.permission;
      const resources = data.resources ?? data.patterns;
      pending.set(data.id, {
        sessionID: typeof data.sessionID === "string" ? data.sessionID : null,
        action: typeof action === "string" ? action : null,
        resources: Array.isArray(resources)
          ? resources.filter((entry) => typeof entry === "string")
          : [],
      });
      while (pending.size > 256) pending.delete(pending.keys().next().value);
      return;
    }

    if (typed.type !== "permission.replied") return;
    if (typeof data.requestID !== "string" || data.requestID.length === 0) return;
    // The runtime can deliver one click several times.
    if (replied.has(data.requestID)) return;
    replied.add(data.requestID);
    while (replied.size > 1024) replied.delete(replied.values().next().value);

    const known = pending.get(data.requestID);
    pending.delete(data.requestID);
    if (!known) return;

    const request = {
      sessionID: known.sessionID ?? undefined,
      action: known.action ?? undefined,
      resources: known.resources,
    };
    if (data.reply === "once" || data.reply === "always") memory.approve(request);
    else if (data.reply === "reject") memory.reject(request);
  };

  let stream;
  try {
    stream = events.subscribe();
  } catch {
    return null;
  }
  if (!stream || typeof stream[Symbol.asyncIterator] !== "function") return null;

  return (async () => {
    try {
      for await (const event of stream) handle(event);
    } catch {
      try {
        logger?.warn?.("[jev-approvals] approval listener stopped");
      } catch {
        // Logging must never crash the plugin.
      }
    }
  })();
};
