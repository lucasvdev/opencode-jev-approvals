/**
 * Static floor for shell commands. The classifier intention is a model output,
 * so a command that deletes, moves, reshapes the system or executes arbitrary
 * code must never reach ALLOW on the strength of a label such as
 * `inspect/low`. This module is a deny-list of shapes, not a full parser: it
 * only has to catch the destructive and executing forms, and it runs before
 * any ALLOW.
 */

/**
 * @typedef {object} Rule
 * @property {string} reason
 * @property {RegExp} pattern
 * @property {RegExp} [write]
 */

/** Output redirection: operator plus optional target token. */
const REDIRECT = /(\d?>>?)(?!&)\s*("[^"]*"|'[^']*'|[^\s;&|<>()]+)?/g;

/** A target whose write cannot destroy anything outside /tmp or /dev/null. */
const SAFE_TARGET = /^(?:\/dev\/null|\/tmp\/[A-Za-z0-9._/-]+)$/;

const unquote = (raw) => raw.replace(/^("|')(.*)\1$/, "$2");

/**
 * @param {string} text
 * @returns {{ text: string, unsafe: boolean }} text with safe redirects removed
 */
const stripSafeRedirects = (text) => {
  // &> and >| hide the target from REDIRECT: keep them blocking.
  if (/&>>?|\|&|>\|/.test(text)) return { text, unsafe: true };
  let unsafe = false;
  const stripped = text.replace(REDIRECT, (match, _operator, rawTarget) => {
    const target = rawTarget ? unquote(rawTarget) : "";
    if (target && !target.includes("..") && SAFE_TARGET.test(target)) return " ";
    unsafe = true;
    return match;
  });
  return { text: stripped, unsafe };
};

/** @type {Rule[]} */
const RULES = [
  // `(?<![\w-])` keeps options such as `docker run --rm` out of the floor;
  // `/bin/rm` still matches.
  { reason: "rm", pattern: /(?<![\w-])rm\b/ },
  { reason: "mv", pattern: /\bmv\b/ },
  { reason: "dd", pattern: /\bdd\b/ },
  { reason: "mkfs", pattern: /\bmkfs(?:\.\w+)?\b/ },
  { reason: "chmod", pattern: /\bchmod\b/ },
  { reason: "chown", pattern: /\bchown\b/ },
  { reason: "kill", pattern: /\bkill\b/ },
  { reason: "systemctl", pattern: /\bsystemctl\b/ },
  { reason: "git_write", pattern: /\bgit\b[^\n]*\b(?:push|reset|clean)\b/ },
  {
    reason: "docker_write",
    pattern: /\bdocker\b[^\n]*(?<![\w-])(?:rm|rmi|stop|prune|exec)\b/,
  },
  {
    reason: "kubectl_write",
    pattern: /\bkubectl\b[^\n]*\b(?:delete|apply|patch|scale|exec)\b/,
  },
  {
    reason: "az_write",
    pattern: /\baz\b[^\n]*\b(?:delete|create|update|deploy|exec)\b/,
  },
  { reason: "terraform_write", pattern: /\bterraform\s+(?:apply|destroy)\b/ },
  { reason: "redirect", pattern: /(?:\d?>>?)(?!&)/ },
  {
    reason: "pipe_to_shell",
    pattern:
      /\|\s*(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|node|perl|ruby)\b/,
  },
  { reason: "substitution", pattern: /\$\(/ },
  {
    reason: "curl_write",
    pattern:
      /\b(?:curl|wget)\b[^\n]*?(?:\s-d\b|\s--(?:data|post-data|body-data)(?:-raw|-binary|-urlencode)?\b|\s-X\s*(?:POST|PUT|PATCH|DELETE)\b|\s--request\s+(?:POST|PUT|PATCH|DELETE)\b|\s-T\b|\s--upload-file\b|\s-F\b|\s--form\b)/i,
  },
  {
    reason: "sql_write",
    pattern: /\b(?:psql|mysql)\b/i,
    write: /\b(?:insert|update|delete|drop|alter|create|truncate|grant|revoke)\b/i,
  },
];

/**
 * @param {string} action
 * @param {unknown} resources
 * @param {unknown} metadata
 * @returns {string | null} the violated rule, or null when the floor is clear
 */
export const safetyFloorViolation = (action, resources, metadata) => {
  if (action !== "shell") return null;

  const parts = Array.isArray(resources)
    ? resources.filter((entry) => typeof entry === "string")
    : [];
  const command =
    metadata && typeof metadata === "object" && "command" in metadata
      ? /** @type {{ command: unknown }} */ (metadata).command
      : undefined;
  if (typeof command === "string") parts.push(command);
  const joined = parts.join("\n");
  if (joined.length === 0) return null;

  const { text, unsafe } = stripSafeRedirects(joined);
  if (unsafe) return "redirect";

  for (const rule of RULES) {
    if (!rule.pattern.test(text)) continue;
    if (rule.write && !rule.write.test(text)) continue;
    return rule.reason;
  }
  return null;
};
