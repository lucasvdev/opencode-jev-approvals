import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";

const BEARER = /Bearer\s+[A-Za-z0-9._~+/=-]+/gi;
const URL_USERINFO =
  /\b([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^\s/:@"']+:[^\s/@"']+@/g;
const PASSWORD_FLAG =
  /(?<![\w-])((?:--(?:password|token|api-key|apikey|access-token|secret)|-p))(\s*=\s*|\s+)("[^"]*"|'[^']*'|\S+)/gi;
const NAMED_VALUE =
  /\b([A-Za-z0-9_.-]*(?:api[-_]?key|apikey|authorization|auth|token|secret|cookie|password|passwd|credential)[A-Za-z0-9_.-]*)(\s*:\s*)("[^"]*"|'[^']*'|[^\s"',;}]+)/gi;
const QUOTED_FIELD =
  /(["'])([A-Za-z0-9_.-]*(?:api[-_]?key|apikey|password|passwd|secret|token|credential)[A-Za-z0-9_.-]*)\1(\s*:\s*)("[^"]*"|'[^']*'|[^,}\s]+)/gi;
const ASSIGNED_SECRET =
  /\b([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD))\s*=\s*[^\s"',;]+/gi;
const OTHER_SECRET = /\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;
const SECRET_FIELD =
  /(^|_)(key|token|secret|password|passwd|credential|authorization|apikey)$/i;

/**
 * @param {string} text
 * @returns {string}
 */
const redactString = (text) =>
  text
    .replace(BEARER, "Bearer [REDACTED]")
    .replace(URL_USERINFO, "$1[REDACTED]@")
    .replace(PASSWORD_FLAG, "$1$2[REDACTED]")
    .replace(QUOTED_FIELD, '$1$2$1$3"[REDACTED]"')
    .replace(NAMED_VALUE, "$1$2[REDACTED]")
    .replace(ASSIGNED_SECRET, "$1=[REDACTED]")
    .replace(OTHER_SECRET, "[REDACTED]");

/**
 * @param {unknown} value
 * @param {string} [field]
 * @returns {unknown}
 */
export const redact = (value, field = "") => {
  if (field && SECRET_FIELD.test(field)) return "[REDACTED]";
  if (typeof value === "string") return redactString(value);
  if (Array.isArray(value)) return value.map((entry) => redact(entry, field));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, entry]) => [key, redact(entry, key)]),
    );
  }
  return value;
};

/**
 * One JSONL line per decision. Auditing must never break a decision: a write
 * failure returns false and stays out of the caller's way.
 *
 * @param {object} input
 * @param {string} input.filePath
 * @param {(filePath: string, data: string, options: { encoding: "utf8", flag: "a" }) => Promise<void>} [input.appendFileImpl]
 * @param {(filePath: string, options: { recursive: true }) => Promise<unknown>} [input.mkdirImpl]
 * @returns {{ record: (entry: Record<string, unknown>) => Promise<boolean> }}
 */
export const createAuditSink = ({
  filePath,
  appendFileImpl = appendFile,
  mkdirImpl = mkdir,
}) => {
  let directoryReady = false;

  return {
    async record(entry) {
      try {
        if (!directoryReady) {
          await mkdirImpl(path.dirname(filePath), { recursive: true });
          directoryReady = true;
        }
        await appendFileImpl(filePath, `${JSON.stringify(redact(entry))}\n`, {
          encoding: "utf8",
          flag: "a",
          mode: 0o600,
        });
        return true;
      } catch {
        return false;
      }
    },
  };
};
