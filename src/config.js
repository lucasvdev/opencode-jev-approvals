import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const DEFAULT_ENDPOINT = "https://opencode.ai/inference/go/systemone/v1/systemone";
export const DEFAULT_MODEL = "jev-1.14";
export const DEFAULT_THRESHOLD = 0.6;
export const DEFAULT_TIMEOUT_MS = 8000;
export const DEFAULT_CACHE_TTL_MS = 300000;
export const DEFAULT_CONTEXT_TTL_MS = 300000;
export const DEFAULT_CONTEXT_MIN_MESSAGES = 6;
export const DEFAULT_CONTEXT_CONFIDENCE = 0.6;
export const DEFAULT_ACTIONS = Object.freeze([
  "shell",
  "edit",
  "webfetch",
  "external_directory",
  "read",
]);

export const ENVIRONMENTS = Object.freeze(["dev", "staging", "prod", "learn"]);

const KEY_ENV_NAMES = ["OPENCODE_GO_API_KEY", "TYPESAFE_API_KEY"];

/**
 * @param {unknown} value
 * @returns {number | null}
 */
const finiteNumber = (value) => {
  const number = typeof value === "number" ? value : Number(value);
  return Number.isFinite(number) ? number : null;
};

/**
 * @param {unknown} value
 * @param {number} fallback
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
const numberInRange = (value, fallback, min, max) => {
  const number = finiteNumber(value);
  return number !== null && number >= min && number <= max ? number : fallback;
};

/**
 * @param {unknown} value
 * @param {number} fallback
 * @returns {number}
 */
const positiveInteger = (value, fallback) => {
  const number = finiteNumber(value);
  return number !== null && Number.isInteger(number) && number > 0 ? number : fallback;
};

/**
 * @param {unknown} value
 * @param {boolean} fallback
 * @returns {boolean}
 */
const booleanValue = (value, fallback) => {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    if (normalized === "1" || normalized === "true" || normalized === "yes") return true;
    if (normalized === "0" || normalized === "false" || normalized === "no") return false;
  }
  return fallback;
};

/**
 * @param {unknown} value
 * @returns {string | null}
 */
const nonEmptyString = (value) => {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
};

/**
 * @param {unknown} value
 * @returns {"dev" | "staging" | "prod" | "learn" | "unknown"}
 */
const environmentValue = (value) => {
  const environment = nonEmptyString(value)?.toLowerCase();
  return ENVIRONMENTS.includes(environment) ? environment : "unknown";
};

/**
 * @param {unknown} value
 * @returns {string | null}
 */
const endpointValue = (value) => {
  const endpoint = nonEmptyString(value);
  if (!endpoint) return null;
  try {
    const url = new URL(endpoint);
    return url.protocol === "https:" || url.protocol === "http:" ? endpoint : null;
  } catch {
    return null;
  }
};

/**
 * @param {unknown} value
 * @param {readonly string[]} fallback
 * @returns {string[]}
 */
const actionList = (value, fallback) => {
  if (Array.isArray(value)) {
    const actions = value
      .map((entry) => nonEmptyString(entry))
      .filter((entry) => entry !== null);
    return actions.length > 0 ? actions : [...fallback];
  }
  if (typeof value === "string") {
    const actions = value
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
    return actions.length > 0 ? actions : [...fallback];
  }
  return [...fallback];
};

/**
 * @returns {string}
 */
export const defaultKeyFile = () =>
  path.join(os.homedir(), ".config", "openchamber", "classifier-endpoint.json");

/**
 * Read the endpoint block OpenChamber stores for its custom classifier.
 * Missing or malformed files are ignored: the plugin must never prevent
 * OpenCode from starting because a sidecar file is absent.
 *
 * @param {string} filePath
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} readFileImpl
 * @returns {Promise<{ url: string | null, model: string | null, key: string | null } | null>}
 */
export const readKeyFile = async (filePath, readFileImpl = readFile) => {
  try {
    const text = await readFileImpl(filePath, "utf8");
    const parsed = JSON.parse(text);
    const endpoint = parsed?.endpoint;
    if (!endpoint || typeof endpoint !== "object") return null;
    const url = endpointValue(endpoint.url);
    const model = nonEmptyString(endpoint.model);
    const key = nonEmptyString(endpoint.key);
    if (!url && !model && !key) return null;
    return { url, model, key };
  } catch {
    return null;
  }
};

/**
 * Resolve plugin configuration with deterministic precedence:
 * plugin options > environment > OpenChamber key file > defaults.
 *
 * @param {object} [input]
 * @param {Record<string, unknown>} [input.options]
 * @param {Record<string, string | undefined>} [input.env]
 * @param {string} [input.keyFile]
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} [input.readFileImpl]
 * @returns {Promise<ResolvedConfig>}
 */
export const resolveConfig = async ({
  options = {},
  env = process.env,
  keyFile,
  readFileImpl = readFile,
} = {}) => {
  const resolvedKeyFile =
    nonEmptyString(keyFile) ?? nonEmptyString(env.JEV_KEY_FILE) ?? defaultKeyFile();
  const file = await readKeyFile(resolvedKeyFile, readFileImpl);

  const optionEndpoint = endpointValue(options.endpoint);
  const envEndpoint = endpointValue(env.JEV_ENDPOINT);
  const endpoint = optionEndpoint ?? envEndpoint ?? file?.url ?? DEFAULT_ENDPOINT;

  const optionModel = nonEmptyString(options.model);
  const envModel = nonEmptyString(env.JEV_MODEL);
  const model = optionModel ?? envModel ?? file?.model ?? DEFAULT_MODEL;

  const optionKey = nonEmptyString(options.apiKey);
  const envKey = KEY_ENV_NAMES.map((name) => nonEmptyString(env[name])).find(
    (value) => value !== null,
  );
  const apiKey = optionKey ?? envKey ?? file?.key ?? null;
  const keySource = optionKey
    ? "options"
    : envKey
      ? "env"
      : file?.key
        ? "file"
        : null;

  const threshold = numberInRange(
    options.threshold ?? env.JEV_THRESHOLD,
    DEFAULT_THRESHOLD,
    0,
    1,
  );
  const timeoutMs = positiveInteger(
    options.timeoutMs ?? env.JEV_TIMEOUT_MS,
    DEFAULT_TIMEOUT_MS,
  );
  const cacheTtlMs = positiveInteger(
    options.cacheTtlMs ?? env.JEV_CACHE_TTL_MS,
    DEFAULT_CACHE_TTL_MS,
  );
  const actions = actionList(
    options.actions ?? env.JEV_ACTIONS,
    DEFAULT_ACTIONS,
  );
  const contextTtlMs = positiveInteger(
    options.contextTtlMs ?? env.JEV_CONTEXT_TTL_MS,
    DEFAULT_CONTEXT_TTL_MS,
  );
  const contextMinMessages = positiveInteger(
    options.contextMinMessages ?? env.JEV_CONTEXT_MIN_MESSAGES,
    DEFAULT_CONTEXT_MIN_MESSAGES,
  );
  const contextConfidence = numberInRange(
    options.contextConfidence ?? env.JEV_CONTEXT_MIN_CONFIDENCE,
    DEFAULT_CONTEXT_CONFIDENCE,
    0,
    1,
  );
  const debug = booleanValue(options.debug ?? env.JEV_DEBUG, false);
  const readonly = booleanValue(options.readonly ?? env.JEV_READONLY, true);
  const environment = environmentValue(
    options.environment ?? env.JEV_ENVIRONMENT,
  );

  return {
    endpoint,
    model,
    apiKey,
    keySource,
    threshold,
    timeoutMs,
    cacheTtlMs,
    contextTtlMs,
    contextMinMessages,
    contextConfidence,
    actions: new Set(actions),
    debug,
    readonly,
    environment,
  };
};
