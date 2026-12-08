import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { resolveConfig } from "../config.js";
import { DEFAULT_POLICY, validatePolicy } from "../policy/policy.js";

export const DEFAULT_POLICY_FILE = path.join(
  os.homedir(),
  ".config",
  "opencode-jev-approvals",
  "policy.json",
);

export const DEFAULT_LEARNED_FILE = path.join(
  os.homedir(),
  ".config",
  "opencode-jev-approvals",
  "learned.json",
);

export const DEFAULT_AUDIT_FILE = path.join(
  os.homedir(),
  ".local",
  "state",
  "opencode-jev-approvals",
  "audit.jsonl",
);

/**
 * Missing file, unreadable file, invalid JSON or invalid shape all fall back
 * to DEFAULT_POLICY, which holds every operation. Loading never yields a
 * permission the file did not explicitly grant.
 *
 * @param {object} [input]
 * @param {string} [input.filePath]
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} [input.readFileImpl]
 * @returns {Promise<{ policy: Record<string, unknown>, source: "file" | "default", error: string | null }>}
 */
export const loadPolicy = async ({ filePath = DEFAULT_POLICY_FILE, readFileImpl = readFile } = {}) => {
  let text;
  try {
    text = await readFileImpl(filePath, "utf8");
  } catch (error) {
    const code =
      error && typeof error === "object" && "code" in error
        ? String(/** @type {{ code: unknown }} */ (error).code)
        : "read_error";
    return { policy: DEFAULT_POLICY, source: "default", error: code };
  }

  try {
    const policy = validatePolicy(JSON.parse(text));
    if (!policy) {
      return { policy: DEFAULT_POLICY, source: "default", error: "invalid_policy" };
    }
    return { policy, source: "file", error: null };
  } catch {
    return { policy: DEFAULT_POLICY, source: "default", error: "invalid_json" };
  }
};

/**
 * Decision-core configuration. The classifier settings come from the
 * existing resolver; only the policy and audit paths are added.
 *
 * @param {object} [input]
 * @param {Record<string, unknown>} [input.options]
 * @param {Record<string, string | undefined>} [input.env]
 * @param {string|null} [input.keyFile]
 * @returns {Promise<object>}
 */
export const loadDecisionConfig = async ({ options = {}, env = process.env, keyFile } = {}) => {
  const config = await resolveConfig({ options, env, keyFile });
  return {
    classifier: {
      endpoint: config.endpoint,
      model: config.model,
      apiKey: config.apiKey,
      timeoutMs: config.timeoutMs,
    },
    policyFile: env.JEV_POLICY_FILE || DEFAULT_POLICY_FILE,
    auditFile: env.JEV_AUDIT_FILE || DEFAULT_AUDIT_FILE,
  };
};
