import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** @typedef {"low" | "medium" | "high" | "critical"} Risk */
/** @typedef {"allow" | "ask"} RuleAction */
/** @typedef {{ intent: string, risk: Risk | "*", action: RuleAction, minConfidence?: number }} Rule */

/** @typedef {{ defaultAction: RuleAction, rules: readonly Rule[] }} RuleSet */

/**
 * Built-in behaviour when no rules file exists: the risk alone decides.
 * Nothing else changes for an install that never writes a rules file.
 *
 * @type {RuleSet}
 */
export const DEFAULT_RULES = Object.freeze({
  defaultAction: "allow",
  rules: Object.freeze([
    Object.freeze({ intent: "*", risk: "critical", action: "ask" }),
    Object.freeze({ intent: "*", risk: "high", action: "ask" }),
  ]),
});

const RISKS = new Set(["low", "medium", "high", "critical"]);
const ACTIONS = new Set(["allow", "ask"]);

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * Validate one rule; throws with a short label so a broken file fails loudly.
 *
 * @param {unknown} value
 * @param {number} index
 * @returns {Rule}
 */
const parseRule = (value, index) => {
  if (!isRecord(value)) throw new Error(`rules[${index}]: not an object`);
  const { intent, risk, action, minConfidence } = value;
  if (typeof intent !== "string" || intent.trim().length === 0) {
    throw new Error(`rules[${index}]: intent must be a non-empty string`);
  }
  if (risk !== "*" && !RISKS.has(/** @type {string} */ (risk))) {
    throw new Error(`rules[${index}]: risk must be low|medium|high|critical|*`);
  }
  if (!ACTIONS.has(/** @type {string} */ (action))) {
    throw new Error(`rules[${index}]: action must be allow or ask`);
  }
  const rule = { intent: intent.trim(), risk, action };
  if (minConfidence !== undefined) {
    if (
      typeof minConfidence !== "number" ||
      !Number.isFinite(minConfidence) ||
      minConfidence < 0 ||
      minConfidence > 1
    ) {
      throw new Error(`rules[${index}]: minConfidence must be a number in [0,1]`);
    }
    rule.minConfidence = minConfidence;
  }
  return rule;
};

/**
 * @param {unknown} value
 * @returns {RuleSet}
 */
export const parseRules = (value) => {
  if (!isRecord(value)) throw new Error("rules file must be a JSON object");
  const defaultAction = value.default ?? "ask";
  if (!ACTIONS.has(/** @type {string} */ (defaultAction))) {
    throw new Error("default must be allow or ask");
  }
  const list = value.rules ?? [];
  if (!Array.isArray(list)) throw new Error("rules must be an array");
  return {
    defaultAction,
    rules: list.map((entry, index) => parseRule(entry, index)),
  };
};

/**
 * Read the rules file; a missing file keeps the built-in behaviour. Any other
 * read or parse error throws so the caller can fall back and warn.
 *
 * @param {string} filePath
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} readFileImpl
 * @returns {Promise<RuleSet>}
 */
export const loadRules = async (filePath, readFileImpl = readFile) => {
  let text;
  try {
    text = await readFileImpl(filePath, "utf8");
  } catch (error) {
    if (error && typeof error === "object" && error.code === "ENOENT") return DEFAULT_RULES;
    throw error;
  }
  return parseRules(JSON.parse(text.replace(/^\uFEFF/, "")));
};

/**
 * First matching rule wins; `*` matches any intent or risk. A rule that
 * allows may still be downgraded when the classifier is not confident enough.
 *
 * @param {RuleSet} ruleSet
 * @param {{ intention: string, risk: string, confidence: number }} classification
 * @returns {{ decision: "ALLOW" | "ASK", reason: string }}
 */
export const decideByRules = (ruleSet, { intention, risk, confidence }) => {
  const rule = ruleSet.rules.find(
    (candidate) =>
      (candidate.intent === "*" || candidate.intent === intention) &&
      (candidate.risk === "*" || candidate.risk === risk),
  );
  const action = rule?.action ?? ruleSet.defaultAction;
  if (action === "allow" && rule?.minConfidence !== undefined && confidence < rule.minConfidence) {
    return { decision: "ASK", reason: "rule:low_confidence" };
  }
  return {
    decision: action === "allow" ? "ALLOW" : "ASK",
    reason: rule ? `rule:${action}` : `rule:default_${action}`,
  };
};

/** Shipped rules, written to the config path on first run. */
export const PACKAGED_RULES_FILE = fileURLToPath(
  new URL("../rules.default.json", import.meta.url),
);

/**
 * Write the shipped rules to `targetPath` when it is absent. Never overwrites
 * an existing file, and refuses to copy a broken default. Returns whether the
 * file was created.
 *
 * @param {string} targetPath
 * @param {object} [io]
 * @param {(filePath: string, encoding: "utf8") => Promise<string>} [io.readFileImpl]
 * @param {(filePath: string, text: string, options: object) => Promise<void>} [io.writeFileImpl]
 * @param {(dirPath: string, options: object) => Promise<unknown>} [io.mkdirImpl]
 * @returns {Promise<boolean>}
 */
export const seedRulesFile = async (
  targetPath,
  { readFileImpl = readFile, writeFileImpl = writeFile, mkdirImpl = mkdir } = {},
) => {
  let text;
  try {
    text = await readFileImpl(PACKAGED_RULES_FILE, "utf8");
  } catch {
    return false;
  }
  parseRules(JSON.parse(text));
  await mkdirImpl(path.dirname(targetPath), { recursive: true, mode: 0o700 });
  try {
    await writeFileImpl(targetPath, text, { encoding: "utf8", mode: 0o600, flag: "wx" });
    return true;
  } catch (error) {
    if (error && typeof error === "object" && error.code === "EEXIST") return false;
    throw error;
  }
};
