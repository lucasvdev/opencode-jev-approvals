#!/usr/bin/env node
/**
 * Learning report from the audit JSONL. Zero dependency, reads only.
 * The proposal is printed; policy.json is never written.
 *
 * Usage: node scripts/learn.mjs [audit.jsonl] [policy.json]
 */

import { readFile } from "node:fs/promises";

import { DEFAULT_AUDIT_FILE, DEFAULT_POLICY_FILE, loadPolicy } from "../src/config/load.js";
import { buildReport, formatReport } from "../src/learn.js";

const auditFile = process.argv[2] || process.env.JEV_AUDIT_FILE || DEFAULT_AUDIT_FILE;
const policyFile = process.argv[3] || process.env.JEV_POLICY_FILE || DEFAULT_POLICY_FILE;

let text;
try {
  text = await readFile(auditFile, "utf8");
} catch {
  console.error(`Audit illisible: ${auditFile}`);
  process.exit(1);
}

const lines = text
  .split("\n")
  .filter((line) => line.trim().length > 0)
  .map((line) => {
    try {
      return JSON.parse(line);
    } catch {
      return null;
    }
  })
  .filter(Boolean);

const loaded = await loadPolicy({ filePath: policyFile });
const policy = loaded.source === "file" ? loaded.policy : null;

const report = buildReport({ lines, policy });
if (!policy) {
  console.error(`Policy absente ou invalide (${policyFile}); proposition réduite à l'observé.`);
}
console.log(formatReport(report));
