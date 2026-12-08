#!/usr/bin/env node
/**
 * Learning loop, write side of the learned rules only: reads the audit JSONL,
 * promotes exact commands and command families into learned.json, and shows
 * or revokes them. policy.json is never written (the old read-only report is
 * still printed in the default mode).
 *
 * Usage:
 *   node scripts/learn.mjs                  promote + print the policy report
 *   node scripts/learn.mjs --status         active rules, counters, next promotions
 *   node scripts/learn.mjs --revoke <id>    drop one rule by id
 *   node scripts/learn.mjs [audit.jsonl] [policy.json] [learned.json]
 *
 * Paths can also come from JEV_AUDIT_FILE, JEV_POLICY_FILE, JEV_LEARNED_FILE.
 */

import { readFile } from "node:fs/promises";

import { createAuditSink } from "../src/audit/audit.js";
import {
  DEFAULT_AUDIT_FILE,
  DEFAULT_LEARNED_FILE,
  DEFAULT_POLICY_FILE,
  loadPolicy,
} from "../src/config/load.js";
import { buildReport, formatReport } from "../src/learn.js";
import {
  formatStatus,
  loadLearned,
  promoteFromAudit,
  revokeRule,
  saveLearned,
} from "../src/learning.js";

const argv = process.argv.slice(2);
let mode = "report";
let revokeId = null;
const files = [];
for (let index = 0; index < argv.length; index += 1) {
  const arg = argv[index];
  if (arg === "--status") {
    mode = "status";
  } else if (arg === "--revoke") {
    mode = "revoke";
    revokeId = argv[index + 1] ?? null;
    index += 1;
  } else if (arg.startsWith("--")) {
    console.error(`Option inconnue: ${arg}`);
    process.exit(2);
  } else {
    files.push(arg);
  }
}

const auditFile = files[0] || process.env.JEV_AUDIT_FILE || DEFAULT_AUDIT_FILE;
const policyFile = files[1] || process.env.JEV_POLICY_FILE || DEFAULT_POLICY_FILE;
const learnedFile =
  files[2] || process.env.JEV_LEARNED_FILE || DEFAULT_LEARNED_FILE;

const readLines = async (filePath) => {
  let text;
  try {
    text = await readFile(filePath, "utf8");
  } catch {
    return null;
  }
  return text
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
};

const loaded = await loadPolicy({ filePath: policyFile });
const policy = loaded.source === "file" ? loaded.policy : null;
const learnedStore = await loadLearned({ filePath: learnedFile });
const audit = createAuditSink({ filePath: auditFile });

if (mode === "revoke") {
  if (!revokeId) {
    console.error("Usage: node scripts/learn.mjs --revoke <id>");
    process.exit(2);
  }
  const result = await revokeRule({
    learned: learnedStore,
    id: revokeId,
    audit,
  });
  if (!result.revoked) {
    console.error(`Règle inconnue: ${revokeId}`);
    process.exit(1);
  }
  const saved = await saveLearned({ filePath: learnedFile, learned: result.learned });
  if (!saved) {
    console.error(`Écriture impossible: ${learnedFile}`);
    process.exit(1);
  }
  console.log(`Règle révoquée: ${revokeId}`);
  process.exit(0);
}

const lines = await readLines(auditFile);

if (mode === "status") {
  const { next } = await promoteFromAudit({
    lines: lines ?? [],
    learned: learnedStore,
    policy,
  });
  console.log(
    formatStatus({ learned: learnedStore, next, filePath: learnedFile, policy }),
  );
  process.exit(0);
}

if (lines === null) {
  console.error(`Audit illisible: ${auditFile}`);
  process.exit(1);
}

if (!policy) {
  console.error(`Policy absente ou invalide (${policyFile}); proposition réduite à l'observé.`);
}

const report = buildReport({ lines, policy });
console.log(formatReport(report));

const promotion = await promoteFromAudit({
  lines,
  learned: learnedStore,
  policy,
  audit,
});
const saved = await saveLearned({ filePath: learnedFile, learned: promotion.learned });
if (!saved) {
  console.error(`Écriture impossible: ${learnedFile}`);
  process.exit(1);
}

console.log("");
console.log(
  `Règles apprises: ${promotion.promotions.length} promotion(s) · ${promotion.revocations.length} révocation(s) · ${promotion.learned.rules.length} active(s)`,
);
for (const rule of promotion.promotions) {
  console.log(`- + ${rule.kind} ${JSON.stringify(rule.command)} [${rule.environment}]`);
}
for (const revoked of promotion.revocations) {
  console.log(`- - ${revoked.kind} ${JSON.stringify(revoked.command)} (${revoked.action_taken})`);
}
for (const skipped of promotion.skipped) {
  console.log(`- ! ${skipped.kind} ${JSON.stringify(skipped.command)} : ${skipped.reason}`);
}
console.log(`Fichier: ${learnedFile}`);
