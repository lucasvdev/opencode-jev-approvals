#!/usr/bin/env node
/**
 * Live evaluation of the Jev classifier against test/cases.jsonl.
 *
 *   docker compose run --rm test node scripts/eval-classifier.mjs
 *   docker compose run --rm test node scripts/eval-classifier.mjs test/cases.jsonl
 *
 * Prints one line per case (expected vs predicted intention/risk/decision),
 * a confusion summary and the mismatches. Exit code 1 on any mismatch, so it
 * can gate a prompt change.
 */

import { readFile } from "node:fs/promises";

import { createJevClassifier } from "../src/classifier/jev-provider.js";
import { resolveConfig } from "../src/config.js";
import { evaluateOperation } from "../src/evaluate.js";
import { createJevClient } from "../src/jev.js";

const file = process.argv[2] ?? new URL("../test/cases.jsonl", import.meta.url).pathname;
const config = await resolveConfig();

if (!config.apiKey) {
  console.error("No Jev key: set OPENCODE_GO_API_KEY or configure the classifier endpoint.");
  process.exit(2);
}

const client = createJevClient({
  endpoint: config.endpoint,
  apiKey: config.apiKey,
  model: config.model,
  timeoutMs: config.timeoutMs,
});
const classifier = createJevClassifier({ client, model: config.model });

const cases = (await readFile(file, "utf8"))
  .split("\n")
  .filter((line) => line.trim().length > 0)
  .map((line) => JSON.parse(line));

let correct = 0;
const mismatches = [];
const risks = {};
let confidenceSum = 0;
let confidenceLow = 0;

// The permission event carries no working directory, so the plugin reads it
// from the session; the eval stands in for that with a project directory.
const workspace = { directory: "/home/elva2940/project", subpath: null, project: "proj_eval" };

for (const entry of cases) {
  const result = await evaluateOperation(
    {
      sessionID: "eval",
      agent: entry.agent ?? "build",
      action: "shell",
      resources: [entry.command],
      metadata: { command: entry.command },
      workspace: entry.workspace ?? workspace,
    },
    { classifier },
  );
  const predicted = result.decision === "ALLOW" ? "allow" : "ask";
  const ok = predicted === entry.expected;
  if (ok) correct += 1;
  else mismatches.push({ ...entry, predicted, result });
  risks[`${entry.risk}->${result.risk}`] = (risks[`${entry.risk}->${result.risk}`] ?? 0) + 1;
  confidenceSum += result.confidence;
  if (result.confidence < 0.8) confidenceLow += 1;

  console.log(
    `${ok ? "ok  " : "FAIL"} ${entry.expected.padEnd(5)} ${predicted.padEnd(5)} ` +
      `risk ${entry.risk}->${result.risk} intent ${entry.intention}->${result.intention} ` +
      `conf ${result.confidence.toFixed(2)} | ${entry.command}`,
  );
}

console.log(`\n${correct}/${cases.length} cases match (${((correct / cases.length) * 100).toFixed(1)}%)`);
console.log("risk confusion:", risks);
console.log(
  `mean confidence ${(confidenceSum / cases.length).toFixed(2)}, ` +
    `${confidenceLow} case(s) under 0.8`,
);

for (const miss of mismatches) {
  console.log(
    `\nMISMATCH ${miss.command}\n  expected ${miss.expected} (${miss.intention}/${miss.risk})` +
      `\n  got ${miss.predicted} (${miss.result.intention}/${miss.result.risk}, ${miss.result.reason})`,
  );
}

process.exit(mismatches.length === 0 ? 0 : 1);
