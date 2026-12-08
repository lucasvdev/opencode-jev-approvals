import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";

import { buildReport, formatReport, GRANT_THRESHOLD } from "../src/learn.js";

const fixture = join(import.meta.dirname, "fixtures", "learning-audit.jsonl");

const load = async () =>
  (await readFile(fixture, "utf8"))
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));

const policy = {
  version: "test-1",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "test", "delete_resource"],
  environments: {
    dev: { allow: [], ask: ["test"], max_risk: "medium" },
    prod: { allow: ["inspect"], max_risk: "medium" },
  },
};

test("propose allow pour une commande accordée au moins 3 fois", async () => {
  const report = buildReport({ lines: await load(), policy });

  assert.equal(report.allow.length, 1);
  const candidate = report.allow[0];
  assert.equal(candidate.command, "npm test");
  assert.equal(candidate.environment, "dev");
  assert.equal(candidate.intention, "inspect");
  assert.equal(candidate.once, 2);
  assert.equal(candidate.always, 1);
  assert.equal(candidate.reject, 0);

  assert.deepEqual(report.proposals.environments.dev.allow, ["inspect"]);
});

test("propose deny pour un refus répété, pas une simple gêne", async () => {
  const report = buildReport({ lines: await load(), policy });

  assert.equal(report.deny.length, 1);
  const candidate = report.deny[0];
  assert.equal(candidate.environment, "prod");
  assert.equal(candidate.intention, "delete_resource");
  assert.equal(candidate.reject, 2);
  assert.deepEqual(candidate.commands, ["rm -rf /srv/app"]);

  assert.deepEqual(report.proposals.environments.prod.deny, ["delete_resource"]);
});

test("sous le seuil de 3 accords, ne propose rien", async () => {
  const report = buildReport({ lines: await load(), policy });

  const below = report.ignored.find((item) => item.command === "pytest -q");
  assert.ok(below, "pytest est listé sous le seuil");
  assert.equal(below.once, 2);
  assert.ok(!report.proposals.environments.dev.allow.includes("test"));

  const text = formatReport(report);
  assert.match(text, /SOUS LE SEUIL/);
  assert.match(text, /PROPOSITION policy\.json/);
});

test("risque au-dessus du plafond : allow bloqué, pas proposé", () => {
  const lines = [
    {
      action: "shell",
      resources: ["deploy.sh"],
      environment: "dev",
      intention: "deploy",
      risk: "high",
      decision: "ASK",
    },
    ...Array.from({ length: GRANT_THRESHOLD }, (_, index) => ({
      type: "reply",
      requestID: `per_${index}`,
      action: "shell",
      resources: ["deploy.sh"],
      reply: "once",
    })),
  ];

  const report = buildReport({ lines, policy });
  assert.equal(report.allow.length, 0);
  assert.equal(report.blocked.length, 1);
  assert.match(report.blocked[0].reason, /max_risk/);
  assert.deepEqual(report.proposals.environments, {});
});
