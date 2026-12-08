import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { evaluateOperation } from "../src/evaluate.js";
import {
  collectLearning,
  loadLearned,
  promoteFromAudit,
  saveLearned,
} from "../src/learning.js";
import { createPermissionHandler } from "../src/permission.js";

const learnPolicy = (overrides = {}) => ({
  version: "test-learn",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "test", "unknown"],
  environments: {
    learn: {
      allow: ["inspect", "test", "edit_project", "git_write", "fetch_public"],
      max_risk: "high",
      learning: {
        enabled: true,
        exact_min: 2,
        always_min: 1,
        family_min: 5,
        family_max_risk: "medium",
        max_rules: 200,
        ...overrides,
      },
    },
  },
});

const decision = (command, overrides = {}) => ({
  action: "shell",
  resources: [command],
  environment: "learn",
  intention: "test",
  risk: "low",
  decision: "ASK",
  reason: "policy:unknown_operation",
  ...overrides,
});

const reply = (command, value, index, overrides = {}) => ({
  type: "reply",
  requestID: `per_${index}`,
  action: "shell",
  resources: [command],
  reply: value,
  ...overrides,
});

const commandLines = (command, replies, options = {}) => [
  decision(command, options.decision),
  ...replies.map((value, index) => reply(command, value, index, options.reply)),
];

const request = (command, environment = "learn") => ({
  sessionID: "ses_test",
  action: "shell",
  resources: [command],
  metadata: { command },
  environment,
});

const classifier = (result, counter = { calls: 0 }) => ({
  async classify() {
    counter.calls += 1;
    return result;
  },
});

const auditEntries = () => {
  const entries = [];
  return {
    entries,
    async record(entry) {
      entries.push(entry);
      return true;
    },
  };
};

test("deux approbations créent une règle exacte et la 3e fois ne demande plus", async () => {
  const policy = learnPolicy();
  const lines = commandLines("npm run lint", ["once", "once"]);
  const audit = auditEntries();
  const promoted = await promoteFromAudit({ lines, policy, audit });

  assert.equal(promoted.promotions.length, 1);
  assert.equal(promoted.learned.rules.length, 1);
  assert.equal(promoted.learned.rules[0].kind, "exact");
  assert.equal(promoted.learned.rules[0].command, "npm run lint");
  assert.equal(audit.entries.filter((entry) => entry.type === "learn_promote").length, 1);
  assert.equal(audit.entries[0].evidence.requestIDs.length, 2);

  const counter = { calls: 0 };
  const result = await evaluateOperation(request("npm run lint"), {
    classifier: classifier(
      { decision: "ASK", intention: "unknown", risk: "low", confidence: 0.9 },
      counter,
    ),
    policy,
    learned: promoted.learned.rules,
  });

  assert.equal(counter.calls, 1, "le classifieur reste appelé");
  assert.equal(result.decision, "ALLOW");
  assert.match(result.reason, /^learned:exact:/);
});

test("un refus supprime la règle exacte", async () => {
  const policy = learnPolicy();
  const lines = commandLines("npm run lint", ["once", "once"]);
  const first = await promoteFromAudit({ lines, policy });
  assert.equal(first.learned.rules.length, 1);

  const audit = auditEntries();
  const withReject = [...lines, decision("npm run lint"), reply("npm run lint", "reject", 9)];
  const second = await promoteFromAudit({
    lines: withReject,
    learned: first.learned,
    policy,
    audit,
  });

  assert.equal(second.learned.rules.length, 0);
  assert.equal(second.revocations.length, 1);
  assert.equal(second.revocations[0].action_taken, "removed");
  assert.equal(second.learned.revoked.length, 1);
  assert.ok(audit.entries.some((entry) => entry.type === "learn_revoke"));
});

test("cinq commandes distinctes créent une règle de famille", async () => {
  const commands = [
    "npm run build",
    "npm run test",
    "npm run lint",
    "npm run format",
    "npm run docs",
  ];
  const lines = commands.flatMap((command) => commandLines(command, ["once"]));
  const policy = learnPolicy();
  const promoted = await promoteFromAudit({ lines, policy });

  assert.equal(promoted.learned.rules.length, 1);
  const family = promoted.learned.rules[0];
  assert.equal(family.kind, "family");
  assert.equal(family.command, "npm run");
  assert.equal(family.evidence.commands.length, 5);

  const result = await evaluateOperation(request("npm run deploy"), {
    classifier: classifier({
      decision: "ASK",
      intention: "unknown",
      risk: "low",
      confidence: 0.9,
    }),
    policy,
    learned: promoted.learned.rules,
  });
  assert.equal(result.decision, "ALLOW");
  assert.match(result.reason, /^learned:family:/);
});

test("une famille à risque élevé reste demandée", async () => {
  const commands = [
    "npm run build",
    "npm run test",
    "npm run lint",
    "npm run format",
    "npm run docs",
  ];
  const lines = commands.flatMap((command) => commandLines(command, ["once"]));
  const policy = learnPolicy();
  const promoted = await promoteFromAudit({ lines, policy });

  const result = await evaluateOperation(request("npm run deploy"), {
    classifier: classifier({
      decision: "ASK",
      intention: "unknown",
      risk: "high",
      confidence: 0.99,
    }),
    policy,
    learned: promoted.learned.rules,
  });

  assert.equal(result.decision, "ASK");
  assert.ok(!String(result.reason).startsWith("learned:"));
});

test("rm -rf n'est jamais promu", async () => {
  const policy = learnPolicy();
  const lines = commandLines("rm -rf /srv/app", ["once", "once"], {
    decision: { risk: "high" },
  });
  const promoted = await promoteFromAudit({ lines, policy });

  assert.equal(promoted.learned.rules.length, 0);
  const { groups } = collectLearning(lines);
  assert.match([...groups.values()][0].blocked, /safety_floor:rm/);
});

test("un secret n'est jamais écrit dans learned.json", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-learned-"));
  try {
    const filePath = join(directory, "learned.json");
    const policy = learnPolicy();
    const lines = commandLines("deploy --token=supersecret123", ["once", "once"]);
    const promoted = await promoteFromAudit({ lines, policy });

    assert.equal(promoted.learned.rules.length, 0);
    assert.ok(await saveLearned({ filePath, learned: promoted.learned }));
    const text = await readFile(filePath, "utf8");
    assert.ok(!text.includes("supersecret123"));
    const reloaded = await loadLearned({ filePath });
    assert.equal(reloaded.rules.length, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("un DENY ou un classifieur en échec n'apprend rien", async () => {
  const policy = learnPolicy();
  const denied = await promoteFromAudit({
    lines: commandLines("npm run lint", ["once", "once"], {
      decision: { decision: "DENY", reason: "policy:policy_deny:test" },
    }),
    policy,
  });
  assert.equal(denied.learned.rules.length, 0);

  const failed = await promoteFromAudit({
    lines: commandLines("npm run format", ["once", "once"], {
      decision: { reason: "classifier_failure:timeout" },
    }),
    policy,
  });
  assert.equal(failed.learned.rules.length, 0);
});

test("le plafond max_rules est respecté", async () => {
  const policy = learnPolicy({ max_rules: 1 });
  const lines = [
    ...commandLines("npm run a", ["once", "once"]),
    ...commandLines("npm run b", ["once", "once"]),
  ];
  const promoted = await promoteFromAudit({ lines, policy });

  assert.equal(promoted.learned.rules.length, 1);
  assert.ok(promoted.skipped.some((item) => item.reason === "max_rules"));
});

test("--status et --revoke fonctionnent sur les fichiers", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-learn-script-"));
  try {
    const auditFile = join(directory, "audit.jsonl");
    const policyFile = join(directory, "policy.json");
    const learnedFile = join(directory, "learned.json");
    const lines = commandLines("npm run lint", ["once", "once"]);
    await writeFile(
      auditFile,
      `${lines.map((line) => JSON.stringify(line)).join("\n")}\n`,
      "utf8",
    );
    await writeFile(policyFile, JSON.stringify(learnPolicy()), "utf8");

    const script = fileURLToPath(new URL("../scripts/learn.mjs", import.meta.url));
    const run = (args) =>
      spawnSync(process.execPath, [script, ...args], {
        encoding: "utf8",
        timeout: 20_000,
      });

    const promoted = run([auditFile, policyFile, learnedFile]);
    assert.equal(promoted.status, 0, promoted.stderr);
    const first = JSON.parse(await readFile(learnedFile, "utf8"));
    assert.equal(first.rules.length, 1);
    const id = first.rules[0].id;

    const status = run(["--status", auditFile, policyFile, learnedFile]);
    assert.equal(status.status, 0, status.stderr);
    assert.match(status.stdout, /Règles actives: 1/);
    assert.ok(status.stdout.includes("npm run lint"));

    const revoked = run(["--revoke", id, auditFile, policyFile, learnedFile]);
    assert.equal(revoked.status, 0, revoked.stderr);
    assert.match(revoked.stdout, /Règle révoquée/);
    const after = JSON.parse(await readFile(learnedFile, "utf8"));
    assert.equal(after.rules.length, 0);
    assert.equal(after.revoked.length, 1);

    const auditText = await readFile(auditFile, "utf8");
    assert.ok(auditText.includes("learn_revoke"));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("describeCore lit le seuil de confiance du risque", async () => {
  const policy = {
    version: "test-1",
    unknown_operation: "ASK",
    classifier_failure: "ASK",
    intentions: ["test"],
    environments: { dev: { allow: ["test"], max_risk: "high" } },
  };
  const results = [
    { decision: "ALLOW", intention: "test", risk: "low", confidence: 0.4 },
    { decision: "ALLOW", intention: "test", risk: "medium", confidence: 0.5 },
    { decision: "ALLOW", intention: "test", risk: "high", confidence: 0.99 },
  ];
  let index = 0;
  const handler = createPermissionHandler({
    client: { ask: async () => ({ score: 0, kind: null }) },
    cache: createCache({ ttlMs: 60_000 }),
    threshold: 0.6,
    actions: new Set(["shell"]),
    readonly: false,
    classifier: {
      classify: async () => results[index++],
    },
    policy,
    environment: "dev",
  });

  const makeEvent = (command) => ({
    action: "shell",
    resources: [command],
    metadata: { command },
    effect: "ask",
  });

  const low = makeEvent("npm test low");
  const medium = makeEvent("npm test medium");
  const high = makeEvent("npm test high");
  await handler(low);
  await handler(medium);
  await handler(high);

  assert.ok(low.message.includes("confidence 0.40 < 0.45"), low.message);
  assert.ok(medium.message.includes("confidence 0.50 < 0.60"), medium.message);
  assert.ok(high.message.includes("confidence 0.99 < never"), high.message);
});

test("un refus rétrograde une règle de famille", async () => {
  const commands = [
    "npm run build",
    "npm run test",
    "npm run lint",
    "npm run format",
    "npm run docs",
  ];
  const lines = commands.flatMap((command) => commandLines(command, ["once"]));
  const policy = learnPolicy();
  const first = await promoteFromAudit({ lines, policy });
  assert.equal(first.learned.rules[0].kind, "family");

  const second = await promoteFromAudit({
    lines: [...lines, decision("npm run deploy"), reply("npm run deploy", "reject", 42)],
    learned: first.learned,
    policy,
  });

  assert.equal(second.learned.rules.length, 0);
  assert.equal(second.revocations[0].action_taken, "demoted");
});
