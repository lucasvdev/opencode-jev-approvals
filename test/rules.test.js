import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  decideByRules,
  DEFAULT_RULES,
  loadRules,
  PACKAGED_RULES_FILE,
  parseRules,
  seedRulesFile,
} from "../src/rules.js";

const decide = (rules, intention, risk, confidence = 0.9) =>
  decideByRules(parseRules(rules), { intention, risk, confidence });

test("built-in rules ask only on high and critical", () => {
  for (const risk of ["low", "medium"]) {
    assert.equal(decideByRules(DEFAULT_RULES, { intention: "inspect", risk, confidence: 0.9 }).decision, "ALLOW");
  }
  for (const risk of ["high", "critical"]) {
    assert.equal(decideByRules(DEFAULT_RULES, { intention: "inspect", risk, confidence: 0.9 }).decision, "ASK");
  }
});

test("first matching rule wins, * matches any intent or risk", () => {
  const rules = {
    default: "allow",
    rules: [
      { intent: "delete_resource", risk: "high", action: "ask" },
      { intent: "*", risk: "high", action: "allow" },
      { intent: "*", risk: "*", action: "ask" },
    ],
  };
  assert.equal(decide(rules, "delete_resource", "high").decision, "ASK");
  assert.equal(decide(rules, "inspect", "high").decision, "ALLOW");
  assert.equal(decide(rules, "inspect", "low").decision, "ASK");
});

test("default applies when no rule matches", () => {
  assert.equal(decide({ default: "allow", rules: [] }, "inspect", "critical").decision, "ALLOW");
  assert.equal(decide({ rules: [] }, "inspect", "low").decision, "ASK");
});

test("minConfidence downgrades an allow, never the reverse", () => {
  const rules = {
    default: "allow",
    rules: [
      { intent: "*", risk: "medium", action: "allow", minConfidence: 0.7 },
      { intent: "*", risk: "high", action: "ask", minConfidence: 0.1 },
    ],
  };
  assert.equal(decide(rules, "edit_project", "medium", 0.8).decision, "ALLOW");
  const low = decide(rules, "edit_project", "medium", 0.5);
  assert.equal(low.decision, "ASK");
  assert.equal(low.reason, "rule:low_confidence");
  assert.equal(decide(rules, "edit_project", "high", 0.0).decision, "ASK");
});

test("invalid rules fail loudly", () => {
  assert.throws(() => parseRules([]), /JSON object/);
  assert.throws(() => parseRules({ default: "deny" }), /default/);
  assert.throws(() => parseRules({ rules: [{ intent: "*", risk: "extreme", action: "ask" }] }), /risk/);
  assert.throws(() => parseRules({ rules: [{ intent: "*", risk: "high", action: "deny" }] }), /action/);
  assert.throws(
    () => parseRules({ rules: [{ intent: "*", risk: "high", action: "allow", minConfidence: 2 }] }),
    /minConfidence/,
  );
  assert.throws(() => parseRules({ rules: [{ risk: "high", action: "ask" }] }), /intent/);
});

test("missing file keeps the built-in rules, broken file throws", async () => {
  const missing = await loadRules("/nonexistent/rules.json", async () => {
    throw Object.assign(new Error("no file"), { code: "ENOENT" });
  });
  assert.equal(missing, DEFAULT_RULES);

  await assert.rejects(
    loadRules("/broken/rules.json", async () => "{"),
    /JSON/,
  );
});

test("shipped default asks on deletes and deploys, runs other high risks", async () => {
  const rules = await loadRules(PACKAGED_RULES_FILE);
  const decide = (intention, risk) => decideByRules(rules, { intention, risk, confidence: 0.9 });
  assert.equal(decide("delete_resource", "high").decision, "ASK");
  assert.equal(decide("deploy", "high").decision, "ASK");
  assert.equal(decide("system_change", "high").decision, "ASK");
  assert.equal(decide("read_secret", "high").decision, "ASK");
  assert.equal(decide("git_write", "high").decision, "ALLOW");
  assert.equal(decide("inspect", "low").decision, "ALLOW");
});

test("the shipped rules are seeded once and never overwritten", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "jev-rules-"));
  const target = path.join(dir, "nested", "rules.json");
  try {
    assert.equal(await seedRulesFile(target), true);
    assert.deepEqual(
      JSON.parse(await readFile(target, "utf8")),
      JSON.parse(await readFile(PACKAGED_RULES_FILE, "utf8")),
    );
    const mine = '{"default":"ask","rules":[]}';
    await writeFile(target, mine);
    assert.equal(await seedRulesFile(target), false);
    assert.equal(await readFile(target, "utf8"), mine);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

