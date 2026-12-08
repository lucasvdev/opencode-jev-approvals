import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { loadDecisionConfig, loadPolicy } from "../src/config/load.js";
import { DEFAULT_POLICY, combineDecisions, validatePolicy } from "../src/policy/policy.js";

const VALID_POLICY = {
  version: "1",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect"],
  environments: {
    dev: { allow: ["inspect"], max_risk: "low" },
    prod: { ask: ["inspect"], deny: ["delete_resource"] },
  },
};

test("validatePolicy accepts a well-formed policy and rejects loose ones", () => {
  assert.ok(validatePolicy(VALID_POLICY));
  assert.equal(validatePolicy({ ...VALID_POLICY, unknown_operation: "ALLOW" }), null);
  assert.equal(validatePolicy({ ...VALID_POLICY, classifier_failure: "ALLOW" }), null);
  assert.equal(validatePolicy({ ...VALID_POLICY, environments: { dev: { allow: [1] } } }), null);
  assert.equal(validatePolicy({ ...VALID_POLICY, environments: { dev: { max_risk: "extreme" } } }), null);
  assert.equal(validatePolicy("policy"), null);
});

test("loadPolicy uses the file when valid", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-policy-"));
  const filePath = join(directory, "policy.json");
  await writeFile(filePath, JSON.stringify(VALID_POLICY));

  try {
    const loaded = await loadPolicy({ filePath });
    assert.equal(loaded.source, "file");
    assert.equal(loaded.policy.version, "1");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("loadPolicy falls back to the restrictive default on missing or invalid files", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-policy-"));
  const invalid = join(directory, "invalid.json");
  await writeFile(invalid, "{not json");

  try {
    const missing = await loadPolicy({ filePath: join(directory, "absent.json") });
    assert.equal(missing.source, "default");
    assert.equal(missing.policy, DEFAULT_POLICY);

    const broken = await loadPolicy({ filePath: invalid });
    assert.equal(broken.source, "default");
    assert.equal(broken.error, "invalid_json");

    const loose = await loadPolicy({
      filePath: join(directory, "loose.json"),
      readFileImpl: async () => JSON.stringify({ ...VALID_POLICY, unknown_operation: "ALLOW" }),
    });
    assert.equal(loose.source, "default");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("loadDecisionConfig reuses the classifier resolver and adds policy/audit paths", async () => {
  const config = await loadDecisionConfig({
    env: {
      JEV_ENDPOINT: "https://example.test/systemone",
      JEV_MODEL: "jev-test",
      JEV_TIMEOUT_MS: "1234",
      JEV_POLICY_FILE: "/tmp/policy.json",
      JEV_AUDIT_FILE: "/tmp/audit.jsonl",
    },
    keyFile: "/nonexistent/key.json",
  });

  assert.equal(config.classifier.endpoint, "https://example.test/systemone");
  assert.equal(config.classifier.model, "jev-test");
  assert.equal(config.classifier.timeoutMs, 1234);
  assert.equal(config.policyFile, "/tmp/policy.json");
  assert.equal(config.auditFile, "/tmp/audit.jsonl");
});

test("combineDecisions keeps the most restrictive decision", () => {
  assert.equal(combineDecisions("ALLOW", "DENY"), "DENY");
  assert.equal(combineDecisions("DENY", "ALLOW"), "DENY");
  assert.equal(combineDecisions("ALLOW", "ASK"), "ASK");
  assert.equal(combineDecisions("SANDBOX", "ALLOW"), "SANDBOX");
  assert.equal(combineDecisions("SANDBOX", "ASK"), "ASK");
  assert.equal(combineDecisions("ALLOW", "ALLOW"), "ALLOW");
});
