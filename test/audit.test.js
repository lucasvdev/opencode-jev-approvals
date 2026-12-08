import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { createAuditSink, redact } from "../src/audit/audit.js";
import { evaluateOperation } from "../src/evaluate.js";

test("redact removes bearer tokens, keys and *_TOKEN values", () => {
  const value = {
    command: "curl -H 'Authorization: Bearer abc.def.ghi' https://example.test",
    env: "API_KEY=sk-live-1234567890 TYPESAFE_TOKEN=tok_987",
    nested: { password: "hunter2", note: "ghp_abcdefgh12345678" },
    safe: "pytest -q",
  };

  const text = JSON.stringify(redact(value));
  assert.ok(!text.includes("abc.def.ghi"));
  assert.ok(!text.includes("sk-live"));
  assert.ok(!text.includes("tok_987"));
  assert.ok(!text.includes("hunter2"));
  assert.ok(!text.includes("ghp_abcdefgh"));
  assert.equal(redact(value).safe, "pytest -q");
  assert.equal(redact(value).nested.password, "[REDACTED]");
});

test("audit writes one JSONL line per decision with all required fields", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-audit-"));
  const filePath = join(directory, "audit.jsonl");

  try {
    const audit = createAuditSink({ filePath });
    const result = await evaluateOperation(
      {
        sessionID: "ses_1",
        action: "shell",
        resources: ["curl -H 'Authorization: Bearer secret-token' https://x.test"],
        environment: "dev",
      },
      {
        classifier: {
          classify: async () => ({
            decision: "ALLOW",
            intention: "inspect",
            risk: "low",
            confidence: 0.9,
          }),
        },
        policy: {
          version: "test-1",
          unknown_operation: "ASK",
          classifier_failure: "ASK",
          intentions: ["inspect"],
          environments: { dev: { allow: ["inspect"] } },
        },
        audit,
        modelVersion: "jev-test",
        now: () => 1000,
      },
    );

    assert.equal(result.audit.written, true);

    const lines = (await readFile(filePath, "utf8")).trim().split("\n");
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);

    assert.equal(entry.session, "ses_1");
    assert.equal(entry.action, "shell");
    assert.equal(entry.decision, "ALLOW");
    assert.equal(entry.intention, "inspect");
    assert.equal(entry.risk, "low");
    assert.equal(entry.modelVersion, "jev-test");
    assert.equal(entry.policyVersion, "test-1");
    assert.equal(entry.durationMs, 0);
    assert.ok(entry.timestamp);
    assert.ok(!lines[0].includes("secret-token"));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("audit never throws into the decision path", async () => {
  const audit = createAuditSink({
    filePath: "/nonexistent/wherever/audit.jsonl",
    appendFileImpl: async () => {
      throw new Error("disk full");
    },
    mkdirImpl: async () => {
      throw new Error("read-only");
    },
  });

  const result = await evaluateOperation(
    { action: "shell", resources: ["ls"], environment: "unknown" },
    {
      classifier: { classify: async () => ({}) },
      audit,
    },
  );

  assert.equal(result.audit.written, false);
  assert.equal(result.decision, "ASK");
});
