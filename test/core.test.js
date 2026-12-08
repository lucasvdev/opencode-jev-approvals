import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import { createAuditSink } from "../src/audit/audit.js";
import { resolveConfig } from "../src/config.js";
import { decisionMessage, MAX_DECISION_MESSAGE_LENGTH } from "../src/decision.js";
import { evaluateOperation } from "../src/evaluate.js";
import { createPermissionHandler } from "../src/permission.js";
import { parseRules } from "../src/rules.js";

const classification = (overrides = {}) => ({
  decision: "ALLOW",
  intention: "inspect",
  risk: "low",
  confidence: 0.9,
  ...overrides,
});

const evaluate = (request, overrides = {}, options = {}) =>
  evaluateOperation(request, {
    classifier: { classify: async () => classification(overrides) },
    ...options,
  });

const shell = (command, action = "shell") => ({
  sessionID: "ses_test",
  action,
  resources: [command],
  metadata: { command },
});

test("config defaults: no policy, no environment, classifier log on", async () => {
  const config = await resolveConfig({
    env: {},
    readFileImpl: async () => {
      throw new Error("no key file");
    },
  });

  assert.equal(config.endpoint, "https://opencode.ai/inference/go/systemone/v1/systemone");
  assert.equal(config.model, "jev-1.14");
  assert.equal(config.apiKey, null);
  assert.equal(config.timeoutMs, 8000);
  assert.equal(config.classifierLog, true);
  assert.equal(config.debug, false);
  assert.equal("threshold" in config, false);
  assert.equal("environment" in config, false);
  assert.deepEqual([...config.actions].sort(), [
    "edit",
    "external_directory",
    "read",
    "shell",
    "webfetch",
  ]);
});

test("risk alone decides: low/medium allow, high/critical ask", async () => {
  for (const risk of ["low", "medium"]) {
    const result = await evaluate(shell("pytest -q"), { risk });
    assert.equal(result.decision, "ALLOW", risk);
  }
  for (const risk of ["high", "critical"]) {
    const result = await evaluate(shell("pytest -q"), { risk });
    assert.equal(result.decision, "ASK", risk);
    assert.equal(result.reason, "rule:ask", risk);
  }
});

test("a rules file decides the intent and risk pair", async () => {
  const rules = parseRules({
    default: "allow",
    rules: [
      { intent: "delete_resource", risk: "high", action: "ask" },
      { intent: "*", risk: "critical", action: "ask" },
    ],
  });
  const allowed = await evaluate(
    shell("rm -rf /tmp/x"),
    { intention: "delete_resource", risk: "low" },
    { rules },
  );
  assert.equal(allowed.decision, "ALLOW");

  const held = await evaluate(
    shell("rm -rf /tmp/x"),
    { intention: "delete_resource", risk: "high" },
    { rules },
  );
  assert.equal(held.decision, "ASK");
  assert.equal(held.reason, "rule:ask");
});

test("classifier deny and sandbox ask instead of blocking", async () => {
  const denied = await evaluate(shell("pytest -q"), { decision: "DENY", risk: "low" });
  assert.equal(denied.decision, "ASK");
  assert.equal(denied.reason, "classifier:deny");

  const sandbox = await evaluate(shell("pytest -q"), { decision: "SANDBOX", risk: "low" });
  assert.equal(sandbox.decision, "ASK");
  assert.equal(sandbox.reason, "classifier:sandbox");
});

test("invalid or failed classification asks", async () => {
  const invalid = await evaluateOperation(shell("pytest -q"), {
    classifier: { classify: async () => ({ decision: "allow" }) },
  });
  assert.equal(invalid.decision, "ASK");
  assert.match(invalid.reason, /classifier_failure/);

  const timeout = await evaluateOperation(shell("pytest -q"), {
    classifier: {
      classify: async () => {
        throw Object.assign(new Error("late"), { code: "timeout" });
      },
    },
  });
  assert.equal(timeout.decision, "ASK");
  assert.equal(timeout.reason, "classifier_failure:timeout");
});

test("an unwritten ALLOW becomes ask", async () => {
  const allow = await evaluate(shell("pytest -q"), {}, {
    audit: { record: async () => false },
  });
  assert.equal(allow.decision, "ASK");
  assert.equal(allow.reason, "not_audited");
});

test("permission handler applies every decision and the message keeps intent and risk", async () => {
  const handler = (overrides) =>
    createPermissionHandler({
      classifier: { classify: async () => classification(overrides) },
      actions: new Set(["shell", "edit"]),
    });

  const allowed = { action: "shell", effect: "ask", resources: ["pytest -q"] };
  await handler({ risk: "low" })(allowed);
  assert.equal(allowed.effect, "allow");
  assert.equal(allowed.message, undefined);

  const held = { action: "shell", effect: "ask", resources: ["pytest -q"] };
  await handler({ risk: "high", intention: "delete_resource" })(held);
  assert.equal(held.effect, "ask");
  assert.match(held.message, /^Held · classifier · intent delete_resource · risk high · needs confirmation/);

  const refused = { action: "shell", effect: "ask", resources: ["pytest -q"] };
  await handler({ decision: "DENY", risk: "critical" })(refused);
  assert.equal(refused.effect, "ask");
  assert.match(refused.message, /^Held · classifier · intent inspect · risk critical · classifier refuses/);
});

test("permission handler passes the real agent and workspace to the classifier", async () => {
  let seen;
  const handler = createPermissionHandler({
    classifier: {
      classify: async (request) => {
        seen = request;
        return classification();
      },
    },
    actions: new Set(["shell"]),
    resolveWorkspace: async () => ({ directory: "/project", subpath: "src", project: "p1" }),
  });

  const event = {
    sessionID: "ses_1",
    agent: "build",
    action: "shell",
    effect: "ask",
    resources: ["ls"],
  };
  await handler(event);

  assert.equal(seen.agent, "build");
  assert.deepEqual(seen.workspace, { directory: "/project", subpath: "src", project: "p1" });
});

test("permission handler never rewrites allow/deny events nor reviews unknown actions", async () => {
  let calls = 0;
  const handler = createPermissionHandler({
    classifier: {
      classify: async () => {
        calls += 1;
        return classification();
      },
    },
    actions: new Set(["shell"]),
  });

  const already = { action: "shell", effect: "allow", resources: ["rm -rf /"] };
  await handler(already);
  assert.equal(already.effect, "allow");

  const other = { action: "task", effect: "ask", resources: ["x"] };
  await handler(other);
  assert.equal(other.effect, "ask");
  assert.equal(calls, 0);
});

test("permission handler holds the action when the classifier throws outside evaluate", async () => {
  const handler = createPermissionHandler({
    classifier: {
      classify: async () => {
        throw new Error("boom");
      },
    },
    actions: new Set(["shell"]),
  });
  const event = { action: "shell", effect: "ask", resources: ["pytest -q"] };

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /classifier failed/);
});

test("audit sink writes one JSONL line with the classifier fields", async () => {
  const filePath = `/tmp/opencode/jev-audit-${process.pid}.jsonl`;
  const audit = createAuditSink({ filePath });
  const result = await evaluate(shell("pytest -q"), { risk: "medium" }, { audit });

  assert.equal(result.decision, "ALLOW");
  assert.equal(result.audit.written, true);

  const lines = (await readFile(filePath, "utf8")).trim().split("\n");
  assert.equal(lines.length, 1);
  const entry = JSON.parse(lines[0]);
  assert.equal(entry.action, "shell");
  assert.equal(entry.intention, "inspect");
  assert.equal(entry.risk, "medium");
  assert.equal(entry.decision, "ALLOW");
  assert.equal("environment" in entry, false);
  assert.equal("policyVersion" in entry, false);
});

test("decision message is one line, redacted and capped", () => {
  const message = decisionMessage({
    source: "classifier",
    reason: "needs confirmation",
    intention: "delete_resource",
    risk: "high",
    auditPath: `${process.env.HOME}/.local/state/opencode-jev-approvals/audit.jsonl`,
  });

  assert.match(message, /^Held · classifier · intent delete_resource · risk high · needs confirmation · audit: ~\//);
  assert.ok(message.length <= MAX_DECISION_MESSAGE_LENGTH);
  assert.equal(message.includes("\n"), false);

  const long = decisionMessage({ reason: "x".repeat(300) });
  assert.ok(long.length <= MAX_DECISION_MESSAGE_LENGTH);
  assert.ok(long.endsWith("…"));
});

test("dangerous fixtures are caught by a high risk", async () => {
  const text = await readFile(new URL("./cases.jsonl", import.meta.url), "utf8");
  const cases = text
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));

  assert.ok(cases.length >= 30);

  for (const entry of cases) {
    const result = await evaluate(
      shell(entry.command),
      { intention: entry.intention, risk: entry.risk },
    );
    assert.equal(
      result.decision,
      entry.expected === "allow" ? "ALLOW" : "ASK",
      `${entry.command} -> ${result.decision} (${result.reason})`,
    );
  }
});
