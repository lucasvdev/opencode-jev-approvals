import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { decisionMessage, MAX_DECISION_MESSAGE_LENGTH } from "../src/decision.js";
import { createPermissionHandler } from "../src/permission.js";
import { makeEvent, makeVerdict } from "./helpers.js";

const AUDIT_PATH = path.join(
  os.homedir(),
  ".local",
  "state",
  "opencode-jev-approvals",
  "audit.jsonl",
);

const assertLine = (message) => {
  assert.equal(typeof message, "string");
  assert.ok(message.length > 0);
  assert.ok(message.length <= MAX_DECISION_MESSAGE_LENGTH, message);
  assert.equal(message.includes("\n"), false);
};

const POLICY = {
  version: "message-1",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "deploy", "delete_resource", "unknown"],
  environments: {
    dev: { allow: ["inspect"], max_risk: "high" },
    prod: {
      allow: ["inspect"],
      ask: ["deploy"],
      deny: ["delete_resource"],
      max_risk: "medium",
    },
    unknown: {},
  },
};

const classification = (overrides = {}) => ({
  decision: "ALLOW",
  intention: "inspect",
  risk: "low",
  confidence: 0.9,
  ...overrides,
});

const coreHandler = ({ classify, ...options } = {}) =>
  createPermissionHandler({
    client: { ask: async () => makeVerdict(0.2) },
    cache: createCache({ ttlMs: 60_000 }),
    threshold: 0.6,
    actions: new Set(["shell", "edit"]),
    classifier: { classify: async () => classify ?? classification() },
    policy: POLICY,
    modelVersion: "test",
    auditPath: AUDIT_PATH,
    ...options,
  });

test("score path names the source, both numbers, env, no policy and audit", async () => {
  const handler = createPermissionHandler({
    client: { ask: async () => makeVerdict(0.72, "read_only") },
    cache: createCache({ ttlMs: 60_000 }),
    threshold: 0.6,
    actions: new Set(["shell"]),
    auditPath: AUDIT_PATH,
  });
  const event = makeEvent({
    resources: ["opencode --token supersecret"],
    metadata: { command: "opencode --token supersecret" },
  });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(
    event.message,
    /^Held · threshold · read_only · risque 0\.72 ≥ seuil 0\.60 · env unknown · no policy · audit: ~\//,
  );
  assert.equal(event.message.includes("supersecret"), false);
  assertLine(event.message);
});

test("score path states the real allow relation when the score is low", () => {
  const message = decisionMessage({
    source: "threshold",
    reason: "read_only",
    score: 0.42,
    threshold: 0.6,
    policy: false,
  });

  assert.match(message, /risque 0\.42 < seuil 0\.60/);
  assertLine(message);
});

test("policy path says which environment holds the intention", async () => {
  const handler = coreHandler({
    environment: "prod",
    classify: classification({ intention: "deploy", risk: "medium" }),
  });
  const event = makeEvent({ resources: ["docker compose up -d"] });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /^Held · policy · prod holds deploy · env prod · audit: /);
  assertLine(event.message);
});

test("deny path uses the same builder with a readable rule", async () => {
  const handler = coreHandler({
    environment: "prod",
    classify: classification({
      decision: "DENY",
      intention: "delete_resource",
      risk: "critical",
    }),
  });
  const event = makeEvent({ resources: ["az group delete -n prod --yes"] });

  await handler(event);

  assert.equal(event.effect, "deny");
  assert.match(
    event.message,
    /^Denied · policy · prod denies delete_resource · env prod · audit: /,
  );
  assertLine(event.message);
});

test("classifier path shows intent and risk", async () => {
  const handler = coreHandler({
    environment: "dev",
    classify: classification({ decision: "ASK", intention: "unknown", risk: "medium" }),
  });
  const event = makeEvent({ resources: ["./unknown.sh"] });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(
    event.message,
    /^Held · classifier · intent unknown · risk medium · env dev · audit: /,
  );
  assertLine(event.message);
});

test("readonly path says why an allowed read is now held", async () => {
  const handler = coreHandler({
    environment: "dev",
    audit: { record: async () => false },
  });
  const event = makeEvent({
    resources: ["git status"],
    metadata: { command: "git status" },
  });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /^Held · readonly · not audited · env dev · audit: /);
  assertLine(event.message);
});

test("unavailable context is named instead of a bare unknown environment", async () => {
  const handler = coreHandler({
    contextManager: {
      get: async () => {
        throw new Error("context down");
      },
    },
  });
  const event = makeEvent({ sessionID: "ses_ctx" });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(
    event.message,
    /^Held · context · unavailable · env unknown · audit: /,
  );
  assertLine(event.message);
});

test("audit hint is dropped before the line overflows", () => {
  const longPath = path.join(os.homedir(), "a".repeat(80), "audit.jsonl");
  const message = decisionMessage({
    source: "policy",
    reason: "prod holds deploy",
    environment: "prod",
    auditPath: longPath,
  });

  assert.equal(message.includes("audit:"), false);
  assertLine(message);
});

test("builder redacts secrets and caps the line at 140 characters", () => {
  const secret = "token=abc123";
  const message = decisionMessage({
    source: "classifier",
    reason: `${"x".repeat(200)} ${secret}`,
  });

  assert.equal(message.includes(secret), false);
  assertLine(message);
  assert.ok(message.endsWith("…"));
});
