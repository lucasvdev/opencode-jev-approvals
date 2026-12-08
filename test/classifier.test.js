import assert from "node:assert/strict";
import { test } from "node:test";

import { createJevClassifier } from "../src/classifier/jev-provider.js";
import {
  DEFAULT_INTENTIONS,
  PROMPT_VERSION,
  buildClassifierRequest,
} from "../src/classifier/prompt-builder.js";
import { validateClassification } from "../src/classifier/response-validator.js";

const request = {
  sessionID: "ses_1",
  agent: "build",
  action: "shell",
  resources: ["python3 scripts/build.py"],
  metadata: { command: "python3 scripts/build.py" },
  workspace: {
    directory: "/home/elva2940/project",
    subpath: "api",
    project: "proj_1",
  },
};

test("prompt is versioned, enumerates answers and marks resources as untrusted", () => {
  const body = buildClassifierRequest(request, { model: "jev-1.14" });

  assert.equal(body.model, "jev-1.14");
  assert.equal(body.state.prompt_version, PROMPT_VERSION);
  assert.deepEqual(body.state.operation.untrusted_resources.content, request.resources);
  assert.equal(body.state.operation.untrusted_resources.trust, "untrusted-data");
  assert.equal(body.state.operation.agent, "build");
  assert.deepEqual(body.state.operation.untrusted_workspace.content, request.workspace);
  assert.deepEqual(Object.keys(body.questions.decision.criteria), [
    "ALLOW",
    "SANDBOX",
    "ASK",
    "DENY",
  ]);
  assert.deepEqual(Object.keys(body.questions.intention.criteria), [
    ...DEFAULT_INTENTIONS,
  ]);
  assert.equal(body.questions.risk.type, "choice");
  assert.equal(body.questions.confidence.type, "noul");
  assert.match(body.state.instructions, /not how cautious/);
  assert.match(body.questions.intention.criteria.inspect, /Read-only work/);
  assert.match(body.questions.intention.criteria.test, /compose test service/);
  assert.match(body.questions.risk.criteria.medium, /project-scoped/);
  assert.match(body.questions.decision.criteria.SANDBOX, /does not already provide/);
});

test("Jev classifier reuses client.request and maps answers", async () => {
  const bodies = [];
  const client = {
    request: async (body) => {
      bodies.push(body);
      return {
        answers: {
          decision: { choice: "ASK" },
          intention: { choice: "deploy" },
          risk: { choice: "high" },
          confidence: { noul: 0.8 },
        },
      };
    },
  };

  const classifier = createJevClassifier({
    client,
    model: "jev-1.14",
    intentions: ["deploy", "inspect"],
  });
  const answer = await classifier.classify(request);

  assert.equal(bodies.length, 1);
  assert.deepEqual(bodies[0].model, "jev-1.14");
  assert.deepEqual(answer, {
    decision: "ASK",
    intention: "deploy",
    risk: "high",
    confidence: 0.8,
  });
});

test("Jev classifier rejects a payload without answers", async () => {
  const classifier = createJevClassifier({
    client: { request: async () => ({ hello: "world" }) },
    model: "jev-1.14",
  });

  await assert.rejects(() => classifier.classify(request), /no answers/);
});

test("classifier logs each call and answer for later learning", async () => {
  const entries = [];
  let clock = 1000;
  const classifier = createJevClassifier({
    client: {
      request: async () => ({
        answers: {
          decision: { choice: "ASK" },
          intention: { choice: "deploy" },
          risk: { choice: "high" },
          confidence: { noul: 0.8 },
        },
      }),
    },
    model: "jev-1.14",
    log: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
    now: () => (clock += 5),
  });

  await classifier.classify(request);

  assert.equal(entries.length, 1);
  const entry = entries[0];
  assert.equal(entry.type, "classifier_call");
  assert.equal(entry.session, "ses_1");
  assert.equal(entry.action, "shell");
  assert.equal(entry.agent, "build");
  assert.equal(entry.workspace, "/home/elva2940/project");
  assert.equal(entry.model, "jev-1.14");
  assert.deepEqual(entry.classification, {
    decision: "ASK",
    intention: "deploy",
    risk: "high",
    confidence: 0.8,
  });
  assert.equal(
    entry.request.state.operation.untrusted_resources.content[0],
    "python3 scripts/build.py",
  );
  assert.ok(entry.durationMs >= 0);
});

test("classifier logs a failure with a stable label, never the raw message", async () => {
  const entries = [];
  const failure = Object.assign(new Error("GET https://leak.test?token=abc"), {
    code: "timeout",
  });
  const classifier = createJevClassifier({
    client: {
      request: async () => {
        throw failure;
      },
    },
    model: "jev-1.14",
    log: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  await assert.rejects(() => classifier.classify(request), /leak\.test/);

  assert.equal(entries.length, 1);
  assert.equal(entries[0].type, "classifier_error");
  assert.equal(entries[0].error, "timeout");
  assert.equal(JSON.stringify(entries[0]).includes("leak.test"), false);
});

test("validator accepts a JSON string answer", () => {
  const parsed = validateClassification(
    JSON.stringify({
      decision: "SANDBOX",
      intention: "exec_interactive",
      risk: "high",
      confidence: 0.7,
    }),
  );

  assert.equal(parsed.valid, true);
  assert.equal(parsed.decision, "SANDBOX");
});

test("validator never returns ALLOW for a bad answer", () => {
  for (const raw of [
    "",
    "{",
    { decision: "ALLOW" },
    { decision: "allow", intention: "x", risk: "low", confidence: 1 },
    { decision: "ALLOW", intention: "x", risk: "low", confidence: -0.1 },
    { decision: "ALLOW", intention: "", risk: "low", confidence: 1 },
    { decision: "ALLOW", intention: "x", risk: "none", confidence: 1 },
    { decision: "ALLOW", intention: "x", risk: "low", confidence: "1" },
  ]) {
    const result = validateClassification(raw);
    assert.equal(result.valid, false);
    assert.notEqual(result.decision, "ALLOW");
  }
});
