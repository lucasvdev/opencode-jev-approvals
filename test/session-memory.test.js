import assert from "node:assert/strict";
import { test } from "node:test";

import { evaluateOperation } from "../src/evaluate.js";
import { createPermissionHandler } from "../src/permission.js";
import {
  createSessionMemory,
  scriptScope,
  startApprovalListener,
} from "../src/session-memory.js";

const shell = (command, overrides = {}) => ({
  sessionID: "ses_test",
  action: "shell",
  resources: [command],
  ...overrides,
});

test("scriptScope keys a script invocation on its path and first argument", () => {
  assert.equal(
    scriptScope("shell", ["ACA_SESSION=prod env bash /kit/scripts/aca_session.sh push x.py"]),
    "ACA_SESSION=prod\u0000/kit/scripts/aca_session.sh\u0000push",
  );
  assert.equal(
    scriptScope("shell", ["python3 /tmp/opencode/v360_probe.py raw \"{ q }\""]),
    "\u0000/tmp/opencode/v360_probe.py\u0000raw",
  );
  assert.equal(scriptScope("shell", ["bash -x build.sh"]), "\u0000build.sh\u0000");
});

test("scriptScope keeps a named env value and drops a numeric one", () => {
  assert.equal(
    scriptScope("shell", ["ACA_TIMEOUT=120 ACA_SESSION=prod env bash /kit/run.sh push"]),
    "ACA_SESSION=prod\u0000/kit/run.sh\u0000push",
  );
});

test("scriptScope refuses commands where a script cannot be named", () => {
  assert.equal(scriptScope("shell", ["rm -rf /tmp/x"]), null);
  assert.equal(scriptScope("shell", ["docker compose run --rm test"]), null);
  assert.equal(scriptScope("shell", ["bash -c 'curl http://x'"]), null);
  assert.equal(scriptScope("shell", ['env bash "$SSK" push /tmp/x.py']), null);
  assert.equal(scriptScope("edit", ["/kit/scripts/build.sh"]), null);
  assert.equal(scriptScope("shell", []), null);
});

test("three approvals in one session let the script run for an hour", () => {
  let clock = 0;
  const memory = createSessionMemory({ threshold: 3, ttlMs: 1_000, now: () => clock });
  const request = shell("bash /kit/run.sh push");

  assert.equal(memory.approve(request), false);
  assert.equal(memory.approve(request), false);
  assert.equal(memory.allows(request), false);
  assert.equal(memory.approve(request), true);
  clock = 900;
  assert.equal(memory.allows(request), true);
  clock = 2_000;
  assert.equal(memory.allows(request), false);
});

test("memory is per session, per script and per first argument", () => {
  const memory = createSessionMemory({ threshold: 1 });
  memory.approve(shell("bash /kit/run.sh push"));

  assert.equal(memory.allows(shell("bash /kit/run.sh push")), true);
  assert.equal(memory.allows(shell("bash /kit/run.sh deploy")), false);
  assert.equal(memory.allows(shell("bash /kit/other.sh push")), false);
  assert.equal(memory.allows(shell("bash /kit/run.sh push", { sessionID: "ses_other" })), false);
  assert.equal(memory.allows(shell("bash /kit/run.sh")), false);
  assert.equal(memory.allows(shell("rm -rf /kit")), false);
});

test("a reject resets the approvals of that script", () => {
  const memory = createSessionMemory({ threshold: 3 });
  const request = shell("bash /kit/run.sh push");
  memory.approve(request);
  memory.approve(request);
  memory.reject(request);
  memory.approve(request);
  assert.equal(memory.allows(request), false);
});

test("evaluate allows a remembered script without calling the classifier", async () => {
  const memory = createSessionMemory({ threshold: 1 });
  memory.approve(shell("bash /kit/run.sh push"));

  const result = await evaluateOperation(shell("bash /kit/run.sh push"), {
    classifier: {
      classify: async () => {
        throw new Error("classifier must not be called");
      },
    },
    memory,
  });
  assert.equal(result.decision, "ALLOW");
  assert.equal(result.reason, "session:script");
});

test("a remembered script stays ask when the audit write fails", async () => {
  const memory = createSessionMemory({ threshold: 1 });
  memory.approve(shell("bash /kit/run.sh push"));

  const result = await evaluateOperation(shell("bash /kit/run.sh push"), {
    classifier: { classify: async () => ({}) },
    memory,
    audit: { record: async () => false },
  });
  assert.equal(result.decision, "ASK");
  assert.equal(result.reason, "not_audited");
});

test("the permission handler auto-allows a remembered script and audits it", async () => {
  const memory = createSessionMemory({ threshold: 1 });
  memory.approve(shell("bash /kit/run.sh push"));
  const entries = [];
  const handler = createPermissionHandler({
    classifier: {
      classify: async () => {
        throw new Error("classifier must not be called");
      },
    },
    actions: new Set(["shell"]),
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
    memory,
  });

  const event = shell("bash /kit/run.sh push", { effect: "ask" });
  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(entries[0]?.reason, "session:script");
});

test("approval listener counts once replies and remembers the script", async () => {
  const memory = createSessionMemory({ threshold: 3 });
  const command = "bash /kit/run.sh push";
  const events = [
    { type: "permission.asked", data: { id: "per_1", sessionID: "ses_a", permission: "shell", patterns: [command] } },
    { type: "permission.replied", data: { requestID: "per_1", reply: "once" } },
    { type: "permission.replied", data: { requestID: "per_1", reply: "once" } },
    { type: "permission.asked", data: { id: "per_2", sessionID: "ses_a", permission: "shell", patterns: [command] } },
    { type: "permission.replied", data: { requestID: "per_2", reply: "once" } },
    { type: "permission.asked", data: { id: "per_3", sessionID: "ses_a", permission: "shell", patterns: [command] } },
    { type: "permission.replied", data: { requestID: "per_3", reply: "once" } },
  ];

  const stream = {
    subscribe: () =>
      (async function* () {
        for (const event of events) yield event;
      })(),
  };

  await startApprovalListener({ events: stream, memory });
  assert.equal(memory.allows(shell(command, { sessionID: "ses_a" })), true);
});
