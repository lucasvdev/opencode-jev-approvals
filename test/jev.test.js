import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildPermissionRequest,
  createJevClient,
  JevError,
  JevHttpError,
  JevResponseError,
  SAFETY_CRITERIA,
} from "../src/jev.js";
import { makeEvent, makeFetch, makeJevResponse } from "./helpers.js";

test("buildPermissionRequest carries the permission action and the calibrated questions", () => {
  const event = makeEvent({
    action: "edit",
    resources: ["src/app.js"],
    metadata: { filePath: "src/app.js" },
    agent: "build",
    sessionID: "ses_1",
  });

  const request = buildPermissionRequest(event, "jev-1.14");

  assert.equal(request.model, "jev-1.14");
  assert.deepEqual(request.state.permission, {
    action: "edit",
    resources: ["src/app.js"],
    effect: "ask",
    metadata: { filePath: "src/app.js" },
    agent: "build",
    sessionID: "ses_1",
  });
  assert.equal(request.questions.ask.type, "noul");
  assert.equal(request.questions.ask.criteria, SAFETY_CRITERIA);
  assert.equal(request.questions.kind.type, "choice");
});

test("ask posts to Jev and parses score and kind", async () => {
  const { fetchImpl, calls } = makeFetch(async () => makeJevResponse(0.2, "read_only"));
  const client = createJevClient({
    endpoint: "https://example.test/systemone",
    apiKey: "secret",
    model: "jev-1.14",
    timeoutMs: 1000,
    fetchImpl,
  });

  const verdict = await client.ask(makeEvent());

  assert.deepEqual(verdict, { score: 0.2, kind: "read_only" });
  assert.equal(calls.length, 1);
  const [url, init] = calls[0];
  assert.equal(url, "https://example.test/systemone");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.authorization, "Bearer secret");
  assert.equal(init.headers["user-agent"], "opencode-jev-approvals/0.1.0");
  const body = JSON.parse(String(init.body));
  assert.equal(body.model, "jev-1.14");
  assert.equal(body.state.permission.action, "shell");
});

test("ask surfaces HTTP failures with the status", async () => {
  const { fetchImpl } = makeFetch(async () => ({ ok: false, status: 403 }));
  const client = createJevClient({
    endpoint: "https://example.test/systemone",
    apiKey: "secret",
    model: "jev-1.14",
    timeoutMs: 1000,
    fetchImpl,
  });

  await assert.rejects(
    () => client.ask(makeEvent()),
    (error) => error instanceof JevHttpError && error.status === 403,
  );
});

test("ask rejects malformed answers", async () => {
  const { fetchImpl } = makeFetch(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ answers: { ask: {} } }),
  }));
  const client = createJevClient({
    endpoint: "https://example.test/systemone",
    apiKey: "secret",
    model: "jev-1.14",
    timeoutMs: 1000,
    fetchImpl,
  });

  await assert.rejects(
    () => client.ask(makeEvent()),
    (error) => error instanceof JevResponseError,
  );
});

test("ask rejects invalid JSON", async () => {
  const { fetchImpl } = makeFetch(async () => ({
    ok: true,
    status: 200,
    json: async () => {
      throw new SyntaxError("bad json");
    },
  }));
  const client = createJevClient({
    endpoint: "https://example.test/systemone",
    apiKey: "secret",
    model: "jev-1.14",
    timeoutMs: 1000,
    fetchImpl,
  });

  await assert.rejects(
    () => client.ask(makeEvent()),
    (error) => error instanceof JevResponseError,
  );
});

test("ask fails closed with a timeout code when Jev does not answer", async () => {
  const { fetchImpl } = makeFetch(
    (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => {
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      }),
  );
  const client = createJevClient({
    endpoint: "https://example.test/systemone",
    apiKey: "secret",
    model: "jev-1.14",
    timeoutMs: 10,
    fetchImpl,
  });

  await assert.rejects(
    () => client.ask(makeEvent()),
    (error) => error instanceof JevError && error.code === "timeout",
  );
});

test("createJevClient requires a key, endpoint and model", () => {
  assert.throws(
    () =>
      createJevClient({
        endpoint: "https://example.test/systemone",
        apiKey: "",
        model: "jev-1.14",
        timeoutMs: 1000,
      }),
    (error) => error instanceof JevError && error.code === "config",
  );
});
