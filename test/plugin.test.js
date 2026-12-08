import assert from "node:assert/strict";
import { test } from "node:test";

import { createPlugin, PLUGIN_ID } from "../src/index.js";

const makeConfig = (overrides = {}) => ({
  endpoint: "https://example.test/systemone",
  model: "jev-1.14",
  apiKey: "secret",
  keySource: "options",
  threshold: 0.6,
  timeoutMs: 1000,
  cacheTtlMs: 60_000,
  actions: new Set(["shell"]),
  debug: false,
  ...overrides,
});

const makeLogger = () => {
  const messages = [];
  return {
    messages,
    info: (...args) => messages.push(["info", ...args]),
    warn: (...args) => messages.push(["warn", ...args]),
    error: (...args) => messages.push(["error", ...args]),
  };
};

test("registers the evaluate hook with a configured handler", async () => {
  let registered = null;
  const handler = async () => {};
  const plugin = createPlugin({
    resolveConfig: async () => makeConfig(),
    createJevClient: () => ({ ask: async () => ({ score: 0, kind: null }) }),
    createCache: () => ({ get: () => undefined, set: () => {} }),
    createPermissionHandler: () => handler,
    logger: makeLogger(),
  });

  await plugin.setup({
    permission: {
      hook: async (name, value) => {
        registered = { name, value };
      },
    },
    options: {},
  });

  assert.equal(plugin.id, PLUGIN_ID);
  assert.equal(registered.name, "evaluate");
  assert.equal(registered.value, handler);
});

test("wires the session context manager into the decision core", async () => {
  let handlerInput = null;
  let managerInput = null;
  const manager = { get: async () => null };
  const session = { context: async () => ({ messages: [] }) };
  const plugin = createPlugin({
    resolveConfig: async () =>
      makeConfig({
        contextTtlMs: 120000,
        contextMinMessages: 3,
        contextConfidence: 0.7,
      }),
    createJevClient: () => ({ ask: async () => ({ score: 0, kind: null }) }),
    createCache: () => ({ get: () => undefined, set: () => {} }),
    loadPolicy: async () => ({
      policy: { version: "1", intentions: [], environments: {} },
      source: "file",
      error: null,
    }),
    createAuditSink: () => ({ record: async () => true }),
    createJevClassifier: () => ({ classify: async () => ({}) }),
    createContextProvider: () => ({ extract: async () => ({}) }),
    createContextManager: (input) => {
      managerInput = input;
      return manager;
    },
    createPermissionHandler: (input) => {
      handlerInput = input;
      return async () => {};
    },
    logger: makeLogger(),
  });

  await plugin.setup({
    permission: { hook: async () => {} },
    session,
  });

  assert.equal(handlerInput.contextManager, manager);
  assert.match(handlerInput.auditPath, /audit\.jsonl$/);
  assert.equal(managerInput.session, session);
  assert.equal(managerInput.ttlMs, 120000);
  assert.equal(managerInput.minNewMessages, 3);
  assert.equal(managerInput.confidenceThreshold, 0.7);
});

test("does not register a hook when no Jev key is available", async () => {
  const logger = makeLogger();
  let registered = false;
  const plugin = createPlugin({
    resolveConfig: async () => makeConfig({ apiKey: null, keySource: null }),
    logger,
  });

  await plugin.setup({
    permission: {
      hook: async () => {
        registered = true;
      },
    },
  });

  assert.equal(registered, false);
  assert.equal(logger.messages[0][0], "warn");
});

test("skips cleanly when permission hooks are unavailable", async () => {
  const logger = makeLogger();
  const plugin = createPlugin({ logger });

  await plugin.setup({});

  assert.equal(logger.messages[0][0], "warn");
});

test("does not throw when configuration fails", async () => {
  const logger = makeLogger();
  const plugin = createPlugin({
    resolveConfig: async () => {
      throw new Error("bad config");
    },
    logger,
  });

  await plugin.setup({ permission: { hook: async () => {} } });

  assert.equal(logger.messages[0][0], "error");
});

test("does not throw when the Jev client fails", async () => {
  const logger = makeLogger();
  const plugin = createPlugin({
    resolveConfig: async () => makeConfig(),
    createJevClient: () => {
      throw new Error("bad client");
    },
    logger,
  });

  await plugin.setup({ permission: { hook: async () => {} } });

  assert.equal(logger.messages[0][0], "error");
});

test("does not throw when hook registration fails", async () => {
  const logger = makeLogger();
  const plugin = createPlugin({
    resolveConfig: async () => makeConfig(),
    createJevClient: () => ({ ask: async () => ({ score: 0, kind: null }) }),
    createCache: () => ({ get: () => undefined, set: () => {} }),
    createPermissionHandler: () => async () => {},
    logger,
  });

  await plugin.setup({
    permission: {
      hook: async () => {
        throw new Error("hook failed");
      },
    },
  });

  assert.equal(logger.messages[0][0], "error");
});
