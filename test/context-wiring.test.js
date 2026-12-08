import assert from "node:assert/strict";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { createContextManager } from "../src/context/manager.js";
import { createPermissionHandler } from "../src/permission.js";

const POLICY = {
  version: "context-wiring-1",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "test", "deploy", "unknown"],
  environments: {
    dev: { allow: ["inspect", "test"], max_risk: "high" },
    staging: { allow: ["inspect"], max_risk: "medium" },
    prod: { allow: ["inspect"], ask: ["deploy"], max_risk: "medium" },
    unknown: {},
  },
};

const verdict = (overrides = {}) => ({
  decision: "ALLOW",
  intention: "inspect",
  risk: "low",
  confidence: 0.9,
  ...overrides,
});

const makeHandler = ({
  contextManager,
  environment = "unknown",
  policy = POLICY,
  audit,
  debug = false,
  logger,
  classifierResult = verdict,
} = {}) => {
  const requests = [];
  const classifier = {
    async classify(request) {
      requests.push(request);
      return typeof classifierResult === "function"
        ? classifierResult()
        : classifierResult;
    },
  };
  const handler = createPermissionHandler({
    client: {
      ask: async () => {
        throw new Error("client.ask must not be called");
      },
    },
    cache: createCache({ ttlMs: 60_000 }),
    threshold: 0.6,
    actions: new Set(["shell", "edit", "webfetch", "external_directory"]),
    classifier,
    policy,
    environment,
    modelVersion: "test",
    ...(contextManager ? { contextManager } : {}),
    ...(audit ? { audit } : {}),
    debug,
    ...(logger ? { logger } : {}),
  });
  return { handler, requests };
};

const event = (command = "python3 scripts/build.py") => ({
  sessionID: "ses_ctx",
  action: "shell",
  resources: [command],
  metadata: { command },
  effect: "ask",
});

const context = (overrides = {}) => ({
  objective: "Work on the project",
  intent: "inspect",
  environment: "prod",
  confidence: 0.9,
  version: 1,
  updatedAt: new Date(0).toISOString(),
  ...overrides,
});

const stub = (value) => ({ get: async () => value });

test("l'environnement du contexte alimente l'évaluation et l'audit", async () => {
  const entries = [];
  const { handler, requests } = makeHandler({
    contextManager: stub(context({ environment: "prod", version: 3 })),
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  const request = event();
  await handler(request);

  assert.equal(request.effect, "allow");
  assert.equal(requests[0].environment, "prod");
  assert.equal(entries[0].environment, "prod");
});

test("un contexte null laisse l'environnement unknown et tient l'action", async () => {
  const { handler, requests } = makeHandler({ contextManager: stub(null) });

  const request = event();
  await handler(request);

  assert.equal(request.effect, "ask");
  assert.match(request.message, /^Held · context · unavailable · env unknown/);
  assert.equal(requests[0].environment, "unknown");
});

test("le contexte ne peut pas élargir la policy : prod tient deploy malgré ALLOW", async () => {
  const { handler } = makeHandler({
    contextManager: stub(context({ intent: "deploy" })),
    classifierResult: verdict({ intention: "deploy" }),
  });

  const request = event("python3 scripts/build.py");
  await handler(request);

  assert.equal(request.effect, "ask");
  assert.match(request.message, /prod holds deploy/);
});

test("environnement explicite prioritaire : le contexte n'est pas consulté", async () => {
  let called = false;
  const manager = {
    async get() {
      called = true;
      return context({ environment: "prod" });
    },
  };
  const { handler, requests } = makeHandler({
    contextManager: manager,
    environment: "dev",
  });

  const request = event();
  await handler(request);

  assert.equal(called, false);
  assert.equal(request.effect, "allow");
  assert.equal(requests[0].environment, "dev");
});

test("la version du contexte entre dans la clé de cache", async () => {
  let version = 1;
  const manager = { get: async () => context({ version }) };
  const { handler, requests } = makeHandler({ contextManager: manager });

  await handler(event());
  await handler(event());
  assert.equal(requests.length, 1);

  version = 2;
  await handler(event());
  assert.equal(requests.length, 2);
});

test("changement d'intent : nouveau contexte, version suivante, cache invalidé", async () => {
  const messages = [];
  const clock = 0;
  let classifyCalls = 0;
  const replies = [
    JSON.stringify({
      objective: "Inspect the code",
      intent: "inspect",
      environment: "dev",
      confidence: 0.9,
    }),
    JSON.stringify({
      objective: "Deploy to production",
      intent: "deploy",
      environment: "prod",
      confidence: 0.9,
    }),
  ];
  const provider = {
    extract: async () => {
      const reply = replies.shift();
      return reply;
    },
  };
  const contextManager = createContextManager({
    provider,
    session: { context: async () => ({ system: "", messages, tools: [] }) },
    minNewMessages: 6,
    ttlMs: 60_000,
    now: () => clock,
  });
  const { handler, requests } = makeHandler({
    contextManager,
    classifierResult: () => {
      classifyCalls += 1;
      return classifyCalls === 1 ? verdict() : verdict({ intention: "deploy" });
    },
  });

  const first = event();
  await handler(first);
  assert.equal(first.effect, "allow");
  assert.equal(requests.length, 1);

  messages.push(...Array.from({ length: 6 }, (_, index) => `m${index}`));
  const second = event();
  await handler(second);

  assert.equal(requests.length, 2);
  assert.equal(requests[1].environment, "prod");
  assert.equal(second.effect, "ask");
  assert.match(second.message, /prod holds deploy/);
});

test("TTL dépassé : rafraîchissement puis contexte null → ask", async () => {
  let clock = 0;
  let calls = 0;
  const provider = {
    async extract() {
      calls += 1;
      if (calls > 1) throw new Error("provider down");
      return JSON.stringify({
        objective: "Inspect the code",
        intent: "inspect",
        environment: "prod",
        confidence: 0.9,
      });
    },
  };
  const contextManager = createContextManager({
    provider,
    session: { context: async () => ({ system: "", messages: [], tools: [] }) },
    ttlMs: 500,
    now: () => clock,
  });
  const { handler } = makeHandler({ contextManager });

  const first = event();
  await handler(first);
  assert.equal(first.effect, "allow");

  clock = 501;
  const second = event();
  await handler(second);

  assert.equal(calls, 2);
  assert.equal(second.effect, "ask");
  assert.match(second.message, /^Held · context · unavailable/);
});

test("LLM en échec, JSON invalide ou confiance trop basse → null → ask", async () => {
  const replies = [
    new Error("provider down"),
    "{not json",
    JSON.stringify({
      objective: "Inspect the code",
      intent: "inspect",
      environment: "prod",
      confidence: 0.1,
    }),
  ];

  for (const reply of replies) {
    const contextManager = createContextManager({
      provider: {
        extract: async () => {
          if (reply instanceof Error) throw reply;
          return reply;
        },
      },
      session: { context: async () => ({ system: "", messages: [], tools: [] }) },
    });
    const { handler, requests } = makeHandler({ contextManager });

    const request = event();
    await handler(request);

    assert.equal(request.effect, "ask");
    assert.equal(requests[0].environment, "unknown");
  }
});

test("aucun contenu de conversation dans l'audit ni dans les logs", async () => {
  const marker = "CONVERSATION_MARKER_42";
  const entries = [];
  const messages = [
    { info: { role: "user" }, parts: [{ text: `please run ${marker}` }] },
  ];
  const contextManager = createContextManager({
    provider: {
      extract: async () =>
        JSON.stringify({
          objective: "Run the build",
          intent: "inspect",
          environment: "prod",
          confidence: 0.9,
        }),
    },
    session: { context: async () => ({ system: `system ${marker}`, messages, tools: [] }) },
  });
  const logs = [];
  const logger = {
    info: (...args) => logs.push(args.join(" ")),
    warn: (...args) => logs.push(args.join(" ")),
  };
  const { handler } = makeHandler({
    contextManager,
    debug: true,
    logger,
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  const request = event();
  await handler(request);

  assert.equal(request.effect, "allow");
  assert.equal(JSON.stringify(entries).includes(marker), false);
  assert.equal(JSON.stringify(logs).includes(marker), false);
});
