import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DEFAULT_CONTEXT_CONFIDENCE,
  DEFAULT_CONTEXT_MIN_MESSAGES,
  DEFAULT_CONTEXT_TTL_MS,
  createContextManager,
} from "../src/context/manager.js";
import {
  CONTEXT_PROMPT_VERSION,
  buildContextRequest,
  createJevContextProvider,
} from "../src/context/provider.js";

const answer = (overrides = {}) =>
  JSON.stringify({
    objective: "Build the feature and run its tests",
    intent: "test",
    environment: "dev",
    confidence: 0.9,
    ...overrides,
  });

/**
 * @param {object} input
 * @param {Array<unknown>} input.replies
 * @param {string[]} [input.messages]
 * @param {() => number} [input.now]
 * @param {object} [input.overrides]
 */
const makeManager = ({ replies, messages = ["user: run the tests"], now, ...overrides }) => {
  let calls = 0;
  const provider = {
    async extract() {
      const reply = replies[Math.min(calls, replies.length - 1)];
      calls += 1;
      if (reply instanceof Error) throw reply;
      return reply;
    },
  };
  const session = {
    async context() {
      return { system: "system", messages, tools: [] };
    },
  };
  const manager = createContextManager({
    provider,
    session,
    ...(now ? { now } : {}),
    ...overrides,
  });
  return { manager, calls: () => calls, messages };
};

const contextOf = (manager) => manager.get("ses_1");

test("contexte extrait, validé et versionné", async () => {
  const { manager } = makeManager({ replies: [answer()] });

  const context = await contextOf(manager);

  assert.equal(context.objective, "Build the feature and run its tests");
  assert.equal(context.intent, "test");
  assert.equal(context.environment, "dev");
  assert.equal(context.confidence, 0.9);
  assert.equal(context.version, 1);
  assert.match(context.updatedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal("messages" in context, false);
});

test("un contexte valide est réutilisé tant que le TTL et K messages tiennent", async () => {
  const { manager, calls } = makeManager({ replies: [answer()] });

  const first = await contextOf(manager);
  const second = await contextOf(manager);

  assert.equal(first, second);
  assert.equal(calls(), 1);
});

test("K messages atteints → rafraîchissement, version incrémentée", async () => {
  const { manager, calls, messages } = makeManager({ replies: [answer()] });

  const first = await contextOf(manager);
  messages.push(...Array.from({ length: DEFAULT_CONTEXT_MIN_MESSAGES }, (_, i) => `m${i}`));
  const second = await contextOf(manager);

  assert.equal(calls(), 2);
  assert.equal(first.version, 1);
  assert.equal(second.version, 2);
});

test("K messages est configurable", async () => {
  const { manager, calls, messages } = makeManager({
    replies: [answer()],
    minNewMessages: 2,
  });

  await contextOf(manager);
  messages.push("m1");
  await contextOf(manager);
  assert.equal(calls(), 1);
  messages.push("m2");
  await contextOf(manager);
  assert.equal(calls(), 2);
});

test("TTL dépassé → rafraîchissement, pas de réutilisation", async () => {
  let clock = 1_000;
  const { manager, calls } = makeManager({
    replies: [answer(), answer({ environment: "staging" })],
    now: () => clock,
  });

  const first = await contextOf(manager);
  clock += DEFAULT_CONTEXT_TTL_MS + 1;
  const second = await contextOf(manager);

  assert.equal(calls(), 2);
  assert.equal(first.version, 1);
  assert.equal(second.version, 2);
  assert.equal(second.environment, "staging");
});

test("changement d'intent → contexte réinitialisé et version incrémentée", async () => {
  const { manager, messages } = makeManager({
    replies: [answer({ intent: "inspect" }), answer({ intent: "deploy", environment: "prod" })],
  });

  const first = await contextOf(manager);
  messages.push(...Array.from({ length: DEFAULT_CONTEXT_MIN_MESSAGES }, (_, i) => `m${i}`));
  const second = await contextOf(manager);

  assert.equal(first.intent, "inspect");
  assert.equal(first.environment, "dev");
  assert.equal(second.intent, "deploy");
  assert.equal(second.environment, "prod");
  assert.equal(second.version, first.version + 1);
  assert.notEqual(first, second);
});

test("JSON invalide → null", async () => {
  const { manager } = makeManager({ replies: ["{not json"] });
  assert.equal(await contextOf(manager), null);
});

test("champ manquant, intent invalide ou environnement inconnu → null", async () => {
  const replies = [
    answer({ objective: "" }),
    answer({ intent: "Deploy now" }),
    answer({ environment: "unknown" }),
    answer({ confidence: "high" }),
  ];

  for (const reply of replies) {
    const { manager } = makeManager({ replies: [reply] });
    assert.equal(await contextOf(manager), null);
  }
});

test("LLM en échec → null", async () => {
  const { manager } = makeManager({ replies: [new Error("provider down")] });
  assert.equal(await contextOf(manager), null);
});

test("confiance sous le seuil → null, au seuil → accepté", async () => {
  const below = makeManager({ replies: [answer({ confidence: 0.2 })] });
  assert.equal(await contextOf(below.manager), null);

  const at = makeManager({
    replies: [answer({ confidence: DEFAULT_CONTEXT_CONFIDENCE })],
  });
  const context = await contextOf(at.manager);
  assert.equal(context.confidence, DEFAULT_CONTEXT_CONFIDENCE);
});

test("après un échec, pas de nouvel appel LLM avant le TTL, puis réessai", async () => {
  let clock = 0;
  const { manager, calls } = makeManager({
    replies: [new Error("down"), answer()],
    now: () => clock,
    ttlMs: 500,
  });

  assert.equal(await contextOf(manager), null);
  assert.equal(await contextOf(manager), null);
  assert.equal(calls(), 1);

  clock = 501;
  const recovered = await contextOf(manager);
  assert.equal(calls(), 2);
  assert.equal(recovered.version, 2);
});

test("une erreur de session ou une session absente → null", async () => {
  const failing = createContextManager({
    provider: { extract: async () => answer() },
    session: {
      async context() {
        throw new Error("session gone");
      },
    },
  });
  assert.equal(await failing.get("ses_1"), null);

  const missing = createContextManager({
    provider: { extract: async () => answer() },
    session: {},
  });
  assert.equal(await missing.get("ses_1"), null);
  assert.equal(await missing.get(undefined), null);
});

test("le contenu de conversation ne fuit pas dans le contexte", async () => {
  const marker = "CONVERSATION_MARKER_42";
  const { manager } = makeManager({ replies: [answer()], messages: [`user: ${marker}`] });

  const context = await contextOf(manager);

  assert.equal(JSON.stringify(context).includes(marker), false);
  assert.deepEqual(Object.keys(context), [
    "objective",
    "intent",
    "environment",
    "confidence",
    "version",
    "updatedAt",
  ]);
});

test("le prompt est versionné, court et la conversation est non fiable", () => {
  const body = buildContextRequest(
    { system: "system", messages: ["user: hello"] },
    { model: "jev-1.14" },
  );

  assert.equal(body.state.prompt_version, CONTEXT_PROMPT_VERSION);
  assert.equal(body.state.untrusted_conversation.trust, "untrusted-data");
  assert.deepEqual(body.state.untrusted_conversation.messages, ["user: hello"]);
  assert.deepEqual(Object.keys(body.questions), ["context"]);
  assert.equal(body.questions.context.type, "json");
});

test("le provider Jev pose une seule question et rend la réponse JSON brute", async () => {
  const bodies = [];
  const client = {
    async request(body) {
      bodies.push(body);
      return { answers: { context: { json: answer() } } };
    },
  };
  const provider = createJevContextProvider({ client, model: "jev-1.14" });

  const raw = await provider.extract({ system: "system", messages: ["user: hi"] });

  assert.equal(bodies.length, 1);
  assert.equal(raw, answer());
  assert.deepEqual(Object.keys(bodies[0].questions), ["context"]);
});

test("le provider Jev refuse une réponse sans JSON", async () => {
  const provider = createJevContextProvider({
    client: { request: async () => ({ answers: { context: { text: "dev" } } }) },
    model: "jev-1.14",
  });

  await assert.rejects(() => provider.extract({ messages: [] }));
});
