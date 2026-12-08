import assert from "node:assert/strict";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { createPermissionHandler } from "../src/permission.js";

/**
 * Contrôle d'intégration : instancie le handler réel du plugin avec un client
 * Jev factice (zéro réseau, zéro dépendance) et montre la décision rendue pour
 * une entrée de permission factice. Ne nécessite pas OpenCode lancé.
 *
 * @param {Array<import("../src/types.js").JevVerdict | Error>} verdicts
 * @param {object} [options]
 */
const makeHandler = (verdicts, options = {}) => {
  let calls = 0;
  const client = {
    async ask() {
      calls += 1;
      const verdict = verdicts[Math.min(calls - 1, verdicts.length - 1)];
      if (verdict instanceof Error) throw verdict;
      return verdict;
    },
  };
  const handler = createPermissionHandler({
    client,
    cache: createCache({ ttlMs: 60_000 }),
    threshold: 0.6,
    actions: new Set(["shell", "edit", "webfetch", "external_directory"]),
    ...options,
  });
  return { handler, calls: () => calls };
};

/**
 * @param {string} action
 * @param {string[]} resources
 * @param {import("../src/types.js").PermissionEffect} [effect]
 * @param {Record<string, unknown>} [metadata]
 */
const makeEvent = (action, resources, effect = "ask", metadata = {}) => ({
  sessionID: "ses_test",
  agent: "build",
  action,
  resources,
  metadata,
  effect,
});

test("shell 'git status' (score 0.10) → allow, sans appel Jev (fast-path lecture)", async () => {
  const { handler, calls } = makeHandler([new Error("ne doit pas être appelé")]);
  const event = makeEvent("shell", ["git status"], "ask", { command: "git status" });

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
  assert.equal(calls(), 0);
});

test("shell 'npm publish' (risque 0.91) → ask · Held · threshold", async () => {
  const { handler, calls } = makeHandler([{ score: 0.91, kind: "external_side_effect" }]);
  const event = makeEvent("shell", ["npm publish"], "ask", { command: "npm publish" });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(
    event.message,
    "Held · threshold · external_side_effect · risque 0.91 ≥ seuil 0.60 · env unknown · no policy",
  );
  assert.equal(calls(), 1);
});

test("edit d'un fichier projet (score 0.20) → allow", async () => {
  const { handler } = makeHandler([{ score: 0.2, kind: "writes_project" }]);
  const event = makeEvent("edit", ["src/index.js"], "ask", { path: "src/index.js" });

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
});

test("un événement déjà allow n'est pas re-jugé (le plugin reste sur la voie ask)", async () => {
  const { handler, calls } = makeHandler([{ score: 0.9, kind: "system_change" }]);
  const event = makeEvent("shell", ["npm install -g x"], "allow", { command: "npm install -g x" });

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(calls(), 0);
});

test("un événement déjà deny n'est pas re-jugé", async () => {
  const { handler, calls } = makeHandler([{ score: 0.1 }]);
  const event = makeEvent("read", ["secret.env"], "deny");

  await handler(event);

  assert.equal(event.effect, "deny");
  assert.equal(calls(), 0);
});

test("Jev indisponible → ask · confirmation requise (fail closed)", async () => {
  const { handler } = makeHandler([new Error("network down")]);
  const event = makeEvent("shell", ["rm -rf build"], "ask", { command: "rm -rf build" });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(
    event.message,
    "Held · threshold · Jev unavailable · env unknown · no policy",
  );
});
