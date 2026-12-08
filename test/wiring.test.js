import assert from "node:assert/strict";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { createPermissionHandler } from "../src/permission.js";
import { makeEvent } from "./helpers.js";

const POLICY = {
  version: "wiring-1",
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "test", "delete_resource", "unknown"],
  environments: {
    dev: {
      allow: ["inspect", "test", "edit_project", "git_write"],
      max_risk: "high",
    },
    prod: {
      allow: ["inspect"],
      deny: ["delete_resource"],
      max_risk: "medium",
    },
    unknown: {},
  },
};

const verdict = (decision, intention = "inspect", risk = "low") => ({
  decision,
  intention,
  risk,
  confidence: 0.9,
});

/**
 * Handler with the decision core active. `client.ask` throws: the wiring must
 * never fall back to the old threshold question in this mode.
 *
 * @param {unknown | (() => Promise<unknown>)} classification
 * @param {object} [options]
 */
const makeHandler = (classification, options = {}) => {
  const requests = [];
  const classifier = {
    async classify(request) {
      requests.push(request);
      return typeof classification === "function"
        ? classification()
        : classification;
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
    policy: POLICY,
    environment: "dev",
    modelVersion: "test",
    ...options,
  });
  return { handler, requests };
};

const command = (value) => makeEvent({ resources: [value], metadata: { command: value } });

test("ask + ALLOW → allow, sans prompt humain", async () => {
  const { handler, requests } = makeHandler(verdict("ALLOW"));

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].environment, "dev");
  assert.equal(requests[0].action, "shell");
});

test("ask + DENY → deny avec raison", async () => {
  const { handler } = makeHandler(
    verdict("DENY", "delete_resource", "critical"),
    { environment: "prod" },
  );

  const event = command("az group delete -n prod --yes");
  await handler(event);

  assert.equal(event.effect, "deny");
  assert.match(event.message, /^Denied · policy · prod denies delete_resource · env prod/);
});

test("ask + SANDBOX → ask avec message d'isolation absente", async () => {
  const { handler } = makeHandler(verdict("SANDBOX", "test", "medium"));

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /no isolation/);
});

test("classificateur qui lève (timeout) → ask inchangé", async () => {
  const { handler } = makeHandler(async () => {
    throw Object.assign(new Error("late"), { code: "timeout" });
  });

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /^Held · classifier · classifier failed: timeout/);
});

test("classificateur qui répond du JSON invalide → ask inchangé", async () => {
  const { handler } = makeHandler("{not json");

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /classifier failed: malformed_response/);
});

test("audit en échec → ask, même si la policy autorise", async () => {
  const { handler } = makeHandler(verdict("ALLOW"), {
    audit: { record: async () => false },
  });

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /not audited/);
});

test("chaque décision du cœur passe par l'audit, échec compris", async () => {
  const entries = [];
  const { handler } = makeHandler("{not json", {
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(entries.length, 1);
  assert.equal(entries[0].decision, "ASK");
  assert.equal(entries[0].environment, "dev");
  assert.equal(entries[0].reason, "classifier_failure:malformed_response");
});

test("un effet allow reçu n'est jamais réécrit", async () => {
  const { handler, requests } = makeHandler(verdict("DENY", "delete_resource", "critical"));

  const event = makeEvent({ effect: "allow" });
  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(requests.length, 0);
});

test("un effet deny reçu n'est jamais réécrit", async () => {
  const { handler, requests } = makeHandler(verdict("ALLOW"));

  const event = makeEvent({ effect: "deny" });
  await handler(event);

  assert.equal(event.effect, "deny");
  assert.equal(requests.length, 0);
});

test("sans environnement explicite, unknown tient même un ALLOW", async () => {
  const { handler } = makeHandler(verdict("ALLOW"), { environment: "unknown" });

  const event = command("python3 scripts/build.py");
  await handler(event);

  assert.equal(event.effect, "ask");
  assert.match(event.message, /has no rule for inspect/);
});

test("un ALLOW en cache ne survit pas à un changement de version de policy", async () => {
  const cache = createCache({ ttlMs: 60_000 });
  const before = makeHandler(verdict("ALLOW"), {
    cache,
    policy: { ...POLICY, version: "policy-1" },
  });
  const first = command("python3 scripts/build.py");
  await before.handler(first);
  assert.equal(first.effect, "allow");

  const after = makeHandler(verdict("ASK"), {
    cache,
    policy: { ...POLICY, version: "policy-2" },
  });
  const second = command("python3 scripts/build.py");
  await after.handler(second);

  assert.equal(second.effect, "ask");
  assert.equal(after.requests.length, 1);
});

test("un ALLOW en cache ne survit pas à un changement d'environnement", async () => {
  const cache = createCache({ ttlMs: 60_000 });
  const dev = makeHandler(verdict("ALLOW", "inspect", "medium"), {
    cache,
    environment: "dev",
  });
  const first = command("python3 scripts/build.py");
  await dev.handler(first);
  assert.equal(first.effect, "allow");

  const prod = makeHandler(verdict("ALLOW", "inspect", "medium"), {
    cache,
    environment: "prod",
    policy: {
      ...POLICY,
      environments: {
        ...POLICY.environments,
        prod: { allow: ["inspect"], max_risk: "low" },
      },
    },
  });
  const second = command("python3 scripts/build.py");
  await prod.handler(second);

  assert.equal(second.effect, "ask");
  assert.equal(prod.requests.length, 1);
});

test("un hit de cache écrit une ligne d'audit avec cached: true", async () => {
  const entries = [];
  const { handler } = makeHandler(verdict("ALLOW"), {
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  await handler(command("python3 scripts/build.py"));
  await handler(command("python3 scripts/build.py"));

  assert.equal(entries.length, 2);
  assert.equal(entries[0].cached, false);
  assert.equal(entries[1].cached, true);
  assert.equal(entries[1].decision, "ALLOW");
});

test("un audit indisponible sur un hit de cache rend ask, jamais allow", async () => {
  let available = true;
  const { handler } = makeHandler(verdict("ALLOW"), {
    audit: { record: async () => available },
  });

  const first = command("python3 scripts/build.py");
  await handler(first);
  assert.equal(first.effect, "allow");

  available = false;
  const second = command("python3 scripts/build.py");
  await handler(second);

  assert.equal(second.effect, "ask");
  assert.match(second.message, /not audited/);
});

test("l'allow de la couche lecture seule est audité", async () => {
  const entries = [];
  const { handler } = makeHandler(verdict("ALLOW"), {
    audit: {
      record: async (entry) => {
        entries.push(entry);
        return true;
      },
    },
  });

  const event = command("git status");
  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(entries.length, 1);
  assert.equal(entries[0].decision, "ALLOW");
  assert.equal(entries[0].reason, "readonly");
  assert.equal(entries[0].cached, false);
});
