import assert from "node:assert/strict";
import { test } from "node:test";

import { createCache } from "../src/cache.js";
import { createPermissionHandler } from "../src/permission.js";
import { makeEvent, makeVerdict } from "./helpers.js";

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
    actions: new Set(["shell", "edit", "webfetch", "external_directory", "read"]),
    ...options,
  });
  return { handler, calls: () => calls };
};

test("allows a read-only shell command without asking Jev", async () => {
  const { handler, calls } = makeHandler([new Error("must not be called")]);
  const event = makeEvent({
    resources: ["git status"],
    metadata: { command: "git status" },
  });

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(calls(), 0);
});

test("allows a read under the project cwd without asking Jev", async () => {
  const { handler, calls } = makeHandler([new Error("must not be called")], {
    readRoots: [process.cwd()],
  });
  const event = makeEvent({ action: "read", resources: ["README.md"] });

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(calls(), 0);
});

test("keeps a secret read and a read outside the roots at ask", async () => {
  const { handler, calls } = makeHandler(
    [makeVerdict(0.9), makeVerdict(0.9)],
    { readRoots: [process.cwd()] },
  );
  const secret = makeEvent({ action: "read", resources: [".env"] });
  const outside = makeEvent({ action: "read", resources: ["/etc/passwd"] });

  await handler(secret);
  await handler(outside);

  assert.equal(secret.effect, "ask");
  assert.equal(outside.effect, "ask");
  assert.equal(calls(), 2);
});

test("does not fast-path a write command", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.91, "external_side_effect")]);
  const event = makeEvent({
    resources: ["npm publish"],
    metadata: { command: "npm publish" },
  });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(calls(), 1);
});

test("does not fast-path a secret read", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.91, "data_exfiltration")]);
  const event = makeEvent({
    resources: ["cat .env"],
    metadata: { command: "cat .env" },
  });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(calls(), 1);
});

test("honours readonly=false", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.91, "read_only")], {
    readonly: false,
  });
  const event = makeEvent({
    resources: ["git status"],
    metadata: { command: "git status" },
  });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(calls(), 1);
});

test("allows an ask when Jev is below the threshold", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.2, "read_only")]);
  const event = makeEvent();

  await handler(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
  assert.equal(calls(), 1);
});

test("keeps an ask and names the effect when Jev holds", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.91, "external_side_effect")]);
  const event = makeEvent({ action: "shell", resources: ["npm publish"] });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(
    event.message,
    "Held · threshold · external_side_effect · risque 0.91 ≥ seuil 0.60 · env unknown · no policy",
  );
  assert.equal(calls(), 1);
});

test("does not touch allow or deny events", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.1)]);
  const allowed = makeEvent({ effect: "allow" });
  const denied = makeEvent({ effect: "deny" });

  await handler(allowed);
  await handler(denied);

  assert.equal(allowed.effect, "allow");
  assert.equal(denied.effect, "deny");
  assert.equal(calls(), 0);
});

test("ignores actions outside the configured set", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.1)]);
  const event = makeEvent({ action: "browser", resources: ["https://example.com"] });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(calls(), 0);
});

test("ignores asks without resources", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.1)]);
  const event = makeEvent({ resources: [] });

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(calls(), 0);
});

test("fails closed to the user when Jev fails", async () => {
  const { handler, calls } = makeHandler([new Error("network down")]);
  const event = makeEvent();

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(
    event.message,
    "Held · threshold · Jev unavailable · env unknown · no policy",
  );
  assert.equal(calls(), 1);
});

test("caches a decision for an identical action", async () => {
  const { handler, calls } = makeHandler([makeVerdict(0.2, "read_only")]);
  const first = makeEvent();
  const second = makeEvent();

  await handler(first);
  await handler(second);

  assert.equal(first.effect, "allow");
  assert.equal(second.effect, "allow");
  assert.equal(calls(), 1);
});

test("different metadata bypasses the cache", async () => {
  const { handler, calls } = makeHandler([
    makeVerdict(0.2, "read_only"),
    makeVerdict(0.9, "external_side_effect"),
  ]);

  const first = makeEvent({ metadata: { command: "npm test" } });
  const second = makeEvent({ metadata: { command: "npm publish" } });

  await handler(first);
  await handler(second);

  assert.equal(first.effect, "allow");
  assert.equal(second.effect, "ask");
  assert.equal(calls(), 2);
});

test("never throws from the hook, even when the cache fails", async () => {
  const handler = createPermissionHandler({
    client: { ask: async () => makeVerdict(0.1) },
    cache: {
      get: () => {
        throw new Error("cache broke");
      },
      set: () => {},
    },
    threshold: 0.6,
    actions: new Set(["shell"]),
  });
  const event = makeEvent();

  await handler(event);

  assert.equal(event.effect, "ask");
  assert.equal(
    event.message,
    "Held · threshold · Jev check failed · env unknown · no policy",
  );
});
