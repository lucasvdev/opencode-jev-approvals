import assert from "node:assert/strict";
import { test } from "node:test";

import { createCache } from "../src/cache.js";

test("stores values and expires them at the TTL", () => {
  let now = 0;
  const cache = createCache({ ttlMs: 100, now: () => now });

  cache.set("a", { effect: "allow" });
  assert.deepEqual(cache.get("a"), { effect: "allow" });

  now = 99;
  assert.deepEqual(cache.get("a"), { effect: "allow" });

  now = 100;
  assert.equal(cache.get("a"), undefined);
  assert.equal(cache.size, 0);
});

test("evicts the least recently used entry at the limit", () => {
  const cache = createCache({ ttlMs: 1000, maxEntries: 2, now: () => 0 });

  cache.set("a", 1);
  cache.set("b", 2);
  assert.equal(cache.get("a"), 1);
  cache.set("c", 3);

  assert.equal(cache.get("a"), 1);
  assert.equal(cache.get("b"), undefined);
  assert.equal(cache.get("c"), 3);
  assert.equal(cache.size, 2);
});

test("clear removes every entry and zero capacity disables writes", () => {
  const cache = createCache({ ttlMs: 1000, maxEntries: 0, now: () => 0 });
  cache.set("a", 1);
  assert.equal(cache.get("a"), undefined);
  assert.equal(cache.size, 0);

  const enabled = createCache({ ttlMs: 1000, now: () => 0 });
  enabled.set("a", 1);
  enabled.clear();
  assert.equal(enabled.size, 0);
});
