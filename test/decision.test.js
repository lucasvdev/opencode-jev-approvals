import assert from "node:assert/strict";
import { test } from "node:test";

import {
  decide,
  holdMessage,
  isReviewable,
  permissionCacheKey,
  stableStringify,
} from "../src/decision.js";
import { makeEvent } from "./helpers.js";

test("stableStringify sorts object keys recursively", () => {
  assert.equal(
    stableStringify({ b: 2, a: { d: 4, c: 3 } }),
    '{"a":{"c":3,"d":4},"b":2}',
  );
  assert.equal(stableStringify([{ b: 1, a: 2 }]), '[{"a":2,"b":1}]');
});

test("permissionCacheKey is stable across metadata key order", () => {
  const first = makeEvent({ metadata: { command: "npm test", cwd: "/app" } });
  const second = makeEvent({ metadata: { cwd: "/app", command: "npm test" } });
  assert.equal(permissionCacheKey(first), permissionCacheKey(second));
});

test("permissionCacheKey changes with the command", () => {
  const first = makeEvent({ metadata: { command: "npm test" } });
  const second = makeEvent({ metadata: { command: "npm publish" } });
  assert.notEqual(permissionCacheKey(first), permissionCacheKey(second));
});

test("permissionCacheKey changes with environment, policy and model version", () => {
  const event = makeEvent();
  const base = { environment: "dev", policyVersion: "1", modelVersion: "jev-1" };

  assert.notEqual(
    permissionCacheKey(event, base),
    permissionCacheKey(event, { ...base, environment: "prod" }),
  );
  assert.notEqual(
    permissionCacheKey(event, base),
    permissionCacheKey(event, { ...base, policyVersion: "2" }),
  );
  assert.notEqual(
    permissionCacheKey(event, base),
    permissionCacheKey(event, { ...base, modelVersion: "jev-2" }),
  );
  assert.notEqual(
    permissionCacheKey(event, { ...base, contextVersion: 1 }),
    permissionCacheKey(event, { ...base, contextVersion: 2 }),
  );
});

test("isReviewable only accepts ask events with resources and a configured action", () => {
  const actions = new Set(["shell", "edit"]);

  assert.equal(isReviewable(makeEvent(), actions), true);
  assert.equal(isReviewable(makeEvent({ effect: "allow" }), actions), false);
  assert.equal(isReviewable(makeEvent({ effect: "deny" }), actions), false);
  assert.equal(isReviewable(makeEvent({ resources: [] }), actions), false);
  assert.equal(isReviewable(makeEvent({ action: "webfetch" }), actions), false);
  assert.equal(isReviewable(makeEvent(), new Set(["*"])), true);
});

test("decide holds exactly at the threshold and allows below it", () => {
  assert.equal(decide(0.59, 0.6), "allow");
  assert.equal(decide(0.6, 0.6), "ask");
  assert.equal(decide(0.61, 0.6), "ask");
});

test("holdMessage names the classified effect", () => {
  assert.equal(holdMessage("writes_project"), "Held by Jev · writes_project");
  assert.equal(holdMessage(null), "Held by Jev");
});
