import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  DEFAULT_ENDPOINT,
  DEFAULT_MODEL,
  DEFAULT_THRESHOLD,
  readKeyFile,
  resolveConfig,
} from "../src/config.js";

const missingFile = async () => {
  throw Object.assign(new Error("not found"), { code: "ENOENT" });
};

test("uses defaults when nothing is configured", async () => {
  const config = await resolveConfig({
    options: {},
    env: {},
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });

  assert.equal(config.endpoint, DEFAULT_ENDPOINT);
  assert.equal(config.model, DEFAULT_MODEL);
  assert.equal(config.threshold, DEFAULT_THRESHOLD);
  assert.equal(config.apiKey, null);
  assert.equal(config.keySource, null);
  assert.equal(config.timeoutMs, 8000);
  assert.equal(config.cacheTtlMs, 300000);
  assert.equal(config.contextTtlMs, 300000);
  assert.equal(config.contextMinMessages, 6);
  assert.equal(config.contextConfidence, 0.6);
  assert.equal(config.debug, false);
  assert.equal(config.readonly, true);
  assert.equal(config.environment, "unknown");
  assert.deepEqual([...config.actions].sort(), [
    "edit",
    "external_directory",
    "read",
    "shell",
    "webfetch",
  ]);
});

test("options win over environment", async () => {
  const config = await resolveConfig({
    options: {
      endpoint: "https://example.test/systemone",
      model: "jev-test",
      apiKey: "option-key",
      threshold: 0.8,
      timeoutMs: 12000,
      cacheTtlMs: 1000,
      actions: ["shell"],
      debug: true,
      readonly: false,
    },
    env: {
      JEV_ENDPOINT: "https://env.test/systemone",
      JEV_MODEL: "env-model",
      OPENCODE_GO_API_KEY: "env-key",
      JEV_THRESHOLD: "0.4",
    },
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });

  assert.equal(config.endpoint, "https://example.test/systemone");
  assert.equal(config.model, "jev-test");
  assert.equal(config.apiKey, "option-key");
  assert.equal(config.keySource, "options");
  assert.equal(config.threshold, 0.8);
  assert.equal(config.timeoutMs, 12000);
  assert.equal(config.cacheTtlMs, 1000);
  assert.deepEqual([...config.actions], ["shell"]);
  assert.equal(config.debug, true);
  assert.equal(config.readonly, false);
});

test("environment supplies key, endpoint and comma-separated actions", async () => {
  const config = await resolveConfig({
    options: {},
    env: {
      JEV_ENDPOINT: "https://env.test/systemone",
      JEV_MODEL: "env-model",
      TYPESAFE_API_KEY: "env-key",
      JEV_THRESHOLD: "0.7",
      JEV_ACTIONS: "shell,edit",
      JEV_DEBUG: "1",
    },
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });

  assert.equal(config.endpoint, "https://env.test/systemone");
  assert.equal(config.model, "env-model");
  assert.equal(config.apiKey, "env-key");
  assert.equal(config.keySource, "env");
  assert.equal(config.threshold, 0.7);
  assert.deepEqual([...config.actions], ["shell", "edit"]);
  assert.equal(config.debug, true);
});

test("environment is explicit: option wins, unknown otherwise", async () => {
  const fromOption = await resolveConfig({
    options: { environment: "prod" },
    env: { JEV_ENVIRONMENT: "dev" },
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });
  assert.equal(fromOption.environment, "prod");

  const fromEnv = await resolveConfig({
    options: {},
    env: { JEV_ENVIRONMENT: "staging" },
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });
  assert.equal(fromEnv.environment, "staging");

  const invalid = await resolveConfig({
    options: { environment: "production" },
    env: {},
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });
  assert.equal(invalid.environment, "unknown");
});

test("session context settings are configurable and bounded", async () => {
  const config = await resolveConfig({
    options: {},
    env: {
      JEV_CONTEXT_TTL_MS: "120000",
      JEV_CONTEXT_MIN_MESSAGES: "3",
      JEV_CONTEXT_MIN_CONFIDENCE: "0.75",
    },
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });

  assert.equal(config.contextTtlMs, 120000);
  assert.equal(config.contextMinMessages, 3);
  assert.equal(config.contextConfidence, 0.75);

  const invalid = await resolveConfig({
    options: {
      contextTtlMs: 0,
      contextMinMessages: -1,
      contextConfidence: 2,
    },
    env: {},
    keyFile: "/nonexistent/key.json",
    readFileImpl: missingFile,
  });

  assert.equal(invalid.contextTtlMs, 300000);
  assert.equal(invalid.contextMinMessages, 6);
  assert.equal(invalid.contextConfidence, 0.6);
});

test("OpenChamber key file fills endpoint, model and key", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-approvals-"));
  const keyFile = join(directory, "classifier-endpoint.json");
  await writeFile(
    keyFile,
    JSON.stringify({
      version: 1,
      endpoint: {
        url: "https://opencode.ai/inference/go/systemone/v1/systemone",
        model: "jev-1.14",
        key: "file-key",
      },
    }),
  );

  try {
    const config = await resolveConfig({
      options: {},
      env: {},
      keyFile,
    });

    assert.equal(config.endpoint, "https://opencode.ai/inference/go/systemone/v1/systemone");
    assert.equal(config.model, "jev-1.14");
    assert.equal(config.apiKey, "file-key");
    assert.equal(config.keySource, "file");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("invalid values fall back and malformed key files are ignored", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-approvals-"));
  const keyFile = join(directory, "classifier-endpoint.json");
  await writeFile(keyFile, "{not json");

  try {
    const config = await resolveConfig({
      options: { threshold: 2, timeoutMs: 0, cacheTtlMs: -1 },
      env: {},
      keyFile,
    });

    assert.equal(config.threshold, DEFAULT_THRESHOLD);
    assert.equal(config.timeoutMs, 8000);
    assert.equal(config.cacheTtlMs, 300000);
    assert.equal(config.apiKey, null);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("readKeyFile accepts the OpenChamber shape and rejects unrelated JSON", async () => {
  const directory = await mkdtemp(join(tmpdir(), "jev-approvals-"));
  const valid = join(directory, "valid.json");
  const invalid = join(directory, "invalid.json");
  await writeFile(
    valid,
    JSON.stringify({
      version: 1,
      endpoint: { url: "https://example.test/systemone", model: "jev-1.14", key: "k" },
    }),
  );
  await writeFile(invalid, JSON.stringify({ hello: "world" }));

  try {
    assert.deepEqual(await readKeyFile(valid), {
      url: "https://example.test/systemone",
      model: "jev-1.14",
      key: "k",
    });
    assert.equal(await readKeyFile(invalid), null);
    assert.equal(await readKeyFile(join(directory, "missing.json")), null);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
