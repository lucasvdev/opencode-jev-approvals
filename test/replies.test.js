import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { createAuditSink } from "../src/audit/audit.js";
import {
  consumeReplies,
  createReplyRecorder,
  startReplyListener,
} from "../src/audit/replies.js";

const tempDir = () => mkdtemp(join(tmpdir(), "jev-replies-"));

const asked = {
  type: "permission.asked",
  data: {
    id: "per_1",
    sessionID: "ses_1",
    action: "shell",
    resources: ["curl -H 'Authorization: Bearer super-secret-token' https://x.test"],
  },
};

const replied = {
  type: "permission.replied",
  data: { sessionID: "ses_1", requestID: "per_1", reply: "once" },
};

async function* stream(events) {
  for (const event of events) yield event;
}

test("un faux flux asked/replied écrit une ligne reply corrélée et rédigée", async () => {
  const directory = await tempDir();
  const filePath = join(directory, "audit.jsonl");

  try {
    const audit = createAuditSink({ filePath });
    const recorder = createReplyRecorder({ audit });
    const count = await consumeReplies(stream([asked, replied]), recorder);

    assert.equal(count, 2);

    const text = await readFile(filePath, "utf8");
    const lines = text.trim().split("\n");
    assert.equal(lines.length, 1);
    assert.ok(!text.includes("super-secret-token"));

    const entry = JSON.parse(lines[0]);
    assert.equal(entry.type, "reply");
    assert.equal(entry.requestID, "per_1");
    assert.equal(entry.session, "ses_1");
    assert.equal(entry.action, "shell");
    assert.equal(entry.reply, "once");
    assert.equal(entry.resources.length, 1);
    assert.match(entry.resources[0], /\[REDACTED\]/);
    assert.ok(entry.timestamp);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("une réponse sans permission.asked connue reste enregistrée", async () => {
  const directory = await tempDir();
  const filePath = join(directory, "audit.jsonl");

  try {
    const audit = createAuditSink({ filePath });
    const recorder = createReplyRecorder({ audit });
    await consumeReplies(
      stream([
        {
          type: "permission.replied",
          data: { sessionID: "ses_9", requestID: "per_9", reply: "reject" },
        },
      ]),
      recorder,
    );

    const entry = JSON.parse((await readFile(filePath, "utf8")).trim());
    assert.equal(entry.requestID, "per_9");
    assert.equal(entry.reply, "reject");
    assert.deepEqual(entry.resources, []);
    assert.equal(entry.action, null);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("startReplyListener consomme ctx.event et ne casse pas si l'audit échoue", async () => {
  const seen = [];
  const audit = {
    record: async (entry) => {
      seen.push(entry);
      throw new Error("disk full");
    },
  };

  const pending = startReplyListener({
    events: { subscribe: () => stream([asked, replied]) },
    audit,
    logger: { warn: () => {} },
  });

  assert.ok(pending);
  assert.equal(await pending, 2);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].type, "reply");
  assert.equal(seen[0].requestID, "per_1");
});

test("startReplyListener ignore un runtime sans flux d'événements", () => {
  assert.equal(startReplyListener({ events: undefined, audit: undefined }), null);
  assert.equal(startReplyListener({ events: {}, audit: undefined }), null);
});

test("quatre événements reply identiques n'écrivent qu'une ligne", async () => {
  const directory = await tempDir();
  const filePath = join(directory, "audit.jsonl");

  try {
    const audit = createAuditSink({ filePath });
    const recorder = createReplyRecorder({ audit });
    await consumeReplies(stream([asked, replied, replied, replied, replied]), recorder);

    const lines = (await readFile(filePath, "utf8")).trim().split("\n");
    assert.equal(lines.length, 1);
    assert.equal(JSON.parse(lines[0]).requestID, "per_1");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("un second abonnement sur le même flux d'événements est refusé", async () => {
  const events = { subscribe: () => stream([asked, replied]) };
  const audit = { record: async () => true };

  const first = startReplyListener({ events, audit, logger: { warn: () => {} } });
  assert.ok(first);
  assert.equal(await first, 2);
  assert.equal(startReplyListener({ events, audit, logger: { warn: () => {} } }), null);
});
