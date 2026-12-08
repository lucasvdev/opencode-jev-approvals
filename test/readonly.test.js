import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";

import {
  isReadonlyPathEvent,
  isReadonlyShellCommand,
  isReadonlyShellEvent,
} from "../src/readonly.js";

const ROOTS = [process.cwd()];

test("allows ordinary inspection commands", () => {
  for (const command of [
    "git status",
    "git diff --stat",
    "git log --oneline -5",
    "git show HEAD",
    "git branch --list 'feat*'",
    "git remote -v",
    "git stash list",
    "git worktree list",
    "ls -la src",
    "wc -l src/*.js",
    "find . -name '*.js'",
    "docker ps",
    "docker compose ps",
    "docker compose logs api",
    "docker inspect container",
    "npm ls",
    "node --version",
    "python3 --version",
  ]) {
    assert.equal(isReadonlyShellCommand(command), true, command);
  }
});

test("allows pipes and boolean chains of read-only segments", () => {
  assert.equal(isReadonlyShellCommand("ls src | wc -l"), true);
  assert.equal(isReadonlyShellCommand("git status && git diff --stat"), true);
  assert.equal(isReadonlyShellCommand("ls src || ls test"), true);
});

test("a wrapper such as rtk is not provable and never allowed statically", () => {
  assert.equal(isReadonlyShellCommand("rtk grep x | head"), false);
  assert.equal(isReadonlyShellCommand("rtk ls src | wc -l"), false);
});

test("rejects writes, deletes, installs and external effects", () => {
  for (const command of [
    "git push origin main",
    "git reset --hard",
    "git branch new-feature",
    "git tag v1.0.0",
    "git stash",
    "git stash drop",
    "git reflog expire --all",
    "npm publish",
    "npm install",
    "docker compose down -v",
    "docker volume rm data",
    "docker system prune",
    "sudo -n true",
    "rm -rf build",
    "echo hello > file.txt",
    "find . -delete",
    "find . -exec rm {} ;",
    "sort -o out.txt in.txt",
    "tree -o out.txt",
    "date -s 2026-01-01",
    "hostname new-name",
    "ss -K dst 1.1.1.1",
    "file -C",
    "bash -c 'git status'",
    "sh script.sh",
    "python3 script.py",
    "node script.js",
  ]) {
    assert.equal(isReadonlyShellCommand(command), false, command);
  }
});

test("rejects command substitution and subshells", () => {
  for (const command of [
    "echo $(rm -rf build)",
    "echo `rm -rf build`",
    "echo \"$(rm -rf build)\"",
    "(git status)",
    "true & rm -rf build",
    "echo $((1+1))",
    "echo $OPENCODE_GO_API_KEY",
    "cat $HOME/.config/openchamber/classifier-endpoint.json",
  ]) {
    assert.equal(isReadonlyShellCommand(command), false, command);
  }
});

test("rejects the reviewed read-only bypasses", () => {
  for (const command of [
    "grep -r API_KEY .",
    "cat ../../etc/shadow",
    "git grep -O'rm -rf build' TODO",
    "git grep --textconv TODO",
    "git diff --ext-diff",
    "rg --pre sh TODO .",
    "sort -S 1 --compress-program=/bin/sh f",
    "cat lien",
    "head -1 lien",
    "sort lien",
  ]) {
    assert.equal(isReadonlyShellCommand(command), false, command);
  }
});

test("keeps secret paths out of the fast path", () => {
  for (const command of [
    "cat .env",
    "grep TOKEN .env.local",
    "cat ~/.ssh/id_rsa",
    "cat ~/.aws/credentials",
    "cat secret.pem",
    "cat secrets/api-key",
    "cat .npmrc",
    "cat ~/.docker/config.json",
    "cat /etc/passwd",
    "grep TOKEN /tmp/file",
    "head -1 ~/.bashrc",
  ]) {
    assert.equal(isReadonlyShellCommand(command), false, command);
  }
});

test("allows content commands whose path arguments resolve under the project cwd", () => {
  for (const command of [
    "cat README.md",
    "head -30 README.md",
    "tail -n 5 README.md",
    "wc -l README.md",
    "sort README.md",
    "cut -d: -f1 README.md",
    "uniq README.md",
    "jq . package.json",
    "jq -f package.json README.md",
    "grep -n jev README.md",
    "grep -f README.md package.json",
    "wc -l src/*.js",
    "cat README.md > /dev/null",
    "cat README.md 2>/dev/null",
  ]) {
    assert.equal(isReadonlyShellCommand(command, ROOTS), true, command);
  }
});

test("content commands refuse unproved paths, secrets, recursion and writes", () => {
  for (const command of [
    "cat .env",
    "cat ../secret",
    "cat /etc/passwd",
    "cat README.md > out.txt",
    "sort -o out.txt README.md",
    "uniq README.md out.txt",
    "grep -rn jev .",
    "grep -R jev README.md",
    "grep --recursive jev .",
    "grep -d recurse jev .",
    "wc --files0-from=README.md",
    "find . -exec rm {} ;",
    "echo $TOKEN",
    "echo `id`",
    "xargs cat",
    "env cat README.md",
    "sudo cat README.md",
    "command cat README.md",
    "/bin/cat README.md",
    "jq -f .env README.md",
  ]) {
    assert.equal(isReadonlyShellCommand(command, ROOTS), false, command);
  }
});

test(".env.example is the one allowed env file, .env is not", async () => {
  const directory = await mkdtemp(join(process.cwd(), ".readonly-"));
  try {
    await writeFile(join(directory, ".env.example"), "OK=1\n");
    await writeFile(join(directory, ".env"), "TOKEN=1\n");
    assert.equal(
      isReadonlyShellCommand(`cat ${join(directory, ".env.example")}`, [process.cwd()]),
      true,
    );
    assert.equal(
      isReadonlyShellCommand(`cat ${join(directory, ".env")}`, [process.cwd()]),
      false,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("no project cwd known means no relative content allow", () => {
  assert.equal(isReadonlyShellCommand("cat README.md", []), false);
});

test("read and external_directory events follow the same path rules", () => {
  const event = (action, resources) => ({ action, resources, effect: "ask" });

  assert.equal(isReadonlyPathEvent(event("read", ["README.md"]), ROOTS), true);
  assert.equal(isReadonlyPathEvent(event("read", [".env"]), ROOTS), false);
  assert.equal(isReadonlyPathEvent(event("read", ["../secret"]), ROOTS), false);
  assert.equal(isReadonlyPathEvent(event("read", ["/etc/passwd"]), ROOTS), false);
  assert.equal(
    isReadonlyPathEvent(event("external_directory", [`${process.cwd()}/*`]), ROOTS),
    true,
  );
  assert.equal(isReadonlyPathEvent(event("read", ["README.md"]), []), false);
});

test("uses only a single resource, never metadata", () => {
  assert.equal(
    isReadonlyShellEvent({
      action: "shell",
      resources: ["git status"],
      metadata: { command: "git status" },
      effect: "ask",
    }),
    true,
  );
  assert.equal(
    isReadonlyShellEvent({
      action: "shell",
      resources: ["rm -rf /"],
      metadata: { command: "git status" },
      effect: "ask",
    }),
    false,
  );
  assert.equal(
    isReadonlyShellEvent({
      action: "shell",
      resources: ["git status", "git status"],
      metadata: { command: "git status" },
      effect: "ask",
    }),
    false,
  );
  assert.equal(
    isReadonlyShellEvent({
      action: "shell",
      resources: ["git push origin main"],
      effect: "ask",
    }),
    false,
  );
  assert.equal(
    isReadonlyShellEvent({
      action: "edit",
      resources: ["src/app.js"],
      effect: "ask",
    }),
    false,
  );
});
