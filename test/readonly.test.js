import assert from "node:assert/strict";
import { test } from "node:test";

import {
  isReadonlyShellCommand,
  isReadonlyShellEvent,
} from "../src/readonly.js";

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
  assert.equal(
    isReadonlyShellCommand(
      "rtk ls src | wc -l",
    ),
    true,
  );
  assert.equal(isReadonlyShellCommand("git status && git diff --stat"), true);
  assert.equal(isReadonlyShellCommand("ls src || ls test"), true);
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
