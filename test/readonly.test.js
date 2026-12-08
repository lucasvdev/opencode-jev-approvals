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
    "grep -R foo src",
    "rg -n TODO src",
    "head -20 README.md",
    "tail -f log.txt",
    "cat package.json",
    "cat .env.example",
    "wc -l src/*.js",
    "find . -name '*.js'",
    "docker ps",
    "docker compose ps",
    "docker compose logs api",
    "docker inspect container",
    "npm ls",
    "node --version",
    "python3 --version",
    "sort -u file.txt",
    "jq '.name' package.json",
  ]) {
    assert.equal(isReadonlyShellCommand(command), true, command);
  }
});

test("allows pipes and boolean chains of read-only segments", () => {
  assert.equal(
    isReadonlyShellCommand(
      "rtk grep -o 'permission\\.hook' src/index.js | head -20",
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

test("uses metadata.command when present, else the first resource", () => {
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
