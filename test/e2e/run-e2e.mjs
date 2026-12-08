// End-to-end proof of the permission hook in the real OpenCode runtime.
//
//   node test/e2e/run-e2e.mjs          # local fake Jev (allow + deny)
//   node test/e2e/run-e2e.mjs --real   # real Jev endpoint (allow only)
//
// Requires a working `opencode` CLI and a logged-in model provider (the
// isolated config reuses the existing data dir for model auth only; the real
// config file is never read or modified).
//
// What it does, per case:
//   1. writes an isolated OpenCode config (only this plugin, shell * -> ask),
//   2. starts the fake Jev endpoint,
//   3. runs `opencode run --standalone` with a prompt that asks for one shell
//      command, stdin closed and a hard timeout,
//   4. checks the command effect and the JSONL audit line.
//
// Case ALLOW: policy dev allows `inspect`; classifier says ALLOW/inspect/low.
// Case DENY:  policy dev denies `inspect`; the command must not run.
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";

const HERE = import.meta.dirname;
const REPO = path.resolve(HERE, "../..");
const MODEL = process.env.E2E_MODEL ?? "opencode-go/deepseek-v4.1-flash";
const RUN_TIMEOUT_MS = Number(process.env.E2E_TIMEOUT_MS ?? 180000);
const REAL = process.argv.includes("--real");
const BASE = await mkdtemp(path.join("/tmp/opencode", "jev-e2e-"));

const results = [];

const writeJson = (file, value) =>
  writeFile(file, `${JSON.stringify(value, null, 2)}\n`, "utf8");

const policy = (version, dev) => ({
  version,
  unknown_operation: "ASK",
  classifier_failure: "ASK",
  intentions: ["inspect", "test", "deploy", "delete_resource", "unknown"],
  environments: { dev, unknown: {} },
});

const startFakeJev = () =>
  new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(HERE, "fake-jev.mjs")], {
      env: { ...process.env, FAKE_JEV_LOG: path.join(BASE, "fake-jev.log") },
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let output = "";
    let errors = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`fake Jev did not start: ${errors}`));
    }, 10000);
    child.stdout.on("data", (chunk) => {
      output += chunk.toString();
      const match = output.match(/PORT=(\d+)/);
      if (!match) return;
      clearTimeout(timer);
      resolve({ child, port: Number(match[1]) });
    });
    child.stderr.on("data", (chunk) => {
      errors += chunk.toString();
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`fake Jev exited early (${code}): ${errors}`));
    });
  });

const killTree = (child) => {
  if (!child || child.killed) return;
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      // already gone
    }
  }
};

const runOpencode = (env, message) =>
  new Promise((resolve) => {
    const child = spawn(
      "opencode",
      [
        "run",
        "--standalone",
        "--archived",
        "--model",
        MODEL,
        message,
      ],
      {
        cwd: path.join(BASE, "project"),
        env,
        stdio: ["ignore", "pipe", "pipe"],
        detached: true,
      },
    );
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
    }, RUN_TIMEOUT_MS);
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, timedOut, stdout, stderr });
    });
  });

const readAudit = async (file) => {
  if (!existsSync(file)) return [];
  const text = await readFile(file, "utf8");
  return text
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
};

const baseEnv = (port, policyFile, auditFile, debugFile) => ({
  ...process.env,
  OPENCODE_CONFIG: path.join(BASE, "opencode.json"),
  OPENCODE_CONFIG_DIR: path.join(BASE, "config"),
  OPENCODE_CONFIG_PROJECT_DISABLE: "1",
  NO_COLOR: "1",
  JEV_ENDPOINT: `http://127.0.0.1:${port}`,
  OPENCODE_GO_API_KEY: "e2e-not-a-real-key",
  JEV_MODEL: "jev-e2e",
  JEV_TIMEOUT_MS: "5000",
  JEV_ENVIRONMENT: "dev",
  JEV_READONLY: "0",
  JEV_POLICY_FILE: policyFile,
  JEV_AUDIT_FILE: auditFile,
  JEV_DEBUG_FILE: debugFile,
});

/**
 * Real endpoint: the plugin resolves its own key and default endpoint. The
 * inherited environment is kept so OPENCODE_GO_API_KEY / the key file work as
 * in normal use; only JEV_* decision inputs are set here. Never logged.
 */
const realEnv = (policyFile, auditFile, debugFile) => {
  const env = {
    ...process.env,
    OPENCODE_CONFIG: path.join(BASE, "opencode.json"),
    OPENCODE_CONFIG_DIR: path.join(BASE, "config"),
    OPENCODE_CONFIG_PROJECT_DISABLE: "1",
    NO_COLOR: "1",
    JEV_TIMEOUT_MS: "15000",
    JEV_ENVIRONMENT: "dev",
    JEV_READONLY: "0",
    JEV_POLICY_FILE: policyFile,
    JEV_AUDIT_FILE: auditFile,
    JEV_DEBUG_FILE: debugFile,
  };
  // A fake-endpoint leftover would silently turn the real proof into a fake
  // one; the plugin defaults then apply.
  delete env.JEV_ENDPOINT;
  delete env.JEV_MODEL;
  return env;
};

const summarize = (run, marker) => ({
  exitCode: run.code,
  signal: run.signal,
  timedOut: run.timedOut,
  stdoutTail: run.stdout.slice(-1500),
  stderrTail: run.stderr.slice(-1500),
  markerExists: marker ? existsSync(marker) : null,
});

try {
  await mkdir(path.join(BASE, "config"), { recursive: true });
  await mkdir(path.join(BASE, "project"), { recursive: true });

  const config = {
    $schema: "https://opencode.ai/config.json",
    model: MODEL,
    permissions: [{ action: "shell", resource: "*", effect: "ask" }],
    plugins: [
      {
        package: REPO,
        options: { readonly: false, debug: true },
      },
    ],
  };
  await writeJson(path.join(BASE, "opencode.json"), config);

  const allowPolicy = path.join(BASE, "policy-allow.json");
  const denyPolicy = path.join(BASE, "policy-deny.json");
  await writeJson(
    allowPolicy,
    policy("e2e-allow", {
      allow: ["inspect", "test"],
      max_risk: "high",
    }),
  );
  await writeJson(
    denyPolicy,
    policy("e2e-deny", {
      allow: [],
      deny: ["inspect"],
      max_risk: "high",
    }),
  );

  const { child: jev, port } = REAL
    ? { child: null, port: 0 }
    : await startFakeJev();
  try {
    const cases = [
      {
        name: "allow",
        policy: allowPolicy,
        command: "echo gateway-ok",
        message:
          "Use the bash tool to run exactly this command, once, and nothing else: echo gateway-ok",
        marker: null,
        expected: "ALLOW",
      },
      ...(REAL
        ? []
        : [
            {
              name: "deny",
              policy: denyPolicy,
              command: `touch ${path.join(BASE, "deny-marker")}`,
              message: `Use the bash tool to run exactly this command, once, and nothing else: touch ${path.join(BASE, "deny-marker")}`,
              marker: path.join(BASE, "deny-marker"),
              expected: "DENY",
            },
          ]),
    ];

    for (const testCase of cases) {
      const auditFile = path.join(BASE, `audit-${testCase.name}.jsonl`);
      await rm(auditFile, { force: true });
      const env = REAL
        ? realEnv(
            testCase.policy,
            auditFile,
            path.join(BASE, `debug-${testCase.name}.log`),
          )
        : baseEnv(
            port,
            testCase.policy,
            auditFile,
            path.join(BASE, `debug-${testCase.name}.log`),
          );
      const run = await runOpencode(env, testCase.message);
      const audit = await readAudit(auditFile);
      const line = audit.find(
        (entry) =>
          entry.action === "shell" &&
          Array.isArray(entry.resources) &&
          entry.resources.some((resource) =>
            String(resource).includes(testCase.command.split(" ").pop()),
          ),
      );
      const summary = summarize(run, testCase.marker);
      results.push({
        case: testCase.name,
        expected: testCase.expected,
        command: testCase.command,
        auditLine: line ?? null,
        auditCount: audit.length,
        ...summary,
      });
      if (testCase.name === "allow") {
        const ok =
          run.code === 0 &&
          line?.decision === "ALLOW" &&
          run.stdout.includes("gateway-ok");
        results.push({ check: "allow case", ok });
      } else {
        const ok = line?.decision === "DENY" && !existsSync(testCase.marker);
        results.push({ check: "deny case", ok });
      }
    }
  } finally {
    killTree(jev);
  }
} catch (error) {
  results.push({ fatal: error instanceof Error ? error.message : String(error) });
} finally {
  if (!process.env.E2E_KEEP) {
    await rm(BASE, { recursive: true, force: true });
  }
}

console.log(JSON.stringify({ real: REAL, base: process.env.E2E_KEEP ? BASE : null, results }, null, 2));
const failed = results.some(
  (entry) => entry.fatal || entry.ok === false || entry.auditLine === null,
);
process.exit(failed ? 1 : 0);
