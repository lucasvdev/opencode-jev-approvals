// Fake Jev endpoint for the end-to-end proof. Zero dependencies.
// Answers the three question shapes the plugin can send:
//   questions.decision -> classifier, questions.ask -> legacy threshold,
//   questions.context  -> session context.
// Prints "PORT=<n>" on stdout once listening; one JSON line per request in
// FAKE_JEV_LOG (arrival time and HTTP round trip, no secrets).
import http from "node:http";
import { appendFileSync } from "node:fs";

const logFile = process.env.FAKE_JEV_LOG ?? "";

const classifierAnswer = (decision = "ALLOW", intention = "inspect", risk = "low") => ({
  answers: {
    decision: { choice: decision },
    intention: { choice: intention },
    risk: { choice: risk },
    confidence: { noul: 0.95 },
  },
});

const legacyAnswer = () => ({
  answers: { ask: { noul: 0.05 }, kind: { choice: "read_only" } },
});

const contextAnswer = () => ({
  answers: {
    context: {
      json: {
        objective: "e2e probe",
        intent: "inspect",
        environment: "dev",
        confidence: 0.95,
      },
    },
  },
});

const log = (entry) => {
  if (!logFile) return;
  try {
    appendFileSync(logFile, `${JSON.stringify(entry)}\n`);
  } catch {
    // the probe must still answer if the log cannot be written
  }
};

const server = http.createServer((req, res) => {
  const started = Date.now();
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
    let body = null;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      body = null;
    }
    const questions =
      body && typeof body === "object" ? body.questions ?? {} : {};
    const shape = questions.decision
      ? "classifier"
      : questions.ask
        ? "permission"
        : questions.context
          ? "context"
          : "unknown";
    const payload =
      shape === "classifier"
        ? classifierAnswer(process.env.FAKE_JEV_DECISION ?? "ALLOW")
        : shape === "permission"
          ? legacyAnswer()
          : shape === "context"
            ? contextAnswer()
            : { error: "unsupported request" };
    const status = shape === "unknown" ? 400 : 200;
    const response = JSON.stringify(payload);
    res.writeHead(status, { "content-type": "application/json" });
    res.end(response);
    log({
      at: new Date(started).toISOString(),
      shape,
      command: body?.state?.permission?.resources?.[0] ?? null,
      operation: body?.state?.operation?.untrusted_resources?.content ?? null,
      httpMs: Date.now() - started,
    });
  });
});

server.listen(0, "127.0.0.1", () => {
  const address = server.address();
  process.stdout.write(`PORT=${address.port}\n`);
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
