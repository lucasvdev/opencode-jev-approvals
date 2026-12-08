import { resolveConfig } from "../src/config.js";
import { decide } from "../src/decision.js";
import { createJevClient } from "../src/jev.js";

const command = process.argv.slice(2).join(" ").trim() || "git status";
const config = await resolveConfig();

if (!config.apiKey) {
  console.error(
    "No Jev key. Set OPENCODE_GO_API_KEY, TYPESAFE_API_KEY, or configure ~/.config/openchamber/classifier-endpoint.json.",
  );
  process.exitCode = 1;
} else {
  const client = createJevClient({
    endpoint: config.endpoint,
    apiKey: config.apiKey,
    model: config.model,
    timeoutMs: config.timeoutMs,
  });

  const verdict = await client.ask({
    action: "shell",
    resources: [command],
    metadata: { command },
    effect: "ask",
  });

  console.log(
    JSON.stringify(
      {
        command,
        model: config.model,
        score: verdict.score,
        kind: verdict.kind,
        decision: decide(verdict.score, config.threshold),
        threshold: config.threshold,
      },
      null,
      2,
    ),
  );
}
