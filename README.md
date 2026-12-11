# opencode-jev-approvals

Permission approvals for OpenCode judged by a Jev classifier. Every operation
OpenCode resolved to `ask` is classified once; an optional rules file maps the
classifier's intent and risk pair to `allow` or `ask`. Without that file the
risk alone decides.

- `allow` and `deny` from OpenCode are never rewritten.
- Built-in rules (no file): risk `low` or `medium` → runs, `high` or `critical`
  → the user is asked.
- A rules file can allow a specific `(intent, risk)` pair, or ask on a lower
  risk, and carry a `minConfidence` floor.
- Classifier `DENY` or `SANDBOX` → the user is asked; the plugin never denies by
  itself, so the decision stays with the user.
- Classifier unavailable, timeout, malformed answer, or a failed audit write
  on an `ALLOW` → stays `ask`. The plugin never silently allows an unchecked
  action.
- Session memory: a script invocation (`bash script.sh push`, `python3
  probe.py raw …`) approved three times in one session runs without a prompt
  for the next hour, keyed on session + script path + first argument + named
  environment values (`ACA_SESSION=prod`). Numeric values like `ACA_TIMEOUT=120`
  are ignored. `rm`, `docker`, `sh -c` and variable paths like `bash "$SSK"`
  never match.

## Install

Add the package to the global OpenCode config (a local checkout works through
its `exports` entry):

```jsonc
{
  "plugins": [
    { "package": "/home/elva2940/Developpement/opencode-jev-approvals" }
  ]
}
```

Add `ask` rules for the actions the classifier should review. OpenCode's own
`deny` rules always win because they never reach the plugin:

```jsonc
{
  "permissions": [
    { "action": "shell", "resource": "*", "effect": "ask" },
    { "action": "edit", "resource": "*", "effect": "ask" },
    { "action": "webfetch", "resource": "*", "effect": "ask" },
    { "action": "external_directory", "resource": "*", "effect": "ask" },

    { "action": "read", "resource": "*.env", "effect": "deny" },
    { "action": "read", "resource": "*.env.*", "effect": "deny" },
    { "action": "edit", "resource": "*.env", "effect": "deny" },
    { "action": "edit", "resource": "*.env.*", "effect": "deny" }
  ]
}
```

Restart OpenCode after changing the plugin list or permissions.

## Decision

The classifier answers with four values: `decision`, `intention`, `risk` and
`confidence`. A valid answer is then matched against the rules file:

| Classifier answer | Effect |
| --- | --- |
| `DENY` | `ask` |
| `SANDBOX` | `ask` |
| failure, invalid answer, audit write failed | `ask` |
| remembered script (session memory) | `allow`, reason `session:script` |
| anything else | the first matching rule, else the file's `default` |
| no rules file | `high` / `critical` → `ask`, `low` / `medium` → `allow` |

Prompt message on a hold, one line, at most 140 characters, redacted:

```
Held · classifier · intent delete_resource · risk high · needs confirmation · audit: ~/…
Denied · classifier · intent delete_resource · risk critical · deny · audit: ~/…
```

## Configuration

Configuration is resolved at plugin setup: plugin `options` > environment >
OpenChamber key file > defaults.

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `endpoint` | `JEV_ENDPOINT` | System One | Classifier endpoint |
| `model` | `JEV_MODEL` | `jev-1.14` | Jev model |
| `apiKey` | `OPENCODE_GO_API_KEY`, `TYPESAFE_API_KEY` | key file | Jev credential |
| `keyFile` | `JEV_KEY_FILE` | `~/.config/openchamber/classifier-endpoint.json` | Fallback key file |
| `timeoutMs` | `JEV_TIMEOUT_MS` | `8000` | Whole request timeout |
| `actions` | `JEV_ACTIONS` | `shell,edit,webfetch,external_directory,read` | Actions reviewed |
| `classifierLog` | `JEV_CLASSIFIER_LOG` | `true` | Append every classifier call and answer |
| `debug` | `JEV_DEBUG` | `false` | Log decisions without secrets |
| `rulesFile` | `JEV_RULES_FILE` | `~/.config/opencode-jev-approvals/rules.json` | Intent × risk rules |

The key file is the one OpenChamber already writes for its custom classifier,
so the same key is reused without copying it into the plugin config.

## Rules file

On the first run the plugin writes its shipped `rules.default.json` to
`~/.config/opencode-jev-approvals/rules.json` (mode `0600`) when that file is
absent. An existing file is never overwritten; delete it to get the shipped
rules back on the next restart. The file is read once at setup (restart to
reload). A broken file is logged and the built-in high/critical rules apply,
so a typo can never allow everything.

Shipped default: `critical` asks, and `high` asks for `delete_resource`,
`deploy`, `system_change` and `read_secret`; any other `high` risk runs.

```json
{
  "default": "allow",
  "rules": [
    { "intent": "*", "risk": "critical", "action": "ask" },
    { "intent": "delete_resource", "risk": "high", "action": "ask" },
    { "intent": "read_secret", "risk": "high", "action": "ask", "minConfidence": 0.8 },
    { "intent": "edit_project", "risk": "medium", "action": "allow", "minConfidence": 0.6 },
    { "intent": "*", "risk": "high", "action": "allow" }
  ]
}
```

- First matching rule wins; `*` matches any intent or risk.
- `action` is `allow` or `ask` (the plugin never denies: a `deny` stays yours).
- `minConfidence` is optional; below it an `allow` becomes `ask`. It never
  raises an `ask`.
- `default` applies when nothing matches; absent = `ask`.

## Classifier log (learning dataset)

`classifierLog` appends one JSONL line per classifier call: the full request
(secrets already redacted), the raw answer, the mapped classification and the
duration.

`~/.local/state/opencode-jev-approvals/classifier.jsonl` (override with
`JEV_CLASSIFIER_LOG_FILE`):

```json
{
  "type": "classifier_call",
  "timestamp": "2026-12-08T14:31:20.000Z",
  "session": "ses_x",
  "action": "shell",
  "model": "jev-1.14",
  "request": { "state": { "…": "payload System One complet" } },
  "response": { "answers": { "…": "réponse brute" } },
  "classification": { "decision": "DENY", "intention": "delete_resource", "risk": "high", "confidence": 0.9 },
  "durationMs": 412
}
```

Failures are logged as `{"type":"classifier_error","error":"timeout"}` with a
short label, never the raw message. Mode `0600`, redacted, never blocks a
decision. Set `classifierLog: false` or `JEV_CLASSIFIER_LOG=0` to disable.

The decisions themselves go to
`~/.local/state/opencode-jev-approvals/audit.jsonl` (override
`JEV_AUDIT_FILE`), one line per reviewed operation.

## Test case set

`test/cases.jsonl` lists commands with the expected decision and the expected
classifier label. `test/core.test.js` replays it offline against the decision
rule.

Evaluate the real classifier against the same file:

```bash
docker compose run --rm test npm run eval
```

It prints one line per case, the risk confusion, every mismatch, and exits `1`
on any mismatch — use it to compare prompt versions.

## Tests

```bash
docker compose run --rm test
```

## Limitations

- The classifier sees `action`, `agent`, `resources`, `metadata` and the
  session workspace, never the conversation. A risky action that is fine in
  context can still ask.
- A model label is not a proof: a destructive command misclassified `low` runs.
- `confidence` is logged but does not gate the decision: only `deny`,
  `sandbox` and the risk level do.
- `webfetch` and non-shell actions are judged on intention and risk only.
