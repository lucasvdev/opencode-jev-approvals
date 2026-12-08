# opencode-jev-approvals

Permission approvals for OpenCode judged by a Jev classifier. There is no
policy, no environment and no learned rules: every operation OpenCode resolved
to `ask` is classified once, and its risk decides.

- `allow` and `deny` from OpenCode are never rewritten.
- Risk `low` or `medium` → the operation runs.
- Risk `high` or `critical` → the user is asked.
- Classifier `DENY` or `SANDBOX` → the user is asked; the plugin never denies by
  itself, so the decision stays with the user.
- The static shell floor turns a destructive shell shape into `ask` even when
  the model labelled it low risk.
- Classifier unavailable, timeout, malformed answer, or a failed audit write
  on an `ALLOW` → stays `ask`. The plugin never silently allows an unchecked
  action.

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
`confidence`. The plugin only uses the first three:

| Classifier answer | Effect |
| --- | --- |
| `DENY` | `ask` |
| `SANDBOX` | `ask` |
| risk `high` / `critical` | `ask` |
| risk `low` / `medium` and no shell floor hit | `allow` |
| failure, invalid answer, audit write failed | `ask` |

The shell floor (`src/safety-floor.js`) catches `rm`, `mv`, `dd`, `mkfs`,
`chmod`, `kill`, `git push/reset/clean`, `docker rm/stop/prune/exec`,
`kubectl`/`az`/`terraform` writes, unsafe redirections, command substitution,
pipes into a shell, and writing `curl`/`wget`/SQL. A hit becomes `ask`
whatever the model said. Options such as `docker run --rm` do not match.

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

The key file is the one OpenChamber already writes for its custom classifier,
so the same key is reused without copying it into the plugin config.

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
rule and the shell floor; a case expected to `ask` with a low/medium risk must
be caught by the floor.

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

- The classifier sees `action`, `resources` and `metadata`, never the
  conversation. A risky action that is fine in context can still ask.
- A model label is not a proof: a destructive command misclassified `low` runs
  unless the shell floor recognises its shape.
- `confidence` is logged but does not gate the decision: only `deny`,
  `sandbox` and the risk level do.
- `webfetch` and non-shell actions are judged on intention and risk, with no
  static floor.
