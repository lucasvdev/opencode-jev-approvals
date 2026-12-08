# opencode-jev-approvals

Permission approvals for OpenCode judged by Jev, with OpenCode's saved approvals
as the learning layer.

- Only requests that OpenCode already resolved to `ask` reach Jev.
- `allow` and `deny` are never touched. A saved "Always allow" pattern becomes
  `allow`, so the plugin skips it and the user is not asked again.
- Jev unavailable, timeout, or a malformed answer leaves the request at the
  human prompt. The plugin never silently allows an unchecked action.
- No `bun:` imports, no runtime dependencies, no build step. It runs in the
  Node-based OpenCode bundled by OpenChamber.

## Why

OpenChamber's Safety net hook judges every `shell`, `edit` and `webfetch` even
when OpenCode already allowed it. That re-judges actions the user has explicitly
approved. This plugin sits on the normal `ask` path instead:

1. OpenCode resolves the permission.
2. If the result is `ask`, the plugin asks Jev.
3. If Jev allows, the action runs.
4. If Jev holds, the user decides.
5. "Always allow" writes an OpenCode saved approval, so the next identical
   action is `allow` and the plugin never sees it.

## Install

Add the package to the global OpenCode config. A local checkout works directly
through its `exports` entry:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    { "package": "/home/elva2940/Developpement/opencode-jev-approvals" }
  ]
}
```

Set OpenChamber's permission mode to **Ask every time**, not **Safety net**.
Otherwise OpenChamber's own Jev hook runs in front of this plugin.

Add `ask` rules for the actions Jev should review. Keep the broad rules first
and the `deny` rules last, because OpenCode uses the last matching rule:

```jsonc
{
  "permissions": [
    { "action": "shell", "resource": "*", "effect": "ask" },
    { "action": "edit", "resource": "*", "effect": "ask" },
    { "action": "external_directory", "resource": "*", "effect": "ask" },

    { "action": "read", "resource": "*.env", "effect": "deny" },
    { "action": "read", "resource": "*.env.*", "effect": "deny" },
    { "action": "edit", "resource": "*.env", "effect": "deny" },
    { "action": "edit", "resource": "*.env.*", "effect": "deny" }
  ]
}
```

Restart OpenCode after changing the plugin list or permissions.

## Configuration

Configuration is resolved once at plugin setup:

1. plugin `options`
2. environment variables
3. `~/.config/openchamber/classifier-endpoint.json`
4. defaults

The key file is the one OpenChamber already writes for its custom classifier,
so the same Go key is reused without copying it into the plugin config.

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `endpoint` | `JEV_ENDPOINT` | `https://opencode.ai/inference/go/systemone/v1/systemone` | System One endpoint |
| `model` | `JEV_MODEL` | `jev-1.14` | Jev model |
| `apiKey` | `OPENCODE_GO_API_KEY`, `TYPESAFE_API_KEY` | key file | Jev credential |
| `keyFile` | `JEV_KEY_FILE` | `~/.config/openchamber/classifier-endpoint.json` | Fallback key file |
| `threshold` | `JEV_THRESHOLD` | `0.6` | Hold at or above this ask probability |
| `timeoutMs` | `JEV_TIMEOUT_MS` | `8000` | Whole request timeout |
| `cacheTtlMs` | `JEV_CACHE_TTL_MS` | `300000` | Classification cache TTL |
| `contextTtlMs` | `JEV_CONTEXT_TTL_MS` | `300000` | Session context TTL and failure backoff |
| `contextMinMessages` | `JEV_CONTEXT_MIN_MESSAGES` | `6` | Refresh the context after this many new messages |
| `contextConfidence` | `JEV_CONTEXT_MIN_CONFIDENCE` | `0.6` | Minimum confidence for an inferred context |
| `actions` | `JEV_ACTIONS` | `shell,edit,webfetch,external_directory` | Actions to review |
| `readonly` | `JEV_READONLY` | `true` | Allow safe read-only shell commands without Jev |
| `environment` | `JEV_ENVIRONMENT` | `unknown` | `dev`, `staging` or `prod`; anything else is `unknown` |
| `debug` | `JEV_DEBUG` | `false` | Log decisions without secrets |

Example with explicit options:

```jsonc
{
  "plugins": [
    {
      "package": "/home/elva2940/Developpement/opencode-jev-approvals",
      "options": {
        "model": "jev-1.14",
        "threshold": 0.6,
        "debug": true
      }
    }
  ]
}
```

`actions` accepts an array or a comma-separated string. `*` reviews every
action that reaches `ask`.

With `debug` on, decisions are also appended to `/tmp/opencode/jev-approvals.log`
(override with `JEV_DEBUG_FILE`). The log never contains the API key.

## Read-only fast path

When `readonly` is on, a shell command made only of safe inspection commands is
allowed without a Jev call. The detector is conservative:

- allows `grep`, `rg`, `head`, `tail`, `cat`, `ls`, `wc`, `stat`, `git status`,
  `git diff`, `git log`, `git show`, `docker ps`, `docker compose ps`,
  `docker logs`, `npm ls`, version commands, and pipes/chains of those;
- rejects redirections, background jobs, subshells, command substitution,
  `sudo`, `rm`, package installs/publishes, Docker mutations, Git writes, and
  any command it does not recognise;
- never fast-paths a command that names `.env`, `.ssh`, `.aws`, `.pem`, `.key`,
  `id_rsa`, `secrets`, and similar paths.

Set `readonly: false` or `JEV_READONLY=0` to send every shell command to Jev.

## Decision core (policy + classifier)

When a Jev key is available **and** a valid policy file exists, the plugin
replaces the threshold question with the decision core (`src/evaluate.js`):

1. The existing static layer still runs first: only `effect: "ask"`,
   configured actions and non-read-only commands are reviewed.
2. When no explicit environment is configured, a small session context infers
   it from the conversation (see below).
3. The classifier names the intention, risk and decision.
4. The policy for the effective environment confirms or overrides it.

| Core decision | Effect | Message |
| --- | --- | --- |
| `ALLOW` | `allow` | none |
| `ASK` | `ask` | `Held by policy · <reason>` |
| `DENY` | `deny` | `Denied by policy · <reason>` |
| `SANDBOX` | `ask` | `Sandbox required but no isolation is available; …` |

`allow` and `deny` events from OpenCode are still never rewritten. The core
only runs after the static layer yields `ask`.

Environment is explicit first. Declare it with the `environment` option or
`JEV_ENVIRONMENT`:

```jsonc
{
  "plugins": [
    {
      "package": "/home/elva2940/Developpement/opencode-jev-approvals",
      "options": { "environment": "prod" }
    }
  ]
}
```

When that value is `dev`, `staging` or `prod`, it always wins and the session
context is not consulted. When it is left at the default `unknown`, the plugin
infers it from the session conversation (`src/context/`), passes the inferred
environment to the evaluation and audit, and adds the context version to the
cache key. The default stays `unknown`, and the example policy holds every
`unknown` operation.

The inference never authorizes anything. It only selects a policy block; the
policy still decides, and an explicit environment is never overridden. If the
LLM is unavailable, returns invalid JSON, reports low confidence, the TTL
expires or anything throws, the context is `null`, the environment stays
`unknown` and the action is held. Contexts live in memory only; nothing from
the conversation is written to the audit or the logs. See
`docs/context-manager.md`.

Policy file: `~/.config/opencode-jev-approvals/policy.json` (override with
`JEV_POLICY_FILE`). Copy `policy.example.json` to start. Audit:
`~/.local/state/opencode-jev-approvals/audit.jsonl` (override with
`JEV_AUDIT_FILE`).

Without a valid policy file the plugin keeps its previous threshold behaviour,
unchanged. Policy-only decisions without a Jev key are **not** implemented:
no key means no hook, so the user is asked as before.

## Failure behaviour

| Situation | Result |
| --- | --- |
| Policy allows, classifier allows | `allow` |
| Policy or classifier holds | stays `ask` |
| Policy or classifier denies | `deny` |
| Classifier timeout, HTTP error, malformed answer | stays `ask`, message names `classifier_failure` |
| Audit write fails | stays `ask`, message `Decision not audited; confirmation required` |
| Decision core throws | stays `ask`, message `Jev decision failed; confirmation required` |
| Threshold path (no valid policy file): Jev score below threshold | `allow` |
| Threshold path: Jev score at or above threshold | stays `ask`, message `Held by Jev · <kind>` |
| Threshold path: Jev timeout, HTTP error, malformed answer | stays `ask`, message `Jev unavailable; confirmation required` |
| No API key | plugin registers nothing; all `ask` requests wait for the user |
| Unexpected plugin error | stays `ask`, never throws into the agent turn |

`deny` rules always win. The plugin cannot override them.

## Tests

```bash
docker compose run --rm test
```

The suite covers configuration precedence, key-file parsing, Jev request and
response handling, timeout and HTTP failures, cache TTL and eviction, threshold
boundaries, permission event handling, saved-approval bypass, plugin setup
failure paths, and the session context lifecycle (validation, TTL, K messages,
intent reset, cache invalidation, fail-closed, no conversation leakage).

## Limitations

- The classifier sees the permission action and resources, not the
  conversation. Only the session-context inference reads the conversation, and
  only to infer `intent` and `environment`. A risky action that is fine in
  context can still be held; approve it once and use "Always allow" if it
  repeats.
- An inferred environment can be wrong. For anything that matters, declare it
  with `JEV_ENVIRONMENT` or the `environment` option; the explicit value always
  wins and skips the inference.
- Saved approvals are OpenCode's own patterns. Review broad patterns before
  accepting them.
- The plugin does not create permanent grants of its own. That is deliberate:
  the user's explicit "Always allow" is the only durable learning signal.
