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
| `actions` | `JEV_ACTIONS` | `shell,edit,webfetch,external_directory` | Actions to review |
| `readonly` | `JEV_READONLY` | `true` | Allow safe read-only shell commands without Jev |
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

## Failure behaviour

| Situation | Result |
| --- | --- |
| Jev score below threshold | `allow` |
| Jev score at or above threshold | stays `ask`, message `Held by Jev · <kind>` |
| Jev timeout, HTTP error, malformed answer | stays `ask`, message `Jev unavailable; confirmation required` |
| No API key | plugin registers nothing; all `ask` requests wait for the user |
| Unexpected plugin error | stays `ask`, never throws into the agent turn |

`deny` rules always win. The plugin cannot override them.

## Tests

```bash
docker compose run --rm test
```

The suite covers configuration precedence, key-file parsing, Jev request and
response handling, timeout and HTTP failures, cache TTL and eviction, threshold
boundaries, permission event handling, saved-approval bypass, and plugin setup
failure paths.

## Limitations

- Jev sees the permission action and resources, not the conversation. A risky
  action that is fine in context can still be held; approve it once and use
  "Always allow" if it repeats.
- Saved approvals are OpenCode's own patterns. Review broad patterns before
  accepting them.
- The plugin does not create permanent grants of its own. That is deliberate:
  the user's explicit "Always allow" is the only durable learning signal.
