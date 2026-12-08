# Decision core

Pure decision path: classifier → policy → audit. Nothing here imports
OpenCode, `src/index.js` or the permission hook. The wiring strand calls
`evaluateOperation` and applies the result.

## Contract for the wiring

```js
import { evaluateOperation } from "./src/evaluate.js";

const result = await evaluateOperation(request, {
  classifier,           // { classify(request) } — see below
  policy,               // object from loadPolicy().policy
  audit,                // optional createAuditSink({ filePath })
  modelVersion: "jev-1.14",
});

result.decision; // "ALLOW" | "SANDBOX" | "ASK" | "DENY"
result.reason;   // short string for the prompt/audit
```

`request`:

```js
{ sessionID?, action, resources: string[], metadata?, environment? }
```

The plugin wiring (`src/index.js` → `src/permission.js`) fills `environment`
from configuration first: plugin option `environment` or `JEV_ENVIRONMENT`,
one of `dev` | `staging` | `prod`, default `unknown`. When the configured
value is `unknown`, it may be filled by the session context inference
(`src/context/`, `docs/context-manager.md`); an explicit value always wins and
the context is not consulted. The inferred value is an input to the policy,
never an authorization of its own. Provider failure, invalid JSON, low
confidence or an expired TTL yields `null` and `unknown`. The core is active
only when a Jev key exists and the policy file loads; otherwise the previous
threshold path is kept unchanged.

The wiring maps the decision to the OpenCode hook:

| `decision` | `event.effect` |
| --- | --- |
| `ALLOW` | `allow` |
| `ASK` | `ask` |
| `DENY` | `deny` |
| `SANDBOX` | `ask` — no isolation primitive exists (see `docs/integration-opencode.md`) |

`DENY` cannot open an OpenCode `deny`: the hook never runs for those.

Messages are always set for `ask` and `deny`. The wiring forces `ask` when the
core throws or when the configured audit sink fails to record the decision; an
unaudited `allow` is never applied.

## Classifier provider

```js
const classifier = createJevClassifier({
  client,              // createJevClient(...) — same transport as the plugin
  model,               // config.classifier.model
  intentions,          // policy.intentions
});
```

`classify` may return a JSON string or an object with `decision`, `intention`,
`risk`, `confidence`, `reason?`. `src/classifier/response-validator.js` treats
any invalid value (bad JSON, missing field, unknown decision or risk,
confidence outside `[0,1]`, thrown provider, timeout) as a failed
classification: the result is never `ALLOW`.

The classifier is advisory. Its `ALLOW` never authorizes on its own: an
`ALLOW` verdict needs all four conditions below, and any missing one yields
`ASK`.

1. The environment policy allows the classified intention.
2. For `action === "shell"`, `src/safety-floor.js` finds no destructive or
   executing shape: `rm`, `mv`, `dd`, `mkfs`, `chmod`, `chown`, `kill`,
   `systemctl`, `git push|reset|clean`, `docker rm|rmi|stop|prune|exec`,
   `kubectl delete|apply|patch|scale|exec`, `az … delete|create|update|deploy|exec`,
   `terraform apply|destroy`, redirections `>`/`>>`, pipes into a shell,
   `$(`, `curl`/`wget` with a modifying method or data, and writing
   `psql`/`mysql`. Any match yields `ASK`.
3. The risk is at or below the environment's `max_risk`.
4. The confidence clears a bar proportional to the risk:
   `low` ≥ 0.45, `medium` ≥ 0.60 (`ALLOW_CONFIDENCE_BY_RISK`). A `high` or
   `critical` risk is never allowed by confidence alone, whatever the score.

For a non-shell action (`edit`, `webfetch`, `task`…), a model label never
produces `ALLOW`: the outcome is the policy decision or `ASK`.

## Policy format

Plain JSON. Deviation from an earlier YAML sketch: a home-made YAML parser on
a security path is a fail-open risk, and Node parses JSON natively.

```json
{
  "version": "1",
  "unknown_operation": "ASK",
  "classifier_failure": "ASK",
  "intentions": ["inspect", "test", "deploy", "delete_resource", "unknown"],
  "environments": {
    "dev": { "allow": ["inspect", "test"], "max_risk": "high" },
    "prod": {
      "allow": ["inspect"],
      "ask": ["deploy"],
      "deny": ["delete_resource"],
      "max_risk": "medium"
    }
  }
}
```

- `unknown_operation` and `classifier_failure` may only be `ASK` or `DENY`;
  any other value rejects the file.
- An intention in `deny` wins over everything, then `ask`, then `allow`.
- An intention absent from all three lists is `unknown_operation`.
- A risk above the environment's `max_risk` becomes `ASK`.
- An absent `max_risk` is `low`: omitting the field never authorizes more risk
  than `low`.
- An environment with no block, or no environment name, is `ASK`.
- The file is validated as a whole. Missing, unreadable, invalid JSON or one
  bad field → `DEFAULT_POLICY`, which holds every operation.
- Precedence across sources: `DENY > ASK > SANDBOX > ALLOW`.

See `policy.example.json`.

## Cache

The wiring caches decisions in memory (TTL from `cacheTtlMs`). A key covers
`action`, `resources`, `metadata`, `environment`, `policy.version`, the model
version and, when a session context is used, `context.version`, so an entry
never survives a policy change, an environment change, a model change or a
context refresh. The cache is an optimisation, never a shortcut around the
audit: a cache hit is recorded like any other decision (`cached: true`), and a
cached `ALLOW` whose audit write fails becomes `ask`.
The read-only shell fast path is audited too (`reason: "readonly"`) and falls
back to `ask` if its entry cannot be written.

## Audit

One JSONL line per applied decision, including failures, read-only fast-path
allows and cache hits. Fields: `timestamp`, `session`, `action`, `resources`,
`environment`, `intention`, `risk`, `decision`, `reason`, `modelVersion`,
`policyVersion`, `cached`, `durationMs`. `cached` is `true` only for a cache
hit; `intention` and `risk` are `null` when no classifier ran.

Secrets are redacted before writing and before any classifier or context
request leaves the process: `Bearer …`, URL userinfo
(`postgres://user:pw@host`), `-p` / `--password` / `--token` / `--api-key`
options, sensitive header values (`X-Api-Key: …`), JSON `password` fields,
`*_KEY` / `*_TOKEN` / `*_SECRET` / `*_PASSWORD` assignments, `sk-…`, `ghp_…`,
JWTs, and any field whose name ends in `key`, `token`, `secret`, `password`,
`credential` or `authorization`. The audit file is created with mode `0600`.
An audit write failure never changes the decision.

## Loading

```js
const { classifier, policyFile, auditFile } = await loadDecisionConfig();
const { policy } = await loadPolicy({ filePath: policyFile });
```

`JEV_POLICY_FILE` and `JEV_AUDIT_FILE` override the default locations.
Classifier settings reuse `resolveConfig` from `src/config.js`.
