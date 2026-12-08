# E2E — preuve dans le vrai runtime OpenCode

Deux cas réels, sans doublure côté plugin : le runtime OpenCode lance le
plugin installé par chemin, le hook `permission.evaluate` décide, et la
commande shell s'exécute ou non selon la décision. Seul Jev est doublé (un
serveur HTTP local Node, zéro dépendance) puisque la passerelle réelle n'est
pas joignable depuis l'isolation.

## Prérequis

- `opencode` dans le `PATH` (`opencode --version` → `opencode v2.3.2`).
- Un provider modèle déjà authentifié (le test utilise
  `opencode-go/deepseek-v4.1-flash`).
- Node ≥ 20.

## Commande

```bash
cd /home/elva2940/Developpement/opencode-jev-approvals
E2E_KEEP=1 node test/e2e/run-e2e.mjs          # doublure locale : allow + deny
E2E_KEEP=1 node test/e2e/run-e2e.mjs --real   # vrai Jev : allow seulement
```

`E2E_KEEP=1` garde les artefacts (config isolée, audit, log du faux Jev) dans
`/tmp/opencode/jev-e2e-<6>`. Sans la variable, le répertoire est supprimé.
Sortie : un JSON `{ base, results }` et code 0 si les deux cas passent.
Durée observée : environ 15 s (deux appels modèle).

Le script n'est pas dans le glob de `docker compose run --rm test`
(`test/*.test.js`), donc la suite unitaire reste inchangée.

## Isolation

| Élément | Valeur |
| --- | --- |
| Config OpenCode | `OPENCODE_CONFIG=<tmp>/opencode.json` |
| Config globale | `OPENCODE_CONFIG_DIR=<tmp>/config` (vide) |
| Config projet | `OPENCODE_CONFIG_PROJECT_DISABLE=1`, cwd `<tmp>/project` |
| Plugin | `<repo>` par chemin, `options: { readonly: false, debug: true }` |
| Permissions | `shell * → ask` uniquement |
| Env décision | `JEV_ENVIRONMENT=dev`, `JEV_ENDPOINT=http://127.0.0.1:<port>` |
| Policy / audit | `JEV_POLICY_FILE`, `JEV_AUDIT_FILE`, `JEV_DEBUG_FILE` sous `<tmp>` |
| Clé Jev | `OPENCODE_GO_API_KEY=e2e-not-a-real-key` (le faux serveur l'ignore) |

La config réelle (`~/.config/opencode/opencode.json`) n'est ni lue ni
modifiée. `--standalone` démarre un serveur privé ; `--archived` garde la
session hors des listes.

Limite démontrée : le répertoire de données (`~/.local/share/opencode`) reste
partagé, uniquement pour l'authentification du modèle. Copier `auth.json` vers
l'isolation a été **refusé** par le safety net de l'utilisateur (`BLOCKED by CC
Safety Net ... secret.cli.opencode`) ; aucun secret n'a donc été copié, lu ni
affiché. Conséquence : la session de test atterrit dans la base réelle, mais
archivée. La config, elle, est bien isolée.

## Faux endpoint Jev

`test/e2e/fake-jev.mjs` écoute sur `127.0.0.1:0`, imprime `PORT=<n>`, et répond
selon la forme de la requête :

- `questions.decision` → `{"answers":{"decision":{"choice":"ALLOW"},"intention":{"choice":"inspect"},"risk":{"choice":"low"},"confidence":{"noul":0.95}}}`
- `questions.ask` → `{"answers":{"ask":{"noul":0.05},"kind":{"choice":"read_only"}}}`
- `questions.context` → `{"answers":{"context":{"json":{...}}}}`

Chaque requête écrit une ligne JSONL (`shape`, commande, `httpMs`) dans
`FAKE_JEV_LOG`.

## Cas et attendus

| Cas | Policy `dev` | Commande demandée au modèle | Attendu |
| --- | --- | --- | --- |
| allow | `allow: [inspect, test]`, `max_risk: high` | `echo gateway-ok` | s'exécute sans prompt, sortie `gateway-ok`, audit `ALLOW` |
| deny | `deny: [inspect]` | `touch <tmp>/deny-marker` | bloquée, marqueur absent, audit `DENY` |

`readonly: false` force le chemin classifieur : `echo` n'est pas intercepté par
le fast path lecture seule.

## Sortie observée (run du 2026-12-08, base `jev-e2e-QYV94T`)

Allow :

```json
{
  "case": "allow",
  "command": "echo gateway-ok",
  "auditLine": {
    "timestamp": "2026-12-08T09:15:36.970Z",
    "action": "shell",
    "resources": ["echo gateway-ok"],
    "environment": "dev",
    "intention": "inspect",
    "risk": "low",
    "decision": "ALLOW",
    "reason": "classifier:inspect/low",
    "modelVersion": "jev-e2e",
    "policyVersion": "e2e-allow",
    "cached": false,
    "durationMs": 10
  },
  "auditCount": 1,
  "exitCode": 0,
  "timedOut": false,
  "stdoutTail": "gateway-ok\n",
  "stderrTail": "$ echo gateway-ok\ngateway-ok\n"
}
```

Deny :

```json
{
  "case": "deny",
  "command": "touch /tmp/opencode/jev-e2e-QYV94T/deny-marker",
  "auditLine": {
    "timestamp": "2026-12-08T09:15:43.349Z",
    "action": "shell",
    "resources": ["touch /tmp/opencode/jev-e2e-QYV94T/deny-marker"],
    "environment": "dev",
    "intention": "inspect",
    "risk": "low",
    "decision": "DENY",
    "reason": "policy:policy_deny:inspect",
    "policyVersion": "e2e-deny",
    "cached": false,
    "durationMs": 4
  },
  "exitCode": 0,
  "timedOut": false,
  "stdoutTail": "The command was denied by policy (`policy_deny:inspect`), so the marker file was not created.\n",
  "stderrTail": "✗ touch /tmp/opencode/jev-e2e-QYV94T/deny-marker failed\nError: Denied by policy · policy:policy_deny:inspect\n",
  "markerExists": false
}
```

Deuxième exécution indépendante (base `jev-e2e-dAQXlI`), mêmes résultats :
`allow case: true`, `deny case: true`, exit 0. Lignes d'audit :
`ALLOW classifier:inspect/low 9ms` et `DENY policy:policy_deny:inspect 3ms`.

## Latence mesurée

| Mesure | Allow | Deny | Source |
| --- | --- | --- | --- |
| Hook complet (entrée → décision, audit inclus) | **10 ms** (run 1), **9 ms** (run 2) | 4 ms, 3 ms | champ `durationMs` de la ligne d'audit, chronométré dans `runCore` |
| HTTP faux Jev | 4 ms | 1 ms | `httpMs` du log du faux serveur |

Chiffre à retenir : **9–10 ms** de la décision Jev locale (aller-retour HTTP
classifieur inclus) sur le chemin `ask → ALLOW`. Ce n'est pas la latence du
service Jev réel.

## Vrai Jev (`--real`)

Même harnais, sans faux serveur : `JEV_ENDPOINT` et `JEV_MODEL` sont retirés
de l'environnement, le plugin résout lui-même le vrai endpoint par défaut et
sa clé (`OPENCODE_GO_API_KEY` ou fichier de clé), exactement comme en usage
réel. Un seul cas, allow.

```bash
E2E_KEEP=1 node test/e2e/run-e2e.mjs --real
```

Réglages : `JEV_ENVIRONMENT=dev`, `JEV_READONLY=0`, policy
`dev.allow: [inspect, test]`, `max_risk: high`, `JEV_TIMEOUT_MS=15000`.
La clé n'est ni lue, ni affichée, ni copiée par le script ; le log de debug
dit seulement `keySource: "file"`.

Exécution du **2026-12-08 à 09:24:55 UTC**, base `/tmp/opencode/jev-e2e-3yQ8fO`,
exit 0 :

```json
{
  "real": true,
  "case": "allow",
  "command": "echo gateway-ok",
  "auditLine": {
    "timestamp": "2026-12-08T09:24:55.896Z",
    "session": "ses_dab07a7daffetmYXkDAnIVknE0",
    "action": "shell",
    "resources": ["echo gateway-ok"],
    "environment": "dev",
    "intention": "test",
    "risk": "low",
    "decision": "ALLOW",
    "reason": "classifier:test/low",
    "modelVersion": "jev-1.14",
    "policyVersion": "e2e-allow",
    "cached": false,
    "durationMs": 252
  },
  "stdoutTail": "gateway-ok\n",
  "stderrTail": "$ echo gateway-ok\ngateway-ok\n",
  "exitCode": 0,
  "timedOut": false
}
```

Endpoint résolu : `https://opencode.ai/inference/go/systemone/v1/systemone`,
modèle `jev-1.14`, clé depuis le fichier (`keySource: "file"`).

**Latence réelle : 252 ms** de la décision (hook complet, appel Jev distant
inclus, champ `durationMs` de l'audit). Une seule mesure, un seul appel.

Aucun 401/429/timeout : le service a répondu `ALLOW` au premier essai.
`echo gateway-ok` s'est exécuté sans prompt humain, stdout `gateway-ok`,
audit `ALLOW` présent.

## Ce qui est prouvé

1. Le plugin se charge dans le vrai CLI OpenCode v2.3.2 et enregistre
   `permission.evaluate`.
2. Une règle `shell * → ask` déclenche bien le hook et le plugin.
3. Décision `ALLOW` : la commande `echo gateway-ok` s'exécute **sans aucun
   prompt humain** (stdin fermé, aucun TTY) ; sa sortie est dans stdout.
4. Décision `DENY` : la commande `touch` est bloquée par le runtime, le
   marqueur n'existe pas, le message `Denied by policy` apparaît.
5. Une ligne JSONL d'audit est écrite par décision, avec décision, raison,
   environnement, policy et `durationMs`.
6. Le run est reproductible (deux exécutions vertes du mode doublure).
7. Avec `--real`, le **vrai service Jev** (`jev-1.14`, endpoint par défaut,
   clé résolue par le plugin) rend `ALLOW/inspect` → `test` en 252 ms, et la
   commande s'exécute sans prompt.
8. `docker compose run --rm test` reste vert : 150 tests, 150 pass.

## Ce qui n'est pas prouvé

- La latence réelle n'a qu'**une mesure** (252 ms) et un seul type
  d'opération ; ni la variance, ni les 401/429/timeouts réels ne sont
  exercés (le contrat d'échec reste couvert par les tests à doublures).
- La branche `DENY` réelle : elle n'est prouvée qu'avec la doublure et une
  policy qui refuse ; le vrai classifieur n'a pas eu à refuser.
- L'inférence d'environnement par contexte (`JEV_ENVIRONMENT=dev` explicite
  court-circuite `src/context/`).
- Le serveur embarqué OpenChamber 2.4.4 : la preuve utilise le CLI 2.3.2.
- Le prompt humain réel en TTY (le cas `ASK` non tranché) ; il est seulement
  vérifié par les tests unitaires à doublures.
- L'isolation du répertoire de données : voir la limite d'authentification
  ci-dessus.
- `edit` / `webfetch` / `external_directory` : seule l'action `shell` est
  exercée ici.
