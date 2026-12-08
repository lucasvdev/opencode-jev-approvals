# Intégration OpenCode — ce que l'API plugin permet réellement

Verdict factuel, établi en lisant les paquets installés et le runtime, pas la
doc en ligne. Chaque affirmation cite un fichier + ligne ou une commande +
sortie. Objectif : borner ce qu'une passerelle « classificateur LLM + policy »
peut promettre avant d'être codée.

## Versions installées (obligatoire pour toute conclusion)

| Composant | Version | Source |
| --- | --- | --- |
| OpenCode CLI | `v2.3.2` | `~/.opencode/bin/opencode --version` → `opencode v2.3.2` |
| Serveur OpenCode embarqué par OpenChamber | `2.4.4` | `/opt/OpenChamber/resources/opencode-server/serve.mjs` (minifié) : `var y="2.4.4"` |
| App OpenChamber | `2.9.0` | `~/.config/openchamber/managed-opencode/*/3877893.json` → `"appVersion": "2.9.0"` |
| `@opencode/plugin` (API plugin interne) | `2.2.5` | `~/.config/opencode/node_modules/@opencode/plugin/package.json` |
| `@opencode/schema` | `2.2.5` | `~/.config/opencode/node_modules/@opencode/schema/package.json` |
| `@opencode/client` | `2.2.5` | `~/.config/opencode/node_modules/@opencode/plugin/node_modules/@opencode/client/package.json` |
| `@opencode-ai/plugin` (SDK publié, **ancien, v1**) | `1.14.20` | `~/.opencode/node_modules/@opencode-ai/plugin/package.json` |

Deux générations coexistent :

- `@opencode-ai/plugin` v1 (`Hooks.permission.ask`) : SDK publié npm, ère v1.
- `@opencode/plugin` v2.2.5 (`Context.permission.hook("evaluate")`) : API
  **interne** utilisée par le runtime v2, et celle que cible le plugin actuel
  (`src/index.js` enregistre `ctx.permission.hook("evaluate", handler)`).

Le repo source est un fork : `@opencode/schema/package.json` →
`repository: git+https://github.com/anomalyco/opencode.git`. Les types sont
lisibles dans les paquets installés ; le dispatch réel est dans le bundle du
serveur OpenChamber.

Le plugin `opencode-jev-approvals` s'exécute dans le serveur Node embarqué
d'OpenChamber (`/opt/OpenChamber/resources/opencode-server/`), pas dans le
binaire bun `~/.opencode/bin/opencode`. Les deux partagent le même modèle
d'API (`@opencode/plugin`), les versions diffèrent.

---

## Q1 — Hooks de permission : nom, signature, ordre, outils, retour

### Nom et signature

Le plugin déclare `setup(context)` (`Plugin` = `{ id, setup }`) :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/plugin.d.ts:61-64`

Le hook de permission s'enregistre ainsi :

```js
ctx.permission.hook("evaluate", handler);
```

`handler` reçoit un objet `PermissionEvaluation` **mutable** :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/permission.d.ts:7-18`

```ts
export interface PermissionEvaluation {
    readonly sessionID: Session.ID;
    readonly agent?: Agent.ID;
    readonly action: string;              // "shell" | "edit" | "read" | …
    readonly resources: ReadonlyArray<string>;
    readonly metadata?: Record<string, unknown>;
    readonly source?: Permission.Source;  // { type: "tool", messageID, id }
    effect: Permission.Effect;            // MUTABLE — "allow" | "deny" | "ask"
    message?: string;                     // MUTABLE — raison affichée
}
```

`effect` est `"allow" | "deny" | "ask"` :

- `~/.config/opencode/node_modules/@opencode/schema/dist/permission.d.ts:288`

### Ce qu'on retourne

Le handler **ne retourne rien** : il **mutate** `effect` et `message` sur
l'objet reçu. Le runtime lit `mt.effect` après le hook (voir Q4). Valeurs
possibles : `allow`, `ask`, `deny` ; `message` devient la raison montrée.

### Ordre (hook après la résolution des règles)

`PermissionDomain.assert` « évalue les règles de permission de la session et,
quand une approbation est requise, demande à l'utilisateur » :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/permission.d.ts:22-28`

Le runtime confirme l'ordre : il résout d'abord la ruleset, **puis** déclenche
le hook avec l'`effect` déjà résolu :

- `/opt/OpenChamber/resources/opencode-server/chunks/serve-vwh1rj2c.mjs` (fonction `De`, minifiée) :

```js
Ye = va(Ge, X.action, X.resources, V)          // résolution ruleset → allow/ask/deny
mt = yield* K.trigger("permission", "evaluate", {
  sessionID: X.sessionID, agent: X.agent, action: X.action,
  resources: X.resources, metadata: X.metadata,
  source: ze(X.source), effect: Ye              // effect = résultat pré-résolu
})
```

Autrement dit : le hook voit TOUJOURS la valeur que les règles d'OpenCode ont
déjà produite, et peut la réécrire.

### Outils couverts

Le hook `evaluate` est déclenché à chaque `Permission.assert`, pour tout
`action` (chaîne libre). Les chaînes observées dans le runtime (grep des
chunks du serveur) : `shell`, `edit`, `read`, `webfetch`, `external_directory`,
`browser`, `task`, `subagent`, `question`, `skill`, `websearch`, `delete`,
`rename`, `grep`, `glob`, `cmp`, `machine_forward`, `opencode_list_mcp_resources`,
`opencode_read_mcp_resource`, `opencode_list_mcp_events`,
`opencode_watch_mcp_event`. Donc : shell, édition, lecture, webfetch, tâches/
sous-agents, navigateur, et les opérations MCP passent tous par le même point.

### Commande / arguments complets ?

Oui. `resources: string[]` porte la commande complète (shell → `[commande]`),
les chemins (edit/read → fichiers), l'URL (webfetch). `metadata` peut ajouter
`command`. `source` relie au call d'outil d'origine.

- `~/.config/opencode/node_modules/@opencode/schema/dist/permission.d.ts:7-36`
  (`Source`, `Request` avec `action` + `resources` + `metadata` + `message`).

---

## Q2 — Voir les résultats d'outils et les messages de session

Oui, trois canaux.

1. **Messages de session** — `ctx.session.context({ sessionID })` renvoie
   `SessionContext` = `{ system, messages, tools }` (conversation complète) :

   - `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/session.d.ts:33-39`
     (`SessionContext extends SessionRequest` avec `messages: Message[]`)
   - `.../session.d.ts:186` (`SessionDomain` expose `context`, `get`, `list`, …)

2. **Résultats d'outils** — hook `ctx.tool.hook("execute.after")` reçoit le
   résultat ou l'erreur de chaque outil :

   - `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/tool.d.ts:38-51`
     (`execute.after` : `{ status: "completed", result } | { status: "error", error }`)

3. **Flux d'événements** — `ctx.event.subscribe()` expose un `AsyncIterable`
   sur tous les événements (`message.updated`, `session.tool.success`,
   `permission.asked`, …) :

   - `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/event.d.ts:4-6`

Garantie : ces données sont disponibles **au moment du hook**, mais
l'enrichissement de contexte (ex. construire un historique complet avant de
classifier) doit être fait par le plugin lui-même ; rien n'est pré-assemblé.

---

## Q3 — Forcer un prompt humain, écrire un message

**Forcer un prompt avec raison visible :** dans le handler `evaluate`, poser
`event.effect = "ask"` et `event.message = "…"`. Le runtime transforme le
message en raison affichée :

- `/opt/OpenChamber/resources/opencode-server/chunks/serve-vwh1rj2c.mjs` :
  `if (pe.effect === "ask") yield* Le(Be(X, pe), X.agent)` où `Be` porte
  `message: pe.message`.

**Écrire un message dans la session :** `ctx.session.prompt(...)` ou
`ctx.session.synthetic(...)` :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/session.d.ts:186`
  (`SessionDomain` inclut `prompt` et `synthetic`).

Le plugin actuel n'utilise que le `message` (voir `src/permission.js`), pas
l'écriture de message.

---

## Q4 — Intercepter TOUT, y compris les `allow` ?

**Oui pour `allow`, non pour `deny`.** Preuve dans le dispatch :

- `/opt/OpenChamber/resources/opencode-server/chunks/serve-vwh1rj2c.mjs` :

```js
if (va(Te, X.action, X.resources, V) === "deny")
  return { effect: "deny", policy: Te };          // deny → retour AVANT le hook
...
Ye = va(Ge, X.action, X.resources, V)             // allow ou ask
mt = yield* K.trigger("permission", "evaluate", { ..., effect: Ye })
```

Conséquences :

1. Une règle `deny` **court-circuite avant** le hook : la policy ne peut pas
   transformer un `deny` en `allow`. `deny` gagne toujours.
2. Un `allow` (règle ou approbation enregistrée) **arrive au hook** avec
   `effect: "allow"`. Le handler peut le muter en `ask` ou `deny`. **La policy
   peut donc être autoritaire sur les cas `allow`.**

Le plugin actuel choisit de ne pas le faire : `src/decision.js:44-48`
(`isReviewable` exige `event.effect === "ask"`). C'est un choix de conception,
**pas** une limite de l'API. Une policy autoritaire doit simplement ne pas
filtrer sur `effect === "ask"` et muter `allow → ask/deny` quand elle juge.

---

## Q5 — Isolation type SANDBOX depuis un plugin ?

**Impossible par construction.** Le `Context` ne contient aucune primitive
conteneur :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/plugin.d.ts:26-59`
  (domaines : `agent`, `command`, `event`, `mcp`, `model`, `permission`,
  `session`, `shell`, `tool`, `vcs`, `websearch`, … — aucun « sandbox »,
  « container », « network », « fs »).

Le seul levier proche de l'exécution est une **réécriture** :

- `~/.config/opencode/node_modules/@opencode/plugin/dist/promise/shell.d.ts:9-13`
  (`ShellHooks["create.before"]` : `{ command, cwd, timeout, shell, env }`
  mutables — on peut réécrire la commande, pas l'isoler).

Réécrire `command` pour la faire tourner dans un conteneur (ex. préfixer
`docker run …`) n'est pas une sandbox : casse `cwd`, `env`, les pipes, les
redirections, et ne contient pas les effets de bord (réseau, écritures) déjà
réalisés par l'hôte. Le shell s'exécute dans un processus enfant de l'hôte.

---

## Ce que ça interdit de promettre

- **SANDBOX** : aucun mécanisme de conteneur/isolation depuis un plugin. La
  passerelle ne peut pas « exécuter dans un conteneur ». Au mieux : réécrire
  la commande avant exécution (fragile, pas une isolation).
- **Execution Guard §6** : pas de hook « après lancement mais avant effets »
  qui permettrait d'arrêter une commande déjà en cours. Seul point d'arrêt :
  `evaluate` **avant** exécution, et `shell.create.before` / `tool.execute.before`
  (réécriture).
- **Policy autoritaire sur `deny`** : impossible d'assouplir une règle `deny`
  existante ; `deny` court-circuite le hook. La policy ne peut que renforcer
  (`allow → ask/deny`, `ask → deny`), jamais ouvrir ce qu'OpenCode a fermé.
- **Contexte prêt à l'emploi** : `resources`/`metadata` donnent la commande,
  pas l'intention ; l'historique de session doit être assemblé par le plugin
  (`session.context`, `tool.execute.after`, `event.subscribe`).
- **Double juge** : OpenChamber a son propre hook « Safety net » qui re-juge
  `shell`/`edit`/`webfetch` même après un `allow` (cf. `README.md:16-18`). Deux
  policies peuvent donc se superposer ; la passerelle ne remplace pas le filet
  d'OpenChamber à moins de le désactiver.

---

## Contrôle exécutable

`test/integration.test.js` instancie le handler du plugin (`createPermissionHandler`)
avec un client Jev factice, injecte des événements de permission factices et
vérifie la décision rendue — sans OpenCode lancé, sans réseau, sans dépendance.

```bash
docker compose run --rm test
```

La commande lance `node --test test/*.test.js` (défini dans `docker-compose.yml`).
