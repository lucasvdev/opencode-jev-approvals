# Session context manager

Petit contexte synthétique par session, dérivé de la conversation par un seul
appel LLM. Il sert uniquement à choisir l'environnement passé à l'évaluation de
policy et à versionner le cache. Il n'autorise jamais une action par lui-même.

## Forme

```js
{
  objective: "Build the feature and run its tests",
  intent: "test",
  environment: "dev",   // "dev" | "staging" | "prod"
  confidence: 0.9,
  version: 1,
  updatedAt: "2026-12-08T10:00:00.000Z"
}
```

`objective` et `confidence` sont descriptifs. `intent` et `environment` sont des
inférences : seuls ces deux champs sont utilisés, et seulement comme entrées de
la policy. Une inférence ne crée aucune capacité : la policy de l'environnement
retenu décide, et elle seule.

## Cycle de vie

- Création au premier besoin, à la première permission à juger pour la session.
- Réutilisation tant que le TTL court et que la session n'a pas avancé d'au
  moins K messages.
- Rafraîchissement si le TTL est dépassé ou si `messages.length` a augmenté de
  K depuis la dernière extraction. Chaque rafraîchissement incrémente
  `version`.
- Un `intent` différent n'est observé qu'au rafraîchissement suivant (TTL ou K
  messages). Le manager ne rappelle pas le LLM pour le détecter : tant que le
  TTL et le comptage tiennent, l'objet précédent est réutilisé tel quel. Quand
  le rafraîchissement a lieu, un nouvel objet est construit, la version avance
  et les décisions en cache de l'ancien contexte sont abandonnées (la version
  fait partie de la clé de cache).
- Un échec produit un contexte `null` et une version qui avance quand même. Le
  manager ne rappelle pas le LLM avant la fin du TTL pour cette session : pas
  d'appel à chaque permission pendant une panne.

Le contexte est conservé en mémoire uniquement, par session, dans le processus.
Aucun résumé de conversation ni entrée de contexte n'est écrit sur disque. La
persistance SQLite ou JSON est hors périmètre pour ce MVP : un redémarrage
repart d'un contexte vide et le premier besoin le recrée.

## Fail-closed

Le manager rend `null` si : session API absente, en erreur ou muette au-delà du
timeout (`DEFAULT_CONTEXT_TIMEOUT_MS`, 5 s), provider absent, LLM en échec ou
timeout, réponse non JSON, champ manquant ou invalide, `intent` hors format,
`environment` hors `dev|staging|prod`, confiance hors `[0,1]` ou sous le seuil,
TTL expiré sans rafraîchissement possible. Un contexte `null` donne
l'environnement `unknown` (ou l'environnement explicite, s'il existe), et la
policy tient l'action. Aucun chemin ne transforme le contexte en `ALLOW`.

## Interaction avec l'environnement explicite

`JEV_ENVIRONMENT` ou l'option `environment`, quand elle vaut `dev`, `staging`
ou `prod`, gagne toujours. Dans ce cas le manager n'est pas appelé : inutile de
payer une inférence pour une valeur qui ne sera pas lue.

Quand l'environnement explicite est `unknown` (défaut), le contexte est
consulté et son `environment` alimente la requête d'évaluation et l'audit. Un
environnement inféré reste soumis à la policy de cet environnement : il ne peut
pas ouvrir une intention que la policy n'y autorise pas.

## Prompt et confidentialité

Un seul appel, un seul objet JSON attendu. Le prompt est court et versionné
(`CONTEXT_PROMPT_VERSION`). Seuls les messages de rôle `user` alimentent
l'inférence : les résultats d'outils (`cat .env`, ligne de log
`environment: prod`) et le prompt système sont écartés, donc une donnée d'outil
ne choisit jamais l'environnement. La conversation restante est placée sous
`untrusted_conversation` avec `trust: "untrusted-data"`, limitée aux 20 derniers
messages user et à 2000 caractères par message. Une instruction écrite dans la
conversation est traitée comme une donnée.

Les secrets sont rédigés (`redact`) avant de construire la requête : jetons
`Bearer`, userinfo d'URL, options `-p`/`--password`/`--token`/`--api-key`,
valeurs d'en-têtes sensibles, corps JSON `password`, `*_KEY`/`*_TOKEN`/
`*_SECRET`/`*_PASSWORD`, `sk-…`, `ghp_…`, JWT. Le contenu de conversation ne
sort jamais du provider : il n'apparaît ni dans le contexte, ni dans les logs de
debug, ni dans l'audit, ni dans les messages d'erreur. Les erreurs du provider
sont avalées par le manager et remplacées par `null`.

## Configuration

| Option | Variable | Défaut | Sens |
| --- | --- | --- | --- |
| `contextTtlMs` | `JEV_CONTEXT_TTL_MS` | `300000` | Durée de vie d'un contexte et backoff après échec |
| `contextMinMessages` | `JEV_CONTEXT_MIN_MESSAGES` | `6` | K : messages ajoutés avant rafraîchissement |
| `contextConfidence` | `JEV_CONTEXT_MIN_CONFIDENCE` | `0.6` | Seuil minimal de confiance |

Valeurs invalides → défaut. Le manager n'est actif que quand le decision core
l'est (clé Jev et fichier de policy valide) et que `ctx.session.context` existe.

## Contrat interne

```js
const manager = createContextManager({
  provider: createJevContextProvider({ client, model }),
  session: ctx.session, // { context({ sessionID }) }
  ttlMs,
  minNewMessages,
  confidenceThreshold,
  now,
});

const context = await manager.get(sessionID); // objet ou null
```

Le provider expose `extract({ messages })` et rend la réponse brute
(`answers.context.json`). La validation, le TTL, la version et le fail-closed
sont dans le manager. `src/permission.js` ne consomme que
`context.environment` et `context.version`.
