/**
 * @typedef {"allow" | "ask" | "deny"} PermissionEffect
 */

/**
 * @typedef {object} PermissionEvent
 * @property {string} [sessionID]
 * @property {string} [agent]
 * @property {string} action
 * @property {string[]} resources
 * @property {Record<string, unknown>} [metadata]
 * @property {unknown} [source]
 * @property {PermissionEffect} effect
 * @property {string} [message]
 */

/**
 * @typedef {object} PermissionApi
 * @property {(name: "evaluate", handler: (event: PermissionEvent) => Promise<void> | void) => Promise<void> | void} hook
 */

/**
 * @typedef {object} PluginContext
 * @property {PermissionApi} [permission]
 * @property {Record<string, unknown>} [options]
 */

/**
 * @typedef {object} JevVerdict
 * @property {number} score
 * @property {string | null} kind
 */

/**
 * @typedef {object} CachedDecision
 * @property {PermissionEffect} effect
 * @property {string | null} kind
 * @property {number} score
 */

/**
 * @typedef {object} ResolvedConfig
 * @property {string} endpoint
 * @property {string} model
 * @property {string | null} apiKey
 * @property {"options" | "env" | "file" | null} keySource
 * @property {number} threshold
 * @property {number} timeoutMs
 * @property {number} cacheTtlMs
 * @property {Set<string>} actions
 * @property {boolean} debug
 * @property {boolean} readonly
 */

export {};
