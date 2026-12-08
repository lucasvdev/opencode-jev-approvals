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
 * @property {{ context?: (request: { sessionID: string }) => Promise<unknown> }} [session]
 * @property {Record<string, unknown>} [options]
 */

/**
 * @typedef {object} SessionContext
 * @property {string} objective
 * @property {string} intent
 * @property {"dev" | "staging" | "prod"} environment
 * @property {number} confidence
 * @property {number} version
 * @property {string} updatedAt
 */

/**
 * @typedef {object} JevVerdict
 * @property {number} score
 * @property {string | null} kind
 */

/**
 * @typedef {object} OperationRequest
 * @property {string} [sessionID]
 * @property {string} action
 * @property {string[]} resources
 * @property {Record<string, unknown>} [metadata]
 * @property {string} [environment]  // "dev" | "staging" | "prod" | "unknown"
 */

/**
 * @typedef {object} CachedDecision
 * @property {PermissionEffect} effect
 * @property {string | null} kind
 * @property {number} score
 * @property {string} [message]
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
 * @property {number} contextTtlMs
 * @property {number} contextMinMessages
 * @property {number} contextConfidence
 * @property {Set<string>} actions
 * @property {boolean} debug
 * @property {boolean} readonly
 * @property {"dev" | "staging" | "prod" | "unknown"} environment
 */

export {};
