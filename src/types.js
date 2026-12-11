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
 * @property {{ subscribe?: () => AsyncIterable<unknown> }} [event]
 * @property {Record<string, unknown>} [options]
 */

/**
 * @typedef {object} JevVerdict
 * @property {number} score
 * @property {string | null} kind
 */

/**
 * @typedef {object} OperationWorkspace
 * @property {string} directory absolute directory the operation runs in
 * @property {string | null} [subpath]
 * @property {string | null} [project]
 */

/**
 * @typedef {object} OperationRequest
 * @property {string} [sessionID]
 * @property {string} [agent]
 * @property {string} action
 * @property {string[]} resources
 * @property {Record<string, unknown>} [metadata]
 * @property {OperationWorkspace | null} [workspace]
 */

/**
 * @typedef {object} ResolvedConfig
 * @property {string} endpoint
 * @property {string} model
 * @property {string | null} apiKey
 * @property {"options" | "env" | "file" | null} keySource
 * @property {number} timeoutMs
 * @property {Set<string>} actions
 * @property {boolean} debug
 * @property {boolean} classifierLog
 * @property {string} auditFile
 * @property {string} classifierLogFile
 */

export {};
