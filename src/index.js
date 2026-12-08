import { createCache } from "./cache.js";
import { createAuditSink } from "./audit/audit.js";
import { startReplyListener } from "./audit/replies.js";
import { createJevClassifier } from "./classifier/jev-provider.js";
import { createContextManager } from "./context/manager.js";
import { createJevContextProvider } from "./context/provider.js";
import { resolveConfig } from "./config.js";
import {
  DEFAULT_AUDIT_FILE,
  DEFAULT_LEARNED_FILE,
  DEFAULT_POLICY_FILE,
  loadPolicy,
} from "./config/load.js";
import { createFileSink } from "./debug.js";
import { createJevClient } from "./jev.js";
import { loadLearned } from "./learning.js";
import { createPermissionHandler } from "./permission.js";
import { DEFAULT_POLICY } from "./policy/policy.js";

export const PLUGIN_ID = "opencode-jev-approvals";
const DEFAULT_DEBUG_FILE = "/tmp/opencode/jev-approvals.log";

/**
 * @param {Pick<Console, "error" | "info" | "warn">} logger
 * @param {((message: string) => void) | null} sink
 */
const withFileSink = (logger, sink) => {
  if (!sink) return logger;
  const write = (level, args) => {
    const message = args
      .map((entry) => (typeof entry === "string" ? entry : JSON.stringify(entry)))
      .join(" ");
    sink(`${level} ${message}`);
  };
  return {
    info: (...args) => {
      logger.info(...args);
      write("info", args);
    },
    warn: (...args) => {
      logger.warn(...args);
      write("warn", args);
    },
    error: (...args) => {
      logger.error(...args);
      write("error", args);
    },
  };
};

/**
 * @param {object} [dependencies]
 * @param {typeof resolveConfig} [dependencies.resolveConfig]
 * @param {typeof createJevClient} [dependencies.createJevClient]
 * @param {typeof createCache} [dependencies.createCache]
 * @param {typeof createPermissionHandler} [dependencies.createPermissionHandler]
 * @param {typeof loadPolicy} [dependencies.loadPolicy]
 * @param {typeof createAuditSink} [dependencies.createAuditSink]
 * @param {typeof createJevClassifier} [dependencies.createJevClassifier]
 * @param {typeof createContextManager} [dependencies.createContextManager]
 * @param {typeof createJevContextProvider} [dependencies.createContextProvider]
 * @param {Pick<Console, "error" | "info" | "warn">} [dependencies.logger]
 */
export const createPlugin = (dependencies = {}) => {
  const resolveConfigImpl = dependencies.resolveConfig ?? resolveConfig;
  const createClient = dependencies.createJevClient ?? createJevClient;
  const createCacheImpl = dependencies.createCache ?? createCache;
  const createHandler = dependencies.createPermissionHandler ?? createPermissionHandler;
  const loadPolicyImpl = dependencies.loadPolicy ?? loadPolicy;
  const createAuditSinkImpl = dependencies.createAuditSink ?? createAuditSink;
  const createClassifierImpl = dependencies.createJevClassifier ?? createJevClassifier;
  const createContextManagerImpl = dependencies.createContextManager ?? createContextManager;
  const createContextProviderImpl =
    dependencies.createContextProvider ?? createJevContextProvider;
  const logger = dependencies.logger ?? console;

  return {
    id: PLUGIN_ID,

    /**
     * @param {import("./types.js").PluginContext} ctx
     * @returns {Promise<void>}
     */
    async setup(ctx) {
      if (!ctx?.permission?.hook) {
        logger.warn("[jev-approvals] permission hooks are unavailable; plugin skipped");
        return;
      }

      let config;
      try {
        config = await resolveConfigImpl({
          options: ctx.options ?? {},
          env: process.env,
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error(`[jev-approvals] configuration failed: ${message}`);
        return;
      }

      if (!config.apiKey) {
        logger.warn(
          "[jev-approvals] no Jev API key; permission requests will wait for you",
        );
        return;
      }

      let client;
      try {
        client = createClient({
          endpoint: config.endpoint,
          apiKey: config.apiKey,
          model: config.model,
          timeoutMs: config.timeoutMs,
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error(`[jev-approvals] Jev client failed: ${message}`);
        return;
      }

      // The decision core is active when a policy is configured, valid or
      // not: a configured but invalid/unreadable policy becomes
      // DEFAULT_POLICY (hold everything), never the old Jev score path. Only
      // a genuinely absent default file keeps the threshold path.
      let classifier;
      let policy;
      let audit;
      let contextManager;
      let policyWarning;
      let coreActive = false;
      const auditFile = process.env.JEV_AUDIT_FILE || DEFAULT_AUDIT_FILE;

      /**
       * @param {Record<string, unknown>} activePolicy
       */
      const activateCore = (activePolicy) => {
        coreActive = true;
        policy = activePolicy;
        try {
          audit = createAuditSinkImpl({ filePath: auditFile });
        } catch {
          audit = { record: async () => false };
        }
        // A missing classifier must hold, never fall back to the score.
        try {
          classifier = createClassifierImpl({
            client,
            model: config.model,
            intentions: activePolicy.intentions,
          });
        } catch {
          classifier = undefined;
        }
        try {
          contextManager = createContextManagerImpl({
            provider: createContextProviderImpl({ client, model: config.model }),
            session: ctx.session,
            ttlMs: config.contextTtlMs,
            minNewMessages: config.contextMinMessages,
            confidenceThreshold: config.contextConfidence,
          });
        } catch {
          contextManager = undefined;
        }
      };

      try {
        const policyFile = process.env.JEV_POLICY_FILE || DEFAULT_POLICY_FILE;
        const loaded = await loadPolicyImpl({ filePath: policyFile });
        const absent =
          loaded.source !== "file" &&
          (loaded.error === "ENOENT" || loaded.error === "ENOTDIR") &&
          !process.env.JEV_POLICY_FILE;
        if (!absent) {
          activateCore(loaded.policy ?? DEFAULT_POLICY);
          if (loaded.source !== "file") {
            policyWarning = `[jev-approvals] policy unavailable (${loaded.error}); using DEFAULT_POLICY`;
          }
        } else {
          policyWarning = `[jev-approvals] no valid policy file (${loaded.error}); using the Jev threshold path`;
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        // A loader failure on a configured core holds everything.
        activateCore(DEFAULT_POLICY);
        policyWarning = `[jev-approvals] policy load failed (${message}); using DEFAULT_POLICY`;
      }

      // Learned rules are optional: an absent or broken file only loses the
      // shortcuts, it never changes a decision by itself.
      const learnedFile = process.env.JEV_LEARNED_FILE || DEFAULT_LEARNED_FILE;
      let learned = [];
      try {
        learned = (await loadLearned({ filePath: learnedFile })).rules;
      } catch {
        learned = [];
      }

      const debugFile = process.env.JEV_DEBUG_FILE || DEFAULT_DEBUG_FILE;
      const pluginLogger = withFileSink(
        logger,
        config.debug ? createFileSink(debugFile) : null,
      );
      const cache = createCacheImpl({ ttlMs: config.cacheTtlMs });
      // The project cwd is not on the permission event; it is available once,
      // at setup, as context.location.directory. Without it (or
      // JEV_READ_ROOTS) path-taking reads stay at ask.
      const projectDirectory =
        typeof ctx.location?.directory === "string" ? ctx.location.directory : null;
      const handler = createHandler({
        client,
        cache,
        threshold: config.threshold,
        actions: config.actions,
        debug: config.debug,
        readonly: config.readonly,
        readRoots: projectDirectory ? [projectDirectory] : [],
        ...(coreActive
          ? {
              classifier,
              policy,
              audit,
              auditPath: auditFile,
              environment: config.environment ?? "unknown",
              modelVersion: config.model,
              contextManager,
              learned,
            }
          : {}),
        logger: pluginLogger,
      });

      try {
        await ctx.permission.hook("evaluate", handler);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error(`[jev-approvals] permission hook failed: ${message}`);
        return;
      }

      // The learning loop only observes: replies are appended to the audit,
      // never turned into a policy change.
      if (coreActive && audit) {
        startReplyListener({ events: ctx.event, audit, logger: pluginLogger });
      }

      if (policyWarning) logger.warn(policyWarning);

      if (config.debug) {
        pluginLogger.info("[jev-approvals] ready", {
          endpoint: config.endpoint,
          model: config.model,
          threshold: config.threshold,
          keySource: config.keySource,
          actions: [...config.actions],
          debugFile,
        });
      }
    },
  };
};

export default createPlugin();
