import { createCache } from "./cache.js";
import { resolveConfig } from "./config.js";
import { createFileSink } from "./debug.js";
import { createJevClient } from "./jev.js";
import { createPermissionHandler } from "./permission.js";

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
 * @param {Pick<Console, "error" | "info" | "warn">} [dependencies.logger]
 */
export const createPlugin = (dependencies = {}) => {
  const resolveConfigImpl = dependencies.resolveConfig ?? resolveConfig;
  const createClient = dependencies.createJevClient ?? createJevClient;
  const createCacheImpl = dependencies.createCache ?? createCache;
  const createHandler = dependencies.createPermissionHandler ?? createPermissionHandler;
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

      const debugFile = process.env.JEV_DEBUG_FILE || DEFAULT_DEBUG_FILE;
      const pluginLogger = withFileSink(
        logger,
        config.debug ? createFileSink(debugFile) : null,
      );
      const cache = createCacheImpl({ ttlMs: config.cacheTtlMs });
      const handler = createHandler({
        client,
        cache,
        threshold: config.threshold,
        actions: config.actions,
        debug: config.debug,
        readonly: config.readonly,
        logger: pluginLogger,
      });

      try {
        await ctx.permission.hook("evaluate", handler);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error(`[jev-approvals] permission hook failed: ${message}`);
        return;
      }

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
