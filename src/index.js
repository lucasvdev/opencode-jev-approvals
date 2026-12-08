import { createAuditSink } from "./audit/audit.js";
import { createJevClassifier } from "./classifier/jev-provider.js";
import { resolveConfig } from "./config.js";
import { createFileSink } from "./debug.js";
import { createPermissionHandler } from "./permission.js";
import { createJevClient } from "./jev.js";

export const PLUGIN_ID = "opencode-jev-approvals";
const DEFAULT_DEBUG_FILE = "/tmp/opencode/jev-approvals.log";

// Several setups can run in one runtime; the count tells whether they share a
// process.
const SETUP_COUNT = Symbol.for("opencode-jev-approvals.setup");

const nextSetup = () => {
  const store = globalThis;
  store[SETUP_COUNT] = (store[SETUP_COUNT] ?? 0) + 1;
  return store[SETUP_COUNT];
};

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
 * @param {typeof createPermissionHandler} [dependencies.createPermissionHandler]
 * @param {typeof createAuditSink} [dependencies.createAuditSink]
 * @param {typeof createJevClassifier} [dependencies.createJevClassifier]
 * @param {Pick<Console, "error" | "info" | "warn">} [dependencies.logger]
 */
export const createPlugin = (dependencies = {}) => {
  const resolveConfigImpl = dependencies.resolveConfig ?? resolveConfig;
  const createClient = dependencies.createJevClient ?? createJevClient;
  const createHandler = dependencies.createPermissionHandler ?? createPermissionHandler;
  const createAuditSinkImpl = dependencies.createAuditSink ?? createAuditSink;
  const createClassifierImpl = dependencies.createJevClassifier ?? createJevClassifier;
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

      let audit;
      try {
        audit = createAuditSinkImpl({ filePath: config.auditFile });
      } catch {
        audit = { record: async () => false };
      }

      const classifierLog = config.classifierLog
        ? createAuditSinkImpl({ filePath: config.classifierLogFile })
        : undefined;

      let classifier;
      try {
        classifier = createClassifierImpl({
          client,
          model: config.model,
          log: classifierLog,
        });
      } catch {
        classifier = undefined;
      }

      const handler = createHandler({
        classifier,
        actions: config.actions,
        audit,
        auditPath: config.auditFile,
        modelVersion: config.model,
        debug: config.debug,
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
          keySource: config.keySource,
          actions: [...config.actions],
          debugFile,
          pid: process.pid,
          setup: nextSetup(),
          auditFile: config.auditFile,
          classifierLog: config.classifierLog ? config.classifierLogFile : null,
        });
      }
    },
  };
};

export default createPlugin();
