import { createAuditSink } from "./audit/audit.js";
import { createJevClassifier } from "./classifier/jev-provider.js";
import { resolveConfig } from "./config.js";
import { createFileSink } from "./debug.js";
import { createPermissionHandler } from "./permission.js";
import { createSessionMemory, startApprovalListener } from "./session-memory.js";
import { createJevClient } from "./jev.js";
import { DEFAULT_RULES, loadRules, seedRulesFile } from "./rules.js";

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

      let rules;
      try {
        rules = await loadRules(config.rulesFile);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        pluginLogger.warn(
          `[jev-approvals] rules file unreadable, keeping high/critical ask: ${message}`,
        );
        rules = DEFAULT_RULES;
      }

      // First run: drop the shipped rules where the user can edit them.
      if (rules === DEFAULT_RULES) {
        try {
          if (await seedRulesFile(config.rulesFile)) {
            rules = await loadRules(config.rulesFile);
            pluginLogger.info("[jev-approvals] default rules written", {
              rulesFile: config.rulesFile,
            });
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          pluginLogger.warn(`[jev-approvals] could not write default rules: ${message}`);
        }
      }

      // A script the user approved three times in one session runs freely for
      // an hour: fewer prompts on repeated tooling, no wider policy.
      const memory = createSessionMemory({ threshold: 3, ttlMs: 60 * 60 * 1000 });

      // The permission event carries no working directory: read it from the
      // session so the classifier can tell a project path from the system one.
      const resolveWorkspace = async (sessionID) => {
        if (typeof sessionID !== "string" || sessionID.length === 0) return null;
        try {
          const session = await ctx.session.get({ sessionID });
          const location = session?.location ?? ctx.location;
          const directory =
            location && typeof location.directory === "string" ? location.directory : null;
          if (!directory) return null;
          return {
            directory,
            subpath: typeof session?.subpath === "string" ? session.subpath : null,
            project:
              typeof session?.projectID === "string"
                ? session.projectID
                : typeof location?.project?.canonical === "string"
                  ? location.project.canonical
                  : null,
          };
        } catch {
          return null;
        }
      };

      const handler = createHandler({
        classifier,
        actions: config.actions,
        audit,
        resolveWorkspace,
        rules,
        memory,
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

      startApprovalListener({ events: ctx.event, memory, logger: pluginLogger });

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
          rulesFile: config.rulesFile,
          rules: rules.rules.length,
        });
      }
    },
  };
};

export default createPlugin();
