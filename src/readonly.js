import path from "node:path";

/**
 * Conservative read-only shell detector.
 *
 * It only returns true for commands whose arguments cannot write, delete,
 * install, publish, or execute another program. Anything uncertain falls
 * through to Jev and then to the user. Secret paths always fall through.
 */

const SECRET_PATH =
  /(?:^|[^A-Za-z0-9_])(?:\.ssh|\.aws|\.gnupg|\.docker|\.npmrc|\.netrc|id_rsa|id_ed25519|secrets?)(?=$|[^A-Za-z0-9_])|\.(?:env(?!\.example)(?:\.[\w.-]+)?|pem|key|kdbx|p12|gpg)(?=$|[^A-Za-z0-9_])/i;

/**
 * Content and filtering commands (cat, grep, rg, head, tail, sort, jq, cut,
 * uniq) are deliberately absent: they can read any file, including through a
 * symlink, and the text-only secret check cannot see the real target.
 */
const READONLY_COMMANDS = new Set([
  "basename",
  "date",
  "df",
  "dirname",
  "du",
  "echo",
  "file",
  "hostname",
  "id",
  "ls",
  "lsof",
  "pgrep",
  "printf",
  "ps",
  "pwd",
  "readlink",
  "realpath",
  "ss",
  "stat",
  "test",
  "tr",
  "tree",
  "type",
  "uname",
  "wc",
  "which",
  "whoami",
  "[",
]);

/**
 * Flags that make a read command run another program or text converter.
 */
const EXEC_FLAG =
  /^(?:-O|--open-files-in-pager|--textconv|--ext-diff|--compress-program|--pre(?:=|$))/;

const GIT_READ = new Set([
  "blame",
  "describe",
  "diff",
  "for-each-ref",
  "grep",
  "log",
  "ls-files",
  "ls-tree",
  "merge-base",
  "name-rev",
  "reflog",
  "rev-parse",
  "show",
  "show-ref",
  "shortlog",
  "status",
  "whatchanged",
]);

const GIT_BRANCH_FLAGS = new Set([
  "-a",
  "-r",
  "-v",
  "-vv",
  "--all",
  "--remotes",
  "--verbose",
  "--show-current",
  "--contains",
  "--merged",
  "--no-merged",
]);

const GIT_TAG_FLAGS = new Set([
  "-l",
  "--list",
  "-n",
  "--contains",
  "--merged",
  "--no-merged",
  "--sort",
  "--format",
]);

const DOCKER_READ = new Set([
  "diff",
  "history",
  "images",
  "info",
  "inspect",
  "logs",
  "port",
  "ps",
  "stats",
  "top",
  "version",
]);

const DOCKER_GROUPS = new Map([
  ["compose", new Set(["ls", "logs", "ps", "top", "version"])],
  ["container", new Set(["diff", "inspect", "logs", "ls", "port", "ps", "stats", "top"])],
  ["context", new Set(["ls"])],
  ["image", new Set(["history", "inspect", "ls"])],
  ["network", new Set(["inspect", "ls"])],
  ["system", new Set(["df", "info"])],
  ["volume", new Set(["inspect", "ls"])],
]);

const FIND_WRITE_FLAGS = new Set([
  "-delete",
  "-exec",
  "-execdir",
  "-fls",
  "-fprint",
  "-fprint0",
  "-fprintf",
  "-ok",
  "-okdir",
]);

/**
 * Split a shell line on pipes, `&&`, `||` and `;` outside quotes. Returns
 * null when the line uses redirection, background execution, subshells,
 * command substitution, or unbalanced quotes.
 *
 * @param {string} text
 * @returns {string[] | null}
 */
const splitCommand = (text) => {
  const segments = [];
  let current = "";
  let quote = null;

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quote) {
      if (
        quote === '"' &&
        (character === "`" || (character === "$" && text[index + 1] === "("))
      ) {
        return null;
      }
      current += character;
      if (character === "\\" && quote === '"') {
        current += text[index + 1] ?? "";
        index += 1;
      } else if (character === quote) {
        quote = null;
      }
      continue;
    }

    if (character === "'" || character === '"') {
      quote = character;
      current += character;
      continue;
    }
    if (character === "\\") {
      current += character + (text[index + 1] ?? "");
      index += 1;
      continue;
    }
    if (character === "`" || (character === "$" && text[index + 1] === "(")) {
      return null;
    }
    if (
      character === ">" ||
      character === "<" ||
      character === "(" ||
      character === ")" ||
      character === "{" ||
      character === "}" ||
      character === "\n" ||
      character === "\r"
    ) {
      return null;
    }
    if (character === "&") {
      if (text[index + 1] !== "&") return null;
      if (current.trim()) segments.push(current.trim());
      current = "";
      index += 1;
      continue;
    }
    if (character === "|") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      if (text[index + 1] === "|") index += 1;
      continue;
    }
    if (character === ";") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }
    current += character;
  }

  if (quote) return null;
  if (current.trim()) segments.push(current.trim());
  return segments.length > 0 ? segments : null;
};

/**
 * Tokenise one shell segment, removing quotes and escapes. Returns null on an
 * unbalanced quote.
 *
 * @param {string} segment
 * @returns {string[] | null}
 */
const tokenize = (segment) => {
  const tokens = [];
  let current = "";
  let quote = null;

  for (let index = 0; index < segment.length; index += 1) {
    const character = segment[index];
    if (quote) {
      if (character === "\\" && quote === '"') {
        current += segment[index + 1] ?? "";
        index += 1;
      } else if (character === quote) {
        quote = null;
      } else {
        current += character;
      }
      continue;
    }

    if (character === "'" || character === '"') {
      quote = character;
      continue;
    }
    if (character === "\\") {
      current += segment[index + 1] ?? "";
      index += 1;
      continue;
    }
    if (/\s/.test(character)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += character;
  }

  if (quote) return null;
  if (current) tokens.push(current);
  return tokens.length > 0 ? tokens : null;
};

/**
 * @param {string[]} args
 * @param {Set<string>} allowed
 * @returns {boolean}
 */
const onlyFlags = (args, allowed) => args.every((arg) => allowed.has(arg));

/**
 * @param {string[]} args
 * @returns {boolean}
 */
const isReadonlyGit = (args) => {
  const subcommand = args[0];
  if (!subcommand) return false;
  const rest = args.slice(1);

  if (GIT_READ.has(subcommand)) {
    if (rest.some((arg) => arg === "--output" || arg.startsWith("--output="))) {
      return false;
    }
    if (subcommand === "reflog" && rest.some((arg) => arg === "expire" || arg === "delete")) {
      return false;
    }
    return true;
  }

  if (subcommand === "branch") {
    if (rest.length === 0) return true;
    if (rest.some((arg) => arg === "--list" || arg === "-l")) return true;
    return onlyFlags(rest, GIT_BRANCH_FLAGS);
  }

  if (subcommand === "tag") {
    if (rest.length === 0) return true;
    if (rest.some((arg) => arg === "--list" || arg === "-l")) return true;
    return onlyFlags(rest, GIT_TAG_FLAGS);
  }

  if (subcommand === "remote") {
    if (rest.length === 0) return true;
    if (rest[0] === "show") return true;
    return onlyFlags(rest, new Set(["-v", "--verbose"]));
  }

  if (subcommand === "stash") {
    return rest[0] === "list" || rest[0] === "show";
  }

  if (subcommand === "worktree") {
    return rest[0] === "list";
  }

  if (subcommand === "submodule") {
    return rest[0] === "status" || rest[0] === "summary";
  }

  return false;
};

/**
 * @param {string[]} args
 * @returns {boolean}
 */
const isReadonlyDocker = (args) => {
  const subcommand = args[0];
  if (!subcommand) return false;
  if (DOCKER_READ.has(subcommand)) return true;
  const group = DOCKER_GROUPS.get(subcommand);
  if (!group) return false;
  const action = args[1];
  return action !== undefined && group.has(action);
};

/**
 * @param {string[]} args
 * @returns {boolean}
 */
const isReadonlyFind = (args) =>
  !args.some((arg) => FIND_WRITE_FLAGS.has(arg));

/**
 * @param {string} command
 * @param {string[]} args
 * @returns {boolean}
 */
const isReadonlyKnownCommand = (command, args) => {
  if (!READONLY_COMMANDS.has(command)) return false;

  if (command === "tree") {
    return !args.some(
      (arg) => arg === "-o" || arg === "--output" || arg.startsWith("--output="),
    );
  }
  if (command === "date") {
    return !args.some((arg) => arg === "-s" || arg === "--set" || arg.startsWith("--set="));
  }
  if (command === "file") {
    return !args.some((arg) => arg === "-C" || arg === "--compile");
  }
  if (command === "hostname") {
    return args.every((arg) => arg.startsWith("-"));
  }
  if (command === "ss") {
    return !args.some((arg) => arg === "-K" || arg === "--kill");
  }
  return true;
};

/**
 * @param {string[]} tokens
 * @returns {boolean}
 */
const isReadonlyTokens = (tokens) => {
  if (tokens.some((token) => token.split(/[\\/]/).includes(".."))) return false;

  const commandTokens = tokens[0] === "rtk" ? tokens.slice(1) : tokens;
  const commandToken = commandTokens[0];
  if (!commandToken) return false;
  const command = path.basename(commandToken);
  const args = commandTokens.slice(1);

  if (args.some((arg) => EXEC_FLAG.test(arg))) return false;

  if (command === "git") return isReadonlyGit(args);
  if (command === "docker") return isReadonlyDocker(args);
  if (command === "find") return isReadonlyFind(args);

  if (command === "npm" || command === "pnpm" || command === "yarn" || command === "bun") {
    return args.length === 1 && ["-v", "--version", "ls", "list"].includes(args[0]);
  }
  if (command === "node" || command === "python" || command === "python3" || command === "deno") {
    return args.length === 1 && ["-v", "--version", "-h", "--help"].includes(args[0]);
  }

  return isReadonlyKnownCommand(command, args);
};

/**
 * @param {string} command
 * @returns {boolean}
 */
export const isReadonlyShellCommand = (command) => {
  if (typeof command !== "string") return false;
  const text = command.trim();
  if (!text) return false;
  if (text.includes("$")) return false;
  if (SECRET_PATH.test(text)) return false;

  const segments = splitCommand(text);
  if (!segments) return false;

  return segments.every((segment) => {
    const tokens = tokenize(segment);
    return tokens !== null && isReadonlyTokens(tokens);
  });
};

/**
 * @param {import("./types.js").PermissionEvent} event
 * @returns {boolean}
 */
export const isReadonlyShellEvent = (event) => {
  if (event.action !== "shell") return false;
  if (!Array.isArray(event.resources) || event.resources.length !== 1) return false;
  const command = event.resources[0];
  return isReadonlyShellCommand(command);
};
