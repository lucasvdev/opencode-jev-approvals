import fs from "node:fs";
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
 * Content commands are proved separately: every path argument must resolve
 * (realpath, symlinks included) under an allowed root and outside the secret
 * patterns. Everything else falls through.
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
  "which",
  "whoami",
  "[",
]);

/** Commands refused outright even when wrapped by a known name. */
const REFUSED_COMMANDS = new Set([
  "alias",
  "builtin",
  "command",
  "env",
  "exec",
  "rtk",
  "sudo",
  "xargs",
]);

/**
 * @param {string} candidate
 * @param {string} root
 * @returns {boolean}
 */
const isUnder = (candidate, root) => {
  if (!root || root === path.sep) return false;
  return candidate === root || candidate.startsWith(root + path.sep);
};

/**
 * @param {string} root
 * @returns {string}
 */
const realRoot = (root) => {
  try {
    return fs.realpathSync(root);
  } catch {
    return path.resolve(root);
  }
};

/**
 * Allowed read roots: the project cwd, /tmp/opencode, plus JEV_READ_ROOTS
 * (`:` separated). An explicit empty list means "no project cwd known", so
 * only /tmp/opencode and the env list remain.
 *
 * @param {string[] | undefined} extra
 * @param {Record<string, string | undefined>} [env]
 * @returns {string[]}
 */
export const resolveReadRoots = (extra, env = process.env) => {
  const values = [];
  if (Array.isArray(extra)) {
    values.push(...extra);
  } else {
    values.push(process.cwd());
  }
  if (typeof env?.JEV_READ_ROOTS === "string") {
    values.push(...env.JEV_READ_ROOTS.split(":"));
  }
  values.push("/tmp/opencode");

  const roots = [];
  for (const value of values) {
    if (typeof value !== "string") continue;
    const trimmed = value.trim();
    if (!trimmed || !path.isAbsolute(trimmed)) continue;
    const resolved = path.resolve(trimmed);
    if (path.dirname(resolved) === resolved) continue;
    roots.push(realRoot(resolved));
  }
  return [...new Set(roots)];
};

/**
 * @param {string} target
 * @returns {boolean}
 */
const isAllowedWriteTarget = (target) => {
  const resolved = path.resolve(target);
  if (resolved === path.resolve("/dev/null")) return true;
  const tmp = path.resolve("/tmp");
  if (!isUnder(resolved, tmp)) return false;
  try {
    return isUnder(fs.realpathSync(resolved), tmp);
  } catch {
    if (!resolved.startsWith(tmp + path.sep)) return false;
    try {
      return isUnder(fs.realpathSync(path.dirname(resolved)), tmp);
    } catch {
      return false;
    }
  }
};

/**
 * Prove one path token: no substitution, no `..`, no secret pattern, and the
 * real target stays under an allowed root. Globs are expanded and every match
 * must pass.
 *
 * @param {string} token
 * @param {string[]} roots
 * @param {{ allowGlob?: boolean }} [options]
 * @returns {boolean}
 */
const validatePathToken = (token, roots, { allowGlob = true } = {}) => {
  if (typeof token !== "string" || token.length === 0) return false;
  if (token === "-") return true;
  if (token.includes("$") || token.includes("`")) return false;
  if (token.split(/[\\/]/).includes("..")) return false;
  if (SECRET_PATH.test(token)) return false;
  if (roots.length === 0) return false;

  const base =
    roots.find((root) => {
      try {
        return fs.statSync(root).isDirectory();
      } catch {
        return false;
      }
    }) ?? process.cwd();

  let targets;
  if (allowGlob && /[*?[]/.test(token)) {
    try {
      targets = fs.globSync(token, { cwd: base });
    } catch {
      return false;
    }
    if (targets.length === 0) return false;
    targets = targets.map((match) => path.resolve(base, match));
  } else {
    // Relative paths come from a shell that runs in the project cwd.
    targets = [path.isAbsolute(token) ? token : path.resolve(base, token)];
  }

  return targets.every((target) => {
    let real;
    try {
      real = fs.realpathSync(target);
    } catch {
      return false;
    }
    if (SECRET_PATH.test(real)) return false;
    return roots.some((root) => isUnder(real, root));
  });
};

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
 * Read a redirection target starting after the operator. Returns the raw
 * target (quotes removed) plus the next index, or null when unparsable.
 *
 * @param {string} text
 * @param {number} start
 * @returns {{ target: string, index: number } | null}
 */
const readRedirectTarget = (text, start) => {
  let index = start;
  while (index < text.length && /\s/.test(text[index])) index += 1;
  if (index >= text.length) return null;

  if (text[index] === "&") {
    let target = "&";
    index += 1;
    while (index < text.length && /[0-9-]/.test(text[index])) {
      target += text[index];
      index += 1;
    }
    return /^&\d+$/.test(target) ? { target, index } : null;
  }

  const quote = text[index] === "'" || text[index] === '"' ? text[index] : null;
  let target = "";
  if (quote) {
    index += 1;
    while (index < text.length) {
      const character = text[index];
      if (character === "\\" && quote === '"') {
        target += text[index + 1] ?? "";
        index += 2;
        continue;
      }
      if (character === quote) {
        index += 1;
        break;
      }
      target += character;
      index += 1;
    }
    return target ? { target, index } : null;
  }

  while (index < text.length && !/[\s|&;<>()]/.test(text[index])) {
    target += text[index];
    index += 1;
  }
  return target ? { target, index } : null;
};

/**
 * Strip output redirections whose target is /tmp or /dev/null (and input
 * redirections whose target is proved under a root). Any other redirection
 * makes the command unprovable.
 *
 * @param {string} text
 * @param {string[]} roots
 * @returns {{ text: string } | null}
 */
const extractRedirects = (text, roots) => {
  let cleaned = "";
  let index = 0;

  while (index < text.length) {
    const character = text[index];

    if (character === "'" || character === '"') {
      let end = index + 1;
      while (end < text.length) {
        if (text[end] === "\\" && character === '"') {
          end += 2;
          continue;
        }
        if (text[end] === character) {
          end += 1;
          break;
        }
        end += 1;
      }
      cleaned += text.slice(index, end);
      index = end;
      continue;
    }
    if (character === "\\") {
      cleaned += text.slice(index, index + 2);
      index += 2;
      continue;
    }
    if (character === "<" || character === ">") {
      let operator = character;
      index += 1;
      if (operator === ">" && text[index] === ">") {
        operator = ">>";
        index += 1;
      }
      if (operator === "<" && text[index] === "<") return null;

      const fd = /(\d+)$/.exec(cleaned);
      if (fd) {
        const start = cleaned.length - fd[1].length;
        if (start === 0 || /[\s|&;]/.test(cleaned[start - 1])) {
          cleaned = cleaned.slice(0, start);
        }
      }

      const read = readRedirectTarget(text, index);
      if (!read) return null;
      index = read.index;

      if (read.target.startsWith("&")) continue;
      if (operator === "<") {
        if (!validatePathToken(read.target, roots, { allowGlob: false })) return null;
      } else if (!isAllowedWriteTarget(read.target)) {
        return null;
      }
      cleaned += " ";
      continue;
    }
    cleaned += character;
    index += 1;
  }

  return { text: cleaned };
};

/**
 * Per-command option grammar used to tell paths from flags and values.
 *
 * @param {string} command
 * @returns {{
 *   shortValues: Record<string, number>,
 *   pathShort: Set<string>,
 *   safeShort: Set<string>,
 *   longValues: Record<string, number>,
 *   pathLong: Set<string>,
 *   safeLong: Set<string>,
 *   refuseLong: Set<string>,
 *   refuseShort: Set<string>,
 *   pattern: boolean,
 *   maxPositional: number | null,
 * } | null}
 */
const contentSpec = (command) => {
  const base = {
    shortValues: {},
    pathShort: new Set(),
    safeShort: new Set(),
    longValues: {},
    pathLong: new Set(),
    safeLong: new Set(["help", "version"]),
    refuseLong: new Set(),
    refuseShort: new Set(),
    pattern: false,
    maxPositional: null,
  };

  switch (command) {
    case "cat":
      return {
        ...base,
        safeShort: new Set(["A", "b", "e", "E", "n", "s", "t", "T", "u", "v"]),
        safeLong: new Set([
          "help", "version", "show-all", "number-nonblank", "show-ends",
          "number", "squeeze-blank", "show-tabs", "show-nonprinting",
        ]),
      };
    case "head":
    case "tail":
      return {
        ...base,
        shortValues: { n: 1, c: 1, s: 1 },
        longValues: { lines: 1, bytes: 1, sleep: 1, pid: 1, "max-unchanged-stats": 1 },
        safeShort: new Set(["q", "v", "f", "F", "z"]),
        safeLong: new Set([
          "help", "version", "quiet", "silent", "verbose", "follow", "retry",
          "zero-terminated",
        ]),
      };
    case "wc":
      return {
        ...base,
        refuseLong: new Set(["files0-from"]),
        safeShort: new Set(["c", "m", "l", "L", "w"]),
        safeLong: new Set([
          "help", "version", "bytes", "chars", "lines", "max-line-length", "words",
        ]),
      };
    case "sort":
      return {
        ...base,
        shortValues: { k: 1, t: 1, S: 1, T: 1, o: 1 },
        longValues: {
          key: 1, "field-separator": 1, "buffer-size": 1,
          "temporary-directory": 1, output: 1, "batch-size": 1, parallel: 1,
          "files0-from": 1, sort: 1,
        },
        refuseLong: new Set(["temporary-directory", "output", "files0-from"]),
        refuseShort: new Set(["T", "o"]),
        safeShort: new Set(["b", "d", "f", "g", "h", "i", "M", "n", "R", "r", "V", "s", "u", "z", "c"]),
        safeLong: new Set([
          "help", "version", "ignore-leading-blanks", "dictionary-order",
          "ignore-case", "general-numeric-sort", "human-numeric-sort",
          "month-sort", "numeric-sort", "random-sort", "reverse",
          "version-sort", "stable", "unique", "zero-terminated", "merge",
          "check", "debug",
        ]),
      };
    case "uniq":
      return {
        ...base,
        shortValues: { f: 1, s: 1, w: 1 },
        longValues: { "skip-fields": 1, "skip-chars": 1, "check-chars": 1, group: 1 },
        maxPositional: 1,
        safeShort: new Set(["c", "d", "D", "u", "i", "z"]),
        safeLong: new Set([
          "help", "version", "count", "repeated", "all-repeated", "unique",
          "ignore-case", "zero-terminated",
        ]),
      };
    case "cut":
      return {
        ...base,
        shortValues: { d: 1, f: 1, c: 1, b: 1 },
        longValues: {
          delimiter: 1, fields: 1, characters: 1, bytes: 1, "output-delimiter": 1,
        },
        safeShort: new Set(["s", "n", "z"]),
        safeLong: new Set([
          "help", "version", "only-delimited", "complement", "zero-terminated",
        ]),
      };
    case "jq":
      return {
        ...base,
        shortValues: { f: 1 },
        pathShort: new Set(["f"]),
        longValues: { "from-file": 1, arg: 2, argjson: 2 },
        pathLong: new Set(["from-file"]),
        refuseLong: new Set(["slurpfile", "rawfile", "args", "jsonargs"]),
        pattern: true,
        safeShort: new Set(["r", "c", "e", "S", "M", "j", "a", "s", "R", "C"]),
        safeLong: new Set([
          "help", "version", "raw-output", "compact-output", "exit-status",
          "sort-keys", "monochrome-output", "ascii-output", "join-output",
          "slurp", "raw-input", "color-output", "tab", "indent", "seq",
          "stream", "stream-errors", "null-input",
        ]),
      };
    case "grep":
      return {
        ...base,
        shortValues: { A: 1, B: 1, C: 1, m: 1, e: 1, d: 1, D: 1, f: 1 },
        pathShort: new Set(["f"]),
        longValues: {
          "after-context": 1, "before-context": 1, context: 1, "max-count": 1,
          regexp: 1, file: 1, directories: 1, devices: 1, include: 1,
          exclude: 1, "exclude-dir": 1, "include-from": 1, "exclude-from": 1,
          label: 1, "binary-files": 1, "group-separator": 1,
        },
        pathLong: new Set(["file", "include-from", "exclude-from"]),
        refuseLong: new Set(["recursive", "dereference-recursive"]),
        pattern: true,
        safeShort: new Set(["i", "n", "H", "h", "s", "v", "o", "c", "l", "L", "q", "E", "F", "G", "P", "w", "x", "z", "a", "I", "U", "b", "T", "Z"]),
        safeLong: new Set([
          "help", "version", "ignore-case", "invert-match", "count",
          "files-with-matches", "files-without-match", "line-number",
          "no-filename", "with-filename", "only-matching", "quiet", "silent",
          "extended-regexp", "fixed-strings", "basic-regexp", "perl-regexp",
          "word-regexp", "line-regexp", "null", "null-data", "text", "binary",
          "byte-offset", "initial-tab", "color", "colour", "no-color",
          "no-messages", "line-buffered",
        ]),
      };
    default:
      return null;
  }
};

/**
 * @param {string} command
 * @param {string[]} args
 * @param {string[]} roots
 * @returns {boolean}
 */
const isReadonlyContentCommand = (command, args, roots) => {
  const spec = contentSpec(command);
  if (!spec) return false;

  const positionals = [];
  let patternProvided = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--") {
      positionals.push(...args.slice(index + 1));
      break;
    }
    if (arg === "-" || !arg.startsWith("-")) {
      positionals.push(arg);
      continue;
    }

    if (arg.startsWith("--")) {
      const equals = arg.indexOf("=");
      const name = equals === -1 ? arg.slice(2) : arg.slice(2, equals);
      const inline = equals === -1 ? undefined : arg.slice(equals + 1);
      if (spec.refuseLong.has(name)) return false;
      const count = spec.longValues[name] ?? 0;
      if (count > 0) {
        const values = inline === undefined ? [] : [inline];
        while (values.length < count && index + 1 < args.length) {
          values.push(args[++index]);
        }
        if (values.length !== count) return false;
        if (spec.pathLong.has(name)) {
          for (const value of values) {
            if (!validatePathToken(value, roots)) return false;
          }
        }
        if (name === "regexp") patternProvided = true;
        if (command === "jq" && name === "from-file") patternProvided = true;
        if (command === "grep" && name === "directories" && values[0] === "recurse") {
          return false;
        }
        continue;
      }
      if (!spec.safeLong.has(name)) return false;
      continue;
    }

    // head -30 / tail -30 are the historical form of -n 30.
    if ((command === "head" || command === "tail") && /^-\d+$/.test(arg)) continue;

    if (spec.refuseShort.has(arg[1])) return false;
    // grep -r/-R recurse; attached values like -eerror only ever over-refuse.
    if (command === "grep" && /[rR]/.test(arg.slice(1))) return false;

    const letter = arg[1];
    const takes = spec.shortValues[letter] ?? 0;
    if (takes > 0) {
      const value = arg.length > 2 ? arg.slice(2) : args[++index];
      if (value === undefined) return false;
      if (spec.pathShort.has(letter) && !validatePathToken(value, roots)) {
        return false;
      }
      if (letter === "e") patternProvided = true;
      if (command === "jq" && letter === "f") patternProvided = true;
      if (command === "grep" && letter === "d" && value === "recurse") return false;
      continue;
    }

    for (const character of arg.slice(1)) {
      if (!spec.safeShort.has(character)) return false;
    }
  }

  let paths = positionals;
  if (spec.pattern) {
    if (positionals.length === 0) return false;
    if (!patternProvided) paths = positionals.slice(1);
  }
  if (spec.maxPositional !== null && paths.length > spec.maxPositional) {
    return false;
  }
  return paths.every((token) => validatePathToken(token, roots));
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
 * @param {string[]} roots
 * @returns {boolean}
 */
const isReadonlyTokens = (tokens, roots) => {
  if (tokens.some((token) => token.split(/[\\/]/).includes(".."))) return false;

  const commandToken = tokens[0];
  if (!commandToken) return false;
  const command = path.basename(commandToken);
  if (REFUSED_COMMANDS.has(command)) return false;
  const args = tokens.slice(1);

  if (args.some((arg) => EXEC_FLAG.test(arg))) return false;

  if (contentSpec(command)) {
    // An absolute path to a file named `cat` is not provably coreutils.
    if (commandToken.includes("/")) return false;
    return isReadonlyContentCommand(command, args, roots);
  }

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
 * @param {string[]} [readRoots] resolved when omitted; [] means no project cwd
 * @returns {boolean}
 */
export const isReadonlyShellCommand = (command, readRoots) => {
  if (typeof command !== "string") return false;
  const text = command.trim();
  if (!text) return false;
  if (text.includes("$")) return false;
  if (SECRET_PATH.test(text)) return false;

  const roots = resolveReadRoots(readRoots);
  const redirected = extractRedirects(text, roots);
  if (!redirected) return false;

  const segments = splitCommand(redirected.text);
  if (!segments) return false;

  return segments.every((segment) => {
    const tokens = tokenize(segment);
    return tokens !== null && isReadonlyTokens(tokens, roots);
  });
};

/**
 * `read` and `external_directory` carry paths in resources, never metadata.
 *
 * @param {import("./types.js").PermissionEvent} event
 * @param {string[]} [readRoots]
 * @returns {boolean}
 */
export const isReadonlyPathEvent = (event, readRoots) => {
  if (event.action !== "read" && event.action !== "external_directory") return false;
  if (!Array.isArray(event.resources) || event.resources.length === 0) return false;
  const roots = resolveReadRoots(readRoots);
  return event.resources.every((resource) => {
    if (typeof resource !== "string") return false;
    const token = resource.endsWith("*") ? resource.replace(/\*+$/, "") : resource;
    if (!token) return false;
    return validatePathToken(token, roots, { allowGlob: false });
  });
};

/**
 * @param {import("./types.js").PermissionEvent} event
 * @param {string[]} [readRoots]
 * @returns {boolean}
 */
export const isReadonlyShellEvent = (event, readRoots) => {
  if (event.action !== "shell") return false;
  if (!Array.isArray(event.resources) || event.resources.length !== 1) return false;
  const command = event.resources[0];
  return isReadonlyShellCommand(command, readRoots);
};

/**
 * @param {import("./types.js").PermissionEvent} event
 * @param {string[]} [readRoots]
 * @returns {boolean}
 */
export const isReadonlyEvent = (event, readRoots) => {
  if (event.action === "shell") return isReadonlyShellEvent(event, readRoots);
  return isReadonlyPathEvent(event, readRoots);
};
