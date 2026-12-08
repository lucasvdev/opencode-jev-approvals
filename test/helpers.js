/**
 * @param {Partial<import("../src/types.js").PermissionEvent>} [overrides]
 * @returns {import("../src/types.js").PermissionEvent}
 */
export const makeEvent = (overrides = {}) => ({
  action: "shell",
  resources: ["npm test"],
  metadata: { command: "npm test" },
  effect: "ask",
  ...overrides,
});

/**
 * @param {number} score
 * @param {string | null} [kind]
 * @returns {import("../src/types.js").JevVerdict}
 */
export const makeVerdict = (score, kind = "writes_project") => ({ score, kind });

/**
 * @param {number} score
 * @param {string | null} [kind]
 */
export const makeJevResponse = (score, kind = "writes_project") => ({
  ok: true,
  status: 200,
  json: async () => ({
    answers: {
      ask: { noul: score },
      ...(kind ? { kind: { choice: kind } } : {}),
    },
  }),
});

/**
 * @param {(url: string, init: RequestInit) => Promise<unknown>} handler
 */
export const makeFetch = (handler) => {
  /** @type {Array<[string, RequestInit]>} */
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push([String(url), init]);
    return handler(String(url), init);
  };
  return { fetchImpl, calls };
};
