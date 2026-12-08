/**
 * @template T
 * @param {object} input
 * @param {number} input.ttlMs
 * @param {number} [input.maxEntries]
 * @param {() => number} [input.now]
 */
export const createCache = ({ ttlMs, maxEntries = 500, now = Date.now }) => {
  /** @type {Map<string, { value: T, expiresAt: number }>} */
  const entries = new Map();

  return {
    /**
     * @param {string} key
     * @returns {T | undefined}
     */
    get(key) {
      const entry = entries.get(key);
      if (!entry) return undefined;
      if (entry.expiresAt <= now()) {
        entries.delete(key);
        return undefined;
      }
      // Refresh insertion order so the least recently used entry is evicted.
      entries.delete(key);
      entries.set(key, entry);
      return entry.value;
    },

    /**
     * @param {string} key
     * @param {T} value
     */
    set(key, value) {
      if (maxEntries <= 0) return;
      entries.delete(key);
      entries.set(key, { value, expiresAt: now() + ttlMs });
      while (entries.size > maxEntries) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
    },

    clear() {
      entries.clear();
    },

    get size() {
      return entries.size;
    },
  };
};
