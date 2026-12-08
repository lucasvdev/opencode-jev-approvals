import { appendFile } from "node:fs/promises";

/**
 * Append-only debug sink used when the host does not expose plugin console
 * output. The queue keeps writes ordered without blocking permission checks.
 *
 * @param {string} filePath
 * @returns {(message: string) => void}
 */
export const createFileSink = (filePath) => {
  let queue = Promise.resolve();
  return (message) => {
    queue = queue
      .then(() => appendFile(filePath, `${new Date().toISOString()} ${message}\n`))
      .catch(() => {});
  };
};
