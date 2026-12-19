import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

let cachedVersion: string | null = null;

/**
 * Reads and caches the package version from package.json once per process.
 */
export function getPackageVersion(fallback = "0.2.10"): string {
  if (cachedVersion !== null) {
    return cachedVersion;
  }
  try {
    let dir = path.dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 4; i++) {
      const candidate = path.join(dir, "package.json");
      if (fs.existsSync(candidate)) {
        const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as { version?: string };
        if (typeof parsed.version === "string" && parsed.version.length > 0) {
          cachedVersion = parsed.version;
          return cachedVersion;
        }
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch {
    // Fall back when running in an isolated bundle without package.json.
  }
  cachedVersion = fallback;
  return cachedVersion;
}

export const DBSHIELD_VERSION = getPackageVersion();
