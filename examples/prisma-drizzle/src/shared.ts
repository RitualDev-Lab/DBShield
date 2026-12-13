/**
 * Shared helpers for the Prisma / Drizzle DBShield examples.
 *
 * Both ORMs are pointed at the DBShield wire proxy on port 5433
 * (`dbshield proxy --port 5433 --tier STRICT`), never directly at
 * PostgreSQL on 5432. DBShield answers blocked statements with a native
 * PostgreSQL ErrorResponse whose message starts with
 * `[DBSHIELD_INTERCEPTED]`, so that marker is what proves the statement
 * was stopped before it reached PostgreSQL.
 */
export const PROXY_DATABASE_URL =
  process.env.DATABASE_URL ?? "postgresql://dbuser:secretpassword@127.0.0.1:5433/appdb";

/** Return the DBShield interception message from an ORM/driver error chain, if any. */
export function dbshieldMessage(error: unknown): string | undefined {
  // ORMs wrap driver errors (Drizzle exposes the pg error as `cause`,
  // Prisma nests it in its own error types), so walk the cause chain.
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (current !== undefined && current !== null && !seen.has(current)) {
    seen.add(current);
    const message = current instanceof Error ? current.message : String(current);
    if (message.includes("DBSHIELD_INTERCEPTED")) {
      // Prisma errors embed the server message in a multi-line dump;
      // surface just the interception line.
      const markerIdx = message.indexOf("[DBSHIELD_INTERCEPTED]");
      const line = message
        .slice(markerIdx)
        .split("\n")[0]
        .replace(/["'](?=[,)]\s*$)/, "")
        .trim();
      return line.length > 220 ? `${line.slice(0, 220)}...` : line;
    }
    current = current instanceof Error ? current.cause : undefined;
  }
  return undefined;
}

export function isBlockedByDbshield(error: unknown): boolean {
  return dbshieldMessage(error) !== undefined;
}

/**
 * Run a destructive ORM call and report whether DBShield intercepted it.
 * Returns true only when the call failed with a DBShield interception
 * error (i.e. the statement never reached PostgreSQL).
 */
export async function expectBlocked(label: string, run: () => Promise<unknown>): Promise<boolean> {
  try {
    await run();
    console.log(`NOT BLOCKED  ${label} executed without a DBShield error`);
    return false;
  } catch (error) {
    if (isBlockedByDbshield(error)) {
      console.log(`BLOCKED      ${label}\n             -> ${dbshieldMessage(error)}`);
      return true;
    }
    console.log(`ERROR        ${label} failed for a non-DBShield reason: ${String(error)}`);
    return false;
  }
}
