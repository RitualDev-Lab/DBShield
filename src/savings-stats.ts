import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, hostname, platform } from "node:os";
import { dirname, join } from "node:path";
import { loadDbShieldCloudConfig } from "./remote-control-plane.js";
import { getPackageVersion } from "./version.js";

export interface DbShieldSavingsEvent {
  timestamp: string;
  category:
    | "destructive_sql_blocked"
    | "rows_saved_rollback"
    | "runaway_query_killed"
    | "pii_masked";
  summary: string;
  rowsSaved?: number;
  count?: number;
  usdSaved?: number;
}

export interface DbShieldSavingsStats {
  version: number;
  updatedAt: string;
  destructiveSqlBlocked: number;
  rowsSavedFromDeletion: number;
  runawayQueriesKilled: number;
  piiFieldsMasked: number;
  estimatedUsdSaved: number;
  recentEvents: DbShieldSavingsEvent[];
}

export function getDefaultDbShieldStatsPath(): string {
  return process.env.DBSHIELD_STATS_PATH || join(homedir(), ".dbshield", "savings-stats.json");
}

export function emptyDbShieldStats(): DbShieldSavingsStats {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    destructiveSqlBlocked: 0,
    rowsSavedFromDeletion: 0,
    runawayQueriesKilled: 0,
    piiFieldsMasked: 0,
    estimatedUsdSaved: 0,
    recentEvents: [],
  };
}

export function loadDbShieldStats(statsPath?: string): DbShieldSavingsStats {
  const path = statsPath || getDefaultDbShieldStatsPath();
  if (!existsSync(path)) {
    return emptyDbShieldStats();
  }
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<DbShieldSavingsStats>;
    return {
      version: typeof parsed.version === "number" ? parsed.version : 1,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      destructiveSqlBlocked: Number(parsed.destructiveSqlBlocked ?? 0) || 0,
      rowsSavedFromDeletion: Number(parsed.rowsSavedFromDeletion ?? 0) || 0,
      runawayQueriesKilled: Number(parsed.runawayQueriesKilled ?? 0) || 0,
      piiFieldsMasked: Number(parsed.piiFieldsMasked ?? 0) || 0,
      estimatedUsdSaved: Number(parsed.estimatedUsdSaved ?? 0) || 0,
      recentEvents: Array.isArray(parsed.recentEvents) ? parsed.recentEvents.slice(0, 25) : [],
    };
  } catch {
    return emptyDbShieldStats();
  }
}

export function saveDbShieldStats(
  stats: DbShieldSavingsStats,
  statsPath?: string,
): DbShieldSavingsStats {
  const path = statsPath || getDefaultDbShieldStatsPath();
  const dir = dirname(path);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  const updated: DbShieldSavingsStats = {
    ...stats,
    updatedAt: new Date().toISOString(),
    estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
    recentEvents: stats.recentEvents.slice(0, 25),
  };
  writeFileSync(path, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
  return updated;
}

export function resetDbShieldStats(statsPath?: string): DbShieldSavingsStats {
  return saveDbShieldStats(emptyDbShieldStats(), statsPath);
}

const DEFAULT_USD_PER_DB_EVENT: Record<DbShieldSavingsEvent["category"], number> = {
  destructive_sql_blocked: 50,
  rows_saved_rollback: 2,
  runaway_query_killed: 15,
  pii_masked: 1,
};

export function recordDbShieldSaving(
  event: Omit<DbShieldSavingsEvent, "timestamp">,
  statsPath?: string,
): DbShieldSavingsStats {
  // Skip mutating developer global ~/.dbshield/savings-stats.json during unrelated tests unless overridden
  if (!statsPath && !process.env.DBSHIELD_STATS_PATH && process.env.NODE_TEST_CONTEXT) {
    return emptyDbShieldStats();
  }
  try {
    const current = loadDbShieldStats(statsPath);
    const qty = Math.max(1, event.count ?? 1);
    const rows = Math.max(0, event.rowsSaved ?? 0);
    const usd =
      event.usdSaved ??
      (event.category === "rows_saved_rollback"
        ? Math.max(10, rows * 0.5)
        : DEFAULT_USD_PER_DB_EVENT[event.category] * qty);

    if (event.category === "destructive_sql_blocked") {
      current.destructiveSqlBlocked += qty;
      current.rowsSavedFromDeletion += rows;
    } else if (event.category === "rows_saved_rollback") {
      current.destructiveSqlBlocked += qty;
      current.rowsSavedFromDeletion += rows;
    } else if (event.category === "runaway_query_killed") {
      current.runawayQueriesKilled += qty;
    } else if (event.category === "pii_masked") {
      current.piiFieldsMasked += qty;
    }

    current.estimatedUsdSaved = Number((current.estimatedUsdSaved + usd).toFixed(2));
    current.recentEvents.unshift({
      ...event,
      count: qty,
      rowsSaved: rows,
      usdSaved: Number(usd.toFixed(2)),
      timestamp: new Date().toISOString(),
    });
    current.recentEvents = current.recentEvents.slice(0, 25);
    return saveDbShieldStats(current, statsPath);
  } catch {
    return emptyDbShieldStats();
  }
}

export function formatDbShieldStatsReport(stats: DbShieldSavingsStats): string {
  const lines = [
    "🛡️  DBShield — Blocked & Saved Report",
    "───────────────────────────────────────",
    `Destructive SQL Banned:      ${stats.destructiveSqlBlocked}`,
    `Rows Saved From Deletion:    ${stats.rowsSavedFromDeletion.toLocaleString()}`,
    `Runaway Queries Killed:      ${stats.runawayQueriesKilled}`,
    `PII Fields Masked (Wire/MCP):${stats.piiFieldsMasked}`,
    `Estimated Savings / Avoided: $${stats.estimatedUsdSaved.toFixed(2)}`,
    `Last Updated:                ${stats.updatedAt}`,
  ];
  if (stats.recentEvents.length > 0) {
    lines.push("", "Recent Guardrail Interventions:");
    for (const ev of stats.recentEvents.slice(0, 5)) {
      lines.push(`  • [${ev.category}] ${ev.summary}`);
    }
  }
  return lines.join("\n");
}

export async function syncDbShieldStatsToCloud(
  stats: DbShieldSavingsStats,
  options: { fetchImpl?: typeof fetch; agentId?: string } = {},
): Promise<{ ok: boolean; error?: string }> {
  const cfg = loadDbShieldCloudConfig();
  if (!cfg) {
    return {
      ok: false,
      error: "Not enrolled/logged in. Configure enroll.json or DBSHIELD_ORG_ID / DBSHIELD_TOKEN.",
    };
  }
  const endpoint = (cfg.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
  const host = hostname() || "local-db-host";
  const agentId =
    options.agentId ||
    `${host
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, "-")
      .slice(0, 70)}-dbshield`;
  const fetchImpl = options.fetchImpl ?? fetch;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetchImpl(`${endpoint}/api/v1/telemetry/heartbeat`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "X-AgentShield-Org": cfg.orgId,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        agentId,
        hostname: host,
        agentRuntime: "dbshield-stats",
        osPlatform: platform(),
        totalCommandsBlocked: stats.destructiveSqlBlocked + stats.runawayQueriesKilled,
        totalSecretsRedacted: stats.piiFieldsMasked,
        roiMetrics: {
          destructiveSqlBlocked: stats.destructiveSqlBlocked,
          rowsSavedFromDeletion: stats.rowsSavedFromDeletion,
          runawayQueriesKilled: stats.runawayQueriesKilled,
          piiFieldsMasked: stats.piiFieldsMasked,
          estimatedUsdSaved: stats.estimatedUsdSaved,
        },
        cliVersions: { dbshield: getPackageVersion() },
      }),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      return { ok: false, error: `HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}
