import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { describe } from "node:test";
import {
  formatDbShieldStatsReport,
  loadDbShieldStats,
  recordDbShieldSaving,
  syncDbShieldStatsToCloud,
} from "../src/savings-stats.js";

const CLI_PATH = join(process.cwd(), "dist", "cli.js");

describe("Phase 5: DBShield Savings & Blocks Counter + CLI stats", () => {
  test("tracks destructive SQL bans, rows saved by rollback, runaway kills, PII masks, CLI stats, and cloud sync", async () => {
    const dir = mkdtempSync(join(tmpdir(), "dbshield-stats-"));
    try {
      const statsPath = join(dir, "savings-stats.json");

      recordDbShieldSaving(
        { category: "destructive_sql_blocked", summary: "Blocked DROP TABLE users" },
        statsPath,
      );
      recordDbShieldSaving(
        {
          category: "rows_saved_rollback",
          rowsSaved: 420,
          summary: "Rolled back bulk DELETE FROM orders (420 rows saved)",
        },
        statsPath,
      );
      recordDbShieldSaving(
        { category: "runaway_query_killed", summary: "Killed query at 5000ms timeout" },
        statsPath,
      );
      recordDbShieldSaving(
        { category: "pii_masked", count: 3, summary: "Masked 3 email fields on wire" },
        statsPath,
      );

      const loaded = loadDbShieldStats(statsPath);
      assert.strictEqual(loaded.destructiveSqlBlocked, 2);
      assert.strictEqual(loaded.rowsSavedFromDeletion, 420);
      assert.strictEqual(loaded.runawayQueriesKilled, 1);
      assert.strictEqual(loaded.piiFieldsMasked, 3);
      assert.ok(loaded.estimatedUsdSaved > 0);

      const cliOut = spawnSync(
        process.execPath,
        [CLI_PATH, "stats", "--stats-path", statsPath, "--json"],
        { cwd: dir, encoding: "utf8" },
      );
      assert.strictEqual(cliOut.status, 0, cliOut.stderr);
      const parsed = JSON.parse(cliOut.stdout.trim());
      assert.strictEqual(parsed.stats.rowsSavedFromDeletion, 420);

      const textReport = formatDbShieldStatsReport(parsed.stats);
      assert.ok(textReport.includes("Blocked & Saved Report"));
      assert.ok(textReport.includes("Rows Saved From Deletion:    420"));

      let syncedPayload: Record<string, unknown> | null = null;
      const syncRes = await syncDbShieldStatsToCloud(parsed.stats, {
        fetchImpl: (async (_url: unknown, init?: RequestInit) => {
          syncedPayload = JSON.parse(String(init?.body || "{}"));
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }) as typeof fetch,
      });
      // Without enroll.json / env creds it returns informative error cleanly OR succeeds if machine enrolled
      if (syncRes.ok) {
        assert.ok(syncedPayload);
      } else {
        assert.ok(syncRes.error?.includes("Not enrolled"));
      }

      const resetOut = spawnSync(
        process.execPath,
        [CLI_PATH, "stats", "--stats-path", statsPath, "--reset", "--json"],
        { cwd: dir, encoding: "utf8" },
      );
      assert.strictEqual(resetOut.status, 0);
      assert.strictEqual(JSON.parse(resetOut.stdout.trim()).stats.rowsSavedFromDeletion, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
