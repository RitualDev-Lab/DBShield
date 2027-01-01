import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { DEFAULT_CONFIG } from "../src/config/index.js";
import { installFleetForUserHomes } from "../src/configurator/index.js";
import { syncDbShieldCloudPolicy } from "../src/remote-control-plane.js";

describe("DBShield Phase 2: Multi-User Fleet Enroll & Silent Diagnostics", () => {
  it("auto-discovers IDEs across user profiles without overwriting existing MCP servers", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "dbshield-fleet-"));
    try {
      const alice = join(tmp, "alice");
      mkdirSync(join(alice, ".cursor"), { recursive: true });
      mkdirSync(join(alice, ".gemini", "antigravity"), { recursive: true });
      writeFileSync(
        join(alice, ".cursor", "mcp.json"),
        JSON.stringify({ mcpServers: { existing: { command: "node" } } }, null, 2),
      );

      const dry = await installFleetForUserHomes({ userHomes: [alice], dryRun: true });
      assert.equal(dry.targets.length, 2);
      assert.ok(dry.targets.every((t) => t.status === "unwired"));

      const applied = await installFleetForUserHomes({ userHomes: [alice], dryRun: false });
      assert.equal(applied.targets.length, 2);
      assert.ok(applied.targets.every((t) => t.status === "protected"));

      const cursorJson = JSON.parse(readFileSync(join(alice, ".cursor", "mcp.json"), "utf8"));
      assert.ok(cursorJson.mcpServers.existing);
      assert.ok(cursorJson.mcpServers.dbshield);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("reports silent diagnostic when policy sync fails", async () => {
    const calls: string[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (input) => {
      const url = String(input);
      calls.push(url);
      if (url.includes("/api/v1/dbshield/policies/")) {
        return new Response(JSON.stringify({ error: "Upstream unavailable" }), { status: 503 });
      }
      return new Response(JSON.stringify({ success: true }), { status: 201 });
    };
    try {
      const res = await syncDbShieldCloudPolicy(DEFAULT_CONFIG, {
        orgId: "acme-db",
        token: "shld_dev_db123",
        endpoint: "https://shield.ritualdev.in",
      });
      assert.equal(res.remotePolicy, null);
      assert.ok(res.syncError?.includes("503"));
      assert.ok(calls.some((u) => u.endsWith("/api/v1/telemetry/diagnostics")));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
