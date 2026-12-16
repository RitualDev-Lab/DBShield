import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { DEFAULT_CONFIG } from "../src/config/index.js";
import { PostgresWireProxy } from "../src/proxy/server.js";
import {
  DbShieldCloudClient,
  loadDbShieldCloudConfig,
  syncDbShieldCloudPolicy,
} from "../src/remote-control-plane.js";
import { createMcpServer } from "../src/server/index.js";

describe("Phase 2: DBShield Cloud Control Plane & Zero-Touch MDM Wiring", () => {
  it("loads MDM enroll.json zero-touch, syncs org policy, forwards audit & submits/polls approvals", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "dbshield-mdm-"));
    const mdmFile = join(tempDir, "enroll.json");
    const sqliteFile = join(tempDir, "test.sqlite");

    const auditEvents: Array<Record<string, unknown>> = [];
    const approvals = new Map<
      string,
      { id: string; status: "pending" | "approved" | "rejected"; pollCount: number }
    >();

    const server = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req)
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const bodyStr = Buffer.concat(chunks).toString("utf8");

      if (req.url === "/api/v1/dbshield/policies/org-mdm-test" && req.method === "GET") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            orgId: "org-mdm-test",
            safetyTier: "STRICT",
            blockedOperations: ["DROP", "TRUNCATE", "ALTER"],
            protectedTables: ["payments", "users"],
            requireApprovalForDdl: true,
            maxRowsUnfiltered: 250,
            updatedAt: new Date().toISOString(),
          }),
        );
        return;
      }
      if (req.url === "/api/v1/dbshield/audit" && req.method === "POST") {
        auditEvents.push(JSON.parse(bodyStr || "{}"));
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            id: `db_${auditEvents.length}`,
            r2Key: "orgs/org-mdm-test/audit.json",
          }),
        );
        return;
      }
      if (req.url === "/api/v1/dbshield/approvals" && req.method === "POST") {
        const id = `apr_${approvals.size + 1}`;
        approvals.set(id, { id, status: "pending", pollCount: 0 });
        res.writeHead(201, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            id,
            status: "pending",
            expiresAt: new Date(Date.now() + 60000).toISOString(),
          }),
        );
        return;
      }
      if (req.url?.startsWith("/api/v1/dbshield/approvals/") && req.method === "GET") {
        const id = req.url.split("/").pop()!;
        const rec = approvals.get(id);
        if (!rec) {
          res.writeHead(404).end();
          return;
        }
        rec.pollCount += 1;
        // Approve on second poll
        if (rec.pollCount >= 2) {
          rec.status = "approved";
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            approval: {
              id: rec.id,
              status: rec.status,
              decided_by: rec.status === "approved" ? "cto@acme.dev" : null,
            },
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const origEnv = {
      DBSHIELD_ORG_ID: process.env.DBSHIELD_ORG_ID,
      DBSHIELD_TOKEN: process.env.DBSHIELD_TOKEN,
      AGENTSHIELD_ORG_ID: process.env.AGENTSHIELD_ORG_ID,
      AGENTSHIELD_TOKEN: process.env.AGENTSHIELD_TOKEN,
      DBSHIELD_CONTROL_PLANE_URL: process.env.DBSHIELD_CONTROL_PLANE_URL,
      RITUALDEV_MDM_PATH: process.env.RITUALDEV_MDM_PATH,
    };

    try {
      process.env.DBSHIELD_ORG_ID = "";
      process.env.DBSHIELD_TOKEN = "";
      process.env.AGENTSHIELD_ORG_ID = "";
      process.env.AGENTSHIELD_TOKEN = "";
      process.env.DBSHIELD_CONTROL_PLANE_URL = "";

      writeFileSync(
        mdmFile,
        JSON.stringify({ orgId: "org-mdm-test", token: "shld_dev_mdm_fixture", endpoint: baseUrl }),
        "utf8",
      );
      process.env.RITUALDEV_MDM_PATH = mdmFile;

      // 1. MDM fallback resolves with zero interactive login
      const loaded = loadDbShieldCloudConfig();
      assert.equal(loaded?.orgId, "org-mdm-test");
      assert.equal(loaded?.endpoint, baseUrl);

      // 2. Startup sync pulls org STRICT policy, protectedTables, blockedOperations, maxRowsUnfiltered
      const synced = await syncDbShieldCloudPolicy(DEFAULT_CONFIG);
      assert.equal(synced.config.safetyTier, "STRICT");
      assert.equal(synced.config.maxRowsPerRead, 250);
      assert.deepEqual(synced.config.protectedTables, ["payments", "users"]);
      assert.deepEqual(synced.config.blockedOperations, ["DROP", "TRUNCATE", "ALTER"]);
      assert.equal(synced.config.requireApprovalForMutations, true);

      // 3. createMcpServer auto-wires cloudClient & syncs policy at startup
      const mcp = await createMcpServer({
        dialect: "sqlite",
        storagePath: sqliteFile,
        remoteApprovalPollIntervalMs: 50,
        remoteApprovalTimeoutMs: 1000,
      });
      try {
        assert.equal(mcp.config.safetyTier, "STRICT");
        assert.ok(mcp.cloudClient instanceof DbShieldCloudClient);

        // Submit & poll remote approval for DDL statement via DbShieldCloudClient
        const approvalDecision = await mcp.cloudClient.waitForApproval(
          {
            requestedBy: "dbshield-mcp",
            databaseName: "sqlite",
            statementPreview: "DROP TABLE payments;",
            riskLevel: "CRITICAL",
          },
          { pollIntervalMs: 50, timeoutMs: 1000 },
        );
        assert.equal(approvalDecision.status, "approved");
        assert.equal(approvalDecision.decidedBy, "cto@acme.dev");
      } finally {
        await mcp.stop();
      }

      // 4. PostgresWireProxy syncs remote org policy at start()
      const proxy = new PostgresWireProxy({
        listenPort: 0,
        upstreamPort: 5432,
        enableMetrics: false,
        config: { ...DEFAULT_CONFIG, maxRowsPerRead: 500 },
      });
      await proxy.start();
      await proxy.stop();

      // 5. Blocked SQL audit forwards cleanly to /api/v1/dbshield/audit
      const auditRes = await synced.cloudClient!.recordAuditEvent({
        severity: "critical",
        category: "ORG_POLICY_BLOCKED_OPERATION",
        summary: "Blocked DROP TABLE payments",
        database: "sqlite",
        action: "blocked",
      });
      assert.ok(auditRes.id);
      assert.equal(auditEvents.length >= 1, true);
    } finally {
      server.close();
      rmSync(tempDir, { recursive: true, force: true });
      for (const [k, v] of Object.entries(origEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it("switches DBShield guardrails into audit-only bypass when Break-Glass override is active and restores blocking on expiry", async () => {
    const { applyRemotePolicyToConfig } = await import("../src/remote-control-plane.js");
    const { SqlGuardEngine } = await import("../src/guard/engine.js");
    const { DEFAULT_CONFIG } = await import("../src/config/index.js");

    const activeCfg = applyRemotePolicyToConfig(DEFAULT_CONFIG, {
      orgId: "acme-bg",
      safetyTier: "STRICT",
      blockedOperations: ["DROP", "TRUNCATE"],
      protectedTables: ["users"],
      requireApprovalForDdl: true,
      maxRowsUnfiltered: 100,
      auditOnly: true,
      enforcementMode: "audit-only",
      breakGlass: {
        active: true,
        durationHours: 1,
        activatedBy: "cto@acme.io",
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
      updatedAt: new Date().toISOString(),
    });
    assert.equal(activeCfg.auditOnly, true);
    assert.equal(activeCfg.breakGlassActive, true);
    assert.equal(activeCfg.safetyTier, "PERMISSIVE");

    const auditGuard = new SqlGuardEngine(activeCfg);
    const evalAllowed = auditGuard.evaluate("DROP TABLE users;");
    assert.equal(evalAllowed.allowed, true);

    const restoredCfg = applyRemotePolicyToConfig(activeCfg, {
      orgId: "acme-bg",
      safetyTier: "STRICT",
      blockedOperations: ["DROP", "TRUNCATE"],
      protectedTables: ["users"],
      requireApprovalForDdl: true,
      maxRowsUnfiltered: 100,
      auditOnly: false,
      enforcementMode: "enforce",
      breakGlass: {
        active: true,
        expiresAt: new Date(Date.now() - 10_000).toISOString(),
      },
      updatedAt: new Date().toISOString(),
    });
    assert.equal(restoredCfg.auditOnly, false);
    assert.equal(restoredCfg.safetyTier, "STRICT");
    const strictGuard = new SqlGuardEngine(restoredCfg);
    const evalBlocked = strictGuard.evaluate("DROP TABLE users;");
    assert.equal(evalBlocked.allowed, false);
  });
});
