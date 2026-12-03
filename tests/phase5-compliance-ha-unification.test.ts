import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLogger } from "../src/audit/index.js";
import { ComplianceReporter } from "../src/compliance/reporter.js";
import { ResilientHttpClient } from "../src/network/resilient-client.js";
import { DevPulseUnifiedExporter } from "../src/telemetry/devpulse-exporter.js";
import type { DBShieldConfig } from "../src/types/index.js";

function verifyPdfXrefOffsets(pdfText: string): { objCount: number; xrefOffset: number } {
  const startxrefMatch = pdfText.match(/startxref\r?\n(\d+)\r?\n%%EOF/);
  assert.ok(startxrefMatch, "PDF must contain startxref and %%EOF");
  const xrefOffset = Number(startxrefMatch[1]);
  const buf = Buffer.from(pdfText, "utf8");
  assert.equal(buf.subarray(xrefOffset, xrefOffset + 4).toString("utf8"), "xref");

  const xrefSection = pdfText.slice(xrefOffset);
  const entryLines = xrefSection.match(/^\d{10} 00000 n $/gm) || [];
  assert.ok(entryLines.length >= 5, "PDF must have at least 5 active xref entries");

  for (let i = 0; i < entryLines.length; i++) {
    const bytePos = Number(entryLines[i].slice(0, 10));
    const expectedHeader = `${i + 1} 0 obj`;
    const actualSlice = buf.subarray(bytePos, bytePos + expectedHeader.length).toString("utf8");
    assert.equal(actualSlice, expectedHeader, `Object ${i + 1} offset ${bytePos} mismatch`);
  }

  return { objCount: entryLines.length, xrefOffset };
}

describe("Phase 5 (DBShield): Real Compliance Packs, Dynamic PDF Xref, HA Proxy/Circuit Breaker & DevPulse Export", () => {
  it("generates dynamic PDF byte-offset xref tables and evaluates controls strictly from runtime posture & date range", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dbshield-p5-comp-"));
    const logPath = path.join(tmpDir, "audit.jsonl");

    try {
      const logger = new AuditLogger(logPath, 100);
      await logger.log({
        auditId: "old-evt",
        timestamp: "2026-01-05T10:00:00.000Z",
        operation: "SELECT",
        status: "SUCCESS",
        riskLevel: "SAFE",
        riskScore: 0,
        sql: "SELECT 1",
        piiRedacted: true,
        rowCount: 1,
      });
      await logger.log({
        auditId: "win-evt-1",
        timestamp: "2026-06-15T12:00:00.000Z",
        operation: "DELETE",
        status: "BLOCKED",
        riskLevel: "HIGH",
        riskScore: 85,
        sql: "DELETE FROM users",
        piiRedacted: true,
        rowCount: 100,
      });

      const weakConfig: DBShieldConfig = {
        dialect: "postgres",
        safetyTier: "PERMISSIVE",
        maxRowsPerMutation: 50_000,
        maxEstimatedCost: 0,
        enablePiiMasking: false,
        sso: { enabled: false, provider: "oidc", clientId: "x" },
        virtualSchema: { enabled: false },
      };

      const weakReporter = new ComplianceReporter(weakConfig, logger);
      const weakReport = await weakReporter.generateReport({
        framework: "pci_dss",
        startDate: "2026-06-01T00:00:00.000Z",
        endDate: "2026-06-30T23:59:59.000Z",
        format: "json",
      });
      assert.ok(
        weakReport.score < 100,
        "Must never hardcode 100% COMPLIANT when controls are disabled",
      );
      assert.equal(
        weakReport.proofs.some((p) => p.status === "NON_COMPLIANT"),
        true,
      );

      const strictConfig: DBShieldConfig = {
        dialect: "postgres",
        safetyTier: "STRICT",
        maxRowsPerMutation: 100,
        maxEstimatedCost: 5000,
        enablePiiMasking: true,
        enableFormatPreservingPii: true,
        sso: { enabled: true, provider: "oidc", clientId: "c1" },
        virtualSchema: { enabled: true },
        siemTelemetry: { enabled: true, endpoint: "https://siem.example", format: "otlp" },
      };

      const strictReporter = new ComplianceReporter(strictConfig, logger);
      for (const fw of ["pci_dss", "gdpr", "hipaa", "eu_ai_act"] as const) {
        const res = await strictReporter.generateReport({
          framework: fw,
          startDate: "2026-06-01T00:00:00.000Z",
          endDate: "2026-06-30T23:59:59.000Z",
          format: "pdf",
        });
        assert.equal(res.status, "PASS", `${fw} should PASS with all controls active`);
        assert.equal(res.score, 100);
        assert.ok(
          res.rawReport?.includes("Entries In Window:     1"),
          "Must filter entries by date range",
        );
        verifyPdfXrefOffsets(res.rawReport || "");
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports HTTP CONNECT proxy tunneling, multi-region failover, circuit breakers, and unified DevPulse telemetry", async () => {
    const receivedBatches: unknown[] = [];
    const backupServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        receivedBatches.push(JSON.parse(body));
        res.writeHead(202, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ accepted: true }));
      });
    });
    await new Promise<void>((res) => backupServer.listen(0, "127.0.0.1", res));
    const backupPort = (backupServer.address() as net.AddressInfo).port;

    let connectCount = 0;
    const proxyServer = http.createServer();
    proxyServer.on("connect", (req, clientSock, head) => {
      connectCount++;
      const [host, portStr] = (req.url || "").split(":");
      const upstream = net.connect(Number(portStr) || 80, host, () => {
        clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(clientSock);
        clientSock.pipe(upstream);
      });
      upstream.on("error", () => clientSock.destroy());
    });
    await new Promise<void>((res) => proxyServer.listen(0, "127.0.0.1", res));
    const proxyPort = (proxyServer.address() as net.AddressInfo).port;

    try {
      const exporter = new DevPulseUnifiedExporter({
        endpoints: [
          "http://127.0.0.1:1/api/v1/ingest/unified",
          `http://127.0.0.1:${backupPort}/api/v1/ingest/unified`,
        ],
        apiKey: "dp-key-1",
      });
      const out = await exporter.publish({
        source: "dbshield",
        eventType: "policy_block",
        severity: "high",
        action: "BLOCKED",
        projectId: "proj-1",
        actor: "agent-db",
        target: "users",
      });
      assert.equal(out.delivered, true);
      assert.ok(out.endpoint?.includes(`:${backupPort}/`));
      assert.equal(receivedBatches.length, 1);

      const proxied = new ResilientHttpClient({
        proxyUrl: `http://127.0.0.1:${proxyPort}`,
        failureThreshold: 1,
        maxRetries: 1,
      });
      const proxyRes = await proxied.request(
        [`http://127.0.0.1:${backupPort}/api/v1/ingest/unified`],
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ events: [{ ok: true }] }),
        },
      );
      assert.equal(proxyRes.statusCode, 202);
      assert.equal(connectCount, 1);

      await assert.rejects(() =>
        proxied.request(["http://127.0.0.1:1/fail"], { method: "POST", body: "{}" }),
      );
      assert.equal(proxied.breaker.isOpen("http://127.0.0.1:1/fail"), true);
    } finally {
      proxyServer.closeAllConnections?.();
      await new Promise<void>((res) => proxyServer.close(() => res()));
      backupServer.closeAllConnections?.();
      await new Promise<void>((res) => backupServer.close(() => res()));
    }
  });
});
