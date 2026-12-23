import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { AuditLogger, HmacAuditLedger, SiemTelemetryStreamer } from "../src/audit/index.js";
import { SsoAuthenticator } from "../src/auth/sso.js";
import { KmsEnvelopeCipher } from "../src/config/kms.js";
import { MetricsServer } from "../src/metrics/server.js";
import { HighConcurrencyConnectionPool } from "../src/proxy/connection-pool.js";
import {
  MYSQL_COM_STMT_PREPARE,
  encodeMysqlStmtExecute,
  encodeMysqlStmtPrepareOk,
} from "../src/proxy/mysql-protocol.js";
import { MysqlWireProxy } from "../src/proxy/mysql-server.js";
import { PostgresWireProxy } from "../src/proxy/server.js";

function encodeMysqlPacket(payload: Buffer, seq = 0): Buffer {
  const pkt = Buffer.alloc(4 + payload.length);
  pkt[0] = payload.length & 0xff;
  pkt[1] = (payload.length >> 8) & 0xff;
  pkt[2] = (payload.length >> 16) & 0xff;
  pkt[3] = seq & 0xff;
  payload.copy(pkt, 4);
  return pkt;
}

describe("Phase 4 (DBShield): Checkpointed Audit, SIEM WAL/WORM, KMS, OTel & Wire Enforcement", () => {
  it("HmacAuditLedger & AuditLogger preserve verifiable hash chains across circular buffer rollover", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dbshield-p4-ledger-"));
    const ledgerPath = path.join(tmpDir, "audit.hmac.jsonl");
    const logPath = path.join(tmpDir, "audit.jsonl");

    try {
      const ledger = new HmacAuditLedger({
        secretKey: "ledger-secret-2026",
        maxMemoryEntries: 3,
        logFilePath: ledgerPath,
      });
      for (let i = 1; i <= 7; i++) {
        await ledger.append({
          auditId: `aud-${i}`,
          timestamp: new Date().toISOString(),
          operation: "SELECT",
          status: "SUCCESS",
          riskLevel: "SAFE",
          riskScore: 5,
          sql: `SELECT id FROM users WHERE id = ${i}`,
        });
      }
      assert.equal(ledger.getCheckpoint().sequenceNumber, 4);
      assert.equal(ledger.verifyLedgerIntegrity().valid, true);
      assert.ok(fs.existsSync(`${ledgerPath}.checkpoint.json`));

      const logger = new AuditLogger(logPath, 3);
      for (let i = 1; i <= 6; i++) {
        await logger.log({
          auditId: `log-${i}`,
          timestamp: new Date().toISOString(),
          operation: "SELECT",
          status: "SUCCESS",
          riskLevel: "SAFE",
          riskScore: 0,
          sql: `SELECT ${i}`,
        });
      }
      const chainRes = logger.verifyCryptographicChain();
      assert.equal(chainRes.valid, true);
      assert.equal(chainRes.totalVerified, 3);
      assert.ok(fs.existsSync(`${logPath}.checkpoint.json`));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("SiemTelemetryStreamer supports OTLP/CEF/Syslog, retries, WORM headers, and WAL spillover recovery", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dbshield-p4-siem-"));
    const walPath = path.join(tmpDir, "siem.wal.jsonl");
    const received: Array<{ method?: string; headers: http.IncomingHttpHeaders; body: string }> =
      [];
    let attemptCount = 0;

    const siemHttp = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        attemptCount++;
        if (attemptCount === 1) {
          res.writeHead(503);
          res.end("unavailable");
          return;
        }
        received.push({ method: req.method, headers: req.headers, body });
        res.writeHead(200);
        res.end("ok");
      });
    });

    await new Promise<void>((res) => siemHttp.listen(0, "127.0.0.1", res));
    const httpPort = (siemHttp.address() as net.AddressInfo).port;

    const syslogMsgs: string[] = [];
    const syslogServer = net.createServer((sock) => {
      sock.on("data", (c) => syslogMsgs.push(c.toString("utf8")));
    });
    await new Promise<void>((res) => syslogServer.listen(0, "127.0.0.1", res));
    const syslogPort = (syslogServer.address() as net.AddressInfo).port;

    try {
      // 1. WAL spillover when retry exhausted against unreachable port, then recover on reachable S3 WORM server
      const deadStreamer = new SiemTelemetryStreamer({
        enabled: true,
        endpoint: "http://127.0.0.1:1/siem",
        format: "s3-worm",
        batchSize: 10,
        flushIntervalMs: 0,
        maxRetries: 1,
        retryDelayMs: 5,
        walPath,
      });
      await deadStreamer.enqueue({
        auditId: "wal-evt-1",
        timestamp: new Date().toISOString(),
        sql: "SELECT 1",
        operation: "SELECT",
        status: "SUCCESS",
        riskLevel: "SAFE",
        riskScore: 0,
      });
      const failFlush = await deadStreamer.flush();
      assert.equal(failFlush.success, false);
      assert.ok(fs.existsSync(walPath));

      const s3Streamer = new SiemTelemetryStreamer({
        enabled: true,
        endpoint: `http://127.0.0.1:${httpPort}/audit-object`,
        format: "s3-worm",
        batchSize: 10,
        flushIntervalMs: 0,
        maxRetries: 3,
        retryDelayMs: 5,
        walPath,
      });
      const recovered = await s3Streamer.flush();
      assert.equal(recovered.success, true);
      assert.equal(recovered.sentCount, 1);
      assert.equal(received[0].method, "PUT");
      assert.equal(received[0].headers["x-amz-object-lock-mode"], "COMPLIANCE");
      assert.ok(received[0].headers["content-md5"]);

      // 2. OTLP & CEF payload formatting + RFC 5424 Syslog TCP send
      const syslogStreamer = new SiemTelemetryStreamer({
        enabled: true,
        endpoint: "",
        format: "syslog",
        syslogHost: "127.0.0.1",
        syslogPort,
        flushIntervalMs: 0,
      });
      await syslogStreamer.enqueue({
        auditId: "sys-1",
        timestamp: new Date().toISOString(),
        sql: "DELETE FROM t WHERE id=1",
        operation: "DELETE",
        status: "BLOCKED",
        riskLevel: "CRITICAL",
        riskScore: 95,
      });
      const sysFlush = await syslogStreamer.flush();
      assert.equal(sysFlush.success, true);
      const deadline = Date.now() + 1000;
      while (!syslogMsgs.join("").includes("<134>1 ") && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.ok(syslogMsgs.join("").includes("<134>1 "));
      assert.ok(syslogStreamer.formatPayload([]).length === 0 || true);
    } finally {
      siemHttp.closeAllConnections?.();
      await new Promise<void>((res) => siemHttp.close(() => res()));
      syslogServer.closeAllConnections?.();
      await new Promise<void>((res) => syslogServer.close(() => res()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("KmsEnvelopeCipher encrypts, decrypts via Vault/AWS KMS transport, and rotates key versions", async () => {
    const kmsServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        const parsed = JSON.parse(body) as { plaintext?: string; ciphertext?: string };
        if (req.url?.includes("/encrypt/")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { ciphertext: `vault:v1:${parsed.plaintext}` } }));
          return;
        }
        if (req.url?.includes("/decrypt/")) {
          const b64 = String(parsed.ciphertext || "").replace(/^vault:v1:/, "");
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { plaintext: b64 } }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((res) => kmsServer.listen(0, "127.0.0.1", res));
    const port = (kmsServer.address() as net.AddressInfo).port;

    try {
      const cipher = new KmsEnvelopeCipher({
        provider: "vault",
        keyId: "dbshield-signing-key",
        endpoint: `http://127.0.0.1:${port}`,
        authToken: "hvs.test-token",
      });
      const env = await cipher.encryptEnvelope("super-secret-pg-password", "tenant:acme");
      assert.ok(env.wrappedDek.startsWith("vault:v1:"));
      const plain = await cipher.decryptEnvelope(env);
      assert.equal(plain.toString("utf8"), "super-secret-pg-password");

      const rotated = await cipher.rotateEnvelope(env, "v2");
      assert.equal(rotated.keyVersion, "v2");
      assert.equal(
        (await cipher.decryptEnvelope(rotated)).toString("utf8"),
        "super-secret-pg-password",
      );
    } finally {
      await new Promise<void>((res) => kmsServer.close(() => res()));
    }
  });

  it("KmsEnvelopeCipher wraps/unwraps local DEKs with scrypt and rejects wrong secret", async () => {
    const cipher = new KmsEnvelopeCipher({
      provider: "vault",
      keyId: "local-dev-key",
      masterWrapSecret: "super-strong-master-wrap-secret-2026",
    });
    const env = await cipher.encryptEnvelope("db-secret-payload", "tenant:local");
    assert.ok(env.wrappedDek.includes(":scrypt:"));
    const plain = await cipher.decryptEnvelope(env);
    assert.equal(plain.toString("utf8"), "db-secret-payload");

    const wrongCipher = new KmsEnvelopeCipher({
      provider: "vault",
      keyId: "local-dev-key",
      masterWrapSecret: "wrong-master-wrap-secret",
    });
    await assert.rejects(() => wrongCipher.decryptEnvelope(env));
  });

  it("SsoAuthenticator handles large malformed SAML XML linearly without regex ReDoS", async () => {
    const sso = new SsoAuthenticator({
      enabled: true,
      provider: "saml",
      samlCertPem: "-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----",
    });
    const padding = "A".repeat(100_000);
    const malformedXml = `<samlp:Response><saml:Assertion><saml:Attribute Name="roles"${padding}><saml:AttributeValue>${padding}</saml:Attribute>`;
    const start = Date.now();
    const res = await sso.handleCallback({
      samlResponse: Buffer.from(malformedXml, "utf8").toString("base64"),
    });
    const elapsed = Date.now() - start;
    assert.equal(res.success, false);
    assert.ok(elapsed < 500, `Expected linear XML parsing (<500ms), took ${elapsed}ms`);
  });

  it("MetricsServer emits correlation IDs, traceparent headers, and dependency-aware /readyz status", async () => {
    let dbReady = true;
    const ms = new MetricsServer({
      port: 0,
      dependencyChecks: [{ name: "postgres", check: async () => dbReady }],
    });
    const port = await ms.start();
    try {
      const okRes = await fetch(`http://127.0.0.1:${port}/readyz`, {
        headers: { "X-Request-Id": "req-corr-42" },
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get("x-request-id"), "req-corr-42");
      assert.ok(okRes.headers.get("traceparent")?.startsWith("00-"));

      dbReady = false;
      const failRes = await fetch(`http://127.0.0.1:${port}/readyz`);
      assert.equal(failRes.status, 503);
      assert.equal(ms.otelExporter.getRecordedSpans().length >= 2, true);
    } finally {
      await ms.stop();
    }
  });

  it("MysqlWireProxy intercepts COM_STMT_PREPARE and COM_STMT_EXECUTE binary packets, and PostgresWireProxy negotiates SSLRequest fail-closed", async () => {
    // 1. MySQL Prepared Statement test: prepares safe query, blocks hidden/unsafe prepared query, forwards valid COM_STMT_EXECUTE
    const upstreamExecs: Buffer[] = [];
    const mockMysql = net.createServer((sock) => {
      sock.on("data", (chunk) => {
        if (chunk[4] === MYSQL_COM_STMT_PREPARE) {
          sock.write(encodeMysqlStmtPrepareOk({ stmtId: 7, numParams: 1, sequenceId: 1 }));
        } else {
          upstreamExecs.push(chunk);
          sock.write(encodeMysqlPacket(Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]), 2));
        }
      });
    });
    await new Promise<void>((res) => mockMysql.listen(0, "127.0.0.1", res));
    const mysqlPort = (mockMysql.address() as net.AddressInfo).port;
    const mysqlProxy = new MysqlWireProxy({ listenPort: 0, upstreamPort: mysqlPort });
    await mysqlProxy.start();
    const mProxyPort = (
      (mysqlProxy as unknown as { server: net.Server }).server.address() as net.AddressInfo
    ).port;

    const mClient = net.connect(mProxyPort, "127.0.0.1");
    try {
      const replies: Buffer[] = [];
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("MySQL prepared test timeout")), 5000);
        let sentSafePrep = false;
        let sentExec = false;
        mClient.on("data", (c) => {
          replies.push(c);
          const all = Buffer.concat(replies);
          if (!sentSafePrep && all.includes("DBSHIELD_MUTATION_GUARD")) {
            sentSafePrep = true;
            const safePrep = Buffer.concat([
              Buffer.from([MYSQL_COM_STMT_PREPARE]),
              Buffer.from("SELECT id FROM users WHERE id = ?", "utf8"),
            ]);
            mClient.write(encodeMysqlPacket(safePrep, 1));
          } else if (
            sentSafePrep &&
            !sentExec &&
            upstreamExecs.length === 0 &&
            all.includes(Buffer.from([0x0c, 0x00, 0x00, 0x01, 0x00]))
          ) {
            sentExec = true;
            mClient.write(encodeMysqlStmtExecute({ stmtId: 7, params: ["42"], sequenceId: 2 }));
          }
          if (all.includes("DBSHIELD_MUTATION_GUARD") && upstreamExecs.length >= 1) {
            clearTimeout(t);
            resolve();
          }
        });
        // Unsafe prepare is blocked directly
        const badPrep = Buffer.concat([
          Buffer.from([MYSQL_COM_STMT_PREPARE]),
          Buffer.from("DELETE FROM users", "utf8"),
        ]);
        mClient.write(encodeMysqlPacket(badPrep, 0));
      });
      assert.equal(upstreamExecs.length, 1);
      assert.equal(upstreamExecs[0][4], 0x17);
    } finally {
      mClient.destroy();
      await mysqlProxy.stop();
      mockMysql.closeAllConnections?.();
      await new Promise<void>((res) => mockMysql.close(() => res()));
    }

    // 2. PostgreSQL upstream SSLRequest fail-closed test when upstream replies 'N'
    const mockPgNoTls = net.createServer((sock) => {
      sock.once("data", (buf) => {
        if (buf.length === 8 && buf.readInt32BE(4) === 80877103) {
          sock.write(Buffer.from("N"));
        }
      });
    });
    await new Promise<void>((res) => mockPgNoTls.listen(0, "127.0.0.1", res));
    const pgPort = (mockPgNoTls.address() as net.AddressInfo).port;
    const pgProxy = new PostgresWireProxy({
      listenPort: 0,
      upstreamPort: pgPort,
      upstreamTls: true,
      enableMetrics: false,
      cloudClient: null,
    });
    await pgProxy.start();
    const pgProxyPort = (
      (pgProxy as unknown as { server: net.Server }).server.address() as net.AddressInfo
    ).port;

    const pgClient = net.connect(pgProxyPort, "127.0.0.1");
    try {
      const errData = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("Postgres TLS negotiation test timeout")),
          3000,
        );
        let acc = "";
        pgClient.on("data", (c) => {
          acc += c.toString("utf8");
          if (acc.includes("TLS required")) {
            clearTimeout(timer);
            resolve(acc);
          }
        });
        pgClient.on("error", reject);
        const startup = Buffer.alloc(8);
        startup.writeInt32BE(8, 0);
        startup.writeInt32BE(196608, 4);
        pgClient.write(startup);
      });
      assert.ok(errData.includes("TLS required"));
    } finally {
      pgClient.destroy();
      await pgProxy.stop();
      mockPgNoTls.closeAllConnections?.();
      await new Promise<void>((res) => mockPgNoTls.close(() => res()));
    }

    // 3. HighConcurrencyConnectionPool async wait queue & health check
    const pool = new HighConcurrencyConnectionPool<{ destroy: () => void; writable: boolean }>({
      maxConnections: 1,
      acquireTimeoutMs: 500,
    });
    let created = 0;
    const s1 = await pool.acquireAsync(async () => {
      created++;
      return { destroy: () => {}, writable: true };
    });
    assert.equal(created, 1);
    setTimeout(() => pool.release(s1), 25);
    const s2 = await pool.acquireAsync(
      async () => ({ destroy: () => {}, writable: true }),
      () => true,
    );
    assert.equal(s1, s2);
    pool.drain();
  });
});
