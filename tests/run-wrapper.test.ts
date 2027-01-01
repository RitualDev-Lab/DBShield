import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { describe } from "node:test";
import { SqliteAdapter } from "../src/adapters/sqlite.js";
import { DEFAULT_CONFIG } from "../src/config/index.js";
import { SqlGuardEngine } from "../src/guard/engine.js";
import {
  PostgresWireProxy,
  encodeCommandComplete,
  encodeReadyForQuery,
  extractSqlFromPayload,
  isStartupMessage,
  parseFrontendFrame,
} from "../src/proxy/index.js";
import { rewriteDatabaseUrlForProxy } from "../src/run.js";

const CLI_PATH = path.join(process.cwd(), "dist", "cli.js");

function buildPgStringField(str: string): Buffer {
  const buf = Buffer.from(str, "utf8");
  const len = Buffer.alloc(4);
  len.writeInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function buildRowDescription(colNames: string[]): Buffer {
  const parts: Buffer[] = [];
  const cnt = Buffer.alloc(2);
  cnt.writeInt16BE(colNames.length, 0);
  parts.push(cnt);
  for (const name of colNames) {
    parts.push(Buffer.from(`${name}\0`, "utf8"));
    const meta = Buffer.alloc(18);
    meta.writeInt32BE(25, 6); // TEXT OID
    meta.writeInt16BE(-1, 10);
    meta.writeInt32BE(-1, 12);
    parts.push(meta);
  }
  const body = Buffer.concat(parts);
  const hdr = Buffer.alloc(5);
  hdr[0] = 0x54; // 'T'
  hdr.writeInt32BE(4 + body.length, 1);
  return Buffer.concat([hdr, body]);
}

function buildDataRow(values: string[]): Buffer {
  const parts: Buffer[] = [];
  const cnt = Buffer.alloc(2);
  cnt.writeInt16BE(values.length, 0);
  parts.push(cnt);
  for (const val of values) {
    parts.push(buildPgStringField(val));
  }
  const body = Buffer.concat(parts);
  const hdr = Buffer.alloc(5);
  hdr[0] = 0x44; // 'D'
  hdr.writeInt32BE(4 + body.length, 1);
  return Buffer.concat([hdr, body]);
}

function buildStartupPacket(user = "postgres", database = "app"): Buffer {
  const params = `user\0${user}\0database\0${database}\0\0`;
  const body = Buffer.from(params, "utf8");
  const hdr = Buffer.alloc(8);
  hdr.writeInt32BE(8 + body.length, 0);
  hdr.writeInt32BE(196608, 4);
  return Buffer.concat([hdr, body]);
}

function buildQueryPacket(sql: string): Buffer {
  const sqlBuf = Buffer.from(`${sql}\0`, "utf8");
  const hdr = Buffer.alloc(5);
  hdr[0] = 0x51; // 'Q'
  hdr.writeInt32BE(4 + sqlBuf.length, 1);
  return Buffer.concat([hdr, sqlBuf]);
}

function buildAuthOk(): Buffer {
  const buf = Buffer.alloc(9);
  buf[0] = 0x52; // 'R'
  buf.writeInt32BE(8, 1);
  buf.writeInt32BE(0, 5);
  return buf;
}

describe("Phase 3: dbshield run Auto-Wrapper, Dry-Run Rollback & Cost Kill Switch", () => {
  test("rewriteDatabaseUrlForProxy rewrites Postgres & MySQL URLs cleanly while preserving creds/db", () => {
    const pg = rewriteDatabaseUrlForProxy(
      "postgres://alice:s3cr3t@prod-db.internal:5439/billing?sslmode=require",
      59123,
    );
    assert.equal(pg.dialect, "postgres");
    assert.equal(pg.upstreamHost, "prod-db.internal");
    assert.equal(pg.upstreamPort, 5439);
    assert.equal(
      pg.rewrittenUrl,
      "postgres://alice:s3cr3t@127.0.0.1:59123/billing?sslmode=require",
    );

    const my = rewriteDatabaseUrlForProxy("mysql://root:pw@mysql.internal:3308/shop", 41234);
    assert.equal(my.dialect, "mysql");
    assert.equal(my.upstreamHost, "mysql.internal");
    assert.equal(my.upstreamPort, 3308);
    assert.equal(my.rewrittenUrl, "mysql://root:pw@127.0.0.1:41234/shop");
  });

  test("SqlGuardEngine blocks unindexed SELECT * full-table scans when blockUnindexedSeqScan is enabled", () => {
    const guard = new SqlGuardEngine({
      ...DEFAULT_CONFIG,
      blockUnindexedSeqScan: true,
    });

    const scanAll = guard.evaluate("SELECT * FROM users;");
    assert.equal(scanAll.allowed, false);
    assert.equal(scanAll.violations[0].code, "UNINDEXED_SCAN_DISALLOWED");
    assert.ok(scanAll.violations[0].message.includes("SELECT * full-table scan"));

    const targeted = guard.evaluate("SELECT id, email FROM users WHERE id = 1;");
    assert.equal(targeted.allowed, true);

    const bounded = guard.evaluate("SELECT * FROM users LIMIT 10;");
    assert.equal(bounded.allowed, true);
  });

  test("PostgresWireProxy enforces automatic dry-run rollback with appr_... ID, maxRows cap, maxQueryMs timeout, and default PII masking", async () => {
    // Seed live SQLite DB to test real rolled-back transaction dry-run counting
    const sqlite = new SqliteAdapter(":memory:");
    await sqlite.connect();
    await sqlite.query("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT);");
    for (let i = 1; i <= 15; i++) {
      await sqlite.query(`INSERT INTO orders (id, status) VALUES (${i}, 'pending');`);
    }

    let upstreamReachedQueries: string[] = [];
    let stallNextQuery = false;

    const mockUpstream = net.createServer((sock) => {
      sock.unref();
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (isStartupMessage(buf)) {
          buf = Buffer.alloc(0);
          sock.write(Buffer.concat([buildAuthOk(), encodeReadyForQuery("I")]));
          return;
        }
        const parsed = parseFrontendFrame(buf, false);
        if (!parsed) return;
        buf = buf.subarray(parsed.bytesConsumed);
        if (parsed.message.type !== "Query") return;

        const sql = extractSqlFromPayload("Query", parsed.message.payload) || "";
        upstreamReachedQueries.push(sql);

        if (stallNextQuery) {
          // Deliberately hang forever to trigger maxQueryMs kill switch
          return;
        }

        if (sql.includes("FROM users")) {
          // Stream 8 rows with raw PII email to test maxRows=3 cap + default PII masking
          const rd = buildRowDescription(["id", "email"]);
          const rows: Buffer[] = [];
          for (let i = 1; i <= 8; i++) {
            rows.push(buildDataRow([String(i), `user${i}@secret-corp.com`]));
          }
          sock.write(
            Buffer.concat([
              rd,
              ...rows,
              encodeCommandComplete("SELECT 8"),
              encodeReadyForQuery("I"),
            ]),
          );
          return;
        }

        sock.write(Buffer.concat([encodeCommandComplete("DELETE 1"), encodeReadyForQuery("I")]));
      });
    });

    await new Promise<void>((res) => mockUpstream.listen(0, "127.0.0.1", res));
    mockUpstream.unref();
    const upstreamPort = (mockUpstream.address() as net.AddressInfo).port;

    const proxy = new PostgresWireProxy({
      listenPort: 0,
      upstreamHost: "127.0.0.1",
      upstreamPort,
      enableMetrics: false,
      maxRows: 3,
      maxQueryMs: 90,
      cloudClient: null,
      config: {
        ...DEFAULT_CONFIG,
        safetyTier: "BALANCED",
        maxRowsPerMutation: 5,
        maxRowsPerRead: 3,
        statementTimeoutMs: 90,
        enablePiiMasking: true,
        autoDryRunMutations: true,
        blockUnindexedSeqScan: true,
      },
      dryRunExecutor: (sql) => sqlite.executeDryRun(sql),
    });

    await proxy.start();
    const proxyPort = proxy.getListenPort();
    assert.ok(proxyPort > 0);

    const sendAndWait = async (
      sock: net.Socket,
      packet: Buffer,
      predicate: (acc: Buffer) => boolean,
    ): Promise<Buffer> => {
      return await new Promise<Buffer>((resolve, reject) => {
        let acc = Buffer.alloc(0);
        const timer = setTimeout(() => {
          sock.off("data", onData);
          reject(new Error(`Timeout waiting for proxy response; got ${acc.toString("utf8")}`));
        }, 3000);
        const onData = (c: Buffer) => {
          acc = Buffer.concat([acc, c]);
          if (predicate(acc)) {
            clearTimeout(timer);
            sock.off("data", onData);
            resolve(acc);
          }
        };
        sock.on("data", onData);
        sock.write(packet);
      });
    };

    const client = net.connect(proxyPort, "127.0.0.1");
    client.unref();
    try {
      await new Promise<void>((res) => client.once("connect", res));
      await sendAndWait(client, buildStartupPacket(), (b) => b.includes(0x5a));

      // 1. Bulk DELETE (15 rows > maxMutationRows=5) -> auto dry-run rolls back and blocks with appr_... ID
      upstreamReachedQueries = [];
      const bulkDelResp = await sendAndWait(
        client,
        buildQueryPacket("DELETE FROM orders WHERE status = 'pending';"),
        (b) => b.includes(0x45) && b.includes(0x5a),
      );
      const bulkStr = bulkDelResp.toString("utf8");
      assert.ok(bulkStr.includes("15 affected row(s)"), `Expected row count in: ${bulkStr}`);
      assert.match(bulkStr, /appr_[a-f0-9]{12}/);
      assert.equal(upstreamReachedQueries.length, 0, "Bulk delete must never reach upstream");
      // Confirm SQLite dry-run rolled back cleanly (all 15 rows still present!)
      const remaining = await sqlite.query("SELECT COUNT(*) as c FROM orders;");
      assert.equal(Number((remaining.rows[0] as { c: number }).c), 15);

      // 2. Small DELETE (1 row <= maxMutationRows=5) -> dry-run passes and forwards
      const smallDelResp = await sendAndWait(
        client,
        buildQueryPacket("DELETE FROM orders WHERE id = 1;"),
        (b) => b.includes(0x43) && b.includes(0x5a),
      );
      assert.ok(smallDelResp.toString("utf8").includes("DELETE 1"));

      // 3. SELECT with limit -> capped at maxRows=3 AND PII email masked on wire by default!
      const selectResp = await sendAndWait(
        client,
        buildQueryPacket("SELECT id, email FROM users WHERE id > 0 LIMIT 8;"),
        (b) => b.includes(0x5a),
      );
      const selectStr = selectResp.toString("utf8");
      assert.ok(selectStr.includes("DBSHIELD_ROW_CAP"));
      assert.ok(selectStr.includes("SELECT 3\0"));
      assert.ok(!selectStr.includes("user1@secret-corp.com"), "Plaintext email must not leak");
      assert.match(
        selectStr,
        /\[MASKED_EMAIL_[a-f0-9]+\]|user_[a-f0-9]+@secret-corp\.com/,
        "Masked or pseudonymized email expected on wire",
      );
      // Verify exact 3 DataRow ('D') frames forwarded instead of 8
      let dataRowFrames = 0;
      let off = 0;
      while (off + 5 <= selectResp.length) {
        const len = selectResp.readInt32BE(off + 1);
        if (selectResp[off] === 0x44) dataRowFrames++;
        off += 1 + len;
      }
      assert.equal(dataRowFrames, 3);

      // 4. Unindexed SELECT * full-table scan blocked immediately
      const scanStarResp = await sendAndWait(
        client,
        buildQueryPacket("SELECT * FROM users;"),
        (b) => b.includes(0x45) && b.includes(0x5a),
      );
      assert.ok(scanStarResp.toString("utf8").includes("SELECT * full-table scan"));

      // 5. Hard maxQueryMs timeout kill switch on stalled query
      stallNextQuery = true;
      const timeoutResp = await sendAndWait(
        client,
        buildQueryPacket("SELECT id FROM slow_table WHERE id = 1;"),
        (b) => b.includes(0x45) && b.includes(0x5a),
      );
      assert.ok(timeoutResp.toString("utf8").includes("hard timeout (90ms) kill switch"));
    } finally {
      client.destroy();
      await proxy.stop();
      await sqlite.disconnect();
      mockUpstream.closeAllConnections?.();
      await new Promise<void>((res) => mockUpstream.close(() => res()));
    }
  });

  test("CLI dbshield run -- node app.js rewrites DATABASE_URL, intercepts queries, masks PII, and tears down proxy", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "dbshield-run-cli-"));

    // Start mock upstream Postgres server that answers startup + 1 SELECT query with raw PII email
    const upstreamQueries: string[] = [];
    const mockUpstream = net.createServer((sock) => {
      sock.unref();
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (isStartupMessage(buf)) {
          buf = Buffer.alloc(0);
          sock.write(Buffer.concat([buildAuthOk(), encodeReadyForQuery("I")]));
          return;
        }
        const parsed = parseFrontendFrame(buf, false);
        if (!parsed) return;
        buf = buf.subarray(parsed.bytesConsumed);
        if (parsed.message.type === "Query") {
          const sql = extractSqlFromPayload("Query", parsed.message.payload) || "";
          upstreamQueries.push(sql);
          const rd = buildRowDescription(["id", "email"]);
          const dr = buildDataRow(["1", "ceo@acme-corp.com"]);
          sock.write(
            Buffer.concat([rd, dr, encodeCommandComplete("SELECT 1"), encodeReadyForQuery("I")]),
          );
        }
      });
    });

    await new Promise<void>((res) => mockUpstream.listen(0, "127.0.0.1", res));
    mockUpstream.unref();
    const upstreamPort = (mockUpstream.address() as net.AddressInfo).port;

    try {
      const appPath = path.join(dir, "app.mjs");
      writeFileSync(
        appPath,
        `
import net from "node:net";
const dbUrl = new URL(process.env.DATABASE_URL);
const sock = net.connect(Number(dbUrl.port), dbUrl.hostname);
await new Promise((res, rej) => { sock.once("connect", res); sock.once("error", rej); });

const params = "user\\0postgres\\0database\\0app\\0\\0";
const body = Buffer.from(params, "utf8");
const startup = Buffer.alloc(8 + body.length);
startup.writeInt32BE(8 + body.length, 0);
startup.writeInt32BE(196608, 4);
body.copy(startup, 8);
sock.write(startup);

const readUntilZ = () => new Promise((res) => {
  let acc = Buffer.alloc(0);
  const fn = (c) => {
    acc = Buffer.concat([acc, c]);
    if (acc.includes(0x5a)) { sock.off("data", fn); res(acc); }
  };
  sock.on("data", fn);
});

await readUntilZ();
const sqlBuf = Buffer.from("SELECT id, email FROM users WHERE id = 1;\\0", "utf8");
const q = Buffer.alloc(5 + sqlBuf.length);
q[0] = 0x51;
q.writeInt32BE(4 + sqlBuf.length, 1);
sqlBuf.copy(q, 5);
sock.write(q);
const resp = await readUntilZ();

// Also try unindexed SELECT * which must be intercepted by dbshield run!
const badSqlBuf = Buffer.from("SELECT * FROM users;\\0", "utf8");
const badQ = Buffer.alloc(5 + badSqlBuf.length);
badQ[0] = 0x51;
badQ.writeInt32BE(4 + badSqlBuf.length, 1);
badSqlBuf.copy(badQ, 5);
sock.write(badQ);
const badResp = await readUntilZ();

console.log(JSON.stringify({
  proxyUrl: process.env.DATABASE_URL,
  proxyPort: process.env.DBSHIELD_PROXY_PORT,
  protectedFlag: process.env.DBSHIELD_PROTECTED,
  selectRespText: resp.toString("utf8"),
  badRespText: badResp.toString("utf8"),
}));
sock.destroy();
`,
        "utf8",
      );

      const run = await new Promise<{ status: number | null; stdout: string; stderr: string }>(
        (resolve, reject) => {
          const child = spawn(
            process.execPath,
            [
              CLI_PATH,
              "run",
              "--upstream",
              `postgres://postgres:pw@127.0.0.1:${upstreamPort}/prod_db`,
              "--",
              process.execPath,
              appPath,
            ],
            { cwd: dir, env: { ...process.env, DBSHIELD_AIR_GAPPED: "1" } },
          );
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => {
            stdout += d.toString();
          });
          child.stderr.on("data", (d) => {
            stderr += d.toString();
          });
          child.on("error", reject);
          child.on("close", (status) => resolve({ status, stdout, stderr }));
        },
      );

      assert.equal(run.status, 0, `stderr=${run.stderr}`);
      const output = JSON.parse(run.stdout.trim());
      assert.equal(output.protectedFlag, "1");
      assert.notEqual(Number(output.proxyPort), upstreamPort);
      assert.ok(output.proxyUrl.includes(`127.0.0.1:${output.proxyPort}/prod_db`));
      assert.ok(!output.selectRespText.includes("ceo@acme-corp.com"), "Email must be masked");
      assert.match(
        output.selectRespText,
        /\[MASKED_EMAIL_[a-f0-9]+\]|user_[a-f0-9]+@acme-corp\.com/,
      );
      assert.ok(output.badRespText.includes("SELECT * full-table scan"));
      assert.equal(upstreamQueries.length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      mockUpstream.closeAllConnections?.();
      await new Promise<void>((res) => mockUpstream.close(() => res()));
    }
  });
});
