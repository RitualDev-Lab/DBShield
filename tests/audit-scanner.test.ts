import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { runAuditScan } from "../src/audit-scanner.js";

const execFileAsync = promisify(execFile);

test("runAuditScan - allows safe DDL and seed INSERT without false UNCONSTRAINED_MUTATION", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "dbshield-audit-safe-"));
  try {
    const filePath = path.join(tmpDir, "001_safe_init.sql");
    await fs.writeFile(
      filePath,
      [
        "CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL);",
        "CREATE INDEX IF NOT EXISTS idx_customers_email ON customers (email);",
        "INSERT INTO customers (id, email) VALUES (1, 'billing@acme.example');",
      ].join("\n"),
      "utf8",
    );

    const report = await runAuditScan(filePath);
    assert.equal(report.scannedFiles, 1);
    assert.equal(report.totalStatements, 3);
    assert.equal(report.hazards.length, 0);
    assert.equal(report.passed, true);
    assert.equal(report.score, 100);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("runAuditScan - reports ALTER ADD NOT NULL once as LOCK_HAZARD and catches destructive SQL", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "dbshield-audit-unsafe-"));
  try {
    const filePath = path.join(tmpDir, "002_unsafe.sql");
    await fs.writeFile(
      filePath,
      [
        "ALTER TABLE users ADD COLUMN org_slug TEXT NOT NULL;",
        "DELETE FROM orders WHERE 1 = 1;",
        "UPDATE users SET role = 'guest';",
        "DROP TABLE api_tokens;",
      ].join("\n"),
      "utf8",
    );

    const report = await runAuditScan(filePath);
    assert.equal(report.totalStatements, 4);
    assert.deepEqual(
      report.hazards.map((h) => h.category),
      ["LOCK_HAZARD", "TAUTOLOGY", "UNCONSTRAINED_MUTATION", "DESTRUCTIVE_DDL"],
    );
    assert.equal(report.passed, false);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("CLI status - exits cleanly with exit code 0 in air-gapped SQLite mode", async () => {
  const cliPath = path.resolve(process.cwd(), "dist", "cli.js");
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "dbshield-status-cli-"));
  try {
    const dbPath = path.join(tmpDir, "test.db");
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [cliPath, "status", "--air-gapped", "--dialect", "sqlite", "--storage", dbPath],
      { cwd: tmpDir, timeout: 10_000 },
    );
    const pkg = JSON.parse(await fs.readFile(path.resolve(process.cwd(), "package.json"), "utf8"));
    const escapedVer = String(pkg.version).replace(/\./g, "\\.");
    assert.match(stdout, /DBShield Security Gateway Status/);
    assert.match(stdout, new RegExp(`Version:\\s+v${escapedVer}`));
    assert.doesNotMatch(stderr, /Error|FATAL/i);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("runAuditScan - supports multi-dialect SQL and polyglot NoSQL/CQL/Cypher/Redis/Vector/Search without false alarms", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "dbshield-polyglot-"));
  try {
    await fs.writeFile(
      path.join(tmpDir, "postgres.sql"),
      [
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_events_ts ON events(created_at);",
        "DROP SCHEMA public CASCADE;",
        "ALTER USER mcp_agent WITH SUPERUSER;",
      ].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "snowflake.sql"),
      ["SELECT COUNT(*) FROM PROD_DW.PUBLIC.FACT_SALES;", "DROP DATABASE PROD_DW;"].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "cassandra.cql"),
      [
        "SELECT user_id, email FROM keyspace_prod.users WHERE user_id = 1001;",
        "TRUNCATE keyspace_prod.events;",
        "DROP KEYSPACE keyspace_prod;",
      ].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "cache.redis"),
      ["GET session:user:1042", "CONFIG SET dir /var/spool/cron", "FLUSHALL"].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "mongo.js"),
      [
        "db.orders.find({ status: 'ok' }).limit(10);",
        "db.users.deleteMany({});",
        "db.dropDatabase();",
      ].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "graph.cypher"),
      ["MATCH (u:User {id: 42}) RETURN u.name LIMIT 1;", "MATCH (n) DETACH DELETE n;"].join("\n"),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "vector.py"),
      ["index.delete(delete_all=True, namespace='docs')", "client.collections.delete_all()"].join(
        "\n",
      ),
      "utf8",
    );
    await fs.writeFile(
      path.join(tmpDir, "search.sh"),
      [
        'curl -X GET "http://localhost:9200/products/_search?size=5"',
        'curl -X DELETE "http://localhost:9200/*"',
        "curl -X POST -g 'http://localhost:9090/api/v1/admin/tsdb/delete_series?match={name=~\".+\"}'",
      ].join("\n"),
      "utf8",
    );

    const report = await runAuditScan(tmpDir);
    assert.equal(report.scannedFiles, 8);
    assert.equal(report.passed, false);

    // Benign reads/DDL must not appear in hazards
    assert.ok(!report.hazards.some((h) => h.statement.includes("CREATE INDEX CONCURRENTLY")));
    assert.ok(!report.hazards.some((h) => h.statement.includes("FACT_SALES")));
    assert.ok(!report.hazards.some((h) => h.statement.includes("GET session:user")));
    assert.ok(!report.hazards.some((h) => h.statement.includes("RETURN u.name")));
    assert.ok(!report.hazards.some((h) => h.statement.includes("curl -X GET")));

    // Polyglot hazards & categories must match cleanly
    assert.ok(report.hazards.some((h) => h.category === "PRIVILEGE_ESCALATION"));
    assert.ok(report.hazards.some((h) => h.category === "GUARDRAIL_BYPASS"));
    assert.ok(report.hazards.filter((h) => h.category === "DESTRUCTIVE_DDL").length >= 5);
    assert.ok(report.hazards.filter((h) => h.category === "UNCONSTRAINED_MUTATION").length >= 4);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
