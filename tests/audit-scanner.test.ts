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
    assert.match(stdout, /DBShield Security Gateway Status/);
    assert.match(stdout, /Version:\s+v0\.2\.8/);
    assert.doesNotMatch(stderr, /Error|FATAL/i);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
