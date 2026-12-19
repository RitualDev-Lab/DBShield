import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  DbShieldGuardError,
  auditDirectory,
  createDbShieldConfig,
  guardPgQueryable,
  guardSql,
  redactRows,
} from "../src/sdk.js";

test("DBShield SDK guardSql blocks destructive SQL and allows bounded SELECT", () => {
  const blocked = guardSql("DROP TABLE users;", { safetyTier: "BALANCED" });
  assert.equal(blocked.allowed, false);

  const allowed = guardSql("SELECT id, name FROM users LIMIT 5;", { safetyTier: "BALANCED" });
  assert.equal(allowed.allowed, true);
});

test("DBShield SDK guardPgQueryable blocks unsafe queries and redacts PII in returned rows", async () => {
  const calls: string[] = [];
  const fakePool = {
    async query(sql: string | { text: string }) {
      const text = typeof sql === "string" ? sql : sql.text;
      calls.push(text);
      return {
        rowCount: 1,
        rows: [{ id: 1, email: "alice@acme-corp.com", status: "active" }],
      };
    },
  };

  const guarded = guardPgQueryable(fakePool, {
    config: createDbShieldConfig({ safetyTier: "STRICT" }),
  });

  await assert.rejects(
    () => guarded.query("DELETE FROM users;"),
    (err: unknown) => err instanceof DbShieldGuardError && !err.evaluation.allowed,
  );
  assert.equal(calls.length, 0);

  const ok = await guarded.query("SELECT id, email, status FROM users WHERE id = 1 LIMIT 1;");
  assert.equal(calls.length, 1);
  assert.notEqual(ok.rows?.[0]?.email, "alice@acme-corp.com");
});

test("DBShield SDK redactRows masks sensitive fields cleanly", () => {
  const report = redactRows([{ id: 7, email: "bob@example.com" }]);
  assert.ok(report.totalFieldsRedacted >= 1);
  assert.notEqual(report.sanitizedRows[0].email, "bob@example.com");
});

test("DBShield SDK auditDirectory scans temporary SQL directory cleanly", async () => {
  const tmpDir = fs.mkdtempSync(path.join(process.cwd(), "tmp-dbshield-sdk-"));
  try {
    fs.writeFileSync(path.join(tmpDir, "001.sql"), "DROP TABLE customers;\n", "utf8");
    const report = await auditDirectory(tmpDir);
    assert.equal(report.scannedFiles, 1);
    assert.equal(report.passed, false);
    assert.ok(report.hazards.length >= 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("DBShield package.json declares sideEffects:false and subpath exports", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  assert.equal(pkg.sideEffects, false);
  for (const sub of [
    ".",
    "./sdk",
    "./guard",
    "./pii",
    "./audit",
    "./ledger",
    "./sandbox",
    "./proxy",
    "./adapters",
    "./adapters/pg",
    "./compliance",
    "./cloud",
  ]) {
    assert.ok(pkg.exports?.[sub], `Missing export subpath ${sub}`);
  }
});
