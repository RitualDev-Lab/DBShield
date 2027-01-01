import assert from "node:assert/strict";
import test from "node:test";
import { detectBlockedPostgresRceVectors } from "../src/guard/ast.js";
import { SqlGuardEngine } from "../src/guard/engine.js";
import type { DBShieldConfig, SafetyTier } from "../src/types/index.js";

function engineForTier(
  safetyTier: SafetyTier,
  overrides: Partial<DBShieldConfig> = {},
): SqlGuardEngine {
  const config: DBShieldConfig = {
    dialect: "postgres",
    safetyTier,
    maxRowsPerMutation: 50,
    allowDestructiveDDL: false,
    enablePiiMasking: true,
    customPiiColumns: [],
    ...overrides,
  };
  return new SqlGuardEngine(config);
}

const BLOCKING_TIERS: SafetyTier[] = ["STRICT", "BALANCED"];

const COPY_PROGRAM_QUERIES: Array<[string, string]> = [
  ["COPY ... TO PROGRAM", "COPY users TO PROGRAM 'id'"],
  ["COPY ... FROM PROGRAM", "COPY users FROM PROGRAM 'cat /etc/passwd'"],
  ["COPY (query) TO PROGRAM", "COPY (SELECT id FROM users) TO PROGRAM 'gzip > /tmp/out.gz'"],
  ["lowercase copy program", "copy users to program 'id'"],
  ["mixed case To Program", "Copy users To Program 'id'"],
  ["comment-separated COPY tokens", "COPY/**/users/**/TO/**/PROGRAM/**/'id'"],
  ["newline-separated COPY tokens", "COPY users\nTO\nPROGRAM 'id'"],
  ["COPY PROGRAM with options", "COPY users TO PROGRAM 'id' WITH (FORMAT csv)"],
];

for (const tier of BLOCKING_TIERS) {
  for (const [label, sql] of COPY_PROGRAM_QUERIES) {
    test(`PostgresRceVectors - ${tier} blocks ${label}`, () => {
      const evaluation = engineForTier(tier).evaluate(sql);
      assert.equal(evaluation.allowed, false, sql);
      assert.equal(evaluation.riskLevel, "BLOCKED", sql);
      assert.ok(
        evaluation.violations.some((v) => v.code === "POSTGRES_COPY_PROGRAM_BLOCKED"),
        `${sql} -> ${JSON.stringify(evaluation.violations)}`,
      );
    });
  }
}

const FILE_FUNCTION_QUERIES: Array<[string, string, string]> = [
  ["pg_read_file in SELECT list", "SELECT pg_read_file('/etc/passwd')", "pg_read_file"],
  ["pg_read_file in FROM", "SELECT * FROM pg_read_file('/etc/passwd')", "pg_read_file"],
  ["pg_ls_dir in SELECT list", "SELECT pg_ls_dir('/')", "pg_ls_dir"],
  ["pg_ls_dir in FROM", "SELECT * FROM pg_ls_dir('/tmp')", "pg_ls_dir"],
  ["lo_import in SELECT list", "SELECT lo_import('/etc/passwd')", "lo_import"],
  ["mixed case PG_READ_FILE", "SELECT Pg_ReAd_FiLe('/etc/passwd')", "pg_read_file"],
  [
    "schema-qualified pg_catalog.pg_read_file",
    "SELECT pg_catalog.pg_read_file('/etc/passwd')",
    "pg_read_file",
  ],
  [
    "schema-qualified pg_catalog.pg_ls_dir in FROM",
    "SELECT * FROM pg_catalog.pg_ls_dir('/')",
    "pg_ls_dir",
  ],
  ["double-quoted pg_read_file", "SELECT \"pg_read_file\"('/etc/passwd')", "pg_read_file"],
  ["space before paren", "SELECT pg_read_file ('/etc/passwd')", "pg_read_file"],
  ["comment before paren", "SELECT pg_read_file /*x*/ ('/etc/passwd')", "pg_read_file"],
  ["comment-split identifier", "SELECT pg/**/_read_file('/etc/passwd')", "pg_read_file"],
  ["zero-width smuggled identifier", "SELECT pg\u200B_read_file('/etc/passwd')", "pg_read_file"],
  [
    "in WHERE clause",
    "SELECT * FROM users WHERE email = pg_read_file('/etc/passwd')",
    "pg_read_file",
  ],
  ["nested in COALESCE", "SELECT COALESCE(pg_read_file('/etc/passwd'), '')", "pg_read_file"],
  [
    "inside CTE",
    "WITH leaked AS (SELECT pg_read_file('/etc/passwd') AS body) SELECT * FROM leaked",
    "pg_read_file",
  ],
  ["cast of pg_read_file", "SELECT pg_read_file('/etc/passwd')::text", "pg_read_file"],
  [
    "MySQL executable-comment unwrapped",
    "/*!50000 SELECT pg_read_file('/etc/passwd') */",
    "pg_read_file",
  ],
];

for (const tier of BLOCKING_TIERS) {
  for (const [label, sql, functionName] of FILE_FUNCTION_QUERIES) {
    test(`PostgresRceVectors - ${tier} blocks ${label}`, () => {
      const evaluation = engineForTier(tier).evaluate(sql);
      assert.equal(evaluation.allowed, false, sql);
      assert.equal(evaluation.riskLevel, "BLOCKED", sql);
      assert.ok(
        evaluation.violations.some(
          (v) =>
            v.code === "POSTGRES_FILE_ACCESS_FUNCTION_BLOCKED" &&
            v.message.includes(`${functionName}()`),
        ),
        `${sql} -> ${JSON.stringify(evaluation.violations)}`,
      );
    });
  }
}

test("PostgresRceVectors - BALANCED blocks file function smuggled in a multi-statement batch", () => {
  const evaluation = engineForTier("BALANCED").evaluate(
    "SELECT id FROM users; SELECT pg_ls_dir('/')",
  );
  assert.equal(evaluation.allowed, false);
  assert.ok(evaluation.violations.some((v) => v.code === "POSTGRES_FILE_ACCESS_FUNCTION_BLOCKED"));
});

test("PostgresRceVectors - BALANCED blocks COPY PROGRAM smuggled after a benign statement", () => {
  const evaluation = engineForTier("BALANCED").evaluate(
    "SELECT id FROM users; COPY users TO PROGRAM 'id'",
  );
  assert.equal(evaluation.allowed, false);
  assert.ok(evaluation.violations.some((v) => v.code === "POSTGRES_COPY_PROGRAM_BLOCKED"));
});

test("PostgresRceVectors - allowDestructiveDDL override does not bypass the block in STRICT", () => {
  const evaluation = engineForTier("STRICT", { allowDestructiveDDL: true }).evaluate(
    "SELECT lo_import('/etc/shadow')",
  );
  assert.equal(evaluation.allowed, false);
  assert.ok(evaluation.violations.some((v) => v.code === "POSTGRES_FILE_ACCESS_FUNCTION_BLOCKED"));

  const copyEvaluation = engineForTier("STRICT", { allowDestructiveDDL: true }).evaluate(
    "COPY users FROM PROGRAM 'cat /etc/passwd'",
  );
  assert.equal(copyEvaluation.allowed, false);
  assert.ok(copyEvaluation.violations.some((v) => v.code === "POSTGRES_COPY_PROGRAM_BLOCKED"));
});

test("PostgresRceVectors - block also applies under the default sqlite dialect config", () => {
  const engine = engineForTier("BALANCED", { dialect: "sqlite" });
  assert.equal(engine.evaluate("SELECT pg_read_file('/etc/passwd')").allowed, false);
  assert.equal(engine.evaluate("COPY users TO PROGRAM 'id'").allowed, false);
});

test("PostgresRceVectors - PERMISSIVE tier is outside the STRICT/BALANCED block scope", () => {
  const evaluation = engineForTier("PERMISSIVE").evaluate("SELECT pg_read_file('/etc/passwd')");
  assert.equal(evaluation.allowed, true);
  assert.equal(
    evaluation.violations.some((v) => v.code === "POSTGRES_FILE_ACCESS_FUNCTION_BLOCKED"),
    false,
  );
});

test("PostgresRceVectors - benign string literals mentioning the vectors are not blocked", () => {
  const engine = engineForTier("BALANCED");
  for (const sql of [
    "SELECT 'pg_read_file(' AS note",
    "SELECT * FROM users WHERE note = 'COPY users TO PROGRAM id'",
    "SELECT $$pg_ls_dir('/')$$ AS note",
  ]) {
    const evaluation = engine.evaluate(sql);
    assert.equal(evaluation.allowed, true, `${sql} -> ${JSON.stringify(evaluation)}`);
  }
});

test("PostgresRceVectors - benign identifiers without a call are not blocked", () => {
  const engine = engineForTier("BALANCED");
  for (const sql of [
    "SELECT program FROM users",
    "SELECT pg_read_file FROM users",
    "SELECT id, name FROM users WHERE id = 1",
  ]) {
    const evaluation = engine.evaluate(sql);
    assert.equal(evaluation.allowed, true, `${sql} -> ${JSON.stringify(evaluation)}`);
  }
});

test("PostgresRceVectors - COPY without PROGRAM is not flagged by the RCE rule", () => {
  const vectors = detectBlockedPostgresRceVectors("COPY users TO STDOUT");
  assert.equal(
    vectors.some((v) => v.kind === "COPY_PROGRAM"),
    false,
  );
  const noProgramColumn = detectBlockedPostgresRceVectors("COPY users (program) TO STDOUT");
  assert.equal(
    noProgramColumn.some((v) => v.kind === "COPY_PROGRAM"),
    false,
  );
});

test("PostgresRceVectors - detectBlockedPostgresRceVectors reports each vector kind", () => {
  assert.deepEqual(detectBlockedPostgresRceVectors("COPY users FROM PROGRAM 'id'"), [
    { kind: "COPY_PROGRAM" },
  ]);
  assert.deepEqual(detectBlockedPostgresRceVectors("SELECT pg_catalog.lo_import('/x')"), [
    { kind: "FILE_ACCESS_FUNCTION", functionName: "lo_import" },
  ]);
  assert.deepEqual(detectBlockedPostgresRceVectors("SELECT id FROM users"), []);
});
