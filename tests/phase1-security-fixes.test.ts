import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PostgresAdapter } from "../src/adapters/postgres.js";
import { ChatOpsNotifier } from "../src/approval/chatops.js";
import { ApprovalQueue } from "../src/approval/queue.js";
import { SsoAuthenticator } from "../src/auth/sso.js";
import { resolveCryptoSecret } from "../src/config/secrets.js";
import { determineOperation, extractTables, parseSql, stripSqlComments } from "../src/guard/ast.js";
import { VirtualSchemaManager } from "../src/guard/virtual-schema.js";
import { parseFrontendFrame } from "../src/proxy/protocol.js";
import { SemanticIntentGuard } from "../src/semantic/index.js";

describe("DBShield Phase 1 Security & Guardrail Fixes", () => {
  it("SsoAuthenticator rejects forged unsigned JWTs and enforces exp expiration", () => {
    const auth = new SsoAuthenticator({
      provider: "oidc",
      jwtSecret: "test-sso-secret-32-chars-minimum-ok",
      sessionTtlSeconds: 60,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const token = auth.createSessionToken({
      id: "usr_1",
      email: "admin@acme.com",
      roles: ["admin"],
      provider: "oidc",
      issuedAt: nowSec,
      expiresAt: nowSec + 60,
    });
    const verified = auth.verifySessionToken(token);
    assert.equal(verified.valid, true);
    assert.ok(verified.user?.expiresAt);

    // Tamper signature -> must reject (no fail-open unsigned fallback)
    const parts = token.split(".");
    const forged = `${parts[0]}.${parts[1]}.tampered_sig`;
    assert.equal(auth.verifySessionToken(forged).valid, false);

    // Expired token -> must reject
    const expiredPayload = Buffer.from(
      JSON.stringify({
        email: "admin@acme.com",
        roles: ["admin"],
        provider: "oidc",
        exp: Math.floor(Date.now() / 1000) - 60,
      }),
    ).toString("base64url");
    assert.equal(auth.verifySessionToken(`${parts[0]}.${expiredPayload}.${parts[2]}`).valid, false);
  });

  it("ChatOpsNotifier.verifySlackSignature fails closed when slackSigningSecret is missing", () => {
    const notifier = new ChatOpsNotifier({}, new ApprovalQueue());
    assert.equal(
      notifier.verifySlackSignature("payload=1", "v0=abc", String(Math.floor(Date.now() / 1000))),
      false,
    );
  });

  it("PostgresAdapter enables TLS cert verification by default and routes RETURNING mutations through transactions", async () => {
    const adapter = new PostgresAdapter(
      "postgres://user:pass@db.neon.tech:5432/app?sslmode=require",
    );
    const pool = adapter.getPool() as unknown as {
      options?: { ssl?: { rejectUnauthorized?: boolean } };
    };
    assert.equal(pool.options?.ssl?.rejectUnauthorized, true);
    await adapter.disconnect();

    const executed: string[] = [];
    let released = false;
    const mockAdapter = new PostgresAdapter("postgres://localhost:5432/app", 500, 1);
    mockAdapter.setPool({
      connect: async () => ({
        query: async (sql: string) => {
          executed.push(sql);
          if (sql.includes("RETURNING")) {
            return { rowCount: 5, rows: [{ id: 1 }, { id: 2 }], fields: [{ name: "id" }] };
          }
          return { rowCount: 0, rows: [], fields: [] };
        },
        release: () => {
          released = true;
        },
      }),
      query: async () => {
        throw new Error("RETURNING mutation should not use direct pool.query read-only path");
      },
      end: async () => {},
    } as never);

    await assert.rejects(
      mockAdapter.query("DELETE FROM users RETURNING id"),
      /MUTATION_LIMIT_EXCEEDED/,
    );
    assert.ok(executed.includes("BEGIN;"));
    assert.ok(executed.includes("ROLLBACK;"));
    assert.equal(released, true);
  });

  it("stripSqlComments handles dollar-quoting, nested block comments, and MySQL executable comments", () => {
    const dollarSql = "SELECT $$ -- not a comment /* keep me */ $$ AS body";
    assert.equal(stripSqlComments(dollarSql), dollarSql);

    const nestedSql = "SELECT /* outer /* inner */ still comment */ 1";
    assert.equal(stripSqlComments(nestedSql), "SELECT  1");

    const mysqlExec = "/*!50000 DROP TABLE users */";
    assert.match(stripSqlComments(mysqlExec), /DROP TABLE users/);
  });

  it("determineOperation and SemanticIntentGuard catch CTE mutations", () => {
    const parsed = parseSql("WITH d AS (DELETE FROM users) SELECT * FROM d", "postgres");
    assert.equal(parsed.statements[0]?.operation, "DELETE");

    const sem = new SemanticIntentGuard({ enableSemanticGuard: true, dialect: "postgres" });
    const res = sem.evaluate(
      "WITH u AS (UPDATE users SET role = 'admin') SELECT * FROM u",
      "read users",
    );
    assert.equal(res.blocked, true);
    assert.ok(res.unauthorizedColumns.includes("role"));
  });

  it("extractTables detects subquery/UNION tables and VirtualSchemaManager blocks SELECT * on hidden columns", () => {
    const parsed = parseSql(
      "SELECT name FROM public_users UNION SELECT email FROM secret_audit",
      "postgres",
    );
    assert.ok(parsed.statements[0]?.targetTables.includes("secret_audit"));

    const vs = new VirtualSchemaManager({
      enabled: true,
      hiddenColumns: { users: ["password_hash"] },
    });
    const access = vs.evaluateAccess("SELECT * FROM users", "postgres");
    assert.equal(access.allowed, false);
  });

  it("parseFrontendFrame rejects negative or invalid frame lengths without infinite loop", () => {
    const badFrame = Buffer.from([0x51, 0xff, 0xff, 0xff, 0xff]); // 'Q' with length = -1
    assert.throws(
      () => parseFrontendFrame(badFrame, false),
      /Malformed PostgreSQL wire frame length/,
    );
  });

  it("resolveCryptoSecret throws in production when secret is missing", () => {
    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      assert.throws(
        () =>
          resolveCryptoSecret({ envVar: "DBSHIELD_NONEXISTENT_SECRET_XYZ", label: "test secret" }),
        /DBSHIELD_CONFIG_ERROR/,
      );
    } finally {
      process.env.NODE_ENV = prevNodeEnv;
    }
  });
});
