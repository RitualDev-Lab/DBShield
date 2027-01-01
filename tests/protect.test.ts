import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { describe } from "node:test";
import { SqliteAdapter } from "../src/adapters/sqlite.js";
import { loadConfig } from "../src/config/index.js";
import { SqlGuardEngine, formatAiBlockMessage } from "../src/guard/engine.js";
import { applyAiRolePlan, generateAiRolePlan, runDbShieldProtect } from "../src/protect.js";
import { DbShieldGuardError, guardPgQueryable } from "../src/sdk.js";

const CLI_PATH = path.join(process.cwd(), "dist", "cli.js");

describe("Phase 2: dbshield protect & Database-Level AI Role Ban", () => {
  test("dbshield protect updates dbshield.config.json and wires IDE MCP configs cleanly", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "dbshield-protect-"));
    const fakeHome = mkdtempSync(path.join(tmpdir(), "dbshield-home-"));
    try {
      mkdirSync(path.join(fakeHome, ".cursor"), { recursive: true });
      mkdirSync(path.join(dir, ".vscode"), { recursive: true });

      const dry = await runDbShieldProtect({
        cwd: dir,
        dryRun: true,
        userHomes: [fakeHome],
      });
      assert.equal(dry.dryRun, true);
      assert.equal(existsSync(path.join(dir, "dbshield.config.json")), false);
      assert.ok(dry.blockedOperations.includes("DELETE"));
      assert.ok(dry.blockedOperations.includes("DROP"));

      const res = await runDbShieldProtect({
        cwd: dir,
        userHomes: [fakeHome],
      });
      assert.equal(res.safetyTier, "STRICT");
      assert.equal(res.allowDestructiveDDL, false);
      assert.deepEqual(
        res.blockedOperations.sort(),
        ["ALTER", "DELETE", "DROP", "TRUNCATE"].sort(),
      );

      const savedCfg = JSON.parse(readFileSync(path.join(dir, "dbshield.config.json"), "utf8"));
      assert.equal(savedCfg.safetyTier, "STRICT");
      assert.equal(savedCfg.allowDestructiveDDL, false);
      assert.ok(savedCfg.blockedOperations.includes("DELETE"));

      const cursorMcp = JSON.parse(readFileSync(path.join(dir, ".cursor", "mcp.json"), "utf8"));
      assert.ok(cursorMcp.mcpServers.dbshield);

      const agyMcp = JSON.parse(readFileSync(path.join(dir, ".antigravity", "mcp.json"), "utf8"));
      assert.ok(agyMcp.mcpServers.dbshield);

      const claudeMcp = JSON.parse(readFileSync(path.join(dir, ".mcp.json"), "utf8"));
      assert.ok(claudeMcp.mcpServers.dbshield);

      const vscodeMcp = JSON.parse(readFileSync(path.join(dir, ".vscode", "mcp.json"), "utf8"));
      assert.ok(vscodeMcp.servers.dbshield);

      const homeCursorMcp = JSON.parse(
        readFileSync(path.join(fakeHome, ".cursor", "mcp.json"), "utf8"),
      );
      assert.ok(homeCursorMcp.mcpServers.dbshield);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(fakeHome, { recursive: true, force: true });
    }
  });

  test("dbshield protect --read-only enables strict SELECT-only lock across mutations", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "dbshield-ro-"));
    try {
      const res = await runDbShieldProtect({
        cwd: dir,
        readOnly: true,
        localOnly: true,
      });
      assert.equal(res.mode, "read-only");
      assert.ok(res.blockedOperations.includes("READ_ONLY"));
      assert.ok(res.blockedOperations.includes("DELETE"));
      assert.ok(res.blockedOperations.includes("INSERT"));
      assert.ok(res.blockedOperations.includes("UPDATE"));

      const loaded = await loadConfig(path.join(dir, "dbshield.config.json"));
      const guard = new SqlGuardEngine(loaded);

      assert.equal(guard.evaluate("SELECT id FROM users;").allowed, true);

      const del = guard.evaluate("DELETE FROM users WHERE id = 1;");
      assert.equal(del.allowed, false);
      assert.ok(formatAiBlockMessage(del).includes("Blocked by DBShield: DELETE is banned"));

      const upd = guard.evaluate("UPDATE users SET name = 'bob' WHERE id = 1;");
      assert.equal(upd.allowed, false);
      assert.ok(formatAiBlockMessage(upd).includes("Blocked by DBShield: UPDATE is banned"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("SQLite + Postgres guardrails reject DELETE FROM users; and DROP TABLE orders; with clear AI messages", async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "dbshield-enforce-"));
    try {
      await runDbShieldProtect({ cwd: dir, localOnly: true });
      const config = await loadConfig(path.join(dir, "dbshield.config.json"));
      const guard = new SqlGuardEngine(config);

      // 1. Live SQLite verification
      const sqlite = new SqliteAdapter(":memory:");
      await sqlite.connect();
      await sqlite.query("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);");
      await sqlite.query("CREATE TABLE orders (id INTEGER PRIMARY KEY, total REAL);");
      await sqlite.query("INSERT INTO users (id, name) VALUES (1, 'Alice');");

      const targetedDelete = guard.evaluate("DELETE FROM users WHERE id = 1;");
      assert.equal(targetedDelete.allowed, false);
      assert.equal(
        formatAiBlockMessage(targetedDelete),
        "Blocked by DBShield: DELETE is banned for AI sessions.",
      );

      const bulkDelete = guard.evaluate("DELETE FROM users;");
      assert.equal(bulkDelete.allowed, false);
      assert.equal(
        formatAiBlockMessage(bulkDelete),
        "Blocked by DBShield: DELETE is banned for AI sessions.",
      );

      const dropOrders = guard.evaluate("DROP TABLE orders;");
      assert.equal(dropOrders.allowed, false);
      assert.equal(
        formatAiBlockMessage(dropOrders),
        "Blocked by DBShield: DROP is banned for AI sessions.",
      );

      const alterOrders = guard.evaluate("ALTER TABLE orders ADD COLUMN note TEXT;");
      assert.equal(alterOrders.allowed, false);
      assert.equal(
        formatAiBlockMessage(alterOrders),
        "Blocked by DBShield: ALTER is banned for AI sessions.",
      );

      const truncateOrders = guard.evaluate("TRUNCATE TABLE orders;");
      assert.equal(truncateOrders.allowed, false);
      assert.equal(
        formatAiBlockMessage(truncateOrders),
        "Blocked by DBShield: TRUNCATE is banned for AI sessions.",
      );

      // Verify SELECT still works cleanly in no-delete mode
      const selectEval = guard.evaluate("SELECT id, name FROM users WHERE id = 1;");
      assert.equal(selectEval.allowed, true);
      const rows = await sqlite.query("SELECT id, name FROM users;");
      assert.equal(rows.rowCount, 1);
      await sqlite.disconnect();

      // 2. Simulated Postgres pg driver wrapped by guardPgQueryable
      let reachedDb = false;
      const fakePg = guardPgQueryable(
        {
          async query() {
            reachedDb = true;
            return { rows: [], rowCount: 0 };
          },
        },
        { config },
      );

      await assert.rejects(
        () => fakePg.query("DELETE FROM users;"),
        (err: unknown) =>
          err instanceof DbShieldGuardError &&
          err.message.includes("Blocked by DBShield: DELETE is banned for AI sessions."),
      );
      await assert.rejects(
        () => fakePg.query("DROP TABLE orders;"),
        (err: unknown) =>
          err instanceof DbShieldGuardError &&
          err.message.includes("Blocked by DBShield: DROP is banned for AI sessions."),
      );
      assert.equal(reachedDb, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("generateAiRolePlan emits Postgres & MySQL REVOKE SQL + scoped connection string and rejects unsafe identifiers", async () => {
    const pgNoDelete = generateAiRolePlan({
      dialect: "postgres",
      mode: "no-delete",
      password: "test_pw_123",
      connectionString: "postgres://admin:secret@db.prod.local:5432/payments",
    });
    assert.equal(pgNoDelete.roleName, "ai_agent_safe");
    assert.equal(pgNoDelete.database, "payments");
    assert.ok(pgNoDelete.sqlScript.includes("REVOKE CREATE ON SCHEMA public FROM ai_agent_safe;"));
    assert.ok(
      pgNoDelete.sqlScript.includes(
        "REVOKE DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM ai_agent_safe;",
      ),
    );
    assert.ok(
      pgNoDelete.sqlScript.includes(
        "GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO ai_agent_safe;",
      ),
    );
    assert.equal(
      pgNoDelete.scopedConnectionString,
      "postgres://ai_agent_safe:test_pw_123@db.prod.local:5432/payments",
    );

    const pgReadOnly = generateAiRolePlan({
      dialect: "postgres",
      mode: "read-only",
      password: "ro_pw",
      host: "10.0.0.5",
      database: "analytics",
    });
    assert.ok(
      pgReadOnly.sqlScript.includes(
        "REVOKE DELETE, TRUNCATE, INSERT, UPDATE ON ALL TABLES IN SCHEMA public FROM ai_agent_safe;",
      ),
    );
    assert.ok(
      pgReadOnly.sqlScript.includes(
        "GRANT SELECT ON ALL TABLES IN SCHEMA public TO ai_agent_safe;",
      ),
    );
    assert.equal(
      pgReadOnly.scopedConnectionString,
      "postgres://ai_agent_safe:ro_pw@10.0.0.5:5432/analytics",
    );

    const mysqlNoDelete = generateAiRolePlan({
      dialect: "mysql",
      mode: "no-delete",
      password: "my_pw",
      connectionString: "mysql://root:pass@mysql.internal:3307/shop",
    });
    assert.ok(mysqlNoDelete.sqlScript.includes("REVOKE DELETE, DROP, TRUNCATE, ALTER, CREATE"));
    assert.ok(
      mysqlNoDelete.sqlScript.includes(
        "GRANT SELECT, INSERT, UPDATE ON `shop`.* TO 'ai_agent_safe'@'%';",
      ),
    );
    assert.equal(
      mysqlNoDelete.scopedConnectionString,
      "mysql://ai_agent_safe:my_pw@mysql.internal:3307/shop",
    );

    assert.throws(
      () =>
        generateAiRolePlan({
          dialect: "postgres",
          roleName: "bad; DROP TABLE users;--",
        }),
      /Invalid SQL role name/,
    );

    await assert.rejects(() => applyAiRolePlan(pgNoDelete, ""), /Missing admin connection string/);
  });

  test("CLI protect and create-ai-role commands execute cleanly end-to-end", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "dbshield-cli-phase2-"));
    try {
      const protectRun = spawnSync(
        process.execPath,
        [CLI_PATH, "protect", "--no-delete", "--no-drop", "--local-only", "--json"],
        { cwd: dir, encoding: "utf8" },
      );
      assert.equal(protectRun.status, 0);
      const parsedProtect = JSON.parse(protectRun.stdout);
      assert.ok(parsedProtect.blockedOperations.includes("DELETE"));
      assert.ok(parsedProtect.blockedOperations.includes("DROP"));
      assert.ok(existsSync(path.join(dir, "dbshield.config.json")));

      const roleRun = spawnSync(
        process.execPath,
        [
          CLI_PATH,
          "create-ai-role",
          "--dialect",
          "postgres",
          "--read-only",
          "--database",
          "prod_db",
        ],
        { cwd: dir, encoding: "utf8" },
      );
      assert.equal(roleRun.status, 0);
      assert.ok(
        roleRun.stdout.includes("GRANT SELECT ON ALL TABLES IN SCHEMA public TO ai_agent_safe;"),
      );
      assert.ok(roleRun.stdout.includes("postgres://ai_agent_safe:"));
      assert.ok(roleRun.stdout.includes("/prod_db"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
