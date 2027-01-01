import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import pg from "pg";
import {
  type DbShieldFleetTarget,
  installAntigravity,
  installCursor,
  installFleetForUserHomes,
  patchMcpConfigFile,
} from "./configurator/index.js";

const { Pool } = pg;

export type AiRoleDialect = "postgres" | "mysql";
export type AiRoleMode = "no-delete" | "read-only";

export interface DbShieldProtectOptions {
  cwd?: string;
  noDelete?: boolean;
  noDrop?: boolean;
  readOnly?: boolean;
  dryRun?: boolean;
  localOnly?: boolean;
  userHomes?: string[];
}

export interface DbShieldProtectResult {
  configPath: string;
  dryRun: boolean;
  mode: "read-only" | "no-delete-no-drop" | "custom";
  safetyTier: string;
  allowDestructiveDDL: boolean;
  blockedOperations: string[];
  wiredTargets: Array<{ target: string; status: string; detail: string }>;
  fleetTargets: DbShieldFleetTarget[];
}

export interface CreateAiRoleOptions {
  dialect: AiRoleDialect;
  mode?: AiRoleMode;
  roleName?: string;
  password?: string;
  database?: string;
  schema?: string;
  host?: string;
  port?: number;
  connectionString?: string;
}

export interface AiRolePlan {
  dialect: AiRoleDialect;
  mode: AiRoleMode;
  roleName: string;
  database: string;
  schema: string;
  host: string;
  port: number;
  revokedPrivileges: string[];
  grantedPrivileges: string[];
  statements: string[];
  sqlScript: string;
  scopedConnectionString: string;
}

export interface ApplyAiRoleResult {
  applied: boolean;
  executedStatements: number;
  dialect: AiRoleDialect;
  roleName: string;
}

const VALID_IDENTIFIER = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;

function assertIdentifier(value: string, label: string): string {
  const trimmed = value.trim();
  if (!VALID_IDENTIFIER.test(trimmed)) {
    throw new Error(`Invalid SQL ${label} '${value}'. Use letters, digits, and underscores only.`);
  }
  return trimmed;
}

function escapeSqlLiteral(value: string): string {
  return value.replace(/'/g, "''");
}

function parseConnectionDetails(
  connectionString: string | undefined,
  dialect: AiRoleDialect,
): { host: string; port: number; database: string } {
  const defaultPort = dialect === "mysql" ? 3306 : 5432;
  const fallbackDb = dialect === "mysql" ? "app_db" : "postgres";
  if (!connectionString) {
    return { host: "127.0.0.1", port: defaultPort, database: fallbackDb };
  }
  try {
    const parsed = new URL(connectionString);
    const dbFromPath = parsed.pathname.replace(/^\/+/, "").trim();
    return {
      host: parsed.hostname || "127.0.0.1",
      port: parsed.port ? Number.parseInt(parsed.port, 10) || defaultPort : defaultPort,
      database: dbFromPath || fallbackDb,
    };
  } catch {
    return { host: "127.0.0.1", port: defaultPort, database: fallbackDb };
  }
}

/**
 * Configures DBShield in Hard Kill-Switch mode (`dbshield.config.json`) and wires IDE MCP configs.
 */
export async function runDbShieldProtect(
  options: DbShieldProtectOptions = {},
): Promise<DbShieldProtectResult> {
  const cwd = options.cwd ?? process.cwd();
  const dryRun = Boolean(options.dryRun);
  const readOnly = Boolean(options.readOnly);

  // If neither --no-delete nor --no-drop nor --read-only is explicitly passed, ban both DELETE & DDL
  const explicitSubset = options.noDelete !== undefined || options.noDrop !== undefined;
  const noDelete = readOnly ? true : explicitSubset ? Boolean(options.noDelete) : true;
  const noDrop = readOnly ? true : explicitSubset ? Boolean(options.noDrop) : true;

  const blockedSet = new Set<string>();
  if (noDelete) blockedSet.add("DELETE");
  if (noDrop) {
    blockedSet.add("DROP");
    blockedSet.add("TRUNCATE");
    blockedSet.add("ALTER");
  }
  if (readOnly) {
    blockedSet.add("UPDATE");
    blockedSet.add("INSERT");
    blockedSet.add("DDL_CREATE");
    blockedSet.add("READ_ONLY");
  }

  const configPath = path.resolve(cwd, "dbshield.config.json");
  let existing: Record<string, unknown> = {};
  try {
    const raw = await fs.readFile(configPath, "utf8");
    existing = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    // New config file
  }

  const existingBlocked = Array.isArray(existing.blockedOperations)
    ? existing.blockedOperations.map((s) => String(s).toUpperCase())
    : [];
  const mergedBlocked = Array.from(new Set([...existingBlocked, ...blockedSet]));

  const nextConfig: Record<string, unknown> = {
    $schema: "https://raw.githubusercontent.com/RitualDev-Lab/DBShield/main/schema.json",
    dialect: "sqlite",
    storagePath: "./dbshield.sqlite",
    enablePiiMasking: true,
    maxRowsPerMutation: readOnly ? 1 : 50,
    ...existing,
    safetyTier: "STRICT",
    allowDestructiveDDL: false,
    blockedOperations: mergedBlocked,
    ...(readOnly ? { maxRowsPerMutation: 1 } : {}),
  };

  const wiredTargets: Array<{ target: string; status: string; detail: string }> = [];
  if (dryRun) {
    wiredTargets.push({
      target: "dbshield.config.json",
      status: "would-update",
      detail: `Would write ${configPath} with blockedOperations=[${mergedBlocked.join(", ")}]`,
    });
  } else {
    await fs.writeFile(configPath, `${JSON.stringify(nextConfig, null, 2)}\n`, "utf8");
    wiredTargets.push({
      target: "dbshield.config.json",
      status: "updated",
      detail: `Configured ${configPath} (blockedOperations: ${mergedBlocked.join(", ")})`,
    });
  }

  // Wire project-local IDE MCP configs (.cursor/mcp.json, .antigravity/mcp.json, .mcp.json, and .vscode/mcp.json if present)
  const localConfigs: Array<{
    label: string;
    targetPath: string;
    key: "mcpServers" | "servers";
    fn?: () => Promise<{ configPath: string; alreadyConfigured: boolean }>;
  }> = [
    {
      label: "Cursor (.cursor/mcp.json)",
      targetPath: path.join(cwd, ".cursor", "mcp.json"),
      key: "mcpServers",
      fn: () => installCursor(cwd),
    },
    {
      label: "Antigravity (.antigravity/mcp.json)",
      targetPath: path.join(cwd, ".antigravity", "mcp.json"),
      key: "mcpServers",
      fn: () => installAntigravity(cwd),
    },
    {
      label: "Claude Code (.mcp.json)",
      targetPath: path.join(cwd, ".mcp.json"),
      key: "mcpServers",
    },
  ];
  if (existsSync(path.join(cwd, ".vscode"))) {
    localConfigs.push({
      label: "VS Code (.vscode/mcp.json)",
      targetPath: path.join(cwd, ".vscode", "mcp.json"),
      key: "servers",
    });
  }

  for (const cfg of localConfigs) {
    if (dryRun) {
      wiredTargets.push({
        target: cfg.label,
        status: "would-update",
        detail: `Would configure DBShield MCP at ${cfg.targetPath}`,
      });
      continue;
    }
    const res = cfg.fn ? await cfg.fn() : await patchMcpConfigFile(cfg.targetPath, cfg.key);
    wiredTargets.push({
      target: cfg.label,
      status: res.alreadyConfigured ? "verified" : "updated",
      detail: res.alreadyConfigured
        ? `Verified DBShield MCP in ${res.configPath}`
        : `Configured DBShield MCP in ${res.configPath}`,
    });
  }

  let fleetTargets: DbShieldFleetTarget[] = [];
  if (!options.localOnly) {
    const fleet = await installFleetForUserHomes({
      allUsers: false,
      dryRun,
      userHomes: options.userHomes,
    });
    fleetTargets = fleet.targets;
  }

  return {
    configPath,
    dryRun,
    mode: readOnly ? "read-only" : noDelete && noDrop ? "no-delete-no-drop" : "custom",
    safetyTier: String(nextConfig.safetyTier),
    allowDestructiveDDL: Boolean(nextConfig.allowDestructiveDDL),
    blockedOperations: mergedBlocked,
    wiredTargets,
    fleetTargets,
  };
}

/**
 * Generates SQL statements and a redacted template connection string without creating
 * or handling any secret password material (safe for CLI/stdout display).
 */
export function buildAiRoleTemplate(options: Omit<CreateAiRoleOptions, "password">): AiRolePlan {
  const dialect = options.dialect;
  const mode: AiRoleMode = options.mode ?? "no-delete";
  const roleName = assertIdentifier(options.roleName ?? "ai_agent_safe", "role name");
  const parsed = parseConnectionDetails(options.connectionString, dialect);
  const database = assertIdentifier(options.database ?? parsed.database, "database name");
  const schema = assertIdentifier(options.schema ?? "public", "schema name");
  const host = options.host ?? parsed.host;
  const port = options.port ?? parsed.port;
  const placeholder = "<DB_ROLE_PASSWORD>";

  const revokedPrivileges =
    mode === "read-only"
      ? ["DELETE", "DROP", "TRUNCATE", "ALTER", "CREATE", "INSERT", "UPDATE"]
      : ["DELETE", "DROP", "TRUNCATE", "ALTER", "CREATE"];
  const grantedPrivileges = mode === "read-only" ? ["SELECT"] : ["SELECT", "INSERT", "UPDATE"];

  const statements: string[] = [];

  if (dialect === "postgres") {
    statements.push(
      `DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '${roleName}') THEN CREATE ROLE ${roleName} WITH LOGIN PASSWORD '${placeholder}'; ELSE ALTER ROLE ${roleName} WITH LOGIN PASSWORD '${placeholder}'; END IF; END $$;`,
    );
    statements.push(`REVOKE CREATE ON SCHEMA ${schema} FROM ${roleName};`);
    statements.push(`GRANT USAGE ON SCHEMA ${schema} TO ${roleName};`);
    statements.push(`REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ${schema} FROM ${roleName};`);
    if (mode === "read-only") {
      statements.push(
        `REVOKE DELETE, TRUNCATE, INSERT, UPDATE ON ALL TABLES IN SCHEMA ${schema} FROM ${roleName};`,
      );
      statements.push(`GRANT SELECT ON ALL TABLES IN SCHEMA ${schema} TO ${roleName};`);
      statements.push(
        `ALTER DEFAULT PRIVILEGES IN SCHEMA ${schema} REVOKE DELETE, TRUNCATE, INSERT, UPDATE ON TABLES FROM ${roleName};`,
      );
      statements.push(
        `ALTER DEFAULT PRIVILEGES IN SCHEMA ${schema} GRANT SELECT ON TABLES TO ${roleName};`,
      );
    } else {
      statements.push(
        `REVOKE DELETE, TRUNCATE ON ALL TABLES IN SCHEMA ${schema} FROM ${roleName};`,
      );
      statements.push(
        `GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ${schema} TO ${roleName};`,
      );
      statements.push(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${schema} TO ${roleName};`);
      statements.push(
        `ALTER DEFAULT PRIVILEGES IN SCHEMA ${schema} REVOKE DELETE, TRUNCATE ON TABLES FROM ${roleName};`,
      );
      statements.push(
        `ALTER DEFAULT PRIVILEGES IN SCHEMA ${schema} GRANT SELECT, INSERT, UPDATE ON TABLES TO ${roleName};`,
      );
    }
  } else {
    statements.push(`CREATE USER IF NOT EXISTS '${roleName}'@'%' IDENTIFIED BY '${placeholder}';`);
    statements.push(`REVOKE ALL PRIVILEGES, GRANT OPTION FROM '${roleName}'@'%';`);
    if (mode === "read-only") {
      statements.push(`GRANT SELECT ON \`${database}\`.* TO '${roleName}'@'%';`);
    } else {
      statements.push(`GRANT SELECT, INSERT, UPDATE ON \`${database}\`.* TO '${roleName}'@'%';`);
    }
    statements.push("FLUSH PRIVILEGES;");
  }

  const headerComment = [
    `-- DBShield Hard Database-Level AI Role (${dialect.toUpperCase()} / ${mode})`,
    `-- Revoked / excluded operations: REVOKE ${revokedPrivileges.join(", ")}`,
    `-- Granted operations: ${grantedPrivileges.join(", ")}`,
  ].join("\n");

  const sqlScript = `${headerComment}\n${statements.join("\n")}\n`;
  const scheme = dialect === "mysql" ? "mysql" : "postgres";
  const scopedConnectionString = `${scheme}://${roleName}:${placeholder}@${host}:${port}/${database}`;

  return {
    dialect,
    mode,
    roleName,
    database,
    schema,
    host,
    port,
    revokedPrivileges,
    grantedPrivileges,
    statements,
    sqlScript,
    scopedConnectionString,
  };
}

/**
 * Generates SQL statements and a scoped connection string for a least-privilege AI database role
 * that enforces REVOKE DELETE, DROP, TRUNCATE, ALTER (or strict SELECT-only) directly in Postgres/MySQL.
 */
export function generateAiRolePlan(options: CreateAiRoleOptions): AiRolePlan {
  const template = buildAiRoleTemplate(options);
  const password = options.password ?? `dbs_${randomBytes(14).toString("hex")}`;
  const escapedPw = escapeSqlLiteral(password);
  const statements = template.statements.map((stmt) =>
    stmt.replaceAll("<DB_ROLE_PASSWORD>", escapedPw),
  );
  const sqlScript = template.sqlScript.replaceAll("<DB_ROLE_PASSWORD>", escapedPw);
  const scheme = template.dialect === "mysql" ? "mysql" : "postgres";
  const scopedConnectionString = `${scheme}://${template.roleName}:${encodeURIComponent(password)}@${template.host}:${template.port}/${template.database}`;

  return {
    ...template,
    statements,
    sqlScript,
    scopedConnectionString,
  };
}

/**
 * Applies a generated AI role SQL plan directly against a live PostgreSQL or MySQL database.
 */
export async function applyAiRolePlan(
  plan: AiRolePlan,
  adminConnectionString: string,
): Promise<ApplyAiRoleResult> {
  if (!adminConnectionString) {
    throw new Error(
      "Missing admin connection string. Pass --connection <url>, configure connectionString in dbshield.config.json, or set DATABASE_URL.",
    );
  }

  if (plan.dialect === "postgres") {
    const pool = new Pool({
      connectionString: adminConnectionString,
      connectionTimeoutMillis: 5000,
    });
    try {
      for (const stmt of plan.statements) {
        await pool.query(stmt);
      }
      return {
        applied: true,
        executedStatements: plan.statements.length,
        dialect: plan.dialect,
        roleName: plan.roleName,
      };
    } finally {
      await pool.end();
    }
  }

  // MySQL dynamic import (optional peer driver)
  let mysqlMod: {
    createConnection: (uri: string) => Promise<{
      query: (sql: string) => Promise<unknown>;
      end: () => Promise<void>;
    }>;
  };
  try {
    const modName = "mysql2/promise";
    mysqlMod = (await import(modName)) as typeof mysqlMod;
  } catch {
    throw new Error(
      "Cannot auto-apply MySQL role because optional 'mysql2' driver is not installed. Copy the generated SQL script and execute it via `mysql` CLI, or install `mysql2`.",
    );
  }

  const conn = await mysqlMod.createConnection(adminConnectionString);
  try {
    for (const stmt of plan.statements) {
      await conn.query(stmt);
    }
    return {
      applied: true,
      executedStatements: plan.statements.length,
      dialect: plan.dialect,
      roleName: plan.roleName,
    };
  } finally {
    await conn.end();
  }
}
