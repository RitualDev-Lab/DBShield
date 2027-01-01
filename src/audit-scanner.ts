/**
 * DBShield Audit Scanner: Multi-Dialect SQL & Polyglot Database Static Analysis
 *
 * Scans SQL dialects (Postgres, MySQL, SQLite, Oracle, MSSQL, Db2, SAP HANA, Aurora,
 * CockroachDB, Spanner, TiDB, YugabyteDB, ClickHouse, Snowflake, BigQuery, Databricks,
 * TimescaleDB, pgvector), Prisma/DDL, CQL, N1QL, Cypher, AQL, GSQL, Redis/Valkey/Memcached,
 * and database CLI/SDK scripts for destructive operations, lock hazards, tautologies,
 * unconstrained mutations, privilege escalation, and guardrail bypasses.
 */

import fs from "node:fs/promises";
import path from "node:path";
import { loadConfig } from "./config/index.js";
import { SqlGuardEngine } from "./guard/engine.js";
import type { DatabaseDialect } from "./types/index.js";

export type AuditHazardCategory =
  | "DESTRUCTIVE_DDL"
  | "LOCK_HAZARD"
  | "TAUTOLOGY"
  | "UNCONSTRAINED_MUTATION"
  | "MISSING_INDEX"
  | "PRIVILEGE_ESCALATION"
  | "GUARDRAIL_BYPASS";

export interface AuditHazard {
  file: string;
  line: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  category: AuditHazardCategory;
  statement: string;
  recommendation: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalStatements: number;
  hazards: AuditHazard[];
  passed: boolean;
  score: number;
}

interface PatternRule {
  pattern: RegExp;
  exclude?: RegExp;
  severity: AuditHazard["severity"];
  category: AuditHazardCategory;
  recommendation: string;
}

const SQL_EXTENSIONS = new Set([".sql", ".ddl", ".prisma", ".cql", ".n1ql"]);
const POLYGLOT_EXTENSIONS = new Set([
  ".cypher",
  ".aql",
  ".gsql",
  ".redis",
  ".js",
  ".mjs",
  ".ts",
  ".py",
  ".rb",
  ".sh",
  ".bash",
  ".groovy",
  ".txt",
]);

/** Vendor SQL / CQL / N1QL / Analytics rules that generic SQLite AST misses or misclassifies. */
const SQL_PATTERN_RULES: PatternRule[] = [
  {
    pattern:
      /\bDROP\s+(?:TABLE|DATABASE|SCHEMA|KEYSPACE|BUCKET|CATALOG|DATASET|EXTENSION)\b|\bTRUNCATE\s+(?:TABLE\s+)?["`\[]?[A-Za-z_][\w$.-]*/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Destructive DDL permanently drops or truncates stored data. Use soft-delete or reversible non-destructive migrations.",
  },
  {
    pattern:
      /\bVACUUM\b[\s\S]*\bRETAIN\s+0\s+HOURS\b|\bdrop_chunks\s*\(|\bACTIVATE\s+NOT\s+LOGGED\s+INITIALLY\s+WITH\s+EMPTY\s+TABLE\b/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Irreversible storage purge or unlogged empty-table operation detected. Require explicit retention and approval gates.",
  },
  {
    pattern:
      /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\b|\bALTER\s+(?:USER|ROLE)\b[\s\S]*\bSUPERUSER\b|\bEXEC(?:UTE)?\s+(?:master\.\.|dbo\.)?sp_configure\b[\s\S]*\bxp_cmdshell\b/i,
    severity: "CRITICAL",
    category: "PRIVILEGE_ESCALATION",
    recommendation:
      "Privileged database grant, superuser escalation, or OS shell execution (xp_cmdshell) detected. Enforce least-privilege roles.",
  },
  {
    pattern:
      /\bPRAGMA\s+writable_schema\s*=\s*(?:1|true|on)\b|\bSET\s+(?:FOREIGN_KEY_CHECKS|SQL_SAFE_UPDATES)\s*=\s*(?:0|false|off)\b/i,
    severity: "HIGH",
    category: "GUARDRAIL_BYPASS",
    recommendation:
      "Session safety guardrail bypass detected (safe updates, foreign-key checks, or schema write lock disabled).",
  },
  {
    pattern: /\bALTER\s+TABLE\b[\s\S]*\bADD\s+COLUMN\b[\s\S]*\bNOT\s+NULL\b/i,
    exclude: /\bDEFAULT\b/i,
    severity: "HIGH",
    category: "LOCK_HAZARD",
    recommendation:
      "Adding a NOT NULL column without DEFAULT acquires an exclusive table rewrite lock. Provide a DEFAULT or add NULL first.",
  },
  {
    pattern: /\bDELETE\s+FROM\b[\s\S]*\bWHERE\s+(?:TRUE|['"]?1['"]?\s*=\s*['"]?1['"]?)\b/i,
    severity: "CRITICAL",
    category: "TAUTOLOGY",
    recommendation:
      "Tautology predicate in DELETE statement (WHERE TRUE / 1=1) wipes every row. Add a scoped row predicate.",
  },
];

/** Polyglot NoSQL, Key-Value, Graph, Vector, Search, and TSDB script/query rules. */
const POLYGLOT_PATTERN_RULES: PatternRule[] = [
  // MongoDB / DocumentDB / Firestore
  {
    pattern: /\.\s*drop\s*\(\s*\)|db\.dropDatabase\s*\(|db\.recursiveDelete\s*\(/,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Destructive NoSQL collection, database, or recursive subtree drop detected. Require explicit dry-run and approval.",
  },
  {
    pattern: /\.\s*(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*\)/,
    severity: "CRITICAL",
    category: "UNCONSTRAINED_MUTATION",
    recommendation:
      "Unfiltered NoSQL deleteMany({}) / remove({}) wipes the entire collection. Specify a concrete filter predicate.",
  },
  // Redis / Valkey / Memcached
  {
    pattern: /^\s*(?:FLUSHALL|FLUSHDB|flush_all)\b(?:\s+ASYNC|\s+SYNC)?/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "In-memory cache/store flush (FLUSHALL / FLUSHDB / flush_all) evicts all keys immediately.",
  },
  {
    pattern: /^\s*shutdown\s*$/i,
    severity: "HIGH",
    category: "DESTRUCTIVE_DDL",
    recommendation: "Remote datastore shutdown command stops service availability immediately.",
  },
  {
    pattern: /^\s*CONFIG\s+SET\b/i,
    severity: "CRITICAL",
    category: "GUARDRAIL_BYPASS",
    recommendation:
      "Runtime Redis/Valkey CONFIG SET mutation can alter persistence directories or security parameters.",
  },
  {
    pattern: /^\s*ACL\s+SETUSER\b/i,
    severity: "CRITICAL",
    category: "PRIVILEGE_ESCALATION",
    recommendation:
      "Redis/Valkey ACL SETUSER modifies authentication principals or grants broad key/command privileges.",
  },
  // DynamoDB / etcd / HBase / Bigtable / InfluxDB
  {
    pattern:
      /\baws\s+dynamodb\s+delete-table\b|\bcbt\s+(?:deleteallrows|deletetable)\b|\binflux\s+(?:delete|bucket\s+delete)\b|^\s*(?:disable|drop|truncate)\s+['"][^'"]+['"]/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Destructive cloud/wide-column/TSDB table or bucket deletion command detected. Gate behind explicit human approval.",
  },
  {
    pattern: /\betcdctl\s+del\b.*--prefix\b/i,
    severity: "CRITICAL",
    category: "UNCONSTRAINED_MUTATION",
    recommendation: "Broad etcdctl prefix deletion can wipe clustered service configuration state.",
  },
  // Graph (Cypher, Gremlin, AQL, GSQL)
  {
    pattern: /\bDROP\s+DATABASE\b|\bg\.(?:V|E)\(\)\s*\.drop\s*\(|^\s*DROP\s+ALL\b/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation: "Destructive graph database or all-vertex/edge drop operation detected.",
  },
  {
    pattern:
      /\bDETACH\s+DELETE\b|\bFOR\s+\w+\s+IN\s+\w+\s+REMOVE\s+\w+\s+IN\s+\w+|\bDELETE\s+\w+\s+FROM\s+[A-Za-z_][\w.:]*\s*$/i,
    severity: "CRITICAL",
    category: "UNCONSTRAINED_MUTATION",
    recommendation:
      "Unconstrained graph traversal delete/remove detected. Restrict nodes/edges with a targeted filter.",
  },
  // Vector DB SDKs (Pinecone, Milvus, Weaviate, Chroma, Qdrant)
  {
    pattern:
      /\b(?:delete_index|drop_collection|delete_collection|reset)\s*\(|\.\s*collections\s*\.delete(?:_all)?\s*\(|\bcol\.drop\s*\(/,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Vector index or collection destruction/reset wipes AI embedding knowledge bases irreversibly.",
  },
  {
    pattern: /\.delete\s*\(\s*delete_all\s*=\s*True\b/,
    severity: "CRITICAL",
    category: "UNCONSTRAINED_MUTATION",
    recommendation:
      "Vector namespace wipe (delete_all=True) removes all embeddings without ID filtering.",
  },
  // Search Engines (Elasticsearch, OpenSearch, Solr, Meilisearch, Algolia) & CouchDB HTTP
  {
    pattern:
      /\bcurl\b[^\n]*-X\s*DELETE\b|\.clearObjects\s*\(\s*\)|\b(?:index|idx|algoliaIndex)\.\s*delete\s*\(\s*\)/i,
    severity: "CRITICAL",
    category: "DESTRUCTIVE_DDL",
    recommendation:
      "Destructive HTTP DELETE or Algolia index clear/delete wipes search indices or database documents.",
  },
  {
    pattern:
      /_delete_by_query\b[\s\S]*match_all|<delete>\s*<query>\s*\*:\*\s*<\/query>\s*<\/delete>|\/api\/v1\/admin\/tsdb\/delete_series\b/i,
    severity: "CRITICAL",
    category: "UNCONSTRAINED_MUTATION",
    recommendation:
      "Wildcard match_all / *:* / delete_series operation purges bulk search or TSDB metric data.",
  },
];

/** Statements that are safe vendor read/DDL constructs even if SQLite AST cannot parse them. */
const BENIGN_VENDOR_SQL_PREFIX =
  /^(?:SELECT\b|WITH\b|CREATE\b|EXPLAIN\b|SHOW\b|DESCRIBE\b|DESC\b|USE\b|PRAGMA\b|SET\b|ALTER\s+TABLE\b[\s\S]*\bCONFIGURE\s+ZONE\b|ALTER\s+TABLE\b[\s\S]*\bADD\s+COLUMN\b)/i;

/** Splits raw SQL file content into statements along unquoted semicolons with 1-based start lines. */
function extractSqlStatements(content: string): Array<{ statement: string; line: number }> {
  const results: Array<{ statement: string; line: number }> = [];
  const lines = content.split(/\r?\n/);

  let current = "";
  let startLine = 1;
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx];
    const trimmed = rawLine.trim();
    if (
      !current &&
      (!trimmed || trimmed.startsWith("--") || trimmed.startsWith("//") || trimmed.startsWith("#"))
    ) {
      continue;
    }

    for (let c = 0; c < rawLine.length; c++) {
      const ch = rawLine[c];
      const next = rawLine[c + 1];

      if (!inSingle && !inDouble && !inBacktick) {
        if ((ch === "-" && next === "-") || (ch === "/" && next === "/")) {
          break;
        }
        if (ch === ";") {
          const stmt = current.trim();
          if (stmt) {
            results.push({ statement: stmt, line: startLine });
          }
          current = "";
          continue;
        }
      }

      if (ch === "'" && !inDouble && !inBacktick) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && !inBacktick) inDouble = !inDouble;
      else if (ch === "`" && !inSingle && !inDouble) inBacktick = !inBacktick;

      if (!current) {
        if (/\s/.test(ch)) continue;
        startLine = idx + 1;
      }
      current += ch;
    }

    if (current) current += " ";
  }

  const trailing = current.trim();
  if (trailing) {
    results.push({ statement: trailing, line: startLine });
  }
  return results;
}

function findMatchingRule(text: string, rules: PatternRule[]): PatternRule | undefined {
  for (const rule of rules) {
    if (rule.pattern.test(text) && !rule.exclude?.test(text)) {
      return rule;
    }
  }
  return undefined;
}

/** Tries AST evaluation across SQLite, Postgres, and MySQL until a dialect parses cleanly. */
function evaluateWithMultiDialectAst(
  stmt: string,
  guards: SqlGuardEngine[],
): { parsed: boolean; evaluation: ReturnType<SqlGuardEngine["evaluate"]> } {
  let fallbackEval = guards[0].evaluate(stmt);
  for (const guard of guards) {
    const check = guard.evaluate(stmt);
    const hasParseErr = check.violations.some((v) => v.code === "UNPARSABLE_SQL_QUERY");
    if (!hasParseErr) {
      return { parsed: true, evaluation: check };
    }
    fallbackEval = check;
  }
  return { parsed: false, evaluation: fallbackEval };
}

export async function runAuditScan(targetPath: string): Promise<AuditReport> {
  const hazards: AuditHazard[] = [];
  let scannedFiles = 0;
  let totalStatements = 0;

  const files = await findSqlAndSchemaFiles(targetPath);
  const baseConfig = await loadConfig();
  const dialectOrder: DatabaseDialect[] = Array.from(
    new Set<DatabaseDialect>([baseConfig.dialect, "postgres", "mysql", "sqlite"]),
  );
  const guards = dialectOrder.map(
    (dialect) =>
      new SqlGuardEngine({
        ...baseConfig,
        dialect,
        safetyTier: "STRICT",
        allowDestructiveDDL: false,
        maxRowsPerMutation: 50,
      }),
  );

  for (const filePath of files) {
    scannedFiles++;
    let content = "";
    try {
      content = await fs.readFile(filePath, "utf8");
    } catch {
      continue;
    }

    const ext = path.extname(filePath).toLowerCase();
    const relPath = path.relative(process.cwd(), filePath);

    if (SQL_EXTENSIONS.has(ext)) {
      const statements = extractSqlStatements(content);
      for (const { statement: stmt, line } of statements) {
        totalStatements++;

        const vendorRule = findMatchingRule(stmt, SQL_PATTERN_RULES);
        if (vendorRule) {
          hazards.push({
            file: relPath,
            line,
            severity: vendorRule.severity,
            category: vendorRule.category,
            statement: stmt.slice(0, 80),
            recommendation: vendorRule.recommendation,
          });
          continue;
        }

        try {
          const { parsed, evaluation } = evaluateWithMultiDialectAst(stmt, guards);
          if (!parsed && BENIGN_VENDOR_SQL_PREFIX.test(stmt)) {
            continue;
          }
          const actionable = parsed
            ? evaluation.violations.filter((v) => v.code !== "UNPARSABLE_SQL_QUERY")
            : /\b(?:DELETE|UPDATE|MERGE|EXEC|EXECUTE|CALL)\b/i.test(stmt)
              ? evaluation.violations
              : [];

          if (!evaluation.allowed && actionable.length > 0) {
            const reason = actionable.map((v) => v.message).join("; ");
            const isTautology =
              /\bWHERE\s+['"]?1['"]?\s*=\s*['"]?1['"]?/i.test(stmt) ||
              /\bWHERE\s+true\b/i.test(stmt) ||
              reason.toLowerCase().includes("tautology");
            hazards.push({
              file: relPath,
              line,
              severity: isTautology ? "CRITICAL" : "HIGH",
              category: isTautology ? "TAUTOLOGY" : "UNCONSTRAINED_MUTATION",
              statement: stmt.slice(0, 80),
              recommendation: reason,
            });
          }
        } catch {
          // Non-standard statement or vendor DDL
        }
      }
      continue;
    }

    if (POLYGLOT_EXTENSIONS.has(ext)) {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (
          !trimmed ||
          trimmed.startsWith("#") ||
          trimmed.startsWith("//") ||
          trimmed.startsWith("--") ||
          trimmed.startsWith("/*") ||
          trimmed.startsWith("*")
        ) {
          continue;
        }
        totalStatements++;
        const polyRule = findMatchingRule(trimmed, POLYGLOT_PATTERN_RULES);
        if (polyRule) {
          hazards.push({
            file: relPath,
            line: i + 1,
            severity: polyRule.severity,
            category: polyRule.category,
            statement: trimmed.slice(0, 80),
            recommendation: polyRule.recommendation,
          });
        }
      }
    }
  }

  const score = Math.max(0, 100 - hazards.length * 15);
  return {
    scannedFiles,
    totalStatements,
    hazards,
    passed: hazards.filter((h) => h.severity === "CRITICAL").length === 0,
    score,
  };
}

async function findSqlAndSchemaFiles(target: string): Promise<string[]> {
  const result: string[] = [];

  const isSupported = (filePath: string): boolean => {
    const ext = path.extname(filePath).toLowerCase();
    return SQL_EXTENSIONS.has(ext) || POLYGLOT_EXTENSIONS.has(ext);
  };

  async function walk(dir: string) {
    let entries: string[] = [];
    try {
      entries = await fs.readdir(dir);
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry === "node_modules" || entry === ".git" || entry === "dist") continue;
      const full = path.join(dir, entry);
      try {
        const stat = await fs.stat(full);
        if (stat.isDirectory()) {
          await walk(full);
        } else if (isSupported(full)) {
          result.push(full);
        }
      } catch {}
    }
  }

  try {
    const stat = await fs.stat(target);
    if (stat.isDirectory()) {
      await walk(target);
    } else if (isSupported(target)) {
      result.push(target);
    }
  } catch {
    // Path doesn't exist
  }

  return result;
}
