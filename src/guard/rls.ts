import { parseSql, stripSqlComments } from "./ast.js";

export interface DynamicRlsOptions {
  tenantId: string;
  columnName?: string;
}

const VALID_TENANT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const VALID_COL_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/;

export function validateRlsTenantId(tenantId: string): string {
  const clean = tenantId.trim();
  if (!VALID_TENANT_ID_RE.test(clean)) {
    throw new Error("Invalid DBShield RLS tenant identifier");
  }
  return clean;
}

/**
 * Injects deterministic Row-Level Security predicates (`columnName = 'tenantId'`)
 * into SELECT, UPDATE, and DELETE queries forwarded through wire proxies.
 */
export function rewriteSqlWithRls(
  sql: string,
  options: DynamicRlsOptions,
): { sql: string; modified: boolean } {
  const tenantId = validateRlsTenantId(options.tenantId);
  const col = (options.columnName || "tenant_id").trim();
  if (!VALID_COL_NAME_RE.test(col)) {
    throw new Error("Invalid DBShield RLS column identifier");
  }

  const trimmed = sql.trim();
  if (!trimmed) return { sql, modified: false };

  const clean = stripSqlComments(trimmed).trim();
  const parsed = parseSql(clean);
  const op = parsed.statements[0]?.operation;
  if (op !== "SELECT" && op !== "UPDATE" && op !== "DELETE") {
    return { sql, modified: false };
  }

  // Skip system/catalog/scalar health checks (SELECT 1, SELECT version(), information_schema)
  if (/^SELECT\s+\d+\b|^SELECT\s+version\s*\(|pg_catalog|information_schema/i.test(clean)) {
    return { sql, modified: false };
  }

  const trailingSemi = trimmed.endsWith(";") ? ";" : "";
  const body = trailingSemi ? trimmed.slice(0, -1).trimEnd() : trimmed;
  const rlsPredicate = `${col} = '${tenantId}'`;

  const whereMatch = /\bWHERE\b/i.exec(body);
  if (whereMatch) {
    // Wrap existing WHERE clause inside parentheses to prevent OR tautology bypasses
    const afterWhereStart = whereMatch.index + whereMatch[0].length;
    const prefix = body.slice(0, whereMatch.index);
    const rest = body.slice(afterWhereStart);
    const tailMatch =
      /\b(GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|FOR\s+UPDATE|RETURNING)\b/i.exec(rest);
    if (tailMatch) {
      const existingCondition = rest.slice(0, tailMatch.index).trim();
      const tail = rest.slice(tailMatch.index);
      return {
        sql: `${prefix}WHERE (${existingCondition}) AND ${rlsPredicate} ${tail}${trailingSemi}`,
        modified: true,
      };
    }
    return {
      sql: `${prefix}WHERE (${rest.trim()}) AND ${rlsPredicate}${trailingSemi}`,
      modified: true,
    };
  }

  // No existing WHERE clause: insert before GROUP BY / ORDER BY / LIMIT / RETURNING or at end
  const clauseMatch =
    /\b(GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT|OFFSET|FOR\s+UPDATE|RETURNING)\b/i.exec(body);
  if (clauseMatch) {
    const beforeClause = body.slice(0, clauseMatch.index).trimEnd();
    const clauseAndAfter = body.slice(clauseMatch.index);
    return {
      sql: `${beforeClause} WHERE ${rlsPredicate} ${clauseAndAfter}${trailingSemi}`,
      modified: true,
    };
  }

  return {
    sql: `${body} WHERE ${rlsPredicate}${trailingSemi}`,
    modified: true,
  };
}
