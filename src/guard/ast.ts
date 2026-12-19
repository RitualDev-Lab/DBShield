import type { AST } from "node-sql-parser";
import nodeSqlParser from "node-sql-parser";
import type { DatabaseDialect, SqlOperationType } from "../types/index.js";

const ParserClass = (
  nodeSqlParser as unknown as {
    Parser: new () => {
      astify: (sql: string, opt?: Record<string, unknown>) => AST | AST[];
    };
  }
).Parser;

export interface ParsedStatement {
  ast: AST;
  operation: SqlOperationType;
  targetTables: string[];
  rawSql: string;
}

export interface ParseResult {
  statements: ParsedStatement[];
  isMultiStatement: boolean;
  parseError?: string;
}

export interface SqlNormalizationResult {
  normalizedSql: string;
  hasMultiStatement: boolean;
  hasCommentEvasion: boolean;
  hasUnicodeSmuggling: boolean;
  tokens: string[];
}

/**
 * Safely strips single-line (-- ...) and nested multi-line (/* ... *\/) SQL comments,
 * unwraps MySQL executable comments (/*!...*\/), and respects single/double/dollar-quoted
 * string literals and backslash escapes.
 */
export function stripSqlComments(sql: string): string {
  if (!sql) return "";
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let dollarTag: string | null = null;
  let inLineComment = false;
  let blockCommentDepth = 0;
  let inExecutableComment = false;
  let result = "";

  const matchDollarTag = (index: number): string | null => {
    if (sql[index] !== "$") return null;
    const match = sql.slice(index).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
    return match ? match[0] : null;
  };

  for (let i = 0; i < sql.length; i++) {
    const char = sql[i];
    const next = sql[i + 1];

    if (inLineComment) {
      if (char === "\n" || char === "\r") {
        inLineComment = false;
        result += char;
      }
      continue;
    }

    if (blockCommentDepth > 0) {
      if (char === "/" && next === "*") {
        blockCommentDepth++;
        i++;
      } else if (char === "*" && next === "/") {
        blockCommentDepth--;
        i++;
      }
      continue;
    }

    if (inExecutableComment && char === "*" && next === "/") {
      inExecutableComment = false;
      result += " ";
      i++;
      continue;
    }

    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        result += dollarTag;
        i += dollarTag.length - 1;
        dollarTag = null;
      } else {
        result += char;
      }
      continue;
    }

    if (inSingleQuote) {
      result += char;
      if (char === "\\" && next !== undefined) {
        result += next;
        i++;
      } else if (char === "'" && next === "'") {
        result += next;
        i++;
      } else if (char === "'") {
        inSingleQuote = false;
      }
      continue;
    }

    if (inDoubleQuote) {
      result += char;
      if (char === "\\" && next !== undefined) {
        result += next;
        i++;
      } else if (char === '"' && next === '"') {
        result += next;
        i++;
      } else if (char === '"') {
        inDoubleQuote = false;
      }
      continue;
    }

    if (char === "-" && next === "-") {
      inLineComment = true;
      i++;
      continue;
    }

    if (char === "/" && next === "*") {
      // Unwrap MySQL executable comments (/*!50000 DROP TABLE ... */ or /*! ... */)
      if (sql[i + 2] === "!") {
        inExecutableComment = true;
        let skip = i + 3;
        while (skip < sql.length && /\d/.test(sql[skip])) {
          skip++;
        }
        result += " ";
        i = skip - 1;
      } else {
        blockCommentDepth = 1;
        i++;
      }
      continue;
    }

    const foundDollar = matchDollarTag(i);
    if (foundDollar) {
      dollarTag = foundDollar;
      result += foundDollar;
      i += foundDollar.length - 1;
      continue;
    }

    if (char === "'") {
      inSingleQuote = true;
      result += char;
      continue;
    }

    if (char === '"') {
      inDoubleQuote = true;
      result += char;
      continue;
    }

    result += char;
  }

  return result.trim();
}

/**
 * PostgreSQL server-side file/program access vectors that execute or read
 * files with the database server's OS privileges (RCE / file disclosure).
 * These are blocked unconditionally in STRICT and BALANCED tiers.
 */
export const BLOCKED_POSTGRES_FILE_FUNCTIONS = ["pg_read_file", "pg_ls_dir", "lo_import"] as const;

export interface BlockedPostgresRceVector {
  kind: "COPY_PROGRAM" | "FILE_ACCESS_FUNCTION";
  /** Lower-cased function name when kind is FILE_ACCESS_FUNCTION. */
  functionName?: string;
}

const BLOCKED_FILE_FUNCTION_SET = new Set<string>(BLOCKED_POSTGRES_FILE_FUNCTIONS);

/**
 * Masks a SQL string for lexical scanning: string literals (single-quoted and
 * dollar-quoted) are replaced with '' so their contents cannot smuggle
 * keywords, SQL comments are replaced with a single space (so a COPY comment
 * users sequence stays two tokens), zero-width unicode smuggling is removed, and quoted
 * identifiers ("..." / `...`) are preserved because they can name functions.
 */
function maskSqlForLexicalScan(sql: string): string {
  const cleaned = sql
    .replace(/(?:\u200B|\u200C|\u200D|\uFEFF)/g, "")
    .replace(/[\u00A0\u2028\u2029\u2000-\u200A]/g, " ");
  let result = "";
  let i = 0;
  while (i < cleaned.length) {
    const char = cleaned[i];
    const next = cleaned[i + 1];

    // Line comment -> single space
    if (char === "-" && next === "-") {
      while (i < cleaned.length && cleaned[i] !== "\n") i++;
      result += " ";
      continue;
    }

    // Block comment (nested) -> single space
    if (char === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < cleaned.length && depth > 0) {
        if (cleaned[i] === "/" && cleaned[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (cleaned[i] === "*" && cleaned[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      result += " ";
      continue;
    }

    // Dollar-quoted string -> ''
    const dollarMatch = cleaned.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
    if (char === "$" && dollarMatch) {
      const tag = dollarMatch[0];
      const end = cleaned.indexOf(tag, i + tag.length);
      result += "''";
      i = end === -1 ? cleaned.length : end + tag.length;
      continue;
    }

    // Single-quoted string -> ''
    if (char === "'") {
      i++;
      while (i < cleaned.length) {
        if (cleaned[i] === "\\" && cleaned[i + 1] !== undefined) {
          i += 2;
        } else if (cleaned[i] === "'" && cleaned[i + 1] === "'") {
          i += 2;
        } else if (cleaned[i] === "'") {
          i++;
          break;
        } else {
          i++;
        }
      }
      result += "''";
      continue;
    }

    // Double-quoted / backtick-quoted identifier: preserve verbatim
    if (char === '"' || char === "`") {
      const quote = char;
      result += char;
      i++;
      while (i < cleaned.length) {
        result += cleaned[i];
        const current = cleaned[i];
        i++;
        if (current === quote) {
          if (cleaned[i] === quote) {
            result += cleaned[i];
            i++;
            continue;
          }
          break;
        }
      }
      continue;
    }

    result += char;
    i++;
  }
  return result;
}

function collectFunctionNamesFromAst(node: unknown, found: Set<string>): void {
  if (!node || typeof node !== "object") return;
  const visited = new Set<object>();
  const walk = (val: unknown): void => {
    if (!val || typeof val !== "object") return;
    if (visited.has(val as object)) return;
    visited.add(val as object);
    if (Array.isArray(val)) {
      for (const item of val) walk(item);
      return;
    }
    const obj = val as Record<string, unknown>;
    const type = typeof obj.type === "string" ? obj.type.toLowerCase() : "";
    if (type === "function" || type === "aggr_func") {
      const nameValues: string[] = [];
      const collectName = (nameNode: unknown): void => {
        if (typeof nameNode === "string") {
          nameValues.push(nameNode);
        } else if (Array.isArray(nameNode)) {
          for (const item of nameNode) collectName(item);
        } else if (nameNode && typeof nameNode === "object") {
          const nameObj = nameNode as Record<string, unknown>;
          if (typeof nameObj.value === "string") nameValues.push(nameObj.value);
          if (nameObj.name !== undefined) collectName(nameObj.name);
        }
      };
      collectName(obj.name);
      for (const rawName of nameValues) {
        const normalized = rawName.replace(/^["'`]|["'`]$/g, "").toLowerCase();
        if (BLOCKED_FILE_FUNCTION_SET.has(normalized)) {
          found.add(normalized);
        }
      }
    }
    for (const value of Object.values(obj)) walk(value);
  };
  walk(node);
}

/**
 * Detects PostgreSQL RCE / file-access vectors in raw SQL and/or an AST:
 * COPY ... TO/FROM PROGRAM and calls to pg_read_file(), pg_ls_dir(), lo_import().
 * node-sql-parser cannot parse COPY statements, so a lexical scan (over both
 * comment-as-space and comment-stripped normalizations) runs alongside the
 * AST walk; string literals are masked so inert text cannot trigger a match.
 */
export function detectBlockedPostgresRceVectors(
  sql: string,
  ast?: unknown,
): BlockedPostgresRceVector[] {
  const vectors = new Map<string, BlockedPostgresRceVector>();
  const addFunction = (functionName: string) => {
    const normalized = functionName.toLowerCase();
    if (BLOCKED_FILE_FUNCTION_SET.has(normalized)) {
      vectors.set(`fn:${normalized}`, { kind: "FILE_ACCESS_FUNCTION", functionName: normalized });
    }
  };

  if (ast !== undefined && ast !== null) {
    const found = new Set<string>();
    collectFunctionNamesFromAst(ast, found);
    for (const name of found) addFunction(name);
  }

  if (sql) {
    const copyProgramPattern = /\bCOPY\b[^;]*?\b(?:TO|FROM)\s+PROGRAM\b/i;
    const fileFunctionPattern =
      /(?<![\w$])(?:["'`]?[\w$]+["'`]?\s*\.\s*)?["'`]?(pg_read_file|pg_ls_dir|lo_import)["'`]?\s*\(/gi;
    const variants = [maskSqlForLexicalScan(sql), maskSqlForLexicalScan(stripSqlComments(sql))];
    for (const variant of variants) {
      if (copyProgramPattern.test(variant)) {
        vectors.set("copy", { kind: "COPY_PROGRAM" });
      }
      fileFunctionPattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = fileFunctionPattern.exec(variant)) !== null) {
        addFunction(match[1]);
      }
    }
  }

  return Array.from(vectors.values());
}

function mapDialect(dialect: DatabaseDialect): string {
  switch (dialect) {
    case "sqlite":
      return "sqlite";
    case "postgres":
      return "postgresql";
    case "mysql":
      return "mysql";
    default:
      return "sqlite";
  }
}

/**
 * Normalizes SQL for AST analysis, security auditing, and tamper inspection.
 * Strips zero-width unicode smuggling characters, neutralizes inline comment evasion (e.g. SEL/*...*\/ECT),
 * detects multi-statement chaining via unquoted semicolons, and canonicalizes whitespace.
 */
export function normalizeSqlForAudit(sql: string): SqlNormalizationResult {
  if (!sql) {
    return {
      normalizedSql: "",
      hasMultiStatement: false,
      hasCommentEvasion: false,
      hasUnicodeSmuggling: false,
      tokens: [],
    };
  }

  // 1. Detect zero-width and invisible unicode characters (Unicode smuggling)
  const zeroWidthPattern = /(?:\u200B|\u200C|\u200D|\uFEFF)/g;
  const abnormalSpacePattern = /[\u00A0\u2028\u2029\u2000-\u200A]/g;
  const hasUnicodeSmuggling = zeroWidthPattern.test(sql) || abnormalSpacePattern.test(sql);
  const cleanUnicode = sql.replace(zeroWidthPattern, "").replace(abnormalSpacePattern, " ");

  // 2. Detect inline comment evasion (e.g. SEL/**/ECT, UN/**/ION, DR/**/OP)
  const commentEvasionPattern = /[a-zA-Z0-9_]\/\*[\s\S]*?\*\/[a-zA-Z0-9_]/;
  const hasCommentEvasion = commentEvasionPattern.test(cleanUnicode);

  // 3. Strip SQL comments safely while preserving string literals
  const stripped = stripSqlComments(cleanUnicode);

  // 4. Multi-statement injection detection:
  // Count unquoted semicolons that separate non-empty statements
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let statementCount = 0;
  let currentStmt = "";
  const statements: string[] = [];

  for (let i = 0; i < stripped.length; i++) {
    const char = stripped[i];
    const next = stripped[i + 1];

    if (inSingleQuote) {
      currentStmt += char;
      if (char === "'" && next === "'") {
        currentStmt += next;
        i++;
      } else if (char === "'") {
        inSingleQuote = false;
      }
      continue;
    }

    if (inDoubleQuote) {
      currentStmt += char;
      if (char === '"' && next === '"') {
        currentStmt += next;
        i++;
      } else if (char === '"') {
        inDoubleQuote = false;
      }
      continue;
    }

    if (char === "'") {
      inSingleQuote = true;
      currentStmt += char;
      continue;
    }

    if (char === '"') {
      inDoubleQuote = true;
      currentStmt += char;
      continue;
    }

    if (char === ";") {
      const trimmed = currentStmt.trim();
      if (trimmed) {
        statements.push(trimmed);
        statementCount++;
      }
      currentStmt = "";
      continue;
    }

    currentStmt += char;
  }

  const trailing = currentStmt.trim();
  if (trailing) {
    statements.push(trailing);
    statementCount++;
  }

  const hasMultiStatement = statementCount > 1;
  const normalizedSql = statements.join("; ").replace(/\s+/g, " ").trim();
  const tokens = normalizedSql.split(/\s+/).filter(Boolean);

  return {
    normalizedSql,
    hasMultiStatement,
    hasCommentEvasion,
    hasUnicodeSmuggling,
    tokens,
  };
}

export function parseSql(sql: string, dialect: DatabaseDialect = "sqlite"): ParseResult {
  const norm = normalizeSqlForAudit(sql);
  const stripped = norm.normalizedSql;
  if (!stripped) {
    return {
      statements: [],
      isMultiStatement: false,
    };
  }

  const parser = new ParserClass();
  const sqlDialect = mapDialect(dialect);

  try {
    const astResult = parser.astify(stripped, { database: sqlDialect });
    const astList = Array.isArray(astResult) ? astResult : [astResult];

    if (astList.length === 0) {
      return {
        statements: [],
        isMultiStatement: false,
      };
    }

    const statements: ParsedStatement[] = astList.map((ast) => {
      const operation = determineOperation(ast);
      const targetTables = extractTables(ast);
      return {
        ast,
        operation,
        targetTables,
        rawSql: sql,
      };
    });

    return {
      statements,
      isMultiStatement: astList.length > 1 || norm.hasMultiStatement,
    };
  } catch (err) {
    return {
      statements: [],
      isMultiStatement: norm.hasMultiStatement,
      parseError: (err as Error).message,
    };
  }
}

export function determineOperation(ast: unknown): SqlOperationType {
  if (!ast || typeof ast !== "object") return "UNKNOWN";

  const node = ast as {
    type?: string;
    stmt?: unknown;
    with?: Array<{ stmt?: { ast?: unknown } | unknown }>;
  };
  const type = (node.type || "").toLowerCase();

  // Check CTEs for embedded mutations (e.g., WITH d AS (DELETE FROM users) SELECT * FROM d)
  if (Array.isArray(node.with)) {
    const mutationPriority: SqlOperationType[] = [
      "DDL_DROP",
      "DDL_TRUNCATE",
      "DDL_ALTER",
      "DDL_CREATE",
      "DELETE",
      "UPDATE",
      "INSERT",
    ];
    for (const w of node.with) {
      const cteAst =
        w && typeof w === "object" && "stmt" in w
          ? ((w.stmt as { ast?: unknown })?.ast ?? w.stmt)
          : undefined;
      if (cteAst) {
        const cteOp = determineOperation(cteAst);
        if (mutationPriority.includes(cteOp)) {
          return cteOp;
        }
      }
    }
  }

  // If top-level statement is a CTE container or wrapper
  if ((!type || type === "with") && node.stmt) {
    return determineOperation(node.stmt);
  }

  switch (type) {
    case "select":
      return "SELECT";
    case "insert":
      return "INSERT";
    case "update":
      return "UPDATE";
    case "delete":
      return "DELETE";
    case "create":
      return "DDL_CREATE";
    case "alter":
      return "DDL_ALTER";
    case "drop":
      return "DDL_DROP";
    case "truncate":
      return "DDL_TRUNCATE";
    default:
      return "UNKNOWN";
  }
}

export function extractTables(ast: unknown): string[] {
  if (!ast || typeof ast !== "object") return [];

  const tables = new Set<string>();
  const cteNames = new Set<string>();
  const visited = new Set<object>();

  const walk = (val: unknown): void => {
    if (!val || typeof val !== "object") return;
    if (visited.has(val as object)) return;
    visited.add(val as object);

    if (Array.isArray(val)) {
      for (const item of val) walk(item);
      return;
    }

    const obj = val as Record<string, unknown>;

    if (Array.isArray(obj.with)) {
      for (const w of obj.with) {
        if (w && typeof w === "object") {
          const cteObj = w as { name?: { value?: string }; stmt?: { ast?: unknown } };
          if (cteObj.name?.value) cteNames.add(cteObj.name.value);
          if (cteObj.stmt?.ast) walk(cteObj.stmt.ast);
          else if (cteObj.stmt) walk(cteObj.stmt);
        }
      }
    }

    // Direct table property (INSERT / UPDATE / DELETE / DDL)
    if (Array.isArray(obj.table)) {
      for (const t of obj.table) {
        if (t && typeof t === "object" && typeof (t as { table?: unknown }).table === "string") {
          tables.add((t as { table: string }).table);
        }
      }
    } else if (
      obj.table &&
      typeof obj.table === "object" &&
      typeof (obj.table as { table?: unknown }).table === "string"
    ) {
      tables.add((obj.table as { table: string }).table);
    }

    // FROM clauses (including derived subqueries)
    if (Array.isArray(obj.from)) {
      for (const f of obj.from) {
        if (f && typeof f === "object") {
          const fObj = f as { table?: unknown; expr?: { ast?: unknown } };
          if (typeof fObj.table === "string" && fObj.table) {
            tables.add(fObj.table);
          }
          if (fObj.expr?.ast) walk(fObj.expr.ast);
          else walk(fObj);
        }
      }
    }

    // DDL target names (DROP, TRUNCATE)
    if (Array.isArray(obj.name)) {
      for (const n of obj.name) {
        if (n && typeof n === "object" && typeof (n as { table?: unknown }).table === "string") {
          tables.add((n as { table: string }).table);
        }
      }
    }

    // Recurse into subqueries, UNION/_next branches, WHERE/SET/COLUMNS/VALUES/AST wrappers
    for (const key of [
      "_next",
      "ast",
      "stmt",
      "where",
      "columns",
      "set",
      "values",
      "left",
      "right",
      "expr",
      "args",
      "value",
    ]) {
      if (obj[key] && typeof obj[key] === "object") {
        walk(obj[key]);
      }
    }
  };

  walk(ast);

  const nonCteTables = Array.from(tables).filter((t) => !cteNames.has(t));
  if (nonCteTables.length > 0) {
    return nonCteTables;
  }

  return Array.from(tables);
}
