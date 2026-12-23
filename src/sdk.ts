import { type AuditReport, runAuditScan } from "./audit-scanner.js";
import { ConfigSchema } from "./config/index.js";
import { SqlGuardEngine, formatAiBlockMessage } from "./guard/engine.js";
import { type PiiRedactionReport, PiiRedactor, type PiiRedactorOptions } from "./pii/redactor.js";
import type { DBShieldConfig, GuardrailEvaluation } from "./types/index.js";

export interface GuardPgOptions {
  /** DBShield configuration or partial overrides (defaults to BALANCED SQL guard). */
  config?: Partial<DBShieldConfig>;
  /** PII redaction settings applied to returned query rows (enabled by default). */
  pii?: PiiRedactorOptions & { enabled?: boolean };
  /** Optional hook notified whenever a query is evaluated (blocked or allowed). */
  onEvaluation?: (sql: string, evaluation: GuardrailEvaluation) => void;
}

export interface PgQueryableLike {
  query: (
    text: string | { text: string; values?: unknown[] },
    values?: unknown[],
  ) => Promise<{
    rows?: Record<string, unknown>[];
    rowCount?: number | null;
    [key: string]: unknown;
  }>;
}

export class DbShieldGuardError extends Error {
  public readonly evaluation: GuardrailEvaluation;
  public readonly sql: string;

  constructor(sql: string, evaluation: GuardrailEvaluation) {
    const primary = formatAiBlockMessage(evaluation);
    const reasons = evaluation.violations.map((v) => `${v.code}: ${v.message}`).join("; ");
    super(
      primary.startsWith("Blocked by DBShield:")
        ? `${primary} (${evaluation.riskLevel}${reasons ? ` — ${reasons}` : ""})`
        : `DBShield blocked query (${evaluation.riskLevel}): ${reasons || "policy violation"}`,
    );
    this.name = "DbShieldGuardError";
    this.sql = sql;
    this.evaluation = evaluation;
  }
}

/**
 * Builds a validated DBShieldConfig with safe defaults merged with overrides.
 */
export function createDbShieldConfig(overrides: Partial<DBShieldConfig> = {}): DBShieldConfig {
  return ConfigSchema.parse(overrides) as DBShieldConfig;
}

/**
 * Evaluates a SQL statement using DBShield's AST + policy guardrail engine.
 */
export function guardSql(
  sql: string,
  overrides: Partial<DBShieldConfig> = {},
): GuardrailEvaluation {
  const engine = new SqlGuardEngine(createDbShieldConfig(overrides));
  return engine.evaluate(sql);
}

/**
 * Masks sensitive PII/secret fields in query result rows using DBShield's PiiRedactor.
 */
export function redactRows(
  rows: Record<string, unknown>[],
  options: PiiRedactorOptions = {},
): PiiRedactionReport {
  const redactor = new PiiRedactor(options);
  return redactor.redactRows(rows);
}

/**
 * Runs DBShield's multi-dialect SQL & polyglot migration/script static scanner on a directory or file.
 */
export async function auditDirectory(targetPath: string): Promise<AuditReport> {
  return runAuditScan(targetPath);
}

/**
 * Wraps a `pg` Client/Pool (or Drizzle/node-postgres queryable driver) with SQL guardrail
 * enforcement and automatic result-row PII redaction without modifying driver signatures.
 */
export function guardPgQueryable<T extends PgQueryableLike>(
  queryable: T,
  options: GuardPgOptions = {},
): T {
  const config = createDbShieldConfig({ dialect: "postgres", ...options.config });
  const engine = new SqlGuardEngine(config);
  const piiEnabled = options.pii?.enabled ?? config.enablePiiMasking;
  const redactor = new PiiRedactor({
    customColumns: options.pii?.customColumns ?? config.customPiiColumns,
    customRules: options.pii?.customRules ?? config.customPiiRules,
    enableFormatPreserving: options.pii?.enableFormatPreserving ?? config.enableFormatPreservingPii,
    salt: options.pii?.salt ?? config.piiPseudonymSalt,
  });

  const originalQuery = queryable.query.bind(queryable);

  return new Proxy(queryable, {
    get(target, prop, receiver) {
      if (prop === "query") {
        return async (
          textOrConfig: string | { text: string; values?: unknown[] },
          values?: unknown[],
        ) => {
          const sql = typeof textOrConfig === "string" ? textOrConfig : textOrConfig.text;
          const evaluation = engine.evaluate(sql);
          options.onEvaluation?.(sql, evaluation);
          if (!evaluation.allowed) {
            throw new DbShieldGuardError(sql, evaluation);
          }

          const result = await originalQuery(textOrConfig, values);
          if (piiEnabled && Array.isArray(result?.rows) && result.rows.length > 0) {
            const report = redactor.redactRows(result.rows);
            return { ...result, rows: report.sanitizedRows };
          }
          return result;
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}
