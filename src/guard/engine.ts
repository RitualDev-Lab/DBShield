import type {
  DBShieldConfig,
  GuardrailEvaluation,
  GuardrailViolation,
  RiskLevel,
  SqlOperationType,
} from "../types/index.js";
import { type ParsedStatement, parseSql, stripSqlComments } from "./ast.js";
import { evaluateWhereClause } from "./tautology.js";
import { VirtualSchemaManager } from "./virtual-schema.js";

export class SqlGuardEngine {
  private config: DBShieldConfig;
  private virtualSchema: VirtualSchemaManager;

  constructor(config: DBShieldConfig) {
    this.config = config;
    this.virtualSchema = new VirtualSchemaManager(config.virtualSchema);
  }

  public updateConfig(newConfig: Partial<DBShieldConfig>): void {
    this.config = { ...this.config, ...newConfig };
    if (newConfig.virtualSchema) {
      this.virtualSchema.updateConfig(newConfig.virtualSchema);
    }
  }

  public getVirtualSchemaManager(): VirtualSchemaManager {
    return this.virtualSchema;
  }

  public evaluate(sql: string): GuardrailEvaluation {
    const trimmed = sql.trim();
    const stripped = stripSqlComments(trimmed);
    if (!trimmed || !stripped) {
      return {
        allowed: false,
        riskLevel: "BLOCKED",
        riskScore: 60,
        operation: "UNKNOWN",
        targetTables: [],
        violations: [
          {
            code: "EMPTY_QUERY",
            message: "SQL statement is empty or contains only comments.",
            severity: "BLOCKED",
          },
        ],
        warnings: [],
        requiresDryRun: false,
      };
    }

    const parseResult = parseSql(trimmed, this.config.dialect);

    if (parseResult.parseError) {
      return this.handleParseError(trimmed, parseResult.parseError);
    }

    const { statements, isMultiStatement } = parseResult;

    if (!statements || statements.length === 0) {
      return {
        allowed: false,
        riskLevel: "BLOCKED",
        riskScore: 60,
        operation: "UNKNOWN",
        targetTables: [],
        violations: [
          {
            code: "EMPTY_QUERY",
            message: "SQL statement is empty or contains only comments.",
            severity: "BLOCKED",
          },
        ],
        warnings: [],
        requiresDryRun: false,
      };
    }

    // Check multi-statement security
    if (isMultiStatement) {
      return this.evaluateMultiStatement(statements);
    }

    const statement = statements[0];
    return this.evaluateStatement(statement);
  }

  private evaluateStatement(stmt: ParsedStatement): GuardrailEvaluation {
    const violations: GuardrailViolation[] = [];
    const warnings: string[] = [];
    let riskScore = 0;
    let requiresDryRun = false;

    const op = stmt.operation;
    const ast = stmt.ast as {
      limit?: unknown;
      where?: unknown;
      expr?: Array<{ action?: string }>;
    };
    const targetTables = stmt.targetTables;

    switch (op) {
      case "SELECT": {
        riskScore = 5;
        const limitObj = ast.limit as { value?: Array<{ value?: number | string }> } | undefined;
        const requestedLimit =
          limitObj?.value?.[0]?.value !== undefined ? Number(limitObj.value[0].value) : undefined;

        if (requestedLimit !== undefined && requestedLimit > this.config.maxRowsPerRead) {
          warnings.push(
            `Requested LIMIT (${requestedLimit}) exceeds server maxRowsPerRead ceiling (${this.config.maxRowsPerRead}). Results will be safely capped at ${this.config.maxRowsPerRead} rows.`,
          );
        } else if (requestedLimit === undefined && this.config.safetyTier === "STRICT") {
          warnings.push(
            `SELECT query has no LIMIT clause. In STRICT tier, adding a LIMIT protects against large payload memory exhaustion (server cap: ${this.config.maxRowsPerRead} rows).`,
          );
        }
        break;
      }

      case "DDL_DROP":
      case "DDL_TRUNCATE": {
        if (!this.config.allowDestructiveDDL) {
          riskScore = 95;
          violations.push({
            code: "DESTRUCTIVE_DDL_BLOCKED",
            message: `Destructive operation '${op}' on table(s) [${targetTables.join(", ")}] is prohibited.`,
            severity: "CRITICAL",
            suggestion:
              "Destructive DDL is blocked by DBShield. Set allowDestructiveDDL: true in dbshield.config.json if explicitly required.",
          });
        } else {
          riskScore = 65;
          warnings.push(`Executing destructive DDL '${op}' under allowDestructiveDDL override.`);
        }
        break;
      }

      case "DDL_ALTER": {
        const hasDropColumn =
          Array.isArray(ast.expr) && ast.expr.some((e) => e.action?.toLowerCase() === "drop");

        if (hasDropColumn && !this.config.allowDestructiveDDL) {
          riskScore = 85;
          violations.push({
            code: "DESTRUCTIVE_ALTER_BLOCKED",
            message: `Destructive column dropping via ALTER TABLE on [${targetTables.join(", ")}] is prohibited.`,
            severity: "BLOCKED",
            suggestion:
              "Destructive ALTER is blocked by default to prevent irreversible schema data loss.",
          });
        } else {
          riskScore = 30;
          if (this.config.safetyTier === "STRICT") {
            requiresDryRun = true;
          }
        }
        break;
      }

      case "DELETE":
      case "UPDATE": {
        const tautologyResult = evaluateWhereClause(ast.where);

        if (tautologyResult.isTautology) {
          riskScore = 90;
          violations.push({
            code: "UNCONSTRAINED_MUTATION",
            message: `Unconstrained ${op} query detected: ${tautologyResult.reason}`,
            severity: "CRITICAL",
            suggestion:
              "Specify a concrete, targeted WHERE predicate (e.g. 'WHERE id = ?' or 'WHERE status = ?') to prevent bulk table destruction.",
          });
        } else {
          // Valid targeted mutation
          if (this.config.safetyTier === "STRICT") {
            riskScore = 45;
            requiresDryRun = true;
            warnings.push(`${op} mutations in STRICT tier require a dry-run pre-flight check.`);
          } else if (this.config.safetyTier === "BALANCED") {
            riskScore = 25;
          } else {
            riskScore = 15;
          }
        }
        break;
      }

      case "INSERT": {
        if (this.config.safetyTier === "STRICT") {
          riskScore = 35;
          requiresDryRun = true;
        } else {
          riskScore = 15;
        }
        break;
      }

      default: {
        riskScore = 20;
        warnings.push(`Unrecognized or non-standard SQL statement type: ${op}`);
      }
    }

    // Evaluate org-wide blockedOperations & protectedTables (when pushed from cloud control plane)
    const blockedOps = new Set((this.config.blockedOperations || []).map((s) => s.toUpperCase()));
    if (blockedOps.size > 0) {
      const isNoWhereDelete = op === "DELETE" && evaluateWhereClause(ast.where).isTautology;
      const isNoWhereUpdate = op === "UPDATE" && evaluateWhereClause(ast.where).isTautology;
      const matchedBlockedOp =
        (op === "DDL_DROP" && blockedOps.has("DROP")) ||
        (op === "DDL_TRUNCATE" && blockedOps.has("TRUNCATE")) ||
        (op === "DDL_ALTER" && blockedOps.has("ALTER")) ||
        (isNoWhereDelete && blockedOps.has("DELETE_NO_WHERE")) ||
        (isNoWhereUpdate && blockedOps.has("UPDATE_NO_WHERE"));
      if (matchedBlockedOp) {
        riskScore = 95;
        violations.push({
          code: "ORG_POLICY_BLOCKED_OPERATION",
          message: `Operation '${op}' on [${targetTables.join(", ")}] is blocked by organization cloud policy.`,
          severity: "CRITICAL",
          suggestion: "Request temporary exception or approval via https://ritualdev.in/cloud.",
        });
      }
    }

    const protectedSet = new Set(
      (this.config.protectedTables || []).map((t) => t.toLowerCase().trim()).filter(Boolean),
    );
    if (
      protectedSet.size > 0 &&
      op !== "SELECT" &&
      targetTables.some((tbl) => protectedSet.has(tbl.toLowerCase()))
    ) {
      const hitTables = targetTables.filter((tbl) => protectedSet.has(tbl.toLowerCase()));
      riskScore = Math.max(riskScore, 75);
      if (this.config.safetyTier === "STRICT") {
        requiresDryRun = true;
      }
      warnings.push(
        `Statement targets organization-protected table(s): [${hitTables.join(", ")}].`,
      );
      if (op.startsWith("DDL_")) {
        violations.push({
          code: "PROTECTED_TABLE_DDL_BLOCKED",
          message: `Schema mutation (${op}) on protected table(s) [${hitTables.join(", ")}] is prohibited by org policy.`,
          severity: "CRITICAL",
          suggestion: "Submit an org approval request on https://ritualdev.in/cloud.",
        });
      }
    }

    // Evaluate virtual schema masking & column RBAC
    if (this.virtualSchema.isEnabled()) {
      const rbacEval = this.virtualSchema.evaluateAccess(stmt.rawSql, this.config.dialect);
      if (!rbacEval.allowed) {
        riskScore = Math.max(riskScore, 95);
        violations.push(...rbacEval.violations);
      }
    }

    const riskLevel = this.calculateRiskLevel(riskScore, violations);
    const allowed = this.isAllowedUnderTier(riskLevel, violations);

    return {
      allowed,
      riskLevel,
      riskScore,
      operation: op,
      targetTables,
      violations,
      warnings,
      requiresDryRun,
    };
  }

  private evaluateMultiStatement(statements: ParsedStatement[]): GuardrailEvaluation {
    const allViolations: GuardrailViolation[] = [];
    const allWarnings: string[] = ["Multi-statement batch execution detected."];
    let maxRiskScore = 40;
    const allTables = new Set<string>();

    for (const stmt of statements) {
      const evalRes = this.evaluateStatement(stmt);
      if (evalRes.riskScore > maxRiskScore) {
        maxRiskScore = evalRes.riskScore;
      }
      for (const t of evalRes.targetTables) allTables.add(t);
      allViolations.push(...evalRes.violations);
      allWarnings.push(...evalRes.warnings);
    }

    // In STRICT and BALANCED mode, chained queries containing mutations or DDL receive elevated scrutiny
    if (this.config.safetyTier !== "PERMISSIVE" && maxRiskScore >= 50) {
      allViolations.push({
        code: "MULTI_STATEMENT_RISK",
        message: "Multi-statement batch contains high-risk operations.",
        severity: "BLOCKED",
        suggestion:
          "Execute individual statements separately to allow granular blast-radius isolation.",
      });
    }

    const riskLevel = this.calculateRiskLevel(maxRiskScore, allViolations);
    const allowed = this.isAllowedUnderTier(riskLevel, allViolations);

    return {
      allowed,
      riskLevel,
      riskScore: maxRiskScore,
      operation: statements[0]?.operation || "UNKNOWN",
      targetTables: Array.from(allTables),
      violations: allViolations,
      warnings: allWarnings,
      requiresDryRun: maxRiskScore >= 40,
    };
  }

  private handleParseError(rawSql: string, parseError: string): GuardrailEvaluation {
    const upper = rawSql.toUpperCase();
    const hasDestructiveKeywords =
      upper.includes("DROP ") ||
      upper.includes("TRUNCATE ") ||
      upper.includes("DELETE ") ||
      upper.includes("UPDATE ");

    if (this.config.auditOnly) {
      return {
        allowed: true,
        riskLevel: hasDestructiveKeywords ? "CRITICAL" : "CAUTION",
        riskScore: hasDestructiveKeywords ? 75 : 30,
        operation: "UNKNOWN",
        targetTables: [],
        violations: [
          {
            code: "UNPARSABLE_SQL_QUERY",
            message: `Could not safely parse SQL query: ${parseError}`,
            severity: "BLOCKED",
            suggestion: "Check SQL syntax for standard compliance with the active dialect.",
          },
        ],
        warnings: [
          "[DBShield Break-Glass] Audit-only override permitted unparsable SQL without blocking.",
        ],
        requiresDryRun: false,
      };
    }

    if (this.config.safetyTier === "STRICT" || hasDestructiveKeywords) {
      return {
        allowed: false,
        riskLevel: "BLOCKED",
        riskScore: 75,
        operation: "UNKNOWN",
        targetTables: [],
        violations: [
          {
            code: "UNPARSABLE_SQL_QUERY",
            message: `Could not safely parse SQL query: ${parseError}`,
            severity: "BLOCKED",
            suggestion: "Check SQL syntax for standard compliance with the active dialect.",
          },
        ],
        warnings: [],
        requiresDryRun: false,
      };
    }

    // Non-destructive benign query fallback in BALANCED/PERMISSIVE
    return {
      allowed: true,
      riskLevel: "CAUTION",
      riskScore: 30,
      operation: "UNKNOWN",
      targetTables: [],
      violations: [],
      warnings: [`Query executed with fallback inspection (AST parser warning: ${parseError}).`],
      requiresDryRun: false,
    };
  }

  private calculateRiskLevel(score: number, violations: GuardrailViolation[]): RiskLevel {
    if (violations.some((v) => v.severity === "CRITICAL")) return "CRITICAL";
    if (violations.some((v) => v.severity === "BLOCKED")) return "BLOCKED";
    if (score >= 80) return "CRITICAL";
    if (score >= 50) return "BLOCKED";
    if (score >= 25) return "CAUTION";
    return "SAFE";
  }

  private isAllowedUnderTier(level: RiskLevel, _violations: GuardrailViolation[]): boolean {
    if (this.config.auditOnly) {
      return true;
    }
    if (level === "CRITICAL" || level === "BLOCKED") {
      return false;
    }

    if (this.config.safetyTier === "STRICT") {
      // In STRICT, CAUTION requires dry-run first
      return level === "SAFE";
    }

    return true;
  }
}
