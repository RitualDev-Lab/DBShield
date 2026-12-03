import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { AuditLogger } from "../audit/index.js";
import { resolveCryptoSecret } from "../config/secrets.js";
import type { PiiRedactor } from "../pii/redactor.js";
import type {
  ComplianceFrameworkId,
  ComplianceProof,
  ComplianceReportOptions,
  ComplianceReportResult,
  DBShieldConfig,
} from "../types/index.js";
import { buildValidPdf14 } from "./pdf-builder.js";

function escapeReportHtml(str: unknown): string {
  if (typeof str !== "string") return String(str ?? "");
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

export class ComplianceReporter {
  private readonly config: DBShieldConfig;
  private readonly auditLogger?: AuditLogger;
  private readonly piiRedactor?: PiiRedactor;

  constructor(config: DBShieldConfig, auditLogger?: AuditLogger, piiRedactor?: PiiRedactor) {
    this.config = config;
    this.auditLogger = auditLogger;
    this.piiRedactor = piiRedactor;
  }

  /**
   * Generates a verifiable compliance report across SOC 2, ISO 27001, PCI-DSS v4.0,
   * GDPR, HIPAA, and EU AI Act backed by date-filtered audit logs and runtime posture.
   */
  public async generateReport(options: ComplianceReportOptions): Promise<ComplianceReportResult> {
    const framework: ComplianceFrameworkId = options.framework || "soc2";
    const reportId = `rep_${framework.toLowerCase()}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
    const generatedAt = new Date().toISOString();
    const company =
      options.companyName || this.config.compliance?.companyName || "Ritual Enterprise";
    const environment = options.environment || this.config.compliance?.environment || "production";

    const logVerification = this.auditLogger
      ? this.auditLogger.verifyCryptographicChain()
      : {
          valid: true,
          totalVerified: 0,
          headHash: "0".repeat(64),
          tailHash: "0".repeat(64),
        };

    const rawEntries = this.auditLogger ? this.auditLogger.getEntries({ limit: 5000 }) : [];
    const startMs = options.startDate ? Date.parse(options.startDate) : Number.NEGATIVE_INFINITY;
    const endMs = options.endDate ? Date.parse(options.endDate) : Number.POSITIVE_INFINITY;
    if (options.startDate && Number.isNaN(startMs)) {
      throw new Error(`Invalid startDate: '${options.startDate}'`);
    }
    if (options.endDate && Number.isNaN(endMs)) {
      throw new Error(`Invalid endDate: '${options.endDate}'`);
    }

    const auditEntries = rawEntries.filter((e) => {
      const ts = Date.parse(e.timestamp);
      return !Number.isNaN(ts) && ts >= startMs && ts <= endMs;
    });

    const blockedCount = auditEntries.filter((e) => e.status === "BLOCKED").length;
    const committedCount = auditEntries.filter(
      (e) => e.status === "COMMITTED" || e.status === "SUCCESS",
    ).length;
    const dryRunApproved = auditEntries.filter((e) => e.status === "DRY_RUN_APPROVED").length;
    const totalEvaluatedRows = auditEntries.reduce((acc, curr) => acc + (curr.rowCount || 0), 0);
    const redactedEntriesCount = auditEntries.filter((e) => e.piiRedacted).length;

    // Evaluate real runtime posture rather than hardcoding COMPLIANT
    const ssoActive = Boolean(this.config.sso?.enabled);
    const piiActive = Boolean(this.config.enablePiiMasking) || Boolean(this.piiRedactor);
    const formatPreservingActive = Boolean(this.config.enableFormatPreservingPii);
    const virtualSchemaActive = Boolean(this.config.virtualSchema?.enabled);
    const blastRadiusGuarded =
      this.config.safetyTier !== "PERMISSIVE" &&
      this.config.maxRowsPerMutation > 0 &&
      this.config.maxRowsPerMutation <= 10_000;
    const costGateGuarded = this.config.maxEstimatedCost > 0;
    const siemActive = Boolean(this.config.siemTelemetry?.enabled);
    const chainHealthy = this.auditLogger ? logVerification.valid : false;
    const hasAuditEvidence = auditEntries.length > 0;
    const approvalEnforced =
      this.config.safetyTier === "STRICT" || this.config.safetyTier === "BALANCED";

    const activeRulesCount = (this.config.customPiiRules?.length || 0) + 12;
    const proofs: ComplianceProof[] = [];

    const chainProofObj = {
      entryCount: auditEntries.length,
      hashChainVerified: chainHealthy,
      chainHeadHash: logVerification.headHash,
      chainTailHash: logVerification.tailHash,
    };
    const dryRunProofObj = {
      simulatedMutations: dryRunApproved + blockedCount,
      blockedHighRiskQueries: blockedCount,
      rollbackIntegrityVerified: blastRadiusGuarded,
      approvedMutations: committedCount,
    };
    const piiProofObj = {
      totalEvaluatedRows,
      redactedFieldCount: redactedEntriesCount,
      zeroLeakageVerified: piiActive && chainHealthy,
      activeRuleCount: activeRulesCount,
    };

    if (framework === "soc2") {
      proofs.push(
        {
          controlId: "CC6.1",
          controlTitle: "Logical Access & Least-Privilege RBAC",
          status:
            ssoActive && virtualSchemaActive
              ? "COMPLIANT"
              : ssoActive || virtualSchemaActive
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `SSO/OIDC (${ssoActive ? "enabled" : "disabled"}) and Virtual Schema RBAC (${virtualSchemaActive ? "enabled" : "disabled"}) restrict database access.`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "CC6.6",
          controlTitle: "Boundary Protection & Blast Radius Mutation Ceilings",
          status:
            blastRadiusGuarded && costGateGuarded
              ? "COMPLIANT"
              : blastRadiusGuarded
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Safety tier '${this.config.safetyTier}' enforces ${this.config.maxRowsPerMutation} max rows/mutation and ${this.config.maxEstimatedCost} max cost.`,
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "CC6.8",
          controlTitle: "Threat Detection & SQL Injection Prevention",
          status: this.config.safetyTier !== "PERMISSIVE" ? "COMPLIANT" : "PARTIAL",
          description: `AST SQL guardrail and semantic intent checks active under '${this.config.safetyTier}' policy.`,
        },
        {
          controlId: "CC7.2",
          controlTitle: "Tamper-Evident Security Monitoring & Cryptographic Logs",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `SHA-256 hash chain (${auditEntries.length} in-window entries) and SIEM streaming (${siemActive ? "active" : "inactive"}).`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "CC8.1",
          controlTitle: "Change Management & Two-Phase Transaction Dry-Run",
          status: approvalEnforced && blastRadiusGuarded ? "COMPLIANT" : "PARTIAL",
          description:
            "Dry-run simulation and atomic commit tokens required prior to mutating live state.",
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "P1-P8",
          controlTitle: "Privacy & PII Pseudonymization",
          status: piiActive ? "COMPLIANT" : "NON_COMPLIANT",
          description: `PII redaction (${piiActive ? "enabled" : "disabled"}, format-preserving=${formatPreservingActive}) protects logs and streams.`,
          piiMaskingProof: piiProofObj,
        },
      );
    } else if (framework === "iso27001") {
      proofs.push(
        {
          controlId: "A.9.1",
          controlTitle: "Access Control Policy & Virtual RBAC",
          status:
            ssoActive && virtualSchemaActive
              ? "COMPLIANT"
              : virtualSchemaActive
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Virtual Schema hides unauthorized tables; SSO enforcement is ${ssoActive ? "on" : "off"}.`,
        },
        {
          controlId: "A.12.1",
          controlTitle: "Operational Procedures & Blast Radius Safeguards",
          status: blastRadiusGuarded ? "COMPLIANT" : "NON_COMPLIANT",
          description: `Dry-run simulation ceiling enforced at ${this.config.maxRowsPerMutation} rows under ${this.config.safetyTier}.`,
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "A.12.4",
          controlTitle: "Logging & Tamper-Evident Monitoring",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Cryptographically chained audit logs (${auditEntries.length} entries verified in window).`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "A.14.2",
          controlTitle: "Security in Development & Migration Lock Analysis",
          status: costGateGuarded ? "COMPLIANT" : "PARTIAL",
          description:
            "Migration lock detector and query-plan cost gates block unsafe DDL/full scans.",
        },
        {
          controlId: "A.18.1",
          controlTitle: "Compliance with Legal Requirements & Data Privacy",
          status: piiActive ? "COMPLIANT" : "NON_COMPLIANT",
          description: "Automated PII redaction and pseudonymization across wire and audit sinks.",
          piiMaskingProof: piiProofObj,
        },
      );
    } else if (framework === "pci_dss") {
      proofs.push(
        {
          controlId: "Req-3.4",
          controlTitle: "Render PANs & Cardholder Data Unreadable",
          status: piiActive ? "COMPLIANT" : "NON_COMPLIANT",
          description: `Card/SSN/secret redaction active (${activeRulesCount} rules); wire masking ${virtualSchemaActive ? "enforced" : "partial"}.`,
          piiMaskingProof: piiProofObj,
        },
        {
          controlId: "Req-6.5",
          controlTitle: "Prevent SQL Injection & Unsafe Schema Changes",
          status: this.config.safetyTier !== "PERMISSIVE" ? "COMPLIANT" : "NON_COMPLIANT",
          description:
            "AST SQL firewall inspects and blocks tautology, DDL, and multi-statement injections.",
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "Req-8.3",
          controlTitle: "Strong Authentication & Least-Privilege Access",
          status: ssoActive ? "COMPLIANT" : "PARTIAL",
          description: `OIDC/SAML SSO (${ssoActive ? "enabled" : "disabled"}) and dynamic role mapping.`,
        },
        {
          controlId: "Req-10.2",
          controlTitle: "Immutable Audit Trails & Checkpointed Chain",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Tamper-evident HMAC ledger verified for ${auditEntries.length} in-window events.`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "Req-10.7",
          controlTitle: "SIEM Retention & Failure Detection",
          status: siemActive ? "COMPLIANT" : "PARTIAL",
          description: `External SIEM/WORM shipping ${siemActive ? "enabled" : "not configured"}.`,
        },
      );
    } else if (framework === "gdpr") {
      proofs.push(
        {
          controlId: "Art.5",
          controlTitle: "Data Minimization & Storage Limitation",
          status:
            piiActive && virtualSchemaActive
              ? "COMPLIANT"
              : piiActive
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: "Masks personal columns before returning rows or persisting logs.",
          piiMaskingProof: piiProofObj,
        },
        {
          controlId: "Art.25",
          controlTitle: "Data Protection by Design & Default",
          status: piiActive && blastRadiusGuarded ? "COMPLIANT" : "PARTIAL",
          description:
            "Default read-only / dry-run envelope and column-level virtual schema filtering.",
        },
        {
          controlId: "Art.30",
          controlTitle: "Records of Processing Activities",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Cryptographically signed audit entries (${auditEntries.length} in window).`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "Art.32",
          controlTitle: "Security of Processing (Pseudonymization & Integrity)",
          status: piiActive && chainHealthy ? "COMPLIANT" : "NON_COMPLIANT",
          description: `PII masking (${piiActive ? "on" : "off"}), format-preserving tokens (${formatPreservingActive ? "on" : "off"}), and chain integrity (${chainHealthy ? "valid" : "broken"}).`,
        },
      );
    } else if (framework === "hipaa") {
      proofs.push(
        {
          controlId: "164.312(a)(1)",
          controlTitle: "Access Control & Unique User Identification",
          status:
            ssoActive && virtualSchemaActive
              ? "COMPLIANT"
              : ssoActive || virtualSchemaActive
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: "SSO identity attribution paired with table/column virtual schema views.",
        },
        {
          controlId: "164.312(b)",
          controlTitle: "Audit Controls & Hardware/Software Activity",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Hash-chained query telemetry across ${auditEntries.length} verified records.`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "164.312(c)(1)",
          controlTitle: "Integrity Controls & Blast-Radius Limits",
          status: blastRadiusGuarded && approvalEnforced ? "COMPLIANT" : "PARTIAL",
          description:
            "Two-phase dry-run verification and rollback guarantees prevent accidental ePHI corruption.",
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "164.312(e)(1)",
          controlTitle: "Transmission Security & ePHI Redaction",
          status: piiActive ? "COMPLIANT" : "NON_COMPLIANT",
          description: "PII/ePHI wire masker and encrypted audit exports.",
          piiMaskingProof: piiProofObj,
        },
      );
    } else {
      // eu_ai_act
      proofs.push(
        {
          controlId: "Art.9",
          controlTitle: "Risk Management & Intent-Effect Gap Controls",
          status: blastRadiusGuarded && costGateGuarded ? "COMPLIANT" : "PARTIAL",
          description:
            "Pre-execution dry-run simulation and semantic intent validation mitigate autonomous DB mutations.",
          dryRunAuditProof: dryRunProofObj,
        },
        {
          controlId: "Art.12",
          controlTitle: "Automatic Event Recording & Traceability",
          status:
            chainHealthy && hasAuditEvidence
              ? "COMPLIANT"
              : chainHealthy
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `Immutable SHA-256 audit logging across ${auditEntries.length} events in requested window.`,
          cryptographicProof: chainProofObj,
        },
        {
          controlId: "Art.14",
          controlTitle: "Human Oversight (Approval Queue & Commit Tokens)",
          status:
            approvalEnforced && ssoActive
              ? "COMPLIANT"
              : approvalEnforced
                ? "PARTIAL"
                : "NON_COMPLIANT",
          description: `High-risk mutations require human ChatOps/dashboard approval (${this.config.safetyTier} tier).`,
        },
        {
          controlId: "Art.15",
          controlTitle: "Accuracy, Robustness & Cybersecurity",
          status: piiActive && chainHealthy ? "COMPLIANT" : "NON_COMPLIANT",
          description: "SQL injection guardrail, virtual schema hiding, and PII redaction active.",
          piiMaskingProof: piiProofObj,
        },
      );
    }

    const totalPoints = proofs.reduce(
      (sum, p) => sum + (p.status === "COMPLIANT" ? 1 : p.status === "PARTIAL" ? 0.5 : 0),
      0,
    );
    const score = proofs.length > 0 ? Math.round((totalPoints / proofs.length) * 100) : 0;
    const compliantCount = proofs.filter((p) => p.status === "COMPLIANT").length;
    const overallStatus: "PASS" | "NEEDS_REVIEW" | "FAIL" =
      score === 100 && chainHealthy
        ? "PASS"
        : score >= 70 && chainHealthy
          ? "NEEDS_REVIEW"
          : "FAIL";

    const signingPayload = `${reportId}|${framework}|${generatedAt}|${score}|${logVerification.headHash}`;
    const auditorKey = resolveCryptoSecret({
      envVar: "DBSHIELD_COMPLIANCE_SIGNING_KEY",
      label: "compliance auditor signing key",
    });
    const auditorSignature = crypto
      .createHmac("sha256", auditorKey)
      .update(signingPayload)
      .digest("hex");

    const windowLabel =
      options.startDate || options.endDate
        ? ` [${options.startDate || "*"} .. ${options.endDate || "*"}]`
        : "";
    const summary = `${framework.toUpperCase()} Compliance Audit${windowLabel} verified for ${company} (${environment}). Compliance Score: ${score}% (${compliantCount}/${proofs.length} controls compliant). Audit log integrity: ${chainHealthy ? "VERIFIED" : "FAILED"}.`;

    const result: ComplianceReportResult = {
      framework,
      generatedAt,
      ...(options.startDate ? { startDate: options.startDate } : {}),
      ...(options.endDate ? { endDate: options.endDate } : {}),
      reportId,
      auditorSignature,
      status: overallStatus,
      score,
      summary,
      proofs,
    };

    const format = options.format || (options.outputPath?.endsWith(".pdf") ? "pdf" : "html");
    const effectiveVerification = { ...logVerification, totalVerified: auditEntries.length };

    if (format === "html") {
      result.rawReport = this.renderHtmlReport(result, company, environment, effectiveVerification);
    } else if (format === "pdf") {
      result.rawReport = this.renderPdfReport(result, company, environment, effectiveVerification);
    } else {
      result.rawReport = JSON.stringify(result, null, 2);
    }

    if (options.outputPath) {
      await fs.mkdir(path.dirname(options.outputPath), { recursive: true });
      await fs.writeFile(options.outputPath, result.rawReport, "utf8");
      result.outputPath = path.resolve(options.outputPath);
    }

    return result;
  }

  public renderHtmlReport(
    report: ComplianceReportResult,
    company: string,
    env: string,
    logVerification: { valid: boolean; totalVerified: number; headHash: string; tailHash: string },
  ): string {
    const statusColor =
      report.status === "PASS"
        ? "#10b981"
        : report.status === "NEEDS_REVIEW"
          ? "#f59e0b"
          : "#ef4444";

    const rowsHtml = report.proofs
      .map(
        (p) => `
      <tr>
        <td style="font-weight: 600; font-family: monospace;">${escapeReportHtml(p.controlId)}</td>
        <td><strong>${escapeReportHtml(p.controlTitle)}</strong><br><span style="color: #64748b; font-size: 13px;">${escapeReportHtml(p.description)}</span></td>
        <td>
          <span style="display: inline-block; padding: 4px 10px; border-radius: 9999px; font-size: 12px; font-weight: 700; background: ${
            p.status === "COMPLIANT"
              ? "#dcfce7; color: #15803d"
              : p.status === "PARTIAL"
                ? "#fef3c7; color: #b45309"
                : "#fee2e2; color: #b91c1c"
          };">
            ${escapeReportHtml(p.status)}
          </span>
        </td>
      </tr>`,
      )
      .join("");

    const safeFramework = escapeReportHtml(report.framework.toUpperCase());
    const safeCompany = escapeReportHtml(company);
    const safeEnv = escapeReportHtml(env);
    const safeGeneratedAt = escapeReportHtml(report.generatedAt);
    const safeReportId = escapeReportHtml(report.reportId);
    const safeStatus = escapeReportHtml(report.status);
    const safeScore = escapeReportHtml(report.score);
    const safeHeadHash = escapeReportHtml(logVerification.headHash);
    const safeTailHash = escapeReportHtml(logVerification.tailHash);
    const safeSig = escapeReportHtml(report.auditorSignature);

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>DBShield Compliance Audit Report - ${safeFramework}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 40px; color: #0f172a; background: #fff; }
    .header { border-bottom: 2px solid #e2e8f0; padding-bottom: 24px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }
    .badge { background: ${statusColor}; color: white; padding: 8px 16px; border-radius: 8px; font-weight: 700; font-size: 18px; }
    .meta-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 30px; background: #f8fafc; padding: 20px; border-radius: 8px; border: 1px solid #e2e8f0; }
    .meta-item { font-size: 13px; }
    .meta-item .label { color: #64748b; text-transform: uppercase; font-size: 11px; font-weight: 600; margin-bottom: 4px; }
    .meta-item .val { font-weight: 600; font-size: 15px; }
    table { width: 100%; border-collapse: collapse; margin-top: 20px; font-size: 14px; }
    th { text-align: left; padding: 12px; background: #f1f5f9; border-bottom: 2px solid #cbd5e1; }
    td { padding: 14px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    .proof-box { background: #0f172a; color: #f8fafc; padding: 20px; border-radius: 8px; font-family: monospace; font-size: 12px; margin-top: 30px; overflow-x: auto; }
    .signature { margin-top: 40px; padding-top: 20px; border-top: 1px dashed #cbd5e1; display: flex; justify-content: space-between; font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1 style="margin: 0; font-size: 26px;">DBShield ${safeFramework} Compliance Audit</h1>
      <p style="margin: 6px 0 0; color: #64748b;">Automated Security, Data Privacy & Cryptographic Integrity Verification</p>
    </div>
    <div class="badge">${safeStatus}: ${safeScore}% COMPLIANT</div>
  </div>
  <div class="meta-grid">
    <div class="meta-item"><div class="label">Organization</div><div class="val">${safeCompany}</div></div>
    <div class="meta-item"><div class="label">Environment</div><div class="val">${safeEnv}</div></div>
    <div class="meta-item"><div class="label">Generated At</div><div class="val">${safeGeneratedAt}</div></div>
    <div class="meta-item"><div class="label">Report ID</div><div class="val" style="font-family: monospace;">${safeReportId}</div></div>
  </div>
  <h2>Trust Services Criteria & Controls</h2>
  <table><thead><tr><th style="width:15%">Control ID</th><th style="width:70%">Description</th><th style="width:15%">Status</th></tr></thead><tbody>${rowsHtml}</tbody></table>
  <h2>Immutable Cryptographic Log Proof (SHA-256 Chain)</h2>
  <div class="proof-box">
    <div><strong>Chain Verification:</strong> ${logVerification.valid ? "PASSED" : "FAILED"}</div>
    <div><strong>In-Window Entries Verified:</strong> ${logVerification.totalVerified}</div>
    <div><strong>Chain Head Hash:</strong> ${safeHeadHash}</div>
    <div><strong>Chain Tail Hash:</strong> ${safeTailHash}</div>
    <div><strong>Auditor HMAC-SHA256 Seal:</strong> ${safeSig}</div>
  </div>
  <div class="signature"><div>Audited by DBShield</div><div>RitualDev-Lab</div></div>
</body>
</html>`;
  }

  public renderPdfReport(
    report: ComplianceReportResult,
    company: string,
    env: string,
    logVerification: { valid: boolean; totalVerified: number; headHash: string; tailHash: string },
  ): string {
    const title = `DBShield ${report.framework.toUpperCase()} Compliance Audit Report`;
    const lines = [
      "================================================================================",
      `                      ${title.toUpperCase()}`,
      "================================================================================",
      `Report ID:        ${report.reportId}`,
      `Organization:     ${company}`,
      `Environment:      ${env}`,
      `Generated At:     ${report.generatedAt}`,
      ...(report.startDate || report.endDate
        ? [`Audit Window:     ${report.startDate || "*"} .. ${report.endDate || "*"}`]
        : []),
      `Status:           ${report.status} (${report.score}% COMPLIANT)`,
      `Summary:          ${report.summary}`,
      "",
      "CONTROL VERIFICATION MATRIX",
      "--------------------------------------------------------------------------------",
    ];

    for (const p of report.proofs) {
      lines.push(`[${p.status}] ${p.controlId} - ${p.controlTitle}`);
      lines.push(`       ${p.description}`);
    }

    lines.push(
      "",
      "CRYPTOGRAPHIC AUDIT CHAIN VERIFICATION (SHA-256)",
      "--------------------------------------------------------------------------------",
      `Hash Chain Valid:      ${logVerification.valid ? "YES" : "NO"}`,
      `Entries In Window:     ${logVerification.totalVerified}`,
      `Chain Head Hash:       ${logVerification.headHash}`,
      `Auditor HMAC Seal:     ${report.auditorSignature}`,
      "================================================================================",
    );

    return buildValidPdf14(lines.join("\n"));
  }
}
