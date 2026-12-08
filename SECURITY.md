# 🛡️ RitualDev Lab Security Policy & Vulnerability Disclosure

> **Applies to**: All 25 repositories under `@RitualDev-Lab`  
> **Official Intake**: `security@ritualdev.in`  
> **PGP Public Key**: [https://ritualdev.in/pgp-key.txt](https://ritualdev.in/pgp-key.txt)  
> **Security Policy (RFC 9116)**: [https://ritualdev.in/.well-known/security.txt](https://ritualdev.in/.well-known/security.txt)  
> **Trust Center**: [https://ritualdev.in/trust](https://ritualdev.in/trust)  
> **Effective Date**: November 2026  

---

## 1. Supported Versions & Target Response Windows

RitualDev Lab provides best-effort security patching and vulnerability mitigation for the following operational software branches:

| Project / Repository | Supported Versions | Security Support Status | Target Patch Turnaround |
| :--- | :--- | :---: | :---: |
| **AgentShield** (`@ritualdev-lab/agentshield`) | `v0.2.x`, `main` | ✅ Active (24/7/365) | **< 24 Hours** (Critical) |
| **DBShield** (`@ritualdev-lab/dbshield`) | `v0.2.x`, `main` | ✅ Active (24/7/365) | **< 24 Hours** (Critical) |
| **SkillPrism** (`@ritualdev-lab/skillprism`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **WebSecAuditor** (`web-sec-auditor`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **GitWhisper** (`@ritualdev-lab/gitwhisper`) | `v0.1.x`, `main` | ✅ Active | **< 48 Hours** |
| **Ritual Agent Defense IDE** | Latest published | ✅ Active | **< 48 Hours** |
| **ritualdev-web** (`ritualdev.in`) | Production `main` | ✅ Active | **< 12 Hours** |

---

## 2. Reporting a Security Vulnerability

If you discover a security vulnerability, zero-day evasion, or sensitive data leakage within any RitualDev Lab repository or utility, please report it through our coordinated disclosure channels:

1. **Email Intake**: Dispatch encrypted details to `security@ritualdev.in`.
2. **PGP Encryption**: For confidential findings, encrypt communications using our official PGP key at [https://ritualdev.in/pgp-key.txt](https://ritualdev.in/pgp-key.txt).
3. **GitHub Private Vulnerability Reporting**: You may also utilize GitHub's Private Vulnerability Reporting feature on any individual repository under `RitualDev-Lab`.

### Response & Triage SLA
- **Initial Response & Human Triage**: **< 1 hour** for P1 critical severity; **< 4 hours** for P2 high severity.
- **Triage Assessment & Status Updates**: Provided every **12 hours** until full resolution.
- **Coordinated Disclosure Policy**: We request a **90-day embargo** following notification to allow for patch deployment and upstream consumer notification before public disclosure.

---

## 3. Data Handling & Regulatory Alignment

DBShield is designed around local-first execution and minimal data persistence:
- **Local / Customer-VPC Execution**: Core SQL AST validation, wire proxy inspection, and PII masking execute locally or inside your configured infrastructure without transmitting code or queries to RitualDev servers.
- **Compliance Frameworks (DPDP 2023 / GDPR / SOC 2 / PCI-DSS)**: DBShield provides technical safeguards (tamper-evident HMAC audit logs, blast-radius dry-run limits, and PII redaction) designed to support organizational compliance programs; using DBShield alone does not confer legal or audit certification.
- **NIST SP 800-218 & US Executive Order 14028**: Release tags generate CycloneDX / SPDX Software Bill of Materials (SBOMs) with SHA-256 checksums and SLSA provenance attestations.

---

## 4. Threat Model & Boundaries

See [`THREAT_MODEL.md`](./THREAT_MODEL.md) for the full architecture diagram and formal invariants. In summary:

- **What Inputs Are Inspected**: SQL queries submitted over MCP tools or PostgreSQL/MySQL wire protocols (including Simple Query `'Q'`, Extended Query `Parse`/`Bind`/`Execute` frames, and CTEs), `information_schema`/`pg_catalog` introspection queries, SQL migration files (`dbshield audit`), and tabular result rows/database error strings matched against built-in PII/secret recognizers.
- **What Stays Local vs. Leaves the Machine**: SQL parsing, AST evaluation, transaction dry-runs, virtual schema filtering, and row redaction execute strictly locally on the host or inside your VPC proxy with **no built-in vendor telemetry**. Network egress occurs only to:
  1. Your configured upstream database (`DBSHIELD_DB_URL` / Postgres / MySQL / Redis).
  2. Optional integrations you explicitly configure: Slack / Microsoft Teams ChatOps approval webhooks, OTLP/SIEM/DevPulse telemetry exporters, or KMS providers.
- **What Is Retained**: Masked SQL audit log entries (append-only HMAC-SHA256 ledger on disk and bounded in-memory ring buffer), ephemeral dry-run transaction state (immediately `ROLLBACK`ed before approval), and single-use HMAC commit tokens (in memory or configured shared state store).
- **Out-of-Scope Threats**:
  - Direct SQL connections or filesystem writes that bypass the `:5433` proxy, MCP gateway, or `SqliteVfsShim` wrapper.
  - Compromised host OS, kernel rootkits, or privileged DBAs acting out-of-band.
  - Proprietary or unparseable SQL extensions outside `node-sql-parser` grammar when configured in permissive mode.
  - Organizational, administrative, and physical controls required for full SOC 2, HIPAA, PCI-DSS, or GDPR certification.

---

## 5. Bounty & Hall of Fame Acknowledgments

Valid, responsible security vulnerability disclosures are publicly recognized on our [Security Hall of Fame](https://ritualdev.in/advisories) and eligible for discretionary bounties based on CVSS 3.1 severity impact.
