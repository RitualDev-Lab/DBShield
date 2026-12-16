# 📜 Formal Enterprise Service Level Agreement (SLA)

> **Document Version**: 1.0.0  
> **Effective Date**: November 2026  
> **Vendor Entity**: RitualDev Lab (`ritualdev.in`)  
> **Applies to**: DBShield Team ($19–$49/seat/mo) & Enterprise (Annual Contract MSA)  
> **Official Intake**: `support@ritualdev.in` | `security@ritualdev.in` | `developer@ritualdev.in`  
> **Enterprise Trust Portal**: [https://ritualdev.in/trust](https://ritualdev.in/trust)  

---

## 1. Executive Summary & Purpose

This Enterprise Service Level Agreement (**"SLA"**) governs the technical support response guarantees, availability targets, and critical incident escalation workflows provided by **RitualDev Lab** to enterprise customers deploying **DBShield** within on-premises, hybrid cloud, or private VPC architectures.

DBShield provides deterministic, zero-overhead database guardrails, PostgreSQL/MySQL wire proxies, virtual schema masking, and autonomous agent sandboxing to protect relational databases from unconstrained mutations, accidental table drops, and PII leakage.

---

## 2. Priority Classification & Response Time Guarantees

All inquiries submitted to `support@ritualdev.in` or `security@ritualdev.in` are automatically triaged by severity classification based on the operational impact to customer database integrity:

| Severity Level | Tier & Operational Impact | Initial Response Guarantee | Target Resolution / Mitigation | Coverage Window |
| :--- | :--- | :---: | :---: | :---: |
| **P1 — Critical Outage / Data Protection Failure** | **Enterprise Annual Contract**: Complete database wire proxy outage; critical mutation firewall bypass; zero-day SQL injection vulnerability. Includes Slack Connect escalation & private patch SLA. | **< 1 Hour** | **< 4 Hours** | **24/7/365** |
| **P2 — High Severity / Partial Degradation** | **Team ($19–$49/seat/mo) & Enterprise**: Core guardrail impairment; false-positive mutation blockages (mitigable immediately via `/cloud` Break-Glass Audit-Only Mode). | **< 4 Hours** | **< 1 Business Day** | **Mon–Fri, Business Hours** |
| **P3 — General Support & Architecture Advisory** | **Team & Enterprise**: Configuration tuning, SQL AST rules, virtual schema advisory. *(Free tier uses community GitHub Issues with best-effort triage.)* | **< 1 Business Day** | Next Sprint / Scheduled Release | **Mon–Fri, Business Hours** |

---

## 3. Availability & Uptime Commitments

### 3.1 Contracted Availability Target (99.95% Enterprise HA)
For Enterprise annual customers utilizing HA DBShield wire proxy sidecars per executed MSA reference architecture, RitualDev Lab commits to an operational uptime target of **99.95%** per calendar month, plus **1-click Break-Glass Audit-Only Mode (1h/4h/24h)** on `ritualdev.in/cloud` so teams are never frozen by false positives.

### 3.2 Service Credits
If monthly proxy availability falls below the guaranteed threshold:
- **99.0% – 99.95%**: 10% monthly service fee credit.
- **95.0% – 99.0%**: 25% monthly service fee credit.
- **< 95.0%**: 50% monthly service fee credit.

---

## 4. Security Incident Response & Zero-Day Patching

1. **Security Vulnerability Intake**: Dedicated cryptographically monitored channel at `security@ritualdev.in`.
2. **Triaging & Advisory SLA**:
   - Critical vulnerabilities (CVSS $\ge 9.0$): Formal CVE advisory & hotfix container build dispatched within **24 hours**.
   - High vulnerabilities (CVSS $7.0 - 8.9$): Patch released within **72 hours**.
3. **Automated CycloneDX & SPDX SBOM**: Every release attaches automated cryptographic SBOMs detailing sub-dependencies with SHA-256 hashes for enterprise supply-chain compliance (NIST SP 800-218 and US Executive Order 14028).

---

## 5. Escalation & Contact Channels

- **Enterprise Commercial & Support**: `support@ritualdev.in`
- **Security Incident Response Team**: `security@ritualdev.in`
- **Core Engineering & Technical Reviews**: `developer@ritualdev.in`
- **Customer Portal**: [https://ritualdev.in/enterprise](https://ritualdev.in/enterprise)
