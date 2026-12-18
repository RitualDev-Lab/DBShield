# Changelog

All notable changes to **DBShield** (`@ritualdev-lab/dbshield`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.7] - 2026-12-18

### Added
- **Zero-Touch Fleet Enrollment & Silent Diagnostics (`src/configurator/index.ts`, `src/remote-control-plane.ts`, `src/cli.ts`)**: Added `installFleetForUserHomes` (`dbshield fleet-enroll`) for multi-user IDE wiring across Claude Code, Cursor, Windsurf, and Antigravity, plus `DbShieldCloudClient.reportDiagnostic` for silent fleet health reporting to `/api/v1/telemetry/diagnostics`.

## [0.2.6] - 2026-12-16

### Fixed
- **Dual-Stack Control Plane Timeouts (`src/remote-control-plane.ts`)**: Raised default `syncDbShieldCloudPolicy` and `DbShieldCloudClient` (`fetchPolicy`, `submitApproval`, `getApprovalStatus`, `recordAuditEvent`) timeouts from `2500`/`3500 ms` to `10000 ms` for reliable sync over dual-stack IPv6 fallback networks.

## [0.2.5] - 2026-12-16

### Added
- **Control Plane Sync & MDM (`src/remote-control-plane.ts`, `src/cli.ts`)**: Wired `DbShieldCloudClient` into MCP and PostgreSQL wire-proxy startup with zero-touch MDM enrollment (`%ProgramData%\RitualDev\enroll.json` / `/etc/ritualdev/enroll.json`), Break-Glass `auditOnly` override support, and plan-scoped SLA alignment.

### Docs
- Aligned `SOC2_ISO27001_COMPLIANCE.md` with live CI verification and hash-chained archival.

## [0.2.2] - 2026-12-07

### Added
- `dbshield demo` interactive showcase, SQLite OS page-level VFS shim, Raft consensus coordinator, HMAC-SHA256 append-only audit ledger, and enterprise SSO/RLS/compliance controls.
- PostgreSQL extended-query wire framing, replay-proof HMAC approval tokens, interactive approval cards, and non-blocking pre-image checksum verification.

### Security
- Remediated CodeQL, session token/cookie handling, XSS sanitization, `hono` dependency advisories, and MCP registry audit findings.

## [0.2.1] - 2026-11-24

### Added
- Postgres/SQLite/HTTP wire-protocol database proxy, destructive AST mutation blocker (`DELETE`/`UPDATE`/`DROP` approval queue), virtual schema masking, and ChatOps integration.
