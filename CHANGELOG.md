# Changelog

All notable changes to **DBShield** (`@ritualdev-lab/dbshield`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.0] - 2026-12-23

### Added
- **Hard AI SQL Bans & Least-Privilege Role Generator (`dbshield protect`, `create-ai-role`) (`src/protect.ts`, `src/guard/engine.ts`, `src/cli.ts`)**: Bans `DELETE`, `DROP`, `TRUNCATE`, `ALTER` (or strict `--read-only`) for AI agent sessions, configures Claude/Cursor/Antigravity/Windsurf MCP servers, and generates/applies `ai_agent_safe` database roles for Postgres and MySQL.
- **Zero-Config Auto-Wrapper & Live Kill Switches (`dbshield run -- <cmd>`) (`src/run.ts`, `src/proxy/server.ts`, `src/proxy/mysql-server.ts`)**: Spawns an ephemeral local wire proxy on port `0`, rewrites `DATABASE_URL` in child env, enforces rolled-back dry-run blast-radius checks (`appr_...` approval IDs), blocks unindexed `SELECT *` scans, enforces `maxRows` / `maxQueryMs` kill switches, and masks PII wire responses by default.
- **Local Blocked & Saved ROI Ledger (`dbshield stats`) (`src/savings-stats.ts`)**: Persists destructive SQL bans, rows saved by dry-run rollback, runaway query kills, and masked PII fields in `~/.dbshield/savings-stats.json`, with `--sync` to `https://shield.ritualdev.in`.

### Fixed
- Fixed `PostgresWireProxy` frontend buffer repump loop, `Bind` dry-run evaluation, and non-PG mock frame fallback, and added `ipv4first` DNS ordering in `src/remote-control-plane.ts`.

## [0.2.9] - 2026-12-18

### Added
- **Multi-Dialect SQL & Polyglot Database Static Audit (`src/audit-scanner.ts`)**: Expanded `dbshield audit` across multi-dialect SQL (`Postgres`, `MySQL`, `SQLite`, `Oracle`, `MSSQL`, `Db2`, `SAP HANA`, `Aurora`, `CockroachDB`, `Spanner`, `TiDB`, `YugabyteDB`, `ClickHouse`, `Snowflake`, `BigQuery`, `Databricks`, `TimescaleDB`, `pgvector`), Cassandra/ScyllaDB (`.cql`), Couchbase (`.n1ql`), Neo4j (`.cypher`), ArangoDB (`.aql`), TigerGraph (`.gsql`), Redis/Valkey/Memcached (`.redis`/`.txt`), MongoDB/DocumentDB/Firestore (`.js`/`.ts`), Vector DBs (`.py`), Search Engines, and Cloud CLI scripts — accurately classifying `DESTRUCTIVE_DDL`, `PRIVILEGE_ESCALATION`, `GUARDRAIL_BYPASS`, `LOCK_HAZARD`, `TAUTOLOGY`, and `UNCONSTRAINED_MUTATION` without false-flagging benign vendor reads/DDL.

## [0.2.8] - 2026-12-18

### Fixed
- **Clean CLI Exit & Single Cloud Sync in `status` (`src/cli.ts`)**: `dbshield status` now inspects schemas directly with `createDatabaseAdapter` and exits cleanly without instantiating a full MCP server or double-fetching remote policies.
- **Dual-Stack Control Plane Reliability (`src/cli.ts`)**: Added `dns.setDefaultResultOrder("ipv4first")` at CLI startup so `policy sync`, `fleet-enroll`, `status`, and `proxy` avoid broken IPv6 route stalls on dual-stack hosts.
- **Static Migration Audit Accuracy (`src/audit-scanner.ts`)**: Deduplicated `ALTER TABLE ... ADD COLUMN ... NOT NULL` hazards so `LOCK_HAZARD` does not double-report as `UNCONSTRAINED_MUTATION`, and stopped flagging benign migration `INSERT` statements that have zero rule violations.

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
