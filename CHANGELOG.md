# Changelog

All notable changes to **DBShield** (`@ritualdev-lab/dbshield`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.2] - 2026-12-07

### Added
- `dbshield demo` interactive showcase, SQLite OS page-level VFS shim, Raft consensus coordinator, HMAC-SHA256 append-only audit ledger, and enterprise SSO/RLS/compliance controls.
- PostgreSQL extended-query wire framing, replay-proof HMAC approval tokens, interactive approval cards, and non-blocking pre-image checksum verification.

### Security
- Remediated CodeQL, session token/cookie handling, XSS sanitization, `hono` dependency advisories, and MCP registry audit findings.

## [0.2.1] - 2026-11-24

### Added
- Postgres/SQLite/HTTP wire-protocol database proxy, destructive AST mutation blocker (`DELETE`/`UPDATE`/`DROP` approval queue), virtual schema masking, and ChatOps integration.
