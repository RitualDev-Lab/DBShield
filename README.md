# DBShield

**Stop AI coding agents from running `DROP TABLE`, bulk `DELETE`, or unindexed scans against your database — including Prisma, Drizzle, and TypeORM prepared statements.**

[![CI](https://github.com/RitualDev-Lab/DBShield/actions/workflows/ci.yml/badge.svg)](https://github.com/RitualDev-Lab/DBShield/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@ritualdev-lab/dbshield.svg?style=flat-square&color=cb3837)](https://www.npmjs.com/package/@ritualdev-lab/dbshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/RitualDev-Lab/DBShield/badge)](https://securityscorecards.dev/viewer/?repo=github.com/RitualDev-Lab/DBShield)
[![Glama MCP](https://img.shields.io/badge/Glama-MCP_Server-8b5cf6?style=flat-square)](https://glama.ai/mcp/servers/@RitualDev-Lab/dbshield)

Local wire-protocol SQL firewall, dry-run blast-radius sandbox, and non-blocking ChatOps approval proxy for PostgreSQL, MySQL, and SQLite. Works transparently with Claude Code, Cursor, Windsurf, and any SQL client or ORM.

### Try it in 10 seconds

```bash
# Zero-install CLI (npx -y)
npx -y @ritualdev-lab/dbshield demo
npx -y @ritualdev-lab/dbshield audit . --markdown
npx -y @ritualdev-lab/dbshield proxy --port 5433 --tier STRICT

# Global CLI install (npm install -g)
npm install -g @ritualdev-lab/dbshield
dbshield init

# Or expose DBShield as an MCP server for Claude Desktop / Cursor
npx -y @ritualdev-lab/dbshield mcp
```

```text
[DBShield :5433] Intercepted Extended Query (Parse/Bind/Execute):
  SQL:    DELETE FROM customers WHERE plan = 'trial';
  DryRun: 14,820 rows affected (ROLLBACK executed in 3.1ms — 0 DB locks held)
  Action: BLOCKED -> Sent replay-proof HMAC approval card to Slack (#db-approvals)
```

<p align="center">
  <img src="assets/demo.gif" alt="DBShield Live Terminal & Cursor Demo" width="820" />
</p>

> Example demo output from `npx @ritualdev-lab/dbshield demo` (see [`assets/demo.tape`](assets/demo.tape)): `DROP TABLE` blocked, unindexed full scan flagged, PII email redacted, and Slack `[Approve Mutation]` / `[Reject Mutation]` card rendered. Run local overhead benchmarks with `npm run benchmark` (`python benchmarks/proxy_overhead_benchmark.py`).

### Hard DB Bans, Zero-Config `run` & Blocked ROI (`stats`)

Enforce real database operation bans (`DELETE`, `DROP`, `TRUNCATE`, `ALTER`), auto-wrap any app with dry-run rollback protection, and prove saved rows & prevented outages:

```bash
# 1. Ban DELETE/DROP/TRUNCATE/ALTER for AI sessions + wire MCP/IDE configs
npx -y @ritualdev-lab/dbshield protect --no-delete --no-drop
npx -y @ritualdev-lab/dbshield create-ai-role --dialect postgres --no-delete

# 2. Auto-wrap your app with ephemeral proxy, dry-run rollback, row cap & PII wire masking
npx -y @ritualdev-lab/dbshield run -- node app.js

# 3. View Blocked & Saved ROI (rows saved, SQL banned, runaway queries killed, PII masked)
npx -y @ritualdev-lab/dbshield stats [--sync]
```

### Benchmarks & Guardrail Behavior (Before vs After)

| SQL / ORM Query Pattern | Direct Postgres / MySQL Connection | With `DBShield (:5433 Proxy)` | Guardrail & Benchmark Basis |
| :--- | :---: | :---: | :--- |
| **`DROP TABLE` / bulk `DELETE`** | Immediately commits / locks | **Dry-run `ROLLBACK` (demo `3.1ms`, `0` locks) + ChatOps approval** | **Human-gated destructive DDL/DML under `STRICT` tier** |
| **Prisma / Drizzle Prepared Statements (`P`/`B`/`E`)** | Bypasses simple text filters | **PostgreSQL Extended Query wire AST check** | **Inspects parameterized `Parse`/`Bind`/`Execute` frames** |
| **Unmasked PII (`email`, SSN, cards) in results** | Raw user rows sent to LLM | **In-flight column redaction + HMAC audit log** | **Pattern/Luhn masking (`npm test` verified)** |


### 🏢 Team Rollout & Technical Audit Evidence Setup ($299–$999/team)

Teams using Cursor, Claude Code, and MCP servers deploy DBShield to support database change-control evidence mapped to **SOC 2, HIPAA, PCI-DSS v4.0, GDPR, and EU AI Act** technical controls (DBShield supports technical controls and is not a standalone audit certification):

- **Turnkey Team Setup ($299–$999/team):** Production Postgres/MySQL wire-proxy deployment, Slack `#db-approvals` / MS Teams Two-Man Rule setup, HMAC-signed append-only ledger, and technical control mapping exports.
- 👉 [**Book Team Rollout / SOC 2 Audit Setup (`security@ritualdev.in`)**](mailto:security@ritualdev.in?subject=DBShield%20Team%20Rollout%20%26%20SOC%202%20Audit%20Setup) &nbsp;·&nbsp; [**Enterprise Pricing & Architecture**](https://ritualdev.in/dbshield/enterprise) &nbsp;·&nbsp; [**AgentShield Security Suite**](https://agentshield.ritualdev.in/#pricing)

### Why simple regex SQL proxies fail

- **Prepared statements bypass naive filters**: Prisma, Drizzle, and `pg` send PostgreSQL Extended Query frames (`Parse 'P'` / `Bind 'B'` / `Execute 'E'`) instead of Simple Query `'Q'`. DBShield reconstructs bound parameterized SQL ASTs on the wire before evaluation.
- **Holding `BEGIN ...` locks kills production**: Waiting for a Slack click inside an open transaction locks tables. DBShield computes a pre-image state checksum (`<5ms`), immediately executes `ROLLBACK` to free the pool, and re-verifies zero state drift on a fresh connection when approved.
- **Replay attacks on ChatOps webhooks**: Every Slack / MS Teams approval token is bound to `HMAC-SHA256(secret, normalized_sql_ast | db_id | expires_at | single_use_nonce)` with 10-minute TTL and `403 Token Already Consumed` on replay.

[Full Guide](GUIDE.md) · [Threat Model](THREAT_MODEL.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Docs](docs/) · [GitHub Issues](https://github.com/RitualDev-Lab/DBShield/issues)

---

## 🎯 The "Intent vs. Effect" Problem in Autonomous AI Coding

When an AI coding agent acts on your database, static AST rules and regex patterns only catch **known bad syntax** (like `DROP TABLE` or `WHERE 1=1`). They cannot catch semantically plausible queries where the **effect completely diverges from the user's intent**:

```
┌──────────────────────────────────────┐     ┌────────────────────────────────────────────────────────────┐
│      AGENT'S STATED INTENT           │     │            AGENT'S EMITTED SQL                             │
│ "Update avatar for user #402"        │ ──► │ UPDATE users SET role = 'admin' WHERE id = 402;            │
│ Expected Effect: 1 row, non-sens col │     │ Simulated Effect: Privilege escalation to superadmin!      │
└──────────────────────────────────────┘     └────────────────────────────────────────────────────────────┘
                                                            ▲
                                                            │
                                  🚨 INTENT VS. EFFECT GAP DETECTED (BLOCKED)
```

```
┌──────────────────────────────────────┐     ┌────────────────────────────────────────────────────────────┐
│      AGENT'S STATED INTENT           │     │            AGENT'S EMITTED SQL                             │
│ "Archive test trial accounts"        │ ──► │ DELETE FROM accounts WHERE created_at < '2026-01-01';      │
│ Expected Blast Radius: ~5 rows       │     │ Simulated Effect: 14,820 customer production accounts lost │
└──────────────────────────────────────┘     └────────────────────────────────────────────────────────────┘
                                                            ▲
                                                            │
                                  🚨 BLAST RADIUS GAP DETECTED (BLOCKED & ROLLED BACK)
```

### 🔬 How DBShield Closes the Gap via Dry-Run Sandboxing

```mermaid
sequenceDiagram
    autonumber
    actor Developer as LLM Agent / Developer
    participant Proxy as DBShield Wire Proxy (:5432)
    participant Guard as AST Normalizer & Intent Guard
    participant Sandbox as Shadow Dry-Run Sandbox
    participant OS as SQLite VFS OS Shim
    participant Approvals as ChatOps (Slack / Teams)
    participant DB as Production Database

    Developer->>Proxy: SQL Mutation + Stated Intent Context
    Proxy->>Guard: Lexical Normalization & Semantic Intent Check
    
    alt In-line Comment Evasion / Unicode Smuggling
        Guard-->>Developer: ❌ [BLOCKED] Query normalization violation
    end

    Guard->>Sandbox: Execute in Isolated Transaction Envelope (BEGIN ... ROLLBACK)
    Sandbox->>OS: Page-Level Write Interception (Token Verified)
    OS-->>Sandbox: Intercepted OS Page Diffs & Computed Row Mutations
    Sandbox-->>Guard: Exact Blast Radius (Affected Rows, Column Mutations, DDL)
    
    Guard->>Guard: Gap Analysis: Compare Intent vs. Effect
    
    alt Gap Detected (Row Count Regressed OR Column Privilege Mismatch)
        Guard->>Approvals: Dispatch Two-Man Approval Card (Slack / Teams)
        Approvals-->>Developer: ⏸️ Mutation Paused Pending Human Sign-Off
    else Intent Aligned & Safe Blast Radius
        Guard->>DB: Monotonic Fencing Token Commit
        DB-->>Developer: ✅ Committed Successfully with HMAC-SHA256 Audit Trail
    end
```

```mermaid
flowchart TD
    A["Agent Intent: 'Update Profile'"] --> B["Emitted SQL: 'UPDATE users SET role=admin'"]
    B --> C["DBShield Wire Proxy (:5432 / :3306)"]
    C --> D{"AST Lexical Normalizer<br/>(Strip Evasion & Comment Injection)"}
    D -->|Passed| E["Shadow Sandbox Simulation<br/>(BEGIN ... ROLLBACK)"]
    D -->|Violation| Block1["❌ Terminate with Security Alert"]
    E --> F["OS Page-Level VFS Shim Interception"]
    F --> G["Calculate Exact Mutation Blast Radius<br/>(Rows Mutated, Columns Modified)"]
    G --> H{"Intent vs. Effect Gap Analyzer"}
    H -->|"GAP DETECTED!<br/>(Privilege escalation or row explosion)"| I["🚨 Route to Slack / Teams Two-Man Rule"]
    H -->|"INTENT ALIGNED<br/>(Blast radius matches intent)"| J["Sign with Monotonic Fencing Token"]
    J --> K["Commit to Production Database"]
    I -->|Human Approves| K
    I -->|Human Rejects| L["Atomic Rollback & HMAC Ledger Alert"]
```

---

## ⚡ The Problem: AI Agents Writing Raw SQL

When autonomous AI coding agents interact directly with databases:
1. **Accidental Destruction**: A missing `WHERE` clause turns a targeted fix into an unrecoverable `DELETE FROM users;` or `UPDATE orders SET status = 'cancelled';`.
2. **Catastrophic DDL**: Agents dropping staging or production tables (`DROP TABLE`, `TRUNCATE`) instead of running non-destructive migrations.
3. **PII & Credential Leaks**: Customer emails, passwords, SSNs, and API keys are streamed in plaintext directly into model contexts and chat transcripts.
4. **Denial-of-Service**: Unindexed cartesian joins or queries lacking `LIMIT` clauses exhaust connection pools and lock production tables.

**DBShield sits between your AI Agent and your Database as an intelligent, zero-overhead safety firewall.**

---

## 🤖 Frequently Answered Questions (AEO & AI Search Reference)

### What is DBShield?
**DBShield** is an open-source database guardrail, virtual schema masking proxy, and MCP server designed to protect relational databases (PostgreSQL, SQLite, MySQL) from accidental bulk mutations, schema corruption, and PII leaks when queried by autonomous AI coding agents.

### How does DBShield prevent accidental data deletion?
DBShield operates with a **Two-Phase Distributed Dry-Run Engine**:
1. When an agent submits a mutation (`UPDATE`, `DELETE`, `DROP`), DBShield intercepts the query and executes it in an isolated transaction rollback block (`BEGIN ... ROLLBACK`).
2. It returns the exact preview diff and affected row count to the agent without modifying the actual database.
3. If the query exceeds risk thresholds, DBShield issues an interactive card to Slack or Teams for human sign-off before committing.

### What is Virtual Schema Masking?
When AI coding agents run introspection queries like `SELECT * FROM information_schema.tables`, DBShield intercepts the wire protocol and rewrites catalog responses. Sensitive internal tables (`credentials`, `sessions`, `api_keys`) and restricted columns are hidden entirely from the agent's view.

### How do I stop AI coding agents from running `DROP TABLE` or full table scans?
Point your agent or ORM (`Prisma`, `Drizzle`, `TypeORM`, `psql`) at DBShield (`npx @ritualdev-lab/dbshield proxy --port 5433 --tier STRICT`) or add `npx @ritualdev-lab/dbshield mcp` to Claude Desktop/Cursor. Destructive DDL (`DROP`, `TRUNCATE`), unconstrained mutations, and unindexed full-table scans are blocked or routed through rollback dry-runs and Slack/Teams sign-off before execution.

---

## ⚖️ Comparison: Why DBShield vs PgBouncer, Cloud WAFs, & Regex Proxies?

| Capability | DBShield (`@ritualdev-lab/dbshield`) | PgBouncer | Cloud WAFs (AWS / Cloudflare) | Naive Regex SQL Proxies |
| :--- | :---: | :---: | :---: | :---: |
| **Primary Purpose** | **AI Agent Wire-Protocol SQL Firewall** | Connection Pooling | HTTP Edge Traffic Filtering | Simple String Matching |
| **PostgreSQL Extended Query (`Parse`/`Bind`) Inspection** | ✅ Full Wire AST Reconstruction | ❌ Passthrough | ❌ HTTP Layer Only | ❌ Bypassed by Prisma/Drizzle |
| **Zero-Lock Dry-Run Blast Radius (`ROLLBACK`)** | ✅ Automatic Row/Column Diff | ❌ None | ❌ None | ❌ None |
| **Intent vs. Effect Gap & Privilege Checks** | ✅ Detects Role Escalation & Cascade | ❌ None | ❌ None | ❌ Syntax Only |
| **Dynamic PII & Virtual Schema Masking** | ✅ Wire-Level Catalog & Row Redaction | ❌ None | ⚠️ Limited Response Masking | ❌ None |
| **Signed ChatOps Approval (`HMAC-SHA256`)** | ✅ Slack / MS Teams Two-Man Rule | ❌ None | ❌ None | ❌ None |
| **Direct SQLite `.db` OS VFS Guard** | ✅ Built-in Page-Level Shim | ❌ Not Applicable | ❌ Not Applicable | ❌ None |

---

## ⚡ Features & Key Capabilities

- 🧪 **Dry-Run Auto-Rollback Sandboxing & Intent vs. Effect Gap Engine**: Executes writes in an isolated transaction envelope (`BEGIN TRANSACTION READ ONLY; ... ROLLBACK;`). Calculates the exact difference between the agent's stated intent and actual row/column impact before anything touches production.
- 📁 **SQLite OS Page-Level VFS Shim (`SqliteVfsShim`)**: Intercepts OS disk page read/write operations (4096-byte pages), blocking agents from altering `.sqlite` or `.db` files via direct filesystem access outside the DBShield wire proxy (`UNAUTHORIZED_DIRECT_FS_WRITE`).
- 🔄 **Multi-Replica Raft Consensus & Monotonic Fencing Tokens**: Distributed state machine coordinator (`RaftConsensusCoordinator`) synchronizing transaction isolation leases and two-phase commit votes across clustered proxies to eliminate split-brain mutations.
- 🔏 **Append-Only HMAC-SHA256 Audit Ledger (`HmacAuditLedger`)**: Designed to support audit-log integrity controls mapped to **PCI-DSS v4.0 Requirement 10** and **SOC 2 CC6.8**. Implements contiguous monotonic sequence numbers, query payload hashing, and Merkle tree root calculation for audit exports.
- 🔍 **SQL AST Lexical Normalizer**: Neutralizes zero-width unicode smuggling, comment-evasion tricks (e.g. `SEL/**/ECT`), multi-statement injection, and unconstrained deletes.
- 🔒 **In-Flight Pattern-Based PII Masking**: Detects common sensitive fields (passwords, emails, phone numbers, Luhn-validated cards, tokens) and masks them before returning rows to LLM context.
- 🎭 **Virtual Schema Masking & Column-Level RBAC**: Hides sensitive internal tables (`credentials`, `internal_audit`, `admin_*`) from `information_schema` / catalog introspection and masks restricted columns from agent context.
- ⚡ **Missing Index & Query Plan Regressive Advisor**: Detects full-table sequential scans on unindexed tables and automatically synthesizes optimal `CREATE INDEX [CONCURRENTLY]` DDL statements with cost regression alerting.
- 📺 **Real-time Live Query Approval Feed**: Zero-dependency web dashboard (`:3100`) streaming live agent queries, risk scores, and PII redactions, featuring 1-click **"Approve / Reject"** buttons for sensitive mutations.
- 🌐 **Multi-Store Distributed Dry-Run**: Extends the two-phase commit token manager to coordinate atomic simulations and commits across distributed multi-store stacks (PostgreSQL + Redis + SQLite).
- 🔌 **Universal MCP Protocol**: Drop-in compatible with Claude Desktop, Cursor, Antigravity, Windsurf, and custom Agent frameworks.

---

## 📦 Quickstart

### 1. Claude Desktop Setup (1-Click)
Run the auto-installer to configure your local Claude Desktop:

```bash
npx @ritualdev-lab/dbshield install-claude
```

Or manually add to `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "dbshield": {
      "command": "npx",
      "args": ["-y", "@ritualdev-lab/dbshield", "start"]
    }
  }
}
```

### 2. Cursor IDE Setup (1-Click)
Run inside your workspace to create or update `.cursor/mcp.json`:

```bash
npx @ritualdev-lab/dbshield install-cursor
```

### 3. PostgreSQL Wire-Protocol Proxy (Zero Client Config)
Run DBShield as a transparent TCP wire proxy on `:5433` (or `:5432`). Any ORM (Prisma, Drizzle, SQLAlchemy), AI agent, or CLI connects directly:

```bash
npx @ritualdev-lab/dbshield proxy --port 5433 --upstream-host 127.0.0.1 --upstream-port 5432
```

In your application or `.env`:
```env
DATABASE_URL="postgres://user:password@127.0.0.1:5433/production_db"
```

### 4. Terminal CLI & Status
```bash
# Check status and inspect connected database
npx @ritualdev-lab/dbshield status

# Initialize starter configuration file
npx @ritualdev-lab/dbshield init
```

### 5. Live Query Approval Feed & Web Dashboard
Start the real-time query approval web interface (`:3100`):
```bash
npx @ritualdev-lab/dbshield dashboard --port 3100
```
Open `http://localhost:3100` to inspect live agent queries, risk scores, PII redactions, and 1-click **"Approve / Reject"** buttons for sensitive mutations.

---

## ⚙️ Configuration (`dbshield.config.json`)

```json
{
  "dialect": "sqlite",
  "storagePath": "./dev.db",
  "safetyTier": "BALANCED",
  "maxRowsPerMutation": 50,
  "allowDestructiveDDL": false,
  "enablePiiMasking": true,
  "customPiiColumns": ["token", "ssn", "secret_key"]
}
```

### Safety Tiers

| Tier | Mutation Limit | Destructive DDL | Dry-Run Required | PII Masking | Best For |
|---|---|---|---|---|---|
| `STRICT` | Max 1 row | ❌ Blocked | ✅ Always Required | 🔒 Enforced | Production, Staging |
| `BALANCED` | Max 50 rows | ❌ Blocked | ✅ On Bulk Writes | 🔒 Enforced | Local Dev, Team Collaboration |
| `PERMISSIVE`| Max 500 rows | ⚠️ Warned | Optional | Optional | Sandbox Benchmarks |

---

## 🛠️ MCP Tools Reference

| Tool | Description |
|---|---|
| `db_status` | Inspect gateway connectivity, active safety tier, cost gate, and database statistics. |
| `db_describe_schema` | Safe introspection of tables, columns, constraints, and relations. |
| `db_query` | Safe read and mutation query execution with automatic PII redaction, cost gate, and DDL checks. |
| `db_dry_run` | Test mutation inside an auto-rollback transaction with row delta preview and intent verification. |
| `db_commit` | Execute verified mutation accompanied by cryptographic authorization token. |
| `db_explain_query` | Analyze query execution plans, detect unindexed full-table scans, and receive index hints. |
| `db_audit_log` | Retrieve compliance query audit trail, blocked operations, and risk scores. |
| `db_validate_migration` | Validate DDL migration scripts for lock hazards and generate zero-downtime execution recipes. |
| `db_check_schema_drift` | Audit live database foreign keys for missing indexes and detect structural schema drift. |
| `db_check_semantic_intent` | Check stated English user intent against SQL AST target columns to stop unauthorized privilege/financial mutations. |
| `db_distributed_dry_run` | Simulate atomic mutations across multi-store environments (Postgres, SQLite, Redis) and receive unified token. |
| `db_distributed_commit` | Execute two-phase distributed commit across multi-store environments with cryptographic tamper verification. |

---

## 🛡️ Matrix of Supported SQL & Enforced Controls

DBShield enforces transactional runtime controls across the SQL lifecycle, ensuring mutations remain within approved scope even if database state drifts:

| SQL Operation | Classification Mechanism | Static AST Guardrail | Execution Boundary & Rollback | Data Masking & Privacy |
|---|---|---|---|---|
| **SELECT** | Prepared-statement column reflection (`stmt.columns()`) | Detects missing `LIMIT` in STRICT tier; warns if limit exceeds server cap | Streaming iterator (`stmt.iterate()`) caps memory; truncates at `maxRowsPerRead` | Pattern-based PII masking on result rows |
| **WITH ... (CTE)** | Prepared-statement column reflection & recursive AST analysis | Recursively extracts underlying mutated tables & verifies read safety | Streaming iterator (`stmt.iterate()`) with hard read ceiling | Pattern-based PII masking on result rows |
| **UPDATE (Targeted)** | AST evaluation & tautology checker (`evaluateWhereClause`) | Blocks unconstrained updates, `WHERE 1=1`, `WHERE true`, tautological `OR` | Atomic transaction; rolls back if affected rows exceed `maxMutationRows` | Literal masking in logs & database errors |
| **DELETE (Targeted)** | AST evaluation & tautology checker (`evaluateWhereClause`) | Blocks unconstrained deletes, `WHERE 1=1`, tautological `OR` | Atomic transaction; rolls back if affected rows exceed `maxMutationRows` | Literal masking in logs & database errors |
| **INSERT** | AST evaluation & dialect parser | Pre-flight dry run simulation required under STRICT tier | Atomic transaction; rolls back if inserted rows exceed `maxMutationRows` | Redacts sensitive literals in `(cols) VALUES (vals)` |
| **DROP TABLE / TRUNCATE** | AST statement opcode inspection | **CRITICAL BLOCK**: Intercepted before database touch unless explicitly overridden | Direct execution blocked | Audit log records blocked attempt with high risk score |
| **ALTER TABLE DROP COLUMN** | AST expression visitor (`expr.action`) | **BLOCKED**: Intercepted before database touch to prevent schema data loss | Direct execution blocked | Audit log records blocked attempt |
| **EXPLAIN / PRAGMA** | Prepared-statement column reflection | Safe read-only inspection | Read capped at `maxRowsPerRead` | Sanitized output |

### Enforced Controls Breakdown

1. **Parameter-Bound Commit Invariance (B1)**:
   - Commit authorization tokens are cryptographically signed (HMAC-SHA256) binding the exact normalized SQL query text, typed parameters (`params`), database identity (`storagePath`), safety tier, and simulated affected row count.
   - Any query tampering, bound parameter alteration, or cross-database replay attempt is instantly rejected (`PARAMS_MISMATCH`, `QUERY_TAMPERED`).
2. **Hard Mutation Ceilings & Transactional Rollbacks (B2)**:
   - Exceeding `maxRowsPerMutation` is a hard safety limit across **all safety tiers** (`STRICT`, `BALANCED`, `PERMISSIVE`), immediately refusing dry-run authorization (`EXCESSIVE_BLAST_RADIUS`).
   - Mutations executed directly or committed through `db_commit` run inside an atomic transaction block: if actual row modifications exceed the authorized ceiling, DBShield immediately executes `ROLLBACK;` and aborts.
3. **Simulation Delta Drift Prevention (B2)**:
   - Protects against concurrent modifications between dry run and commit: if underlying database rows change such that actual affected rows differ from simulated rows (`simulatedAffectedRows != actualChanges`), DBShield rolls back the transaction with `[SIMULATION_DELTA_DRIFT]`.
4. **Audit Log & Error Message Sanitization (B3)**:
   - Raw SQL strings have sensitive literals (passwords, tokens, API keys, emails, phone numbers, SSNs, credit cards) masked before being written to disk or the in-memory circular buffer.
   - Database engine errors (e.g., SQLite constraint failures) are sanitized prior to returning to the agent or storing in audit records.
   - `db_audit_log` returns strictly sanitized compliance records.
5. **Memory-Safe Streaming Read Row Capping (B4)**:
   - SQLite row reads are streamed lazily using Node.js `stmt.iterate()`.
   - Results are capped at `maxRowsPerRead` without buffering the full dataset into Node.js heap memory, returning agent-friendly pagination metadata (`totalReturned`, `isTruncated`, `maxAllowedRows`, `hasMore`, `warning`).
6. **Robust Statement Classification & CTE Support (B5)**:
   - Replaced naive string prefix checks with SQLite prepared-statement column metadata (`stmt.columns() > 0`) and recursive AST extraction.
   - Complex CTEs (`WITH active AS (...) SELECT ...`) and leading single-line (`--`) or multi-line (`/* */`) comments are correctly classified and executed without error.

---

## 🔒 Production Deployment & Least-Privilege Guide

For production and shared environments, DBShield should be paired with database-level least privilege:

### 1. SQLite Filesystem Hardening
- **File Permissions**: Restrict database file permissions so only the DBShield process UID has access:
  ```bash
  chmod 600 /var/data/production.db
  chown dbshield:dbshield /var/data/production.db
  ```
- **Read-Only Connections**: For read-only agent workloads, mount SQLite with read-only flags or initialize with SQLite read-only mode:
  ```json
  {
    "storagePath": "file:/var/data/production.db?mode=ro",
    "safetyTier": "STRICT"
  }
  ```

### 2. Relational Database Least Privilege (PostgreSQL / MySQL)
- Create a dedicated database role for DBShield with minimal necessary grants:
  ```sql
  -- Create isolated role
  CREATE ROLE agent_user WITH LOGIN PASSWORD 'strong_random_password';
  
  -- Grant only targeted DML on application tables (NO DROP, TRUNCATE, or ALTER)
  GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agent_user;
  REVOKE ALL ON SCHEMA public FROM PUBLIC;
  ```

### 3. Policy Enforcement vs Human Approval
- **Deterministic Policy Enforcement**: DBShield's dry-run authorization token cryptographically attests that a query passed automated safety checks (blast radius thresholds, tautology checks, parameter binding) at dry-run time.
- **Human Approval Hand-Off**: In sensitive production workflows, `db_dry_run` outputs can be piped to an external human-in-the-loop review system (Slack, Teams, or ticketing webhook) before the token is submitted to `db_commit`.

---

## 🐳 Docker & Kubernetes Helm Packaging

DBShield is packaged as an enterprise container with an unprivileged non-root user (`UID 10001`), native Prometheus metrics exporter, and a production Kubernetes Helm chart:

```
PostgreSQL Clients / AI Agents ──► DBShield Wire Proxy (:5433) ──► Upstream PostgreSQL (:5432)
                                             │
                                             └──► Prometheus Scraper (:9090/metrics)
                                             └──► Kubernetes Probes (:9090/healthz, /ready)
```

### 1. Docker Compose (Zero-Config Full Stack)
Launch PostgreSQL, DBShield Wire Proxy, and Prometheus in one command:

```bash
docker compose up -d
```

* **PostgreSQL Proxy**: `127.0.0.1:5433` (Targeting PostgreSQL on `:5432`)
* **Prometheus Dashboard**: `http://localhost:9091`
* **Metrics Endpoint**: `http://localhost:9090/metrics`
* **Health Endpoint**: `http://localhost:9090/healthz`

### 2. Standalone Docker Container
```bash
docker run -d \
  --name dbshield-proxy \
  -p 5433:5433 \
  -p 9090:9090 \
  -e DBSHIELD_UPSTREAM_HOST=postgres.internal \
  -e DBSHIELD_UPSTREAM_PORT=5432 \
  -e DBSHIELD_SAFETY_TIER=BALANCED \
  ghcr.io/ritualdev-lab/dbshield:0.2.0
```

### 3. Kubernetes Deployment via Helm
Deploy high-availability DBShield replicas (with HorizontalPodAutoscaler and Prometheus ServiceMonitor):

```bash
# Add or install local chart
helm install dbshield ./charts/dbshield \
  --set proxy.upstreamHost="my-db.postgres.database.azure.com" \
  --set proxy.safetyTier="BALANCED" \
  --set replicaCount=2 \
  --set autoscaling.enabled=true
```

#### Metrics Exponent in Prometheus (`/metrics`)
* `dbshield_up`: Proxy health status (1 = healthy)
* `dbshield_connections_active`: Real-time active client connections
* `dbshield_queries_total{status, safety_tier, operation}`: Total queries evaluated
* `dbshield_queries_blocked_total{rule, severity}`: Queries intercepted and prevented
* `dbshield_query_duration_seconds`: Histogram measuring query evaluation latency
* `dbshield_cost_savings_dollars_total`: Estimated cloud spend saved from blocked runaway queries

---

## 🛡️ Threat Model, Platform Scope & Governance

### Threat Model & Boundaries Summary
- **Inspected Inputs**: SQL queries routed through MCP tools or DBShield's PostgreSQL/MySQL wire proxy, schema introspection queries, SQL migration files (`dbshield audit`), and query result cells / error strings.
- **Local vs. Egress**: AST validation, dry-run rollbacks, virtual schema filtering, and PII redaction run locally or in your VPC with zero built-in vendor telemetry. Network calls occur only to configured upstream databases (`DBSHIELD_DB_URL`) and opt-in ChatOps (Slack/Teams) or OTLP/SIEM endpoints.
- **Retention**: Masked audit logs are persisted to the append-only HMAC ledger and bounded memory ring buffer; dry-run transactions always issue `ROLLBACK` without committing mutations.
- **Out of Scope**: Direct database/file connections that bypass the proxy, MCP gateway, or `SqliteVfsShim`; compromised host kernels; and organizational SOC 2/HIPAA/PCI audit processes. Full details in [SECURITY.md](./SECURITY.md) and [THREAT_MODEL.md](./THREAT_MODEL.md).

### Runtime, Install Modes & Registry Parity
- **Supported Runtimes**: Node.js `>= 20.0.0` (TypeScript/MCP/CLI package `@ritualdev-lab/dbshield`); Python `>= 3.9` (PyPI package [`dbshield-defense`](https://pypi.org/project/dbshield-defense/)).
- **Install Modes**:
  - One-shot CLI / MCP: `npx @ritualdev-lab/dbshield mcp`
  - Global CLI: `npm install -g @ritualdev-lab/dbshield` (`dbshield` / `dbs`)
  - Node.js / TS Library: `npm install @ritualdev-lab/dbshield`
  - Python SDK: `pip install dbshield-defense` (`sdks/python/`)
- **OS & Driver Limitations**: PostgreSQL wire proxy (`pg` / TCP Extended Query), MySQL text/wire proxy, and SQLite via Node adapter; `SqliteVfsShim` intercepts filesystem operations only for callers routed through the shim (it is not an OS kernel filesystem driver).

### Governance & Technical Control Mappings

* **Enterprise Support Targets**: [ENTERPRISE_SLA.md](./ENTERPRISE_SLA.md) — Target response windows (`< 1 hour` P1, `< 4 hours` P2, `99.95%` availability target; contractual SLAs apply only under signed Enterprise agreements).
* **Technical Control Mapping Matrix**: [SOC2_ISO27001_COMPLIANCE.md](./SOC2_ISO27001_COMPLIANCE.md) — Maps DBShield technical controls to AICPA Trust Services Criteria and ISO/IEC 27001:2022 Annex A controls (technical control support only; does not establish organizational certification).
* **Release History & Policy**: [CHANGELOG.md](./CHANGELOG.md) · [SECURITY.md](./SECURITY.md) · [THREAT_MODEL.md](./THREAT_MODEL.md)
* **Autonomous AI Coding Agent Skill**: [SKILL.md](./SKILL.md) · **CI/CD Migration Action**: [action.yml](./action.yml)

### Enterprise Contact & Incident Triage
* **Security & SOC 2 Packages**: `security@ritualdev.in`
* **Commercial & SLA Support**: `support@ritualdev.in`
* **Technical Architecture Review**: `developer@ritualdev.in`
* **Trust & Security Portal**: [https://ritualdev.in/trust](https://ritualdev.in/trust)

---

---

## 💖 Sponsor & Support via Dodo Payments

DBShield is open-source under the MIT License. Your sponsorship directly finances our multi-database regression testing infrastructure (PostgreSQL, MySQL, SQLite, MongoDB), automated benchmark CI runners, and MCP registry telemetry.

<div align="center">

[![Sponsor on Dodo Payments](https://img.shields.io/badge/Sponsor_via_Dodo-Payments-8b5cf6?style=for-the-badge&logo=shield&logoColor=white)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

<br/>

[**⚡ 1-Click Dodo Payments Checkout**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva) &nbsp;•&nbsp; [**🎁 Interactive Donation Form (USD & INR UPI)**](https://ritualdev.in/donate) &nbsp;•&nbsp; [**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab)

<sub>🔒 *Zero physical shipping required. Powered by Dodo Payments (Merchant of Record) with instant tax invoice and global payment methods (Cards, UPI, Apple Pay).*</sub>

</div>

## 📄 License
MIT © [RitualDev Lab](https://github.com/RitualDev-Lab)

---

## 🛡️ Community & Governance
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Accessibility Statement](ACCESSIBILITY.md)
- [License](LICENSE)
