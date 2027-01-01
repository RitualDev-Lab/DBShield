# DBShield Programmatic SDK (`@ritualdev-lab/dbshield`)

`@ritualdev-lab/dbshield` exposes tree-shakeable ESM subpath exports with `"sideEffects": false` for embedding AST SQL guardrails, PII masking, `pg`/Drizzle query wrappers, shadow sandboxes, and static migration audits directly inside Node.js applications and AI agent runtimes.

## Installation

```bash
npm install @ritualdev-lab/dbshield
```

## Subpath Exports

| Subpath | Contents |
| :--- | :--- |
| `@ritualdev-lab/dbshield` | Full barrel export (`sdk`, `guard`, `pii`, `proxy`, `sandbox`, `adapters`, `compliance`, `remote-control-plane`) |
| `@ritualdev-lab/dbshield/sdk` | Ergonomic helpers: `guardSql`, `redactRows`, `guardPgQueryable`, `DbShieldGuardError`, `auditDirectory`, `createDbShieldConfig` |
| `@ritualdev-lab/dbshield/guard` | `SqlGuardEngine`, `parseSql`, `stripSqlComments`, `evaluateWhereClause`, `VirtualSchemaManager` |
| `@ritualdev-lab/dbshield/pii` | `PiiRedactor`, `PII_RULES`, `formatPreservingPseudonym` |
| `@ritualdev-lab/dbshield/audit` | `runAuditScan` multi-dialect SQL & polyglot migration scanner |
| `@ritualdev-lab/dbshield/ledger` | Cryptographic `HmacLedger` & SIEM forwarding |
| `@ritualdev-lab/dbshield/sandbox` | Shadow DB dry-run & rollback sandbox engines |
| `@ritualdev-lab/dbshield/proxy` | `PostgresWireProxy` & MySQL wire-protocol proxy |
| `@ritualdev-lab/dbshield/adapters` | `PostgresAdapter`, `SqliteAdapter`, `RedisAdapter` |
| `@ritualdev-lab/dbshield/adapters/pg` | `PostgresAdapter` standalone Postgres adapter |
| `@ritualdev-lab/dbshield/compliance` | SOC 2 / ISO 27001 / HIPAA / PCI-DSS compliance reporting |
| `@ritualdev-lab/dbshield/cloud` | `syncDbShieldCloudPolicy` & cloud control-plane client |

## Quick Examples

### 1. Wrap a `pg` Pool or Drizzle Driver (`guardPgQueryable`)

```ts
import pg from "pg";
import { guardPgQueryable } from "@ritualdev-lab/dbshield/sdk";

const pool = guardPgQueryable(
  new pg.Pool({ connectionString: process.env.DATABASE_URL }),
  {
    config: { safetyTier: "STRICT", maxRowsPerMutation: 10 },
  },
);

// Blocks destructive DDL (`DROP TABLE ...`) or `DELETE` without `WHERE`,
// and redacts emails/phones/tokens on returned rows automatically.
const res = await pool.query("SELECT id, email FROM users LIMIT 10");
```

### 2. Evaluate SQL Before Execution (`guardSql`)

```ts
import { guardSql } from "@ritualdev-lab/dbshield/sdk";

const verdict = guardSql("DELETE FROM orders;", { safetyTier: "BALANCED" });
// verdict.allowed === false
// verdict.riskLevel === "BLOCKED"
```

### 3. Redact PII in Returned Rows (`redactRows`)

```ts
import { redactRows } from "@ritualdev-lab/dbshield/sdk";

const { sanitizedRows, totalFieldsRedacted } = redactRows([
  { id: 1, email: "alice@acme.com", api_token: "sk_live_secret" },
]);
```

### 4. Static Audit of Migrations & Polyglot DB Scripts (`auditDirectory`)

```ts
import { auditDirectory } from "@ritualdev-lab/dbshield/sdk";

const report = await auditDirectory("./migrations");
console.log(report.passed, report.score, report.hazards);
```
