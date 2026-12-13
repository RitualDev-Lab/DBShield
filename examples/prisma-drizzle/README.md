# Prisma + Drizzle through DBShield (Extended Query DROP/DELETE blocking)

Minimal runnable example showing Prisma and Drizzle ORM connecting through
the DBShield PostgreSQL wire proxy:

```bash
dbshield proxy --port 5433 --tier STRICT
```

Both ORMs send PostgreSQL **Extended Query** frames (`Parse` / `Bind` /
`Execute`) instead of simple-query text, which is exactly how prepared
destructive mutations bypass naive regex filters. DBShield reconstructs the
bound SQL on the wire and intercepts the statement **before any frame is
forwarded to PostgreSQL** — the client gets a native PostgreSQL
`ErrorResponse` whose message starts with `[DBSHIELD_INTERCEPTED]`.

Each script attempts two destructive statements and exits `0` only if both
were blocked:

| Script | Attempt 1 (DELETE) | Attempt 2 (DROP) |
| :--- | :--- | :--- |
| `src/prisma-example.ts` | `prisma.user.deleteMany({})` | ``prisma.$executeRaw`DROP TABLE "users"` `` |
| `src/drizzle-example.ts` | `db.delete(users)` (no `WHERE`) | ``db.execute(sql`DROP TABLE "users"`)`` |

## Prerequisites

- Node.js 20+
- A PostgreSQL instance. The repo `docker-compose.yml` provides one
  (`postgres:16-alpine`, database `appdb`, user `dbuser`, password
  `secretpassword`, host port `5432`):

```bash
# from the repository root
docker compose up -d db
```

## Run it

1. Start the DBShield proxy in its own terminal (from the repository root,
   after a one-time `npm install && npm run build`, or via `npx`):

```bash
node dist/cli.js proxy --port 5433 --tier STRICT
# equivalent published form:
# npx @ritualdev-lab/dbshield proxy --port 5433 --tier STRICT
```

2. Install the example dependencies and create the `users` table. Setup runs
   **directly against PostgreSQL on 5432** (schema setup/migrations should not
   go through the runtime proxy):

```bash
# from examples/prisma-drizzle/
npm install
cp .env.example .env
DATABASE_URL="postgresql://dbuser:secretpassword@127.0.0.1:5432/appdb" npm run db:push
```

   `npm run db:push` also runs `prisma generate`'s postinstall step via
   `@prisma/client`; run `npm run generate` explicitly if needed.

3. Run the ORMs. `.env` now points `DATABASE_URL` at the proxy on **5433**:

```bash
npm run example:prisma
npm run example:drizzle
```

Expected output (concept):

```text
BLOCKED      Prisma user.deleteMany({}) (unconstrained DELETE, no WHERE)
             -> [DBSHIELD_INTERCEPTED] Unconstrained DELETE query detected: ...
BLOCKED      Prisma $executeRaw`DROP TABLE "users"`
             -> [DBSHIELD_INTERCEPTED] Destructive operation 'DDL_DROP' on table(s) [users] is prohibited.
PASS: DBShield blocked both prepared destructive statements before they reached PostgreSQL.
```

The `users` table (and its rows) is untouched: in the PostgreSQL terminal
(`psql postgresql://dbuser:secretpassword@127.0.0.1:5432/appdb -c '\dt'`)
the table still exists after both scripts.

## Notes

- The database URL used by the examples defaults to
  `postgresql://dbuser:secretpassword@127.0.0.1:5433/appdb` (see
  `.env.example` / `src/shared.ts`). Override with `DATABASE_URL` to point at
  a differently-hosted proxy.
- Under `--tier STRICT`, DBShield also requires a dry-run pre-flight for
  targeted mutations, so legitimate writes should be planned accordingly;
  ordinary reads (`findMany`, `db.select(...)`) pass through the proxy to
  PostgreSQL as usual.
- If a step reports `ERROR ... non-DBShield reason`, check that the proxy is
  listening on 5433 and that `DATABASE_URL` does not point at 5432 directly.
