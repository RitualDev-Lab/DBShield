# DBShield Examples

Runnable integration examples for running real clients through the DBShield
wire proxy (`dbshield proxy --port 5433 --tier STRICT`).

- [`prisma-drizzle/`](prisma-drizzle/README.md) — Prisma and Drizzle ORM
  issuing prepared (Extended Query) `DROP TABLE` / unconstrained `DELETE`
  statements through the proxy on port 5433 (STRICT tier), proving the
  statements are intercepted before they reach PostgreSQL.
