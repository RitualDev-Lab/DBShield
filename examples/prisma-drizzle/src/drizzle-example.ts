import { sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { users } from "./schema.js";
import { PROXY_DATABASE_URL, expectBlocked } from "./shared.js";

/**
 * Drizzle ORM through the DBShield proxy (port 5433, STRICT tier).
 *
 * Drizzle's node-postgres driver sends these statements as PostgreSQL
 * Extended Query frames (Parse/Bind/Execute). DBShield inspects the
 * Parse frame and the reconstructed bound SQL, so a prepared
 * destructive mutation is intercepted before any frame is forwarded
 * to PostgreSQL on 5432.
 */
const pool = new Pool({ connectionString: PROXY_DATABASE_URL });
const db = drizzle(pool);

const deleteBlocked = await expectBlocked(
  "Drizzle db.delete(users) (unconstrained DELETE, no WHERE)",
  () => db.delete(users),
);

const dropBlocked = await expectBlocked('Drizzle db.execute(sql`DROP TABLE "users"`)', () =>
  db.execute(sql`DROP TABLE "users"`),
);

await pool.end();

if (!deleteBlocked || !dropBlocked) {
  console.error("FAIL: at least one destructive statement was not blocked by DBShield.");
  process.exit(1);
}

console.log(
  "PASS: DBShield blocked both prepared destructive statements before they reached PostgreSQL.",
);
