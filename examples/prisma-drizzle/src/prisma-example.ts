import { PrismaClient } from "@prisma/client";
import { PROXY_DATABASE_URL, expectBlocked } from "./shared.js";

/**
 * Prisma through the DBShield proxy (port 5433, STRICT tier).
 *
 * Prisma's query engine sends these statements as PostgreSQL Extended
 * Query frames (Parse/Bind/Execute). DBShield inspects the Parse frame
 * (and the reconstructed bound SQL for parameterized statements), so a
 * prepared destructive mutation is intercepted before any frame is
 * forwarded to PostgreSQL on 5432.
 */
const prisma = new PrismaClient({
  datasources: { db: { url: PROXY_DATABASE_URL } },
});

const deleteBlocked = await expectBlocked(
  "Prisma user.deleteMany({}) (unconstrained DELETE, no WHERE)",
  () => prisma.user.deleteMany({}),
);

const dropBlocked = await expectBlocked(
  'Prisma $executeRaw`DROP TABLE "users"`',
  () => prisma.$executeRaw`DROP TABLE "users"`,
);

await prisma.$disconnect();

if (!deleteBlocked || !dropBlocked) {
  console.error("FAIL: at least one destructive statement was not blocked by DBShield.");
  process.exit(1);
}

console.log(
  "PASS: DBShield blocked both prepared destructive statements before they reached PostgreSQL.",
);
