import { pgTable, serial, text, timestamp } from "drizzle-orm/pg-core";

/**
 * Drizzle schema mirroring `prisma/schema.prisma` (Prisma model `User`
 * mapped to the same `users` table), so both ORMs in this example
 * operate on one shared table.
 */
export const users = pgTable("users", {
  id: serial("id").primaryKey(),
  email: text("email").notNull(),
  name: text("name"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});
