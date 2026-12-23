import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import pg from "pg";
import {
  PostgresWireProxy,
  encodeReadyForQuery,
  isStartupMessage,
  parseFrontendFrame,
} from "../src/proxy/index.js";

const EXAMPLE_DIR = path.resolve("examples/prisma-drizzle");

async function readExample(...parts: string[]): Promise<string> {
  return fs.readFile(path.join(EXAMPLE_DIR, ...parts), "utf8");
}

async function getFreePort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const port = (probe.address() as net.AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

function backendFrame(type: string, payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header.writeUInt8(type.charCodeAt(0), 0);
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

function startupResponse(): Buffer {
  const authOkPayload = Buffer.alloc(4);
  authOkPayload.writeInt32BE(0, 0);
  const parts = [backendFrame("R", authOkPayload)];
  for (const [name, value] of [
    ["server_version", "16.0"],
    ["client_encoding", "UTF8"],
    ["standard_conforming_strings", "on"],
    ["DateStyle", "ISO, MDY"],
    ["TimeZone", "UTC"],
  ]) {
    parts.push(backendFrame("S", Buffer.from(`${name}\0${value}\0`, "utf8")));
  }
  const keyPayload = Buffer.alloc(8);
  keyPayload.writeInt32BE(1234, 0);
  keyPayload.writeInt32BE(5678, 4);
  parts.push(backendFrame("K", keyPayload));
  parts.push(encodeReadyForQuery("I"));
  return Buffer.concat(parts);
}

/**
 * Minimal mock PostgreSQL upstream: completes the startup handshake so a
 * real client (e.g. `pg`, as used under the hood by Drizzle) can connect
 * through the proxy, and records every byte it receives. Blocked
 * statements must never appear in the recorded bytes.
 */
async function startMockUpstream(): Promise<{
  port: number;
  receivedText: () => string;
  close: () => Promise<void>;
}> {
  const received: Buffer[] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      received.push(chunk);
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 8 && isStartupMessage(buf)) {
        const len = buf.readInt32BE(0);
        if (buf.length < len) break;
        buf = buf.subarray(len);
        socket.write(startupResponse());
      }
      while (buf.length >= 5) {
        const parsed = parseFrontendFrame(buf, false);
        if (!parsed) break;
        buf = buf.subarray(parsed.bytesConsumed);
        if (parsed.message.type === "Sync") {
          socket.write(encodeReadyForQuery("I"));
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    receivedText: () => Buffer.concat(received).toString("utf8"),
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test("Examples - Prisma/Drizzle example files target the DBShield proxy with STRICT DROP/DELETE attempts", async () => {
  const shared = await readExample("src", "shared.ts");
  assert.match(shared, /127\.0\.0\.1:5433/);
  assert.match(shared, /DBSHIELD_INTERCEPTED/);

  const prismaExample = await readExample("src", "prisma-example.ts");
  assert.match(prismaExample, /from "@prisma\/client"/);
  assert.match(prismaExample, /deleteMany\(\{\}\)/);
  assert.match(prismaExample, /DROP TABLE/);

  const drizzleExample = await readExample("src", "drizzle-example.ts");
  assert.match(drizzleExample, /from "drizzle-orm\/node-postgres"/);
  assert.match(drizzleExample, /db\.delete\(users\)/);
  assert.match(drizzleExample, /DROP TABLE/);

  const prismaSchema = await readExample("prisma", "schema.prisma");
  assert.match(prismaSchema, /provider = "postgresql"/);
  assert.match(prismaSchema, /@@map\("users"\)/);

  const drizzleSchema = await readExample("src", "schema.ts");
  assert.match(drizzleSchema, /pgTable\("users"/);

  const envExample = await readExample(".env.example");
  assert.match(envExample, /DATABASE_URL=.*127\.0\.0\.1:5433/);

  const pkg = JSON.parse(await readExample("package.json")) as {
    dependencies: Record<string, string>;
    scripts: Record<string, string>;
  };
  assert.ok(pkg.dependencies["@prisma/client"], "example must depend on @prisma/client");
  assert.ok(pkg.dependencies["drizzle-orm"], "example must depend on drizzle-orm");
  assert.ok(pkg.dependencies.pg, "example must depend on pg");
  assert.ok(pkg.scripts["example:prisma"], "example must expose a prisma run script");
  assert.ok(pkg.scripts["example:drizzle"], "example must expose a drizzle run script");

  const readme = await readExample("README.md");
  assert.match(readme, /dbshield proxy --port 5433 --tier STRICT/);
  assert.match(readme, /127\.0\.0\.1:5432/);
});

test("Examples - prepared destructive queries via pg (the ORM wire path) are blocked in STRICT and never reach upstream", async () => {
  const upstream = await startMockUpstream();
  const proxyPort = await getFreePort();
  const proxy = new PostgresWireProxy({
    listenHost: "127.0.0.1",
    listenPort: proxyPort,
    upstreamHost: "127.0.0.1",
    upstreamPort: upstream.port,
    enableMetrics: false,
    cloudClient: null,
    config: {
      dialect: "postgres",
      safetyTier: "STRICT",
      maxRowsPerMutation: 1,
      allowDestructiveDDL: false,
      enablePiiMasking: true,
      customPiiColumns: [],
      enableCostGate: false,
      enableMigrationGate: false,
      enableSemanticGuard: false,
    } as never,
  });
  await proxy.start();

  const client = new pg.Client({
    host: "127.0.0.1",
    port: proxyPort,
    user: "dbuser",
    database: "appdb",
    connectionTimeoutMillis: 3000,
  });

  try {
    await client.connect();

    // Unconstrained DELETE sent as a prepared (Extended Query) statement,
    // the same wire shape Drizzle/Prisma produce for these ORM calls.
    await assert.rejects(
      client.query({ name: "orm-delete-all", text: "DELETE FROM users", values: [] }),
      /DBSHIELD_INTERCEPTED.*Unconstrained DELETE/,
    );

    // Parameterized DELETE: bound value is reconstructed and re-evaluated;
    // STRICT blocks mutations pending a dry-run pre-flight.
    await assert.rejects(
      client.query({
        name: "orm-delete-by-id",
        text: "DELETE FROM users WHERE id = $1",
        values: ["1"],
      }),
      /DBSHIELD_INTERCEPTED/,
    );

    await assert.rejects(
      client.query({ name: "orm-drop", text: 'DROP TABLE "users"', values: [] }),
      /DBSHIELD_INTERCEPTED.*DDL_DROP|DBSHIELD_INTERCEPTED.*Destructive/,
    );

    const stats = proxy.getStats();
    assert.ok(
      stats.queriesIntercepted >= 3,
      `expected >=3 interceptions, got ${stats.queriesIntercepted}`,
    );

    // The whole point: none of the destructive SQL reached PostgreSQL.
    const upstreamText = upstream.receivedText();
    assert.equal(upstreamText.includes("DELETE FROM"), false);
    assert.equal(upstreamText.includes("DROP TABLE"), false);
  } finally {
    await client.end().catch(() => {});
    await proxy.stop();
    await upstream.close();
  }
});

test("Examples - CLI `proxy --port <p> --tier STRICT` applies STRICT and blocks DROP before upstream", async () => {
  const upstream = await startMockUpstream();
  const proxyPort = await getFreePort();
  const metricsPort = await getFreePort();
  const child = spawn(
    process.execPath,
    [
      path.resolve("dist/cli.js"),
      "proxy",
      "--port",
      String(proxyPort),
      "--tier",
      "STRICT",
      "--upstream-host",
      "127.0.0.1",
      "--upstream-port",
      String(upstream.port),
      "--metrics-port",
      String(metricsPort),
    ],
    {
      cwd: path.resolve("."),
      env: { ...process.env, DBSHIELD_SAFETY_TIER: "BALANCED", DBSHIELD_AIR_GAPPED: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  let output = "";
  child.stdout.on("data", (d) => {
    output += d.toString();
  });
  child.stderr.on("data", (d) => {
    output += d.toString();
  });

  const client = new pg.Client({
    host: "127.0.0.1",
    port: proxyPort,
    user: "dbuser",
    database: "appdb",
    connectionTimeoutMillis: 3000,
  });

  try {
    const deadline = Date.now() + 10000;
    while (!output.includes(`DBShield proxy listening on port ${proxyPort}`)) {
      if (Date.now() > deadline) {
        throw new Error(`Timed out waiting for proxy CLI start. Output so far:\n${output}`);
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    // The --tier flag must win over config/env (BALANCED) for this run.
    assert.match(output, /Safety Tier:\s+STRICT/);

    await client.connect();
    await assert.rejects(
      client.query({ name: "cli-drop", text: 'DROP TABLE "users"', values: [] }),
      /DBSHIELD_INTERCEPTED/,
    );
    assert.equal(upstream.receivedText().includes("DROP TABLE"), false);
  } finally {
    await client.end().catch(() => {});
    child.kill("SIGINT");
    const exited = await Promise.race([
      new Promise<boolean>((resolve) => child.once("exit", () => resolve(true))),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 3000)),
    ]);
    if (!exited) child.kill("SIGKILL");
    await upstream.close();
  }
});
