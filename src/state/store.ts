import net from "node:net";
import tls from "node:tls";
import { Pool } from "pg";

/**
 * Shared key-value state store abstraction for horizontal scaling (`replicaCount >= 2`).
 * Supports:
 * - In-memory store (default for single-node dev/test)
 * - Redis / Valkey over RESP2 (`DBSHIELD_REDIS_URL` / `REDIS_URL` / `VALKEY_URL`)
 * - PostgreSQL (`DBSHIELD_STATE_POSTGRES_URL` / `DBSHIELD_STATE_BACKEND=postgres`)
 */
export interface SharedStateStore {
  readonly backend: "memory" | "redis" | "postgres";
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds?: number): Promise<void>;
  setNx(key: string, value: string, ttlSeconds?: number): Promise<boolean>;
  del(key: string): Promise<void>;
  listByPrefix(prefix: string): Promise<Array<{ key: string; value: string }>>;
  close?(): Promise<void>;
}

export class MemoryStateStore implements SharedStateStore {
  public readonly backend = "memory" as const;
  private readonly entries = new Map<string, { value: string; expiresAt?: number }>();

  private pruneKey(key: string): void {
    const item = this.entries.get(key);
    if (item?.expiresAt !== undefined && item.expiresAt <= Date.now()) {
      this.entries.delete(key);
    }
  }

  public async get(key: string): Promise<string | null> {
    this.pruneKey(key);
    return this.entries.get(key)?.value ?? null;
  }

  public async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    const expiresAt =
      ttlSeconds && ttlSeconds > 0 ? Date.now() + Math.ceil(ttlSeconds * 1000) : undefined;
    this.entries.set(key, { value, expiresAt });
  }

  public async setNx(key: string, value: string, ttlSeconds?: number): Promise<boolean> {
    this.pruneKey(key);
    if (this.entries.has(key)) return false;
    await this.set(key, value, ttlSeconds);
    return true;
  }

  public async del(key: string): Promise<void> {
    this.entries.delete(key);
  }

  public async listByPrefix(prefix: string): Promise<Array<{ key: string; value: string }>> {
    const out: Array<{ key: string; value: string }> = [];
    for (const key of Array.from(this.entries.keys())) {
      this.pruneKey(key);
      if (key.startsWith(prefix)) {
        const entry = this.entries.get(key);
        if (entry) out.push({ key, value: entry.value });
      }
    }
    return out;
  }

  public getSync(key: string): string | null {
    this.pruneKey(key);
    return this.entries.get(key)?.value ?? null;
  }

  public setSync(key: string, value: string, ttlSeconds?: number): void {
    const expiresAt =
      ttlSeconds && ttlSeconds > 0 ? Date.now() + Math.ceil(ttlSeconds * 1000) : undefined;
    this.entries.set(key, { value, expiresAt });
  }

  public setNxSync(key: string, value: string, ttlSeconds?: number): boolean {
    this.pruneKey(key);
    if (this.entries.has(key)) return false;
    this.setSync(key, value, ttlSeconds);
    return true;
  }

  public delSync(key: string): void {
    this.entries.delete(key);
  }
}

export class RedisStateStore implements SharedStateStore {
  public readonly backend = "redis" as const;
  private readonly host: string;
  private readonly port: number;
  private readonly password?: string;
  private readonly dbIndex?: string;
  private readonly useTls: boolean;

  constructor(redisUrl: string) {
    const parsed = new URL(redisUrl);
    this.useTls = parsed.protocol === "rediss:" || parsed.protocol === "valkeys:";
    this.host = parsed.hostname || "127.0.0.1";
    this.port = Number(parsed.port || (this.useTls ? 6380 : 6379));
    this.password = parsed.password ? decodeURIComponent(parsed.password) : undefined;
    this.dbIndex =
      parsed.pathname && parsed.pathname.length > 1 ? parsed.pathname.slice(1) : undefined;
  }

  private async exec(args: string[]): Promise<unknown> {
    const encodeCmd = (parts: string[]) =>
      `*${parts.length}\r\n${parts
        .map((p) => `$${Buffer.byteLength(p, "utf8")}\r\n${p}\r\n`)
        .join("")}`;

    const commands: string[][] = [];
    if (this.password) commands.push(["AUTH", this.password]);
    if (this.dbIndex) commands.push(["SELECT", this.dbIndex]);
    commands.push(args);

    return new Promise((resolve, reject) => {
      const socket = this.useTls
        ? tls.connect({ host: this.host, port: this.port, servername: this.host })
        : net.connect({ host: this.host, port: this.port });

      let buf = "";
      const parseNext = (): { done: boolean; value?: unknown; err?: string } => {
        const crlf = buf.indexOf("\r\n");
        if (crlf === -1) return { done: false };
        const prefix = buf[0];
        const line = buf.slice(1, crlf);
        if (prefix === "-") return { done: true, err: line };
        if (prefix === "+") {
          buf = buf.slice(crlf + 2);
          return { done: true, value: line };
        }
        if (prefix === ":") {
          buf = buf.slice(crlf + 2);
          return { done: true, value: Number(line) };
        }
        if (prefix === "$") {
          const len = Number(line);
          if (len === -1) {
            buf = buf.slice(crlf + 2);
            return { done: true, value: null };
          }
          const start = crlf + 2;
          if (buf.length < start + len + 2) return { done: false };
          const val = buf.slice(start, start + len);
          buf = buf.slice(start + len + 2);
          return { done: true, value: val };
        }
        if (prefix === "*") {
          const count = Number(line);
          if (count < 0) {
            buf = buf.slice(crlf + 2);
            return { done: true, value: null };
          }
          const saved = buf;
          buf = buf.slice(crlf + 2);
          const arr: unknown[] = [];
          for (let i = 0; i < count; i++) {
            const elem = parseNext();
            if (!elem.done) {
              buf = saved;
              return { done: false };
            }
            if (elem.err) return elem;
            arr.push(elem.value);
          }
          return { done: true, value: arr };
        }
        return { done: true, err: `Unexpected RESP prefix: ${prefix}` };
      };

      let replies = 0;
      socket.setTimeout(3000, () => {
        socket.destroy();
        reject(new Error("DBShield RedisStateStore command timeout"));
      });
      socket.once("error", (err) => {
        socket.destroy();
        reject(err);
      });
      socket.once("connect", () => {
        socket.write(commands.map(encodeCmd).join(""));
      });
      socket.on("data", (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        while (true) {
          const res = parseNext();
          if (!res.done) break;
          if (res.err) {
            socket.destroy();
            reject(new Error(`Redis error: ${res.err}`));
            return;
          }
          replies++;
          if (replies === commands.length) {
            socket.destroy();
            resolve(res.value);
            return;
          }
        }
      });
    });
  }

  public async get(key: string): Promise<string | null> {
    const res = await this.exec(["GET", key]);
    return typeof res === "string" ? res : null;
  }

  public async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (ttlSeconds && ttlSeconds > 0) {
      await this.exec(["SET", key, value, "EX", String(Math.ceil(ttlSeconds))]);
    } else {
      await this.exec(["SET", key, value]);
    }
  }

  public async setNx(key: string, value: string, ttlSeconds?: number): Promise<boolean> {
    const args = ["SET", key, value];
    if (ttlSeconds && ttlSeconds > 0) {
      args.push("EX", String(Math.ceil(ttlSeconds)));
    }
    args.push("NX");
    const res = await this.exec(args);
    return res === "OK";
  }

  public async del(key: string): Promise<void> {
    await this.exec(["DEL", key]);
  }

  public async listByPrefix(prefix: string): Promise<Array<{ key: string; value: string }>> {
    const keysRes = await this.exec(["KEYS", `${prefix}*`]);
    if (!Array.isArray(keysRes) || keysRes.length === 0) return [];
    const results: Array<{ key: string; value: string }> = [];
    for (const k of keysRes) {
      if (typeof k !== "string") continue;
      const val = await this.get(k);
      if (val !== null) results.push({ key: k, value: val });
    }
    return results;
  }
}

export class PostgresStateStore implements SharedStateStore {
  public readonly backend = "postgres" as const;
  private readonly pool: Pool;
  private initialized = false;

  constructor(connectionString: string, existingPool?: Pool) {
    this.pool = existingPool ?? new Pool({ connectionString, max: 10 });
  }

  private async ensureTable(): Promise<void> {
    if (this.initialized) return;
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS dbshield_state_kv (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        expires_at BIGINT
      )
    `);
    this.initialized = true;
  }

  public async get(key: string): Promise<string | null> {
    await this.ensureTable();
    const res = await this.pool.query<{ value: string; expires_at: string | null }>(
      "SELECT value, expires_at FROM dbshield_state_kv WHERE key = $1",
      [key],
    );
    const row = res.rows[0];
    if (!row) return null;
    if (row.expires_at && Number(row.expires_at) <= Date.now()) {
      await this.del(key);
      return null;
    }
    return row.value;
  }

  public async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    await this.ensureTable();
    const expiresAt =
      ttlSeconds && ttlSeconds > 0 ? Date.now() + Math.ceil(ttlSeconds * 1000) : null;
    await this.pool.query(
      `INSERT INTO dbshield_state_kv (key, value, expires_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at`,
      [key, value, expiresAt],
    );
  }

  public async setNx(key: string, value: string, ttlSeconds?: number): Promise<boolean> {
    await this.ensureTable();
    const now = Date.now();
    await this.pool.query(
      "DELETE FROM dbshield_state_kv WHERE key = $1 AND expires_at IS NOT NULL AND expires_at <= $2",
      [key, now],
    );
    const expiresAt = ttlSeconds && ttlSeconds > 0 ? now + Math.ceil(ttlSeconds * 1000) : null;
    const res = await this.pool.query(
      `INSERT INTO dbshield_state_kv (key, value, expires_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (key) DO NOTHING`,
      [key, value, expiresAt],
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async del(key: string): Promise<void> {
    await this.ensureTable();
    await this.pool.query("DELETE FROM dbshield_state_kv WHERE key = $1", [key]);
  }

  public async listByPrefix(prefix: string): Promise<Array<{ key: string; value: string }>> {
    await this.ensureTable();
    const now = Date.now();
    const res = await this.pool.query<{ key: string; value: string }>(
      `SELECT key, value FROM dbshield_state_kv
       WHERE key LIKE $1 AND (expires_at IS NULL OR expires_at > $2)`,
      [`${prefix}%`, now],
    );
    return res.rows;
  }

  public async close(): Promise<void> {
    await this.pool.end();
  }
}

export function createConfiguredStateStore(
  env: Record<string, string | undefined> = process.env,
): SharedStateStore {
  const redisUrl =
    env.DBSHIELD_REDIS_URL?.trim() || env.VALKEY_URL?.trim() || env.REDIS_URL?.trim();
  if (redisUrl) {
    return new RedisStateStore(redisUrl);
  }
  const pgUrl = env.DBSHIELD_STATE_POSTGRES_URL?.trim() || env.DATABASE_URL?.trim();
  if (pgUrl && env.DBSHIELD_STATE_BACKEND === "postgres") {
    return new PostgresStateStore(pgUrl);
  }
  return new MemoryStateStore();
}
