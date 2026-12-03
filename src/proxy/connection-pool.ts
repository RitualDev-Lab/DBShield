/**
 * High-Concurrency Connection Pooling Engine.
 * Sub-millisecond connection reuse, queue bounding, and heartbeat health checks.
 */

export interface ConnectionPoolOptions {
  minConnections?: number;
  maxConnections?: number;
  idleTimeoutMs?: number;
  acquireTimeoutMs?: number;
}

export interface PooledSocket<T> {
  socket: T;
  createdAt: number;
  lastUsedAt: number;
}

export class HighConcurrencyConnectionPool<T extends { destroy: () => void; writable?: boolean }> {
  private readonly options: Required<ConnectionPoolOptions>;
  private readonly available: PooledSocket<T>[] = [];
  private readonly waiters: Array<{
    resolve: (sock: T) => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];
  private activeCount = 0;
  private isDestroyed = false;

  constructor(options: ConnectionPoolOptions = {}) {
    this.options = {
      minConnections: options.minConnections ?? 5,
      maxConnections: options.maxConnections ?? 50,
      idleTimeoutMs: options.idleTimeoutMs ?? 60_000,
      acquireTimeoutMs: options.acquireTimeoutMs ?? 2_000,
    };
  }

  public acquire(): T | null {
    if (this.isDestroyed) return null;

    const now = Date.now();
    // Prune expired or closed sockets
    while (this.available.length > 0) {
      const item = this.available.pop()!;
      if (now - item.lastUsedAt <= this.options.idleTimeoutMs && item.socket.writable !== false) {
        return item.socket;
      }
      try {
        item.socket.destroy();
      } catch {
        // ignore
      }
      this.activeCount = Math.max(0, this.activeCount - 1);
    }

    return null;
  }

  public async acquireAsync(
    factory: () => Promise<T>,
    healthCheck?: (sock: T) => Promise<boolean> | boolean,
  ): Promise<T> {
    if (this.isDestroyed) {
      throw new Error("Connection pool has been destroyed");
    }

    while (this.available.length > 0) {
      const candidate = this.acquire();
      if (!candidate) break;
      const healthy = healthCheck
        ? await Promise.resolve(healthCheck(candidate)).catch(() => false)
        : true;
      if (healthy) {
        return candidate;
      }
      try {
        candidate.destroy();
      } catch {
        // ignore
      }
      this.activeCount = Math.max(0, this.activeCount - 1);
    }

    if (this.trackNewConnection()) {
      try {
        return await factory();
      } catch (err) {
        this.activeCount = Math.max(0, this.activeCount - 1);
        throw err;
      }
    }

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.resolve === resolve);
        if (idx !== -1) this.waiters.splice(idx, 1);
        reject(
          new Error(
            `Timed out waiting for pooled connection after ${this.options.acquireTimeoutMs}ms`,
          ),
        );
      }, this.options.acquireTimeoutMs);
      this.waiters.push({ resolve, reject, timer });
    });
  }

  public release(socket: T): void {
    if (this.isDestroyed || socket.writable === false) {
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      this.activeCount = Math.max(0, this.activeCount - 1);
      return;
    }

    if (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
      clearTimeout(waiter.timer);
      waiter.resolve(socket);
      return;
    }

    if (this.available.length < this.options.maxConnections) {
      this.available.push({
        socket,
        createdAt: Date.now(),
        lastUsedAt: Date.now(),
      });
    } else {
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      this.activeCount = Math.max(0, this.activeCount - 1);
    }
  }

  public trackNewConnection(): boolean {
    if (this.activeCount >= this.options.maxConnections) {
      return false;
    }
    this.activeCount++;
    return true;
  }

  public getStats(): { idle: number; active: number; capacity: number } {
    return {
      idle: this.available.length,
      active: this.activeCount,
      capacity: this.options.maxConnections,
    };
  }

  public drain(): void {
    this.isDestroyed = true;
    for (const item of this.available) {
      try {
        item.socket.destroy();
      } catch {
        // ignore
      }
    }
    this.available.length = 0;
    this.activeCount = 0;
  }
}
