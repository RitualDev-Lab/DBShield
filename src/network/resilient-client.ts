import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import type { SiemMtlsConfig } from "../types/index.js";

export interface ResilientClientOptions {
  proxyUrl?: string;
  mtls?: SiemMtlsConfig;
  timeoutMs?: number;
  maxRetries?: number;
  retryDelayMs?: number;
  failureThreshold?: number;
  cooldownMs?: number;
}

export class EndpointCircuitBreaker {
  private readonly states = new Map<string, { failures: number; openUntil: number }>();

  constructor(
    private readonly failureThreshold = 3,
    private readonly cooldownMs = 15_000,
  ) {}

  public isOpen(key: string): boolean {
    const st = this.states.get(key);
    if (!st) return false;
    if (st.openUntil > Date.now()) return true;
    if (st.openUntil !== 0) {
      this.states.set(key, { failures: 0, openUntil: 0 });
    }
    return false;
  }

  public recordSuccess(key: string): void {
    this.states.delete(key);
  }

  public recordFailure(key: string): void {
    const prev = this.states.get(key) ?? { failures: 0, openUntil: 0 };
    const failures = prev.failures + 1;
    const openUntil = failures >= this.failureThreshold ? Date.now() + this.cooldownMs : 0;
    this.states.set(key, { failures, openUntil });
  }
}

export function resolveProxyForUrl(targetUrl: string, explicitProxy?: string): string | undefined {
  // An explicitly configured proxy always wins (curl/Go semantics):
  // NO_PROXY only suppresses proxies derived from the environment.
  // Previously a developer/CI machine with 127.0.0.1 in NO_PROXY silently
  // bypassed an explicit proxyUrl, breaking proxy tests and real tunnels.
  if (explicitProxy) return explicitProxy;
  const url = new URL(targetUrl);
  const noProxy = (process.env.NO_PROXY || process.env.no_proxy || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const host = url.hostname.toLowerCase();
  if (noProxy.some((np) => host === np || host.endsWith(`.${np}`))) {
    return undefined;
  }
  return (
    (url.protocol === "https:" ? process.env.HTTPS_PROXY || process.env.https_proxy : undefined) ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy
  );
}

async function openProxyTunnel(
  proxyUrl: string,
  targetUrl: URL,
  timeoutMs: number,
): Promise<net.Socket> {
  const proxy = new URL(proxyUrl);
  const port = Number(proxy.port) || (proxy.protocol === "https:" ? 443 : 80);
  const socket = net.connect(port, proxy.hostname);
  const targetPort = Number(targetUrl.port) || (targetUrl.protocol === "https:" ? 443 : 80);
  const authority = `${targetUrl.hostname}:${targetPort}`;

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Proxy tunnel timeout after ${timeoutMs}ms`));
    }, timeoutMs);
    socket.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    socket.once("connect", () => {
      const authHeader =
        proxy.username || proxy.password
          ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}\r\n`
          : "";
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authHeader}\r\n`);
      let buf = "";
      const onData = (chunk: Buffer) => {
        buf += chunk.toString("latin1");
        if (buf.includes("\r\n\r\n")) {
          socket.off("data", onData);
          clearTimeout(timer);
          const statusLine = buf.split("\r\n")[0] || "";
          if (/^HTTP\/\d\.\d 200\b/i.test(statusLine)) {
            resolve();
          } else {
            socket.destroy();
            reject(new Error(`Proxy CONNECT rejected: ${statusLine}`));
          }
        }
      };
      socket.on("data", onData);
    });
  });

  return socket;
}

export class ResilientHttpClient {
  public readonly breaker: EndpointCircuitBreaker;

  constructor(private readonly options: ResilientClientOptions = {}) {
    this.breaker = new EndpointCircuitBreaker(
      options.failureThreshold ?? 3,
      options.cooldownMs ?? 15_000,
    );
  }

  public async request(
    endpoints: string[],
    init: { method?: string; headers?: Record<string, string>; body?: string },
  ): Promise<{ endpoint: string; statusCode: number; body: string }> {
    const maxRetries = Math.max(1, this.options.maxRetries ?? 2);
    const delayMs = this.options.retryDelayMs ?? 25;
    const timeoutMs = this.options.timeoutMs ?? 5000;
    let lastError = "No endpoints configured";

    for (const endpoint of endpoints.filter(Boolean)) {
      if (this.breaker.isOpen(endpoint)) {
        lastError = `Circuit open for ${endpoint}`;
        continue;
      }

      for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
          const res = await this.singleRequest(endpoint, init, timeoutMs);
          if (res.statusCode >= 200 && res.statusCode < 300) {
            this.breaker.recordSuccess(endpoint);
            return { endpoint, ...res };
          }
          lastError = `HTTP ${res.statusCode} from ${endpoint}`;
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err);
        }
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, delayMs * 2 ** (attempt - 1)));
        }
      }
      this.breaker.recordFailure(endpoint);
    }

    throw new Error(`All failover endpoints failed: ${lastError}`);
  }

  private async singleRequest(
    endpoint: string,
    init: { method?: string; headers?: Record<string, string>; body?: string },
    timeoutMs: number,
  ): Promise<{ statusCode: number; body: string }> {
    const url = new URL(endpoint);
    const proxyUrl = resolveProxyForUrl(endpoint, this.options.proxyUrl);
    const headers: Record<string, string> = { ...(init.headers || {}) };
    if (init.body !== undefined) {
      headers["Content-Length"] = String(Buffer.byteLength(init.body, "utf8"));
    }

    let tunnelSocket: net.Socket | undefined;
    let createConnection: (() => net.Socket) | undefined;
    if (proxyUrl) {
      tunnelSocket = await openProxyTunnel(proxyUrl, url, timeoutMs);
      if (url.protocol === "https:") {
        const tlsSock = tls.connect({
          socket: tunnelSocket,
          servername: url.hostname,
          cert: this.options.mtls?.cert,
          key: this.options.mtls?.key,
          ca: this.options.mtls?.ca,
          rejectUnauthorized: this.options.mtls?.rejectUnauthorized ?? true,
        });
        createConnection = () => tlsSock;
      } else {
        createConnection = () => tunnelSocket as net.Socket;
      }
    }

    return new Promise((resolve, reject) => {
      const req =
        url.protocol === "https:"
          ? https.request(
              url,
              {
                method: init.method || "POST",
                headers,
                cert: this.options.mtls?.cert,
                key: this.options.mtls?.key,
                ca: this.options.mtls?.ca,
                rejectUnauthorized: this.options.mtls?.rejectUnauthorized ?? true,
                timeout: timeoutMs,
                ...(createConnection ? { createConnection } : {}),
              },
              (res) => {
                const chunks: Buffer[] = [];
                res.on("data", (c: Buffer) => chunks.push(c));
                res.on("end", () =>
                  resolve({
                    statusCode: res.statusCode ?? 0,
                    body: Buffer.concat(chunks).toString("utf8"),
                  }),
                );
              },
            )
          : http.request(
              url,
              {
                method: init.method || "POST",
                headers,
                timeout: timeoutMs,
                ...(createConnection ? { createConnection } : {}),
              },
              (res) => {
                const chunks: Buffer[] = [];
                res.on("data", (c: Buffer) => chunks.push(c));
                res.on("end", () =>
                  resolve({
                    statusCode: res.statusCode ?? 0,
                    body: Buffer.concat(chunks).toString("utf8"),
                  }),
                );
              },
            );
      req.on("timeout", () => req.destroy(new Error(`Request timeout (${timeoutMs}ms)`)));
      req.on("error", reject);
      if (init.body !== undefined) req.write(init.body, "utf8");
      req.end();
    });
  }
}
