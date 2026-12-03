import http from "node:http";
import { OtlpHttpExporter, extractOrCreateRequestId } from "../observability/otel.js";
import { type MetricsRegistry, getGlobalMetrics } from "./registry.js";

export interface DependencyCheck {
  name: string;
  check: () => Promise<boolean>;
}

export interface MetricsServerOptions {
  port?: number;
  host?: string;
  registry?: MetricsRegistry;
  version?: string;
  otelExporter?: OtlpHttpExporter;
  dependencyChecks?: DependencyCheck[];
  proxyInfo?: {
    listenPort: number;
    upstreamHost: string;
    upstreamPort: number;
    safetyTier: string;
  };
}

export class MetricsServer {
  private server: http.Server | null = null;
  public readonly port: number;
  public readonly host: string;
  public readonly registry: MetricsRegistry;
  public readonly otelExporter: OtlpHttpExporter;
  private readonly dependencyChecks: DependencyCheck[];
  private readonly version: string;
  private readonly startTime = Date.now();
  private proxyInfo?: MetricsServerOptions["proxyInfo"];

  constructor(options: MetricsServerOptions = {}) {
    this.port = options.port ?? 9090;
    this.host = options.host ?? "127.0.0.1";
    this.registry = options.registry || getGlobalMetrics();
    this.version = options.version || "0.2.1";
    this.otelExporter =
      options.otelExporter || new OtlpHttpExporter({ serviceName: "dbshield-proxy" });
    this.dependencyChecks = options.dependencyChecks || [];
    this.proxyInfo = options.proxyInfo;
  }

  public setProxyInfo(info: MetricsServerOptions["proxyInfo"]): void {
    this.proxyInfo = info;
  }

  public async start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this.handleRequest(req, res).catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal Server Error" }));
          }
        });
      });

      this.server.on("error", (err) => {
        reject(err);
      });

      this.server.listen(this.port, this.host, () => {
        const addr = this.server?.address();
        const actualPort = typeof addr === "object" && addr ? addr.port : this.port;
        resolve(actualPort);
      });
    });
  }

  public async stop(): Promise<void> {
    return new Promise((resolve) => {
      if (this.server) {
        this.server.close(() => resolve());
      } else {
        resolve();
      }
    });
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
    const requestId = extractOrCreateRequestId(req);
    const span = this.otelExporter.startSpan(
      `HTTP ${req.method || "GET"} ${url.pathname}`,
      req.headers.traceparent,
    );
    span.setAttribute("http.request_id", requestId);
    res.setHeader("X-Request-Id", requestId);
    res.setHeader("traceparent", span.traceparent);

    // 1. Prometheus Scrape Endpoint
    if (url.pathname === "/metrics") {
      const output = this.registry.toPrometheus();
      res.writeHead(200, {
        "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
        "Cache-Control": "no-cache",
      });
      res.end(output);
      await span.end(1);
      return;
    }

    // 2. Kubernetes Liveness & Health Probe
    if (url.pathname === "/healthz" || url.pathname === "/health") {
      const uptimeSeconds = Math.floor((Date.now() - this.startTime) / 1000);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "healthy",
          service: "dbshield-proxy",
          version: this.version,
          uptimeSeconds,
          requestId,
          proxy: this.proxyInfo ?? null,
        }),
      );
      await span.end(1);
      return;
    }

    // 3. Dependency-Aware Kubernetes Readiness Probe (/readyz & /ready)
    if (url.pathname === "/ready" || url.pathname === "/readyz") {
      const results: Record<string, boolean> = {};
      let allHealthy = true;
      for (const dep of this.dependencyChecks) {
        try {
          const ok = await dep.check();
          results[dep.name] = ok;
          if (!ok) allHealthy = false;
        } catch {
          results[dep.name] = false;
          allHealthy = false;
        }
      }
      res.writeHead(allHealthy ? 200 : 503, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: allHealthy ? "ready" : "degraded",
          service: "dbshield-proxy",
          version: this.version,
          requestId,
          dependencies: results,
        }),
      );
      await span.end(allHealthy ? 1 : 2);
      return;
    }

    // 4. Default Root Metadata
    if (url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          name: "DBShield Prometheus Metrics & Health Exporter",
          version: this.version,
          requestId,
          endpoints: {
            metrics: "/metrics",
            health: "/healthz",
            ready: "/readyz",
          },
        }),
      );
      await span.end(1);
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not Found", requestId }));
    await span.end(2);
  }
}
