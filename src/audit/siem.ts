import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { ResilientHttpClient, resolveProxyForUrl } from "../network/resilient-client.js";
import type { SiemTelemetryConfig } from "../types/index.js";
import type { AuditLogEntry } from "./index.js";

export interface SiemStreamStats {
  queuedCount: number;
  sentCount: number;
  failedCount: number;
  retryCount: number;
  walSpillCount: number;
  lastFlushTime: string | null;
  lastError: string | null;
}

export class SiemTelemetryStreamer {
  private readonly config: SiemTelemetryConfig;
  private readonly queue: AuditLogEntry[] = [];
  private flushTimer: NodeJS.Timeout | null = null;
  private isFlushing = false;
  private stats: SiemStreamStats = {
    queuedCount: 0,
    sentCount: 0,
    failedCount: 0,
    retryCount: 0,
    walSpillCount: 0,
    lastFlushTime: null,
    lastError: null,
  };

  constructor(config: SiemTelemetryConfig) {
    this.config = {
      enabled: config.enabled ?? false,
      endpoint: config.endpoint,
      format: config.format || "webhook",
      authToken: config.authToken,
      batchSize: config.batchSize ?? 10,
      flushIntervalMs: config.flushIntervalMs ?? 5000,
      streamBlockedOnly: config.streamBlockedOnly ?? false,
      headers: config.headers,
      mtls: config.mtls,
      maxRetries: config.maxRetries ?? 3,
      retryDelayMs: config.retryDelayMs ?? 50,
      walPath: config.walPath,
      wormRetentionDays: config.wormRetentionDays ?? 365,
      syslogHost: config.syslogHost,
      syslogPort: config.syslogPort,
      syslogTls: config.syslogTls,
    };

    if (
      this.config.enabled &&
      (this.config.endpoint || this.config.syslogHost) &&
      (this.config.flushIntervalMs ?? 0) > 0
    ) {
      this.start();
    }
  }

  public start(): void {
    if (this.flushTimer) return;
    const interval = this.config.flushIntervalMs || 5000;
    this.flushTimer = setInterval(() => {
      this.flush().catch(() => {});
    }, interval);
    this.flushTimer.unref();
  }

  public stop(): void {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
  }

  public getStats(): SiemStreamStats {
    return {
      ...this.stats,
      queuedCount: this.queue.length,
    };
  }

  public async enqueue(entry: AuditLogEntry): Promise<void> {
    if (!this.config.enabled || (!this.config.endpoint && !this.config.syslogHost)) {
      return;
    }

    if (this.config.streamBlockedOnly && entry.status !== "BLOCKED") {
      return;
    }

    this.queue.push(entry);
    this.stats.queuedCount = this.queue.length;

    const batchLimit = this.config.batchSize || 10;
    if (this.queue.length >= batchLimit) {
      await this.flush();
    }
  }

  private async spillToWal(batch: AuditLogEntry[]): Promise<void> {
    if (!this.config.walPath || batch.length === 0) return;
    try {
      await fs.mkdir(path.dirname(this.config.walPath), { recursive: true });
      const lines = `${batch.map((e) => JSON.stringify(e)).join("\n")}\n`;
      await fs.appendFile(this.config.walPath, lines, "utf8");
      this.stats.walSpillCount += batch.length;
    } catch {
      // ignore disk failure
    }
  }

  private async recoverWalIntoQueue(): Promise<void> {
    if (!this.config.walPath) return;
    try {
      const raw = await fs.readFile(this.config.walPath, "utf8");
      await fs.unlink(this.config.walPath);
      const recovered = raw
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l) as AuditLogEntry);
      if (recovered.length > 0) {
        this.queue.unshift(...recovered);
      }
    } catch {
      // No WAL spillover present
    }
  }

  private async dispatchSyslogTcp(lines: string): Promise<void> {
    const host = this.config.syslogHost || new URL(this.config.endpoint).hostname;
    const port = this.config.syslogPort || Number(new URL(this.config.endpoint).port) || 6514;
    await new Promise<void>((resolve, reject) => {
      const sock = this.config.syslogTls
        ? tls.connect({
            host,
            port,
            cert: this.config.mtls?.cert,
            key: this.config.mtls?.key,
            ca: this.config.mtls?.ca,
            rejectUnauthorized: this.config.mtls?.rejectUnauthorized ?? true,
          })
        : net.connect({ host, port });

      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error("Syslog transport timed out"));
      }, 5000);

      sock.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
      const connectEvent = this.config.syslogTls ? "secureConnect" : "connect";
      sock.once(connectEvent, () => {
        sock.write(lines, "utf8", () => {
          clearTimeout(timer);
          sock.end(() => resolve());
        });
      });
    });
  }

  private async sendHttpRequest(
    endpoint: string,
    method: "POST" | "PUT",
    headers: Record<string, string>,
    body: string,
  ): Promise<{ ok: boolean; status: number; statusText: string }> {
    const endpoints = [endpoint, ...(this.config.failoverEndpoints || [])].filter(Boolean);
    const hasProxy = Boolean(this.config.proxyUrl || resolveProxyForUrl(endpoint));
    if (endpoints.length > 1 || hasProxy) {
      try {
        const client = new ResilientHttpClient({
          proxyUrl: this.config.proxyUrl,
          mtls: this.config.mtls,
          maxRetries: 1,
          timeoutMs: 5000,
        });
        const res = await client.request(endpoints, { method, headers, body });
        return { ok: true, status: res.statusCode, statusText: "OK" };
      } catch (err) {
        return {
          ok: false,
          status: 503,
          statusText: err instanceof Error ? err.message : String(err),
        };
      }
    }

    const url = new URL(endpoint);
    if (url.protocol === "https:" && (this.config.mtls?.cert || this.config.mtls?.ca)) {
      return new Promise((resolve, reject) => {
        const req = https.request(
          url,
          {
            method,
            headers: {
              ...headers,
              "Content-Length": Buffer.byteLength(body, "utf8"),
            },
            cert: this.config.mtls?.cert,
            key: this.config.mtls?.key,
            ca: this.config.mtls?.ca,
            rejectUnauthorized: this.config.mtls?.rejectUnauthorized ?? true,
            timeout: 5000,
          },
          (res) => {
            res.resume();
            res.on("end", () => {
              const status = res.statusCode ?? 0;
              resolve({
                ok: status >= 200 && status < 300,
                status,
                statusText: res.statusMessage || "",
              });
            });
          },
        );
        req.on("error", reject);
        req.write(body, "utf8");
        req.end();
      });
    }

    if (url.protocol === "http:" && !this.config.mtls) {
      return new Promise((resolve, reject) => {
        const req = http.request(
          url,
          {
            method,
            headers: {
              ...headers,
              "Content-Length": Buffer.byteLength(body, "utf8"),
            },
            timeout: 5000,
          },
          (res) => {
            res.resume();
            res.on("end", () => {
              const status = res.statusCode ?? 0;
              resolve({
                ok: status >= 200 && status < 300,
                status,
                statusText: res.statusMessage || "",
              });
            });
          },
        );
        req.on("error", reject);
        req.write(body, "utf8");
        req.end();
      });
    }

    const response = await fetch(endpoint, { method, headers, body });
    return { ok: response.ok, status: response.status, statusText: response.statusText };
  }

  public async flush(): Promise<{
    success: boolean;
    sentCount: number;
    error?: string;
    airGapped?: boolean;
  }> {
    if (
      !this.config.enabled ||
      (!this.config.endpoint && !this.config.syslogHost) ||
      this.isFlushing
    ) {
      return { success: true, sentCount: 0 };
    }

    await this.recoverWalIntoQueue();
    if (this.queue.length === 0) {
      return { success: true, sentCount: 0 };
    }

    // In Air-Gapped / Private VPC mode, suppress all outbound HTTP network telemetry
    if (
      process.env.DBSHIELD_AIR_GAPPED === "1" ||
      process.env.DBSHIELD_AIR_GAPPED === "true" ||
      process.env.RITUAL_AIR_GAPPED === "1" ||
      process.env.RITUAL_AIR_GAPPED === "true"
    ) {
      this.queue.length = 0; // Drain queue locally without emitting network sockets
      return { success: true, sentCount: 0, airGapped: true };
    }

    this.isFlushing = true;
    const batch = this.queue.splice(0, this.config.batchSize || 10);
    const maxRetries = Math.max(1, this.config.maxRetries ?? 3);
    const baseDelay = this.config.retryDelayMs ?? 50;

    let lastError = "";
    try {
      for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
          const payload = this.formatPayload(batch);
          if (this.config.format === "syslog" && this.config.syslogHost) {
            await this.dispatchSyslogTcp(payload);
          } else {
            const headers = this.buildHeaders(payload);
            const method =
              this.config.format === "s3-worm" || this.config.format === "azure-worm"
                ? "PUT"
                : "POST";
            const res = await this.sendHttpRequest(this.config.endpoint, method, headers, payload);
            if (!res.ok) {
              throw new Error(
                `SIEM destination responded with status ${res.status} ${res.statusText}`,
              );
            }
          }

          this.stats.sentCount += batch.length;
          this.stats.lastFlushTime = new Date().toISOString();
          this.stats.lastError = null;
          return { success: true, sentCount: batch.length };
        } catch (err) {
          lastError = err instanceof Error ? err.message : String(err);
          if (attempt < maxRetries) {
            this.stats.retryCount++;
            await new Promise((r) => setTimeout(r, baseDelay * 2 ** (attempt - 1)));
          }
        }
      }

      this.stats.failedCount += batch.length;
      this.stats.lastError = lastError;
      if (this.config.walPath) {
        await this.spillToWal(batch);
      } else if (this.queue.length < 100) {
        this.queue.unshift(...batch);
      }
      return { success: false, sentCount: 0, error: lastError };
    } finally {
      this.isFlushing = false;
    }
  }

  public formatPayload(entries: AuditLogEntry[]): string {
    switch (this.config.format) {
      case "datadog":
        return JSON.stringify(
          entries.map((entry) => ({
            ddsource: "dbshield",
            service: "dbshield-guardrail",
            ddtags: `status:${entry.status},risk:${entry.riskLevel},operation:${entry.operation}`,
            message: JSON.stringify(entry),
          })),
        );

      case "elasticsearch":
        return JSON.stringify({
          index: "dbshield-audit-events",
          events: entries.map((entry) => ({
            "@timestamp": entry.timestamp,
            ...entry,
          })),
        });

      case "agentshield":
        return JSON.stringify({
          source: "dbshield",
          kind: "audit_stream",
          batchSize: entries.length,
          generatedAt: new Date().toISOString(),
          events: entries,
        });

      case "cef":
        return entries
          .map((e) => {
            const sev =
              e.riskLevel === "CRITICAL" || e.riskLevel === "BLOCKED"
                ? 9
                : e.riskLevel === "CAUTION"
                  ? 6
                  : 3;
            const cleanOp = String(e.operation || "QUERY").replace(/[|=\\]/g, "_");
            return `CEF:0|RitualDev|DBShield|0.2.1|${e.status}|${cleanOp}|${sev}|externalId=${e.auditId} rt=${e.timestamp} cs1=${e.sql.replace(/[\r\n=]/g, " ")} cs1Label=sql`;
          })
          .join("\n");

      case "syslog": {
        const host = os.hostname() || "dbshield-proxy";
        return `${entries
          .map(
            (e) =>
              `<134>1 ${e.timestamp} ${host} dbshield ${process.pid} ${e.auditId} [dbshield@32473 status="${e.status}" op="${e.operation}" risk="${e.riskLevel}"] ${JSON.stringify(e)}`,
          )
          .join("\n")}\n`;
      }

      case "otlp":
        return JSON.stringify({
          resourceLogs: [
            {
              resource: {
                attributes: [{ key: "service.name", value: { stringValue: "dbshield-audit" } }],
              },
              scopeLogs: [
                {
                  scope: { name: "dbshield.siem" },
                  logRecords: entries.map((e) => ({
                    timeUnixNano: (
                      BigInt(Date.parse(e.timestamp) || Date.now()) * 1_000_000n
                    ).toString(),
                    severityText: e.status === "BLOCKED" ? "WARN" : "INFO",
                    body: { stringValue: JSON.stringify(e) },
                    attributes: [
                      { key: "dbshield.audit_id", value: { stringValue: e.auditId } },
                      { key: "dbshield.operation", value: { stringValue: e.operation } },
                      { key: "dbshield.status", value: { stringValue: e.status } },
                    ],
                  })),
                },
              ],
            },
          ],
        });

      default:
        return JSON.stringify({
          source: "dbshield",
          event:
            this.config.format === "s3-worm" || this.config.format === "azure-worm"
              ? "worm_audit_batch"
              : "audit_batch",
          count: entries.length,
          timestamp: new Date().toISOString(),
          entries,
        });
    }
  }

  private buildHeaders(payload: string): Record<string, string> {
    const contentType =
      this.config.format === "cef" || this.config.format === "syslog"
        ? "text/plain; charset=utf-8"
        : "application/json";
    const headers: Record<string, string> = {
      "Content-Type": contentType,
      "User-Agent": "DBShield-SIEM-Telemetry/1.0",
      ...(this.config.headers || {}),
    };

    if (this.config.authToken) {
      if (this.config.format === "datadog") {
        headers["DD-API-KEY"] = this.config.authToken;
      } else {
        headers.Authorization = `Bearer ${this.config.authToken}`;
      }
    }

    const retainUntil = new Date(
      Date.now() + (this.config.wormRetentionDays ?? 365) * 86_400_000,
    ).toISOString();

    if (this.config.format === "s3-worm") {
      headers["x-amz-object-lock-mode"] = "COMPLIANCE";
      headers["x-amz-object-lock-retain-until-date"] = retainUntil;
      headers["Content-MD5"] = crypto.createHash("md5").update(payload, "utf8").digest("base64");
    } else if (this.config.format === "azure-worm") {
      headers["x-ms-immutability-policy-until-date"] = retainUntil;
      headers["x-ms-immutability-policy-mode"] = "Locked";
      headers["x-ms-blob-type"] = "BlockBlob";
    }

    return headers;
  }
}
