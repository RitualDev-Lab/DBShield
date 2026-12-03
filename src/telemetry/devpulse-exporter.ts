import { ResilientHttpClient } from "../network/resilient-client.js";
import type { SiemMtlsConfig } from "../types/index.js";

export interface UnifiedTelemetryEvent {
  source: "dbshield" | "agentshield" | "poly";
  eventType: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  action: string;
  projectId: string;
  actor?: string;
  target?: string;
  framework?: string;
  metadata?: Record<string, unknown>;
  timestamp?: string;
}

export class DevPulseUnifiedExporter {
  private readonly client: ResilientHttpClient;
  private readonly endpoints: string[];
  private readonly apiKey?: string;

  constructor(
    options: {
      endpoints?: string[];
      apiKey?: string;
      proxyUrl?: string;
      mtls?: SiemMtlsConfig;
    } = {},
  ) {
    const primary = options.endpoints?.[0] || process.env.DEVPULSE_UNIFIED_URL;
    const fallbacks = options.endpoints?.slice(1) || [];
    this.endpoints = [primary, ...fallbacks].filter((e): e is string => Boolean(e));
    this.apiKey = options.apiKey || process.env.DEVPULSE_API_KEY;
    this.client = new ResilientHttpClient({
      proxyUrl: options.proxyUrl,
      mtls: options.mtls,
    });
  }

  public async publish(
    events: UnifiedTelemetryEvent | UnifiedTelemetryEvent[],
  ): Promise<{ delivered: boolean; endpoint?: string; statusCode?: number }> {
    if (this.endpoints.length === 0) return { delivered: false };
    const batch = (Array.isArray(events) ? events : [events]).map((e) => ({
      ...e,
      timestamp: e.timestamp || new Date().toISOString(),
    }));
    const res = await this.client.request(this.endpoints, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.apiKey ? { Authorization: `Bearer ${this.apiKey}` } : {}),
      },
      body: JSON.stringify({ events: batch }),
    });
    return { delivered: true, endpoint: res.endpoint, statusCode: res.statusCode };
  }
}
