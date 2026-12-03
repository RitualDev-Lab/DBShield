import crypto from "node:crypto";
import type http from "node:http";

export interface OtelSpanRecord {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Record<string, string | number | boolean>;
  statusCode: 0 | 1 | 2;
}

export function extractOrCreateRequestId(req: http.IncomingMessage): string {
  const hdr = req.headers["x-request-id"] || req.headers["x-correlation-id"];
  if (typeof hdr === "string" && hdr.trim()) {
    return hdr.trim().slice(0, 128);
  }
  return `req_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
}

export function parseTraceparent(header?: string | string[]): {
  traceId: string;
  parentSpanId?: string;
} {
  const raw = Array.isArray(header) ? header[0] : header;
  if (typeof raw === "string") {
    const parts = raw.trim().split("-");
    if (parts.length >= 4 && /^[0-9a-f]{32}$/i.test(parts[1]) && /^[0-9a-f]{16}$/i.test(parts[2])) {
      return { traceId: parts[1].toLowerCase(), parentSpanId: parts[2].toLowerCase() };
    }
  }
  return { traceId: crypto.randomBytes(16).toString("hex") };
}

export function formatTraceparent(traceId: string, spanId: string): string {
  return `00-${traceId}-${spanId}-01`;
}

export class OtlpHttpExporter {
  private readonly serviceName: string;
  private readonly tracesEndpoint?: string;
  private readonly headers: Record<string, string>;
  private readonly recordedSpans: OtelSpanRecord[] = [];

  constructor(
    options: {
      serviceName?: string;
      tracesEndpoint?: string;
      headers?: Record<string, string>;
    } = {},
  ) {
    this.serviceName = options.serviceName || "dbshield";
    this.tracesEndpoint = options.tracesEndpoint || process.env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT;
    this.headers = options.headers || {};
  }

  public startSpan(name: string, parentHeader?: string | string[]) {
    const { traceId, parentSpanId } = parseTraceparent(parentHeader);
    const spanId = crypto.randomBytes(8).toString("hex");
    const startNs = (BigInt(Date.now()) * 1_000_000n).toString();
    const attrs: Record<string, string | number | boolean> = {};

    return {
      traceId,
      spanId,
      traceparent: formatTraceparent(traceId, spanId),
      setAttribute: (k: string, v: string | number | boolean) => {
        attrs[k] = v;
      },
      end: async (statusCode: 0 | 1 | 2 = 1): Promise<OtelSpanRecord> => {
        const span: OtelSpanRecord = {
          traceId,
          spanId,
          ...(parentSpanId ? { parentSpanId } : {}),
          name,
          startTimeUnixNano: startNs,
          endTimeUnixNano: (BigInt(Date.now()) * 1_000_000n).toString(),
          attributes: attrs,
          statusCode,
        };
        this.recordedSpans.push(span);
        if (this.recordedSpans.length > 500) this.recordedSpans.shift();
        if (this.tracesEndpoint) {
          await this.exportSpans([span]).catch(() => {});
        }
        return span;
      },
    };
  }

  public getRecordedSpans(): OtelSpanRecord[] {
    return [...this.recordedSpans];
  }

  public buildOtlpTracePayload(spans: OtelSpanRecord[]) {
    return {
      resourceSpans: [
        {
          resource: {
            attributes: [{ key: "service.name", value: { stringValue: this.serviceName } }],
          },
          scopeSpans: [
            {
              scope: { name: `${this.serviceName}.otel` },
              spans: spans.map((s) => ({
                traceId: s.traceId,
                spanId: s.spanId,
                ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
                name: s.name,
                kind: 2,
                startTimeUnixNano: s.startTimeUnixNano,
                endTimeUnixNano: s.endTimeUnixNano,
                attributes: Object.entries(s.attributes).map(([key, val]) => ({
                  key,
                  value:
                    typeof val === "number"
                      ? { doubleValue: val }
                      : typeof val === "boolean"
                        ? { boolValue: val }
                        : { stringValue: String(val) },
                })),
                status: { code: s.statusCode },
              })),
            },
          ],
        },
      ],
    };
  }

  public async exportSpans(spans: OtelSpanRecord[]): Promise<boolean> {
    if (!this.tracesEndpoint || spans.length === 0) return false;
    const res = await fetch(this.tracesEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...this.headers },
      body: JSON.stringify(this.buildOtlpTracePayload(spans)),
      signal: AbortSignal.timeout(5000),
    });
    return res.ok;
  }
}
