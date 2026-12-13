/**
 * Remote Cloudflare Control Plane Client for DBShield
 * Syncs team SQL guardrail policies, forwards audit events, and submits/polls
 * destructive-SQL approval requests via https://shield.ritualdev.in.
 */

export interface DbShieldCloudConfig {
  orgId: string;
  token: string;
  endpoint?: string;
}

export interface RemoteDbShieldPolicy {
  orgId: string;
  safetyTier: "STRICT" | "MODERATE" | "PERMISSIVE";
  blockedOperations: string[];
  protectedTables: string[];
  requireApprovalForDdl: boolean;
  maxRowsUnfiltered: number;
  updatedAt: string;
}

export interface RemoteApprovalSubmission {
  requestedBy?: string;
  databaseName?: string;
  statementPreview: string;
  riskLevel?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  reason?: string;
}

export interface RemoteApprovalStatus {
  id: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
  expiresAt?: string;
}

export function loadDbShieldCloudConfig(
  overrides?: Partial<DbShieldCloudConfig>,
): DbShieldCloudConfig | null {
  const orgId =
    overrides?.orgId || process.env.DBSHIELD_ORG_ID || process.env.AGENTSHIELD_ORG_ID || "";
  const token =
    overrides?.token || process.env.DBSHIELD_TOKEN || process.env.AGENTSHIELD_TOKEN || "";
  const endpoint =
    overrides?.endpoint ||
    process.env.DBSHIELD_CONTROL_PLANE_URL ||
    process.env.AGENTSHIELD_ENDPOINT ||
    "https://shield.ritualdev.in";
  if (!orgId.trim() || !token.trim()) return null;
  return {
    orgId: orgId.trim(),
    token: token.trim(),
    endpoint: endpoint.replace(/\/$/, ""),
  };
}

export class DbShieldCloudClient {
  private readonly cfg: DbShieldCloudConfig;

  constructor(config: DbShieldCloudConfig) {
    this.cfg = {
      ...config,
      endpoint: (config.endpoint || "https://shield.ritualdev.in").replace(/\/$/, ""),
    };
  }

  private headers(): Record<string, string> {
    return {
      Authorization: `Bearer ${this.cfg.token}`,
      "X-DBShield-Org": this.cfg.orgId,
      "Content-Type": "application/json",
      Accept: "application/json",
    };
  }

  public async fetchPolicy(timeoutMs = 3500): Promise<RemoteDbShieldPolicy> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(
        `${this.cfg.endpoint}/api/v1/dbshield/policies/${encodeURIComponent(this.cfg.orgId)}`,
        { headers: this.headers(), signal: ctrl.signal },
      );
      if (!res.ok) throw new Error(`DBShield cloud policy returned HTTP ${res.status}`);
      return (await res.json()) as RemoteDbShieldPolicy;
    } finally {
      clearTimeout(timer);
    }
  }

  public async submitApproval(
    input: RemoteApprovalSubmission,
    timeoutMs = 3500,
  ): Promise<{ id: string; status: "pending"; expiresAt: string }> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(`${this.cfg.endpoint}/api/v1/dbshield/approvals`, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify(input),
        signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`DBShield approval submit returned HTTP ${res.status}`);
      return (await res.json()) as { id: string; status: "pending"; expiresAt: string };
    } finally {
      clearTimeout(timer);
    }
  }

  public async getApprovalStatus(
    approvalId: string,
    timeoutMs = 3500,
  ): Promise<RemoteApprovalStatus> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(
        `${this.cfg.endpoint}/api/v1/dbshield/approvals/${encodeURIComponent(approvalId)}`,
        { headers: this.headers(), signal: ctrl.signal },
      );
      if (!res.ok) throw new Error(`DBShield approval lookup returned HTTP ${res.status}`);
      const data = (await res.json()) as { approval: Record<string, any> };
      return {
        id: String(data.approval.id),
        status: data.approval.status,
        decidedBy: data.approval.decided_by || undefined,
        decidedAt: data.approval.decided_at || undefined,
        expiresAt: data.approval.expires_at || undefined,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  public async recordAuditEvent(
    event: {
      severity?: "critical" | "high" | "medium" | "low";
      category?: string;
      summary: string;
      database?: string;
      action?: string;
      agentId?: string;
    },
    timeoutMs = 3500,
  ): Promise<{ id: string; r2Key: string }> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(`${this.cfg.endpoint}/api/v1/dbshield/audit`, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify(event),
        signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`DBShield audit ingest returned HTTP ${res.status}`);
      return (await res.json()) as { id: string; r2Key: string };
    } finally {
      clearTimeout(timer);
    }
  }
}
