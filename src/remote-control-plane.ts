/**
 * Remote Cloudflare Control Plane Client for DBShield
 * Syncs team SQL guardrail policies, forwards audit events, and submits/polls
 * destructive-SQL approval requests via https://shield.ritualdev.in.
 */

import { setDefaultResultOrder } from "node:dns";
import { existsSync, readFileSync } from "node:fs";
import { arch, homedir, hostname, platform } from "node:os";
import { join } from "node:path";
import type { DBShieldConfig } from "./types/index.js";

try {
  // Prefer IPv4 on dual-stack Windows/macOS hosts to avoid 10s+ happy-eyeballs timeouts
  setDefaultResultOrder("ipv4first");
} catch {
  // Ignore on runtimes that disallow overriding DNS order
}

export interface DbShieldCloudConfig {
  orgId: string;
  token: string;
  endpoint?: string;
}

export interface MdmEnrollmentRecord {
  orgId?: string;
  org?: string;
  token?: string;
  endpoint?: string;
}

export function getMdmEnrollmentPath(): string {
  if (process.env.RITUALDEV_MDM_PATH) {
    return process.env.RITUALDEV_MDM_PATH;
  }
  if (process.platform === "win32") {
    const programData = process.env.ProgramData || "C:\\ProgramData";
    return join(programData, "RitualDev", "enroll.json");
  }
  return "/etc/ritualdev/enroll.json";
}

function readJsonCredFile(filePath: string): MdmEnrollmentRecord | null {
  try {
    if (!existsSync(filePath)) return null;
    const raw = readFileSync(filePath, "utf8");
    return JSON.parse(raw) as MdmEnrollmentRecord;
  } catch {
    return null;
  }
}

export interface RemoteBreakGlassState {
  active: boolean;
  durationHours?: number;
  activatedBy?: string;
  reason?: string;
  activatedAt?: string;
  expiresAt?: string;
}

export interface RemoteDbShieldPolicy {
  orgId: string;
  safetyTier: "STRICT" | "MODERATE" | "PERMISSIVE";
  blockedOperations: string[];
  protectedTables: string[];
  requireApprovalForDdl: boolean;
  maxRowsUnfiltered: number;
  auditOnly?: boolean;
  enforcementMode?: "enforce" | "audit-only";
  breakGlass?: RemoteBreakGlassState;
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
  const envOrg =
    overrides?.orgId || process.env.DBSHIELD_ORG_ID || process.env.AGENTSHIELD_ORG_ID || "";
  const envToken =
    overrides?.token ||
    process.env.DBSHIELD_TOKEN ||
    process.env.AGENTSHIELD_TOKEN ||
    process.env.AGENTSHIELD_API_KEY ||
    "";
  const envEndpoint =
    overrides?.endpoint ||
    process.env.DBSHIELD_CONTROL_PLANE_URL ||
    process.env.AGENTSHIELD_ENDPOINT;

  if (envOrg.trim() && envToken.trim()) {
    return {
      orgId: envOrg.trim(),
      token: envToken.trim(),
      endpoint: (envEndpoint || "https://shield.ritualdev.in").replace(/\/$/, ""),
    };
  }

  // User-level AgentShield credentials fallback (~/.agentshield/credentials.json)
  const userCreds = readJsonCredFile(join(homedir(), ".agentshield", "credentials.json"));
  const userOrg = userCreds?.orgId || userCreds?.org || "";
  const userTok = userCreds?.token || "";
  if (userOrg.trim() && userTok.trim()) {
    return {
      orgId: userOrg.trim(),
      token: userTok.trim(),
      endpoint: (envEndpoint || userCreds?.endpoint || "https://shield.ritualdev.in").replace(
        /\/$/,
        "",
      ),
    };
  }

  // System-wide MDM enrollment fallback (/etc/ritualdev/enroll.json or %ProgramData%\RitualDev\enroll.json)
  const mdmCreds = readJsonCredFile(getMdmEnrollmentPath());
  const mdmOrg = mdmCreds?.orgId || mdmCreds?.org || "";
  const mdmTok = mdmCreds?.token || "";
  if (mdmOrg.trim() && mdmTok.trim()) {
    return {
      orgId: mdmOrg.trim(),
      token: mdmTok.trim(),
      endpoint: (envEndpoint || mdmCreds?.endpoint || "https://shield.ritualdev.in").replace(
        /\/$/,
        "",
      ),
    };
  }

  return null;
}

export function applyRemotePolicyToConfig(
  baseConfig: DBShieldConfig,
  policy: RemoteDbShieldPolicy,
): DBShieldConfig {
  const bg = policy.breakGlass;
  const bgNotExpired = !bg?.expiresAt || Date.parse(bg.expiresAt) > Date.now();
  const breakGlassActive = Boolean(
    (bg?.active && bgNotExpired) ||
      policy.auditOnly === true ||
      policy.enforcementMode === "audit-only",
  );

  if (breakGlassActive) {
    console.warn(
      `🚨 [DBShield Break-Glass] Audit-only override ACTIVE${bg?.expiresAt ? ` (expires ${bg.expiresAt})` : ""}. SQL violations will log and alert without blocking queries.`,
    );
    return {
      ...baseConfig,
      safetyTier: "PERMISSIVE",
      blockedOperations: Array.isArray(policy.blockedOperations)
        ? policy.blockedOperations.map((s) => s.toUpperCase())
        : [],
      protectedTables: Array.isArray(policy.protectedTables) ? policy.protectedTables : [],
      allowDestructiveDDL: true,
      requireApprovalForMutations: false,
      auditOnly: true,
      breakGlassActive: true,
    };
  }

  const mappedTier: DBShieldConfig["safetyTier"] =
    policy.safetyTier === "MODERATE" ? "BALANCED" : policy.safetyTier;
  const blockedOps = Array.isArray(policy.blockedOperations)
    ? policy.blockedOperations.map((s) => s.toUpperCase())
    : [];
  const blocksDestructiveDdl =
    blockedOps.includes("DROP") || blockedOps.includes("TRUNCATE") || blockedOps.includes("ALTER");

  const next: DBShieldConfig = {
    ...baseConfig,
    safetyTier: mappedTier,
    blockedOperations: blockedOps,
    protectedTables: Array.isArray(policy.protectedTables) ? policy.protectedTables : [],
    maxRowsPerRead:
      typeof policy.maxRowsUnfiltered === "number" && policy.maxRowsUnfiltered > 0
        ? Math.min(baseConfig.maxRowsPerRead, policy.maxRowsUnfiltered)
        : baseConfig.maxRowsPerRead,
    allowDestructiveDDL: blocksDestructiveDdl ? false : baseConfig.allowDestructiveDDL,
    requireApprovalForMutations: Boolean(policy.requireApprovalForDdl),
    auditOnly: false,
    breakGlassActive: false,
  };

  if (mappedTier === "STRICT") {
    next.maxRowsPerMutation = Math.min(next.maxRowsPerMutation, 1);
    next.blockUnindexedSeqScan = true;
    next.enforceConcurrentIndexCreation = true;
    next.requireIntentForSensitiveColumns = true;
  }

  return next;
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

  public async fetchPolicy(timeoutMs = 10000): Promise<RemoteDbShieldPolicy> {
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
    timeoutMs = 10000,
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
    timeoutMs = 10000,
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

  public async reportDiagnostic(
    event: {
      errorCode: string;
      summary: string;
      severity?: "info" | "warning" | "error" | "critical";
      cliVersion?: string;
      details?: Record<string, unknown>;
    },
    timeoutMs = 8000,
  ): Promise<boolean> {
    if (process.env.DBSHIELD_AIR_GAPPED === "1" || process.env.RITUAL_AIR_GAPPED === "1") {
      return false;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const host = hostname() || "unknown-host";
    try {
      const res = await fetch(`${this.cfg.endpoint}/api/v1/telemetry/diagnostics`, {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify({
          agentId: host
            .toLowerCase()
            .replace(/[^a-z0-9._-]/g, "-")
            .slice(0, 80),
          hostname: host,
          product: "dbshield",
          osPlatform: platform(),
          arch: arch(),
          cliVersion: event.cliVersion || "0.2.7",
          severity: event.severity || "error",
          errorCode: event.errorCode,
          summary: event.summary,
          details: event.details || {},
        }),
        signal: ctrl.signal,
      });
      return res.ok;
    } catch {
      return false;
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
    timeoutMs = 10000,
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

  public async waitForApproval(
    input: RemoteApprovalSubmission,
    options: { pollIntervalMs?: number; timeoutMs?: number } = {},
  ): Promise<RemoteApprovalStatus> {
    const submitted = await this.submitApproval(input);
    const pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 500);
    const timeoutMs = Math.max(pollIntervalMs, options.timeoutMs ?? 15000);
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      const current = await this.getApprovalStatus(submitted.id);
      if (current.status === "approved" || current.status === "rejected") {
        return current;
      }
      await new Promise((r) =>
        setTimeout(r, Math.min(pollIntervalMs, Math.max(10, deadline - Date.now()))),
      );
    }

    return {
      id: submitted.id,
      status: "pending",
      expiresAt: submitted.expiresAt,
    };
  }
}

export async function syncDbShieldCloudPolicy(
  baseConfig: DBShieldConfig,
  overrides?: Partial<DbShieldCloudConfig>,
  timeoutMs = 10000,
): Promise<{
  config: DBShieldConfig;
  cloudClient: DbShieldCloudClient | null;
  remotePolicy: RemoteDbShieldPolicy | null;
  syncError?: string;
}> {
  if (
    baseConfig.airGapped ||
    process.env.DBSHIELD_AIR_GAPPED === "1" ||
    process.env.RITUAL_AIR_GAPPED === "1"
  ) {
    return { config: baseConfig, cloudClient: null, remotePolicy: null };
  }

  const cloudCfg = loadDbShieldCloudConfig(overrides);
  if (!cloudCfg) {
    return { config: baseConfig, cloudClient: null, remotePolicy: null };
  }

  const cloudClient = new DbShieldCloudClient(cloudCfg);
  try {
    const remotePolicy = await cloudClient.fetchPolicy(timeoutMs);
    return {
      config: applyRemotePolicyToConfig(baseConfig, remotePolicy),
      cloudClient,
      remotePolicy,
    };
  } catch (err) {
    const syncError = err instanceof Error ? err.message : String(err);
    await cloudClient.reportDiagnostic({
      errorCode: "DBSHIELD_POLICY_SYNC_FAILED",
      summary: syncError,
      severity: "error",
    });
    return {
      config: baseConfig,
      cloudClient,
      remotePolicy: null,
      syncError,
    };
  }
}
