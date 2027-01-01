import { randomUUID } from "node:crypto";
import { getGlobalMetrics } from "../metrics/index.js";
import { type SharedStateStore, createConfiguredStateStore } from "../state/store.js";
import type { ApprovalRequest, RiskLevel, SqlOperationType } from "../types/index.js";

type ApprovalListener = (request: ApprovalRequest) => void;

export class ApprovalQueue {
  private requests: Map<string, ApprovalRequest> = new Map();
  private listeners: Set<ApprovalListener> = new Set();
  private resolvers: Map<string, (decision: "APPROVED" | "REJECTED") => void> = new Map();
  private readonly store: SharedStateStore;
  private readonly retentionSeconds: number;
  private readonly approvalsPending = getGlobalMetrics().approvalsPending;

  constructor(store?: SharedStateStore, retentionSeconds = 86400) {
    this.store = store ?? createConfiguredStateStore();
    this.retentionSeconds = retentionSeconds;
  }

  private persist(req: ApprovalRequest): void {
    void this.store
      .set(`approval:${req.id}`, JSON.stringify(req), this.retentionSeconds)
      .catch(() => {});
  }

  /**
   * Enqueue a new mutation query for live human review and approval.
   */
  public enqueue(data: {
    sql: string;
    operation: SqlOperationType;
    riskLevel: RiskLevel;
    riskScore: number;
    targetTables?: string[];
    piiRedacted?: boolean;
    agentId?: string;
    clientIp?: string;
  }): ApprovalRequest {
    const id = `appr_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const request: ApprovalRequest = {
      id,
      timestamp: new Date().toISOString(),
      agentId: data.agentId || "agent-runtime",
      clientIp: data.clientIp || "127.0.0.1",
      sql: data.sql,
      operation: data.operation,
      riskLevel: data.riskLevel,
      riskScore: data.riskScore,
      targetTables: data.targetTables || [],
      piiRedacted: data.piiRedacted ?? true,
      status: "PENDING",
    };

    this.requests.set(id, request);
    this.persist(request);
    this.notifyListeners(request);
    this.refreshPendingGauge();
    return request;
  }

  /**
   * Approve a pending mutation query.
   */
  public approve(id: string, reviewer = "Developer (Dashboard)"): boolean {
    if (typeof id !== "string" || !/^appr_[a-f0-9]{12}$/.test(id)) {
      return false;
    }

    const req = this.requests.get(id);
    if (!req || req.status !== "PENDING") {
      return false;
    }

    req.status = "APPROVED";
    req.decidedAt = new Date().toISOString();
    req.decidedBy = reviewer;

    const activeResolvers = Array.from(this.resolvers.keys());
    if (activeResolvers.includes(id)) {
      const resolver = this.resolvers.get(id);
      this.resolvers.delete(id);
      if (typeof resolver === "function") {
        resolver("APPROVED");
      }
    }

    this.notifyListeners(req);
    this.refreshPendingGauge();
    this.persist(req);
    return true;
  }

  /**
   * Reject a pending mutation query.
   */
  public reject(id: string, reviewer = "Developer (Dashboard)", reason?: string): boolean {
    if (typeof id !== "string" || !/^appr_[a-f0-9]{12}$/.test(id)) {
      return false;
    }

    const req = this.requests.get(id);
    if (!req || req.status !== "PENDING") {
      return false;
    }

    req.status = "REJECTED";
    req.decidedAt = new Date().toISOString();
    req.decidedBy = reviewer;
    req.reason = reason || "Rejected by developer in live approval feed";

    const activeResolvers = Array.from(this.resolvers.keys());
    if (activeResolvers.includes(id)) {
      const resolver = this.resolvers.get(id);
      this.resolvers.delete(id);
      if (typeof resolver === "function") {
        resolver("REJECTED");
      }
    }

    this.notifyListeners(req);
    this.refreshPendingGauge();
    this.persist(req);
    return true;
  }

  public get(id: string): ApprovalRequest | undefined {
    return this.requests.get(id);
  }

  public getPending(): ApprovalRequest[] {
    return Array.from(this.requests.values()).filter((r) => r.status === "PENDING");
  }

  public getAll(limit = 100): ApprovalRequest[] {
    return Array.from(this.requests.values())
      .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
      .slice(0, limit);
  }

  /**
   * Wait asynchronously for a human decision (or timeout).
   */
  public waitForDecision(
    id: string,
    timeoutMs = 30000,
  ): Promise<"APPROVED" | "REJECTED" | "TIMEOUT"> {
    const req = this.requests.get(id);
    if (!req) return Promise.resolve("REJECTED");
    if (req.status === "APPROVED") return Promise.resolve("APPROVED");
    if (req.status === "REJECTED") return Promise.resolve("REJECTED");

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.resolvers.delete(id);
        if (req.status === "PENDING") {
          req.status = "REJECTED";
          req.decidedAt = new Date().toISOString();
          req.decidedBy = "System Timeout";
          req.reason = `Approval timed out after ${timeoutMs}ms`;
          this.notifyListeners(req);
          this.refreshPendingGauge();
        }
        resolve("TIMEOUT");
      }, timeoutMs);

      this.resolvers.set(id, (decision) => {
        clearTimeout(timer);
        resolve(decision);
      });
    });
  }

  public subscribe(listener: ApprovalListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private refreshPendingGauge(): void {
    this.approvalsPending.set(this.getPending().length);
  }

  private notifyListeners(req: ApprovalRequest): void {
    for (const listener of this.listeners) {
      try {
        listener(req);
      } catch {
        // Safe dispatch
      }
    }
  }

  public async getAsync(id: string): Promise<ApprovalRequest | undefined> {
    const local = this.requests.get(id);
    if (local) return local;
    const raw = await this.store.get(`approval:${id}`);
    if (!raw) return undefined;
    const req = JSON.parse(raw) as ApprovalRequest;
    this.requests.set(id, req);
    return req;
  }

  public async getPendingAsync(): Promise<ApprovalRequest[]> {
    const stored = await this.store.listByPrefix("approval:");
    for (const item of stored) {
      const parsed = JSON.parse(item.value) as ApprovalRequest;
      if (!this.requests.has(parsed.id)) {
        this.requests.set(parsed.id, parsed);
      }
    }
    return this.getPending();
  }

  public async approveAsync(id: string, reviewer = "Developer (Dashboard)"): Promise<boolean> {
    if (!this.requests.has(id)) {
      await this.getAsync(id);
    }
    const ok = this.approve(id, reviewer);
    const updated = this.requests.get(id);
    if (ok && updated) {
      await this.store.set(`approval:${id}`, JSON.stringify(updated), this.retentionSeconds);
    }
    return ok;
  }

  public async rejectAsync(
    id: string,
    reviewer = "Developer (Dashboard)",
    reason?: string,
  ): Promise<boolean> {
    if (!this.requests.has(id)) {
      await this.getAsync(id);
    }
    const ok = this.reject(id, reviewer, reason);
    const updated = this.requests.get(id);
    if (ok && updated) {
      await this.store.set(`approval:${id}`, JSON.stringify(updated), this.retentionSeconds);
    }
    return ok;
  }

  public clear(): void {
    this.requests.clear();
    this.resolvers.clear();
    this.refreshPendingGauge();
  }
}
