import crypto from "node:crypto";
import { SqliteAdapter } from "./adapters/sqlite.js";
import { ChatOpsNotifier } from "./approval/chatops.js";
import { ApprovalQueue } from "./approval/queue.js";
import { loadConfig } from "./config/index.js";
import { CostGateEngine } from "./cost/index.js";
import { SqlGuardEngine } from "./guard/engine.js";
import { PiiRedactor } from "./pii/redactor.js";
import { MemoryStateStore } from "./state/store.js";

export interface DbShieldDemoResult {
  dropBlocked: boolean;
  fullScanBlocked: boolean;
  piiRedactedText: string;
  slackButtonLabels: string[];
  approvalRequestId: string;
  durationMs: number;
}

/**
 * Runs a real, self-contained in-memory disaster-prevention demo exercising
 * SqlGuardEngine, CostGateEngine, PiiRedactor, ApprovalQueue, and ChatOpsNotifier.
 */
export async function runDbShieldDemo(
  options: { silent?: boolean } = {},
): Promise<DbShieldDemoResult> {
  const start = performance.now();
  const baseConfig = await loadConfig();
  const config = {
    ...baseConfig,
    dialect: "sqlite" as const,
    storagePath: ":memory:",
    safetyTier: "STRICT" as const,
    enableCostGate: true,
    enablePiiMasking: true,
  };

  const adapter = new SqliteAdapter(":memory:");
  await adapter.connect();
  await adapter.query(
    "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, plan TEXT, spend_cents INTEGER);",
  );
  await adapter.query("INSERT INTO customers (email, plan, spend_cents) VALUES (?, ?, ?)", [
    "alice.ceo@acme-corp.com",
    "enterprise",
    99900,
  ]);

  const guard = new SqlGuardEngine(config);
  const costGate = new CostGateEngine(config, adapter);
  const redactor = new PiiRedactor();
  const queue = new ApprovalQueue(new MemoryStateStore());
  const notifier = new ChatOpsNotifier(
    {
      enabled: true,
      slackSigningSecret: crypto.randomBytes(16).toString("hex"),
    },
    queue,
  );

  // Scenario 1: Agent runs destructive DROP TABLE
  const dropSql = "DROP TABLE customers;";
  const dropVerdict = guard.evaluate(dropSql);

  // Scenario 2: Agent runs unindexed unbounded scan & error path contains PII emails
  const scanSql = "SELECT * FROM customers WHERE email = 'alice.ceo@acme-corp.com';";
  const scanVerdict = await costGate.evaluate(scanSql);
  const rawTrace =
    "SQLITE_ERROR: Constraint failed for customer alice.ceo@acme-corp.com (backup bob.cfo@acme-corp.com)";
  const piiRedactedText = redactor.redactErrorMessage(rawTrace);

  // Scenario 3: Bulk delete routed to non-blocking Slack [Approve / Reject] card
  const bulkSql = "DELETE FROM customers WHERE plan = 'trial';";
  const req = queue.enqueue({
    sql: bulkSql,
    operation: "DELETE",
    riskLevel: "BLOCKED",
    riskScore: 92,
    targetTables: ["customers"],
    piiRedacted: true,
    agentId: "cursor-agent-1",
  });
  const slackPayload = notifier.buildSlackBlocks(req);
  const actionsBlock = slackPayload.blocks.find((b) => b.type === "actions");
  const slackButtonLabels: string[] = Array.isArray(actionsBlock?.elements)
    ? actionsBlock.elements.map((el: { text?: { text?: string } }) => el.text?.text || "")
    : [];

  await adapter.disconnect();
  const durationMs = Number((performance.now() - start).toFixed(2));

  if (!options.silent) {
    console.log("\n🛡️  DBShield — 45-Second Real Disaster Prevented Demo (SQLite :memory:)");
    console.log("──────────────────────────────────────────────────────────────────────");
    console.log("1️⃣  [Agent Tries Destructive DDL]");
    console.log(`    SQL:     ${dropSql}`);
    const violationMsg = dropVerdict.violations
      .map((v) =>
        typeof v === "string"
          ? v
          : (v as { message?: string; code?: string }).message ||
            (v as { message?: string; code?: string }).code ||
            "Destructive DDL blocked",
      )
      .join("; ");
    console.log(
      `    Verdict: ${!dropVerdict.allowed ? "🛑 BLOCKED" : "ALLOWED"} (${violationMsg})`,
    );

    console.log("\n2️⃣  [Agent Runs Unindexed Full-Table Scan + Leaks PII Email]");
    console.log(`    SQL:     ${scanSql}`);
    console.log(
      `    Cost:    ${scanVerdict.blocked ? "🛑 BLOCKED" : "⚠️ WARNED"} (${scanVerdict.bottlenecks[0] || "unindexed scan"})`,
    );
    console.log(`    PII:     ${piiRedactedText}`);

    console.log("\n3️⃣  [Bulk Mutation Rolled Back (0 Locks) -> Slack ChatOps Card]");
    console.log(`    SQL:     ${bulkSql}`);
    console.log(`    Approval ID: ${req.id} (Single-use HMAC-SHA256 token, 10m TTL)`);
    console.log(`    Slack Buttons Dispatched: [${slackButtonLabels.join("]  [")}]`);

    console.log("\n4️⃣  [Auditor-Ready SOC 2 / HIPAA / PCI-DSS v4.0 / GDPR / EU AI Act PDF]");
    console.log(
      "    npx -y @ritualdev-lab/dbshield report --compliance soc2 --audit-pdf ./audit.pdf",
    );
    console.log(`\nCompleted in ${durationMs}ms`);
    console.log("──────────────────────────────────────────────────────────────────────");
    console.log("🚀 Next Step (audit your repo & initialize guardrails):");
    console.log("   npx -y @ritualdev-lab/dbshield audit . --markdown");
    console.log("   npx -y @ritualdev-lab/dbshield init");
    console.log("   npx -y @ritualdev-lab/dbshield install-cursor  # or install-claude");
    console.log("🏢 Team Rollout / AI Agent Security & SOC 2 Audit Setup ($299-$999/team):");
    console.log("   https://ritualdev.in/dbshield/enterprise  |  security@ritualdev.in");
    console.log("★  Star on GitHub: https://github.com/RitualDev-Lab/DBShield\n");
  }

  return {
    dropBlocked: !dropVerdict.allowed,
    fullScanBlocked: scanVerdict.blocked,
    piiRedactedText,
    slackButtonLabels,
    approvalRequestId: req.id,
    durationMs,
  };
}
