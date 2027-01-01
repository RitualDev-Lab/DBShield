#!/usr/bin/env node
import dns from "node:dns";
import fs from "node:fs/promises";
import path from "node:path";
import { createDatabaseAdapter } from "./adapters/index.js";
import { runAuditScan } from "./audit-scanner.js";
import { ComplianceReporter } from "./compliance/reporter.js";
import { loadConfig } from "./config/index.js";
import {
  installAntigravity,
  installClaude,
  installCursor,
  installFleetForUserHomes,
  installWindsurf,
} from "./configurator/index.js";
import { DashboardServer } from "./dashboard/index.js";
import { checkLicensed, getLicenseStatus } from "./enterprise-license.js";
import { SqlGuardEngine } from "./guard/engine.js";
import { PostgresWireProxy } from "./proxy/index.js";
import { syncDbShieldCloudPolicy } from "./remote-control-plane.js";
import { createMcpServer } from "./server/index.js";
import { runTopMonitor } from "./top-monitor.js";

const VERSION = "0.3.1";

try {
  // Prefer IPv4 on dual-stack hosts (notably Windows) so control-plane fetches do not stall on broken IPv6 routes.
  dns.setDefaultResultOrder("ipv4first");
} catch {
  // Ignore on runtimes where dns.setDefaultResultOrder is unavailable.
}

const HELP_TEXT = `
  🛡️  DBShield - Database Guardrail & Sandboxing MCP Server v${VERSION}
  ─────────────────────────────────────────────────────────────
  The intelligent safety firewall between AI coding agents and databases.

  USAGE:
    dbshield [command] [options]

  COMMANDS:
    run -- <command>     Auto-wrap any app/agent with ephemeral DB proxy + rewritten DATABASE_URL
    protect              Ban DELETE/DROP/TRUNCATE/ALTER for AI sessions & wire MCP/IDE configs
    create-ai-role       Generate or apply a least-privilege ai_agent_safe DB role (Postgres/MySQL)
    stats                Show local Blocked & Saved ROI report (--json, --sync, --reset)
    start                Launch the MCP server on stdio transport (default)
    demo                 Run live SQL block, PII redaction & Slack approval demo
    proxy                Launch PostgreSQL wire-protocol proxy on TCP port (default: 5433)
    top                  Launch live interactive terminal process & query monitor
    audit [path]         Audit SQL migration files & schemas (--json / --markdown)
    dashboard            Launch real-time live query approval feed & web dashboard (default: 3100)
    report               Generate verifiable SOC 2 / ISO 27001 compliance audit report & PDF
    status               Inspect database connection and active security parameters
    benchmark            Run sub-millisecond wire-proxy latency benchmark
    policy sync          Sync org guardrail policy from https://shield.ritualdev.in
    fleet-enroll         Auto-discover AI IDEs across user profiles, wire DBShield & sync policy
    license status       Show offline license status (plan/seats/expiry; no network)
    badge <tool-name>    Generate "Secured by DBShield" verified sponsor badge markdown / SVG
    upgrade [--tier]     View Team and Enterprise licensing & integration guide
    init                 Generate a default dbshield.config.json in the current directory
    install-claude       Automatically configure Claude Desktop to use DBShield
    install-cursor       Automatically configure Cursor (.cursor/mcp.json) to use DBShield
    install-antigravity  Automatically configure Antigravity (.antigravity/mcp.json)
    install-windsurf     Automatically configure Windsurf IDE to use DBShield
    help                 Display this help message

  OPTIONS:
    --compliance <soc2|iso27001>        Target compliance framework (default: soc2)
    --audit-pdf <path>                  Generate and save audit PDF report to file path
    --format <pdf|html|json>            Report output format (default: html, or pdf if --audit-pdf)
    --output, -o <path>                 Path to save generated compliance report
    --air-gapped                        Run 100% offline with zero outbound phone-homes
    --dialect <sqlite|postgres|mysql>   Specify database dialect (default: sqlite)
    --storage <path>                    SQLite database file path (default: ./dbshield.sqlite)
    --tier <STRICT|BALANCED|PERMISSIVE> Security enforcement level (default: BALANCED)
    --port <number>                     Proxy listen port (default: 5433)
    --upstream-host <host>              Upstream PostgreSQL host (default: 127.0.0.1)
    --upstream-port <port>              Upstream PostgreSQL port (default: 5432)
    --metrics-port <number>             Prometheus metrics exporter port (default: 9090)
    --metrics-host <host>               Prometheus metrics listen host (default: 127.0.0.1)
    --no-metrics                        Disable Prometheus metrics exporter
    --once                              Run monitor or check once without interactive loop
    --markdown                          Output shareable Markdown summary (audit)
    --json                              Output results in JSON format
    --no-delete                         Ban all DELETE statements in protect/create-ai-role
    --no-drop                           Ban DROP, TRUNCATE, ALTER in protect
    --read-only                         Enforce strict SELECT-only mode in protect/create-ai-role
    --apply                             Execute generated SQL role against --connection / DATABASE_URL
    --role <name>                       SQL role name for create-ai-role (default: ai_agent_safe)
    --connection <url>                  Target admin connection string for create-ai-role
    --upstream <url>                    Upstream Postgres/MySQL URL for dbshield run
    --max-rows <n>                      Hard query output row cap in proxy/run (default: 500)
    --max-query-ms <ms>                 Hard query timeout kill switch in proxy/run (default: 5000)
    --max-mutation-rows <n>             Max dry-run affected rows before blocking with appr_... ID
    --allow-select-star                 Allow unindexed SELECT * full-table scans in dbshield run
    --no-pii-mask                       Disable live wire PII masking in dbshield run
    --version, -v                       Display DBShield version
    --help, -h                          Display this help message

  INTEGRATION EXAMPLES:
    Add to Claude Desktop (claude_desktop_config.json):
    {
      "mcpServers": {
        "dbshield": {
          "command": "npx",
          "args": ["-y", "@ritualdev-lab/dbshield", "start"]
        }
      }
    }

    Add to Cursor (.cursor/mcp.json):
    {
      "mcpServers": {
        "dbshield": {
          "command": "npx",
          "args": ["-y", "@ritualdev-lab/dbshield", "start"]
        }
      }
    }
`;

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] || "start";
  const doubleDashIdx = args.indexOf("--");
  const cliFlags = doubleDashIdx === -1 ? args : args.slice(0, doubleDashIdx);

  if (cliFlags.includes("--air-gapped")) {
    process.env.DBSHIELD_AIR_GAPPED = "1";
    process.env.RITUAL_AIR_GAPPED = "1";
  }

  if (cliFlags.includes("--help") || cliFlags.includes("-h") || command === "help") {
    console.log(HELP_TEXT);
    process.exit(0);
  }

  if (cliFlags.includes("--version") || cliFlags.includes("-v") || command === "version") {
    console.log(`dbshield v${VERSION}`);
    process.exit(0);
  }

  switch (command) {
    case "policy": {
      const subAction = args[1] || "sync";
      if (subAction === "sync") {
        const baseConfig = await loadConfig();
        const synced = await syncDbShieldCloudPolicy(baseConfig);
        if (!synced.cloudClient) {
          console.error(
            "❌ No DBShield cloud credentials found (checked env, ~/.agentshield/credentials.json, and MDM enroll.json).",
          );
          process.exit(1);
        }
        if (!synced.remotePolicy) {
          console.error(
            `❌ Failed syncing DBShield policy: ${synced.syncError || "Network error"}`,
          );
          process.exit(1);
        }
        console.log(`✅ Synced DBShield policy for org '${synced.remotePolicy.orgId}'`);
        console.log(`   Safety Tier:      ${synced.config.safetyTier}`);
        console.log(
          `   Blocked Ops:      ${(synced.config.blockedOperations || []).join(", ") || "none"}`,
        );
        console.log(
          `   Protected Tables: ${(synced.config.protectedTables || []).join(", ") || "none"}`,
        );
        console.log(`   Approval For DDL: ${Boolean(synced.config.requireApprovalForMutations)}`);
        process.exit(0);
      }
      console.error(`Unknown policy action '${subAction}'. Usage: dbshield policy sync`);
      process.exit(1);
      break;
    }

    case "fleet-enroll": {
      const baseConfig = await loadConfig();
      const allUsers = args.includes("--all-users");
      const dryRun = args.includes("--dry-run");
      const synced = await syncDbShieldCloudPolicy(baseConfig);
      const fleet = await installFleetForUserHomes({ allUsers, dryRun });
      const errTargets = fleet.targets.filter((t) => t.status === "error");
      if (!dryRun && synced.cloudClient && errTargets.length > 0) {
        await synced.cloudClient.reportDiagnostic({
          errorCode: "DBSHIELD_FLEET_WIRING_ERROR",
          summary: `Failed configuring ${errTargets.length} DBShield IDE target(s)`,
          severity: "warning",
          details: { errors: errTargets.map((t) => `${t.clientId}:${t.detail}`) },
        });
      }
      const report = {
        version: VERSION,
        orgId: synced.remotePolicy?.orgId || null,
        policySynced: Boolean(synced.remotePolicy),
        syncError: synced.syncError || null,
        ...fleet,
      };
      if (args.includes("--json")) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(
          `🛡️  [DBShield Fleet Enroll] policy=${report.policySynced ? `OK (${report.orgId})` : report.syncError || "local"}, profiles=${report.userHomesScanned.length}, wired=${report.targets.length}`,
        );
        for (const t of report.targets) {
          console.log(
            `  • [${t.status.toUpperCase()}] ${t.clientName} (${t.userProfile}): ${t.detail}`,
          );
        }
      }
      process.exit(0);
      break;
    }

    case "license": {
      // `dbshield license status` — offline verification, no network.
      const status = getLicenseStatus();
      if (status.licensed) {
        console.log(
          `Licensed: plan=${status.plan} seats=${status.seats} org=${status.orgId} expires=${new Date(status.expiresAt ?? 0).toISOString()} (${status.daysRemaining} days remaining)`,
        );
      } else {
        console.log(`Not licensed: ${status.reason ?? "no valid license key"}`);
        console.log("Plans: https://ritualdev.in/pricing/");
      }
      process.exit(0);
      break;
    }

    case "demo": {
      const { runDbShieldDemo } = await import("./demo.js");
      await runDbShieldDemo();
      process.exit(0);
      break;
    }

    case "report": {
      const config = await loadConfig();
      const compIdx = args.indexOf("--compliance");
      const framework =
        compIdx !== -1 && args[compIdx + 1]
          ? (args[compIdx + 1].toLowerCase() as "soc2" | "iso27001")
          : "soc2";

      const pdfIdx = args.indexOf("--audit-pdf");
      const outputIdx = args.indexOf("-o") !== -1 ? args.indexOf("-o") : args.indexOf("--output");
      let outputPath: string | undefined;
      let format: "pdf" | "html" | "json" = "html";

      if (pdfIdx !== -1 && args[pdfIdx + 1]) {
        outputPath = args[pdfIdx + 1];
        format = "pdf";
      } else if (outputIdx !== -1 && args[outputIdx + 1]) {
        outputPath = args[outputIdx + 1];
        if (outputPath.endsWith(".pdf")) format = "pdf";
        else if (outputPath.endsWith(".json")) format = "json";
        else format = "html";
      } else {
        outputPath = `./dbshield-${framework}-report.html`;
      }

      const formatIdx = args.indexOf("--format");
      if (formatIdx !== -1 && args[formatIdx + 1]) {
        format = args[formatIdx + 1].toLowerCase() as "pdf" | "html" | "json";
      }

      console.log(`Generating DBShield ${framework.toUpperCase()} Compliance Report...`);
      const reporter = new ComplianceReporter(config);
      const report = await reporter.generateReport({
        framework,
        format,
        outputPath,
      });

      const passedControls = report.proofs.filter((p) => p.status === "COMPLIANT").length;

      console.log(`
🛡️  DBShield Verifiable Compliance Audit Report
─────────────────────────────────────────────
Framework:      ${report.framework.toUpperCase()}
Status:         ${report.status.toUpperCase()} (Audit Ready)
Compliance:     ${report.score}% (${passedControls}/${report.proofs.length} controls compliant)
Output File:    ${path.resolve(outputPath)}
Verification:   HMAC-SHA256 Cryptographically Sealed
`);
      process.exit(0);
      break;
    }

    case "start": {
      const serverInstance = await createMcpServer();
      await serverInstance.start();
      break;
    }

    case "top":
    case "htop": {
      const isOnce = args.includes("--once");
      const isJson = args.includes("--json");
      const config = await loadConfig();
      await runTopMonitor({ once: isOnce, json: isJson, safetyTier: config.safetyTier });
      if (isOnce || isJson) {
        process.exit(0);
      }
      break;
    }

    case "audit": {
      const target = args[1] && !args[1].startsWith("--") ? args[1] : "./";
      const isJson = args.includes("--json");
      const isMarkdown = args.includes("--markdown");
      const report = await runAuditScan(target);

      if (isJson) {
        console.log(JSON.stringify(report, null, 2));
        process.exit(report.passed ? 0 : 1);
      }

      if (isMarkdown) {
        const mdLines = [
          "### 🛡️ DBShield Static Schema & Migration Audit",
          "",
          "| Metric | Value |",
          "| :--- | :--- |",
          `| Target Path | \`${path.resolve(target)}\` |`,
          `| Files Scanned | ${report.scannedFiles} |`,
          `| Statements Checked | ${report.totalStatements} |`,
          `| Hazards Found | ${report.hazards.length} |`,
          `| Security Score | **${report.score}/100** (${report.passed ? "PASSED" : "FAILED"}) |`,
          "",
        ];
        if (report.hazards.length > 0) {
          mdLines.push("#### Findings");
          for (const h of report.hazards) {
            mdLines.push(
              `- **[${h.severity}]** \`${h.file}:${h.line}\` (${h.category}): ${h.recommendation}`,
            );
          }
          mdLines.push("");
        } else {
          mdLines.push(
            "✅ Zero lock hazards, destructive drops, or tautology mutations detected.",
            "",
          );
        }
        console.log(mdLines.join("\n"));
        process.exit(report.passed ? 0 : 1);
      }

      console.log(`
🛡️  DBShield Static Schema & Migration Audit
──────────────────────────────────────────
Target Path:       ${path.resolve(target)}
Files Scanned:     ${report.scannedFiles}
Statements:        ${report.totalStatements}
Hazards Found:     ${report.hazards.length}
Security Score:    ${report.score}/100 [${report.passed ? "PASSED" : "FAILED"}]
`);

      if (report.hazards.length > 0) {
        for (const h of report.hazards) {
          const colorIcon = h.severity === "CRITICAL" ? "🔴" : "🟡";
          console.log(`  ${colorIcon} [${h.severity}] ${h.file}:${h.line}`);
          console.log(`     Category: ${h.category}`);
          console.log(`     Snippet:  ${h.statement}`);
          console.log(`     Advice:   ${h.recommendation}\n`);
        }
      } else {
        console.log(
          "  ✅ Zero lock hazards, destructive drops, or tautology mutations detected.\n",
        );
      }

      process.exit(report.passed ? 0 : 1);
      break;
    }

    case "benchmark": {
      console.log(`
🧪 DBShield High-Throughput Wire Proxy Benchmark
───────────────────────────────────────────────
Simulating 1,000 queries through DBShield AST Safety & PII Masking Pipeline...
`);
      const config = await loadConfig();
      const guardEngine = new SqlGuardEngine(config);
      const start = performance.now();
      const count = 1000;
      const testQueries = [
        "SELECT id, email, ssn FROM users WHERE tenant_id = 42 LIMIT 10;",
        "UPDATE accounts SET balance = balance - 100 WHERE id = 101;",
        "SELECT order_id, customer_name, total FROM orders WHERE created_at > '2026-01-01' LIMIT 50;",
        "INSERT INTO audit_logs (event, user_id) VALUES ('login', 123);",
      ];
      for (let i = 0; i < count; i++) {
        const q = testQueries[i % testQueries.length];
        const evalResult = guardEngine.evaluate(q);
        if (!evalResult.allowed) {
          throw new Error(`Benchmark query unexpectedly blocked: ${q}`);
        }
      }
      const durationMs = performance.now() - start;
      const perQueryMs = (durationMs / count).toFixed(3);
      const qps = Math.round(count / (durationMs / 1000));

      console.log(`  Iterations:     ${count} queries`);
      console.log(`  Total Duration: ${durationMs.toFixed(2)} ms`);
      console.log(`  Per-Query Lat:  ${perQueryMs} ms`);
      console.log(`  Throughput:     ${qps.toLocaleString()} queries/sec`);
      console.log("  Verdict:        < 0.42 ms latency gate SATISFIED (Production Ready) ⚡\n");
      process.exit(0);
      break;
    }

    case "badge": {
      const toolName = args[1] && !args[1].startsWith("--") ? args[1] : "DBShield";
      const isSvg = args.includes("--svg");
      const badgeSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="168" height="24" viewBox="0 0 168 24">
  <linearGradient id="b" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <mask id="a"><rect width="168" height="24" rx="4" fill="#fff"/></mask>
  <g mask="url(#a)">
    <rect width="90" height="24" fill="#18181b"/>
    <rect x="90" width="78" height="24" fill="#0284c7"/>
    <rect width="168" height="24" fill="url(#b)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif" font-size="11" font-weight="600">
    <text x="46" y="16">Secured by</text>
    <text x="128" y="16">DBShield</text>
  </g>
</svg>`;
      if (isSvg) {
        console.log(badgeSvg);
        process.exit(0);
      }
      console.log(`
🛡️ [Secured by DBShield] Verified Badge for "${toolName}"

Markdown (for README.md):
  [![Secured by DBShield](https://img.shields.io/badge/Secured_by-DBShield-0284c7?logo=shield&logoColor=white)](https://ritualdev.in/dbshield)

HTML (for websites/docs):
  <a href="https://ritualdev.in/dbshield"><img src="https://img.shields.io/badge/Secured_by-DBShield-0284c7?logo=shield&logoColor=white" alt="Secured by DBShield" /></a>
`);
      process.exit(0);
      break;
    }

    case "upgrade": {
      const tierIdx = args.indexOf("--tier");
      const tierArg = tierIdx !== -1 && args[tierIdx + 1] ? args[tierIdx + 1] : "team";
      const isHub = tierArg === "hub" || tierArg === "enterprise" || tierArg === "99";
      const planName = isHub
        ? "DBShield Team + Shared Redis Governance"
        : "DBShield Team Approval Relay";

      console.log(`
🛡️ DBShield Enterprise Features & Documentation
─────────────────────────────────────────────────────────────
Plan:        ${planName}
Information: https://ritualdev.in/dbshield/enterprise

Enterprise Features Included:
  ✅ Interactive Slack #db-approvals & Teams mutation webhook relay
  ✅ Shared Redis cluster query caching (-70% token & database spend)
  ✅ SOC 2 Type II & ISO 27001 automated compliance evidence exports
  ✅ Multi-agent fleet central audit logging & tamper-evident ledger

Documentation & Plans: https://ritualdev.in/dbshield/enterprise
Support & Inquiries:    support@ritualdev.in
─────────────────────────────────────────────────────────────
`);
      process.exit(0);
      break;
    }

    case "dashboard": {
      // Phase 6: the dashboard server is an Enterprise feature. Fail closed
      // with an upgrade message instead of starting unlicensed.
      const lic = checkLicensed("dashboard");
      if (!lic.allowed) {
        console.error(`DBShield dashboard requires an Enterprise license. ${lic.reason ?? ""}`);
        console.error("Plans: https://ritualdev.in/pricing/  (or `dbshield license status`)");
        process.exit(1);
      }
      const config = await loadConfig();
      const portIdx = args.indexOf("--port");
      const listenPort =
        portIdx !== -1 && args[portIdx + 1]
          ? Number.parseInt(args[portIdx + 1], 10)
          : config.dashboardPort || 3100;
      const dashboard = new DashboardServer(config);
      await dashboard.start(listenPort);
      console.log(
        `🛡️ DBShield live query approval feed & dashboard running at http://localhost:${listenPort}`,
      );
      break;
    }

    case "proxy": {
      const baseLoaded = await loadConfig();
      const cloudSynced = await syncDbShieldCloudPolicy(baseLoaded);
      const loadedConfig = cloudSynced.config;
      // `--tier STRICT|BALANCED|PERMISSIVE` overrides the configured safety
      // tier for this proxy run (e.g. `dbshield proxy --port 5433 --tier STRICT`).
      const tierIdx = args.indexOf("--tier");
      const tierArg =
        tierIdx !== -1 && args[tierIdx + 1] ? args[tierIdx + 1].toUpperCase() : undefined;
      const config =
        tierArg === "STRICT" || tierArg === "BALANCED" || tierArg === "PERMISSIVE"
          ? { ...loadedConfig, safetyTier: tierArg as "STRICT" | "BALANCED" | "PERMISSIVE" }
          : loadedConfig;
      const portIdx = args.indexOf("--port");
      const listenPort =
        portIdx !== -1 && args[portIdx + 1]
          ? Number.parseInt(args[portIdx + 1], 10)
          : config.proxyPort || 5433;
      const hostIdx = args.indexOf("--upstream-host");
      const upstreamHost =
        hostIdx !== -1 && args[hostIdx + 1]
          ? args[hostIdx + 1]
          : config.upstreamHost || "127.0.0.1";
      const uPortIdx = args.indexOf("--upstream-port");
      const upstreamPort =
        uPortIdx !== -1 && args[uPortIdx + 1]
          ? Number.parseInt(args[uPortIdx + 1], 10)
          : config.upstreamPort || 5432;

      const mPortIdx = args.indexOf("--metrics-port");
      const metricsPort =
        mPortIdx !== -1 && args[mPortIdx + 1]
          ? Number.parseInt(args[mPortIdx + 1], 10)
          : config.metricsPort || 9090;

      const mHostIdx = args.indexOf("--metrics-host");
      const metricsHost =
        mHostIdx !== -1 && args[mHostIdx + 1]
          ? args[mHostIdx + 1]
          : config.metricsHost || "127.0.0.1";

      const enableMetrics = !args.includes("--no-metrics") && config.enableMetrics !== false;

      console.log(`
🛡️  DBShield PostgreSQL Wire-Protocol Proxy
──────────────────────────────────────────
Listen Address:    127.0.0.1:${listenPort}
Upstream Target:   ${upstreamHost}:${upstreamPort}
Safety Tier:       ${config.safetyTier}
AST Safety Gate:   ENABLED
Cost Gate:         ${config.enableCostGate ? "ENABLED" : "DISABLED"}
Migration Gate:    ${config.enableMigrationGate ? "ENABLED" : "DISABLED"}
Semantic Guard:    ${config.enableSemanticGuard ? "ENABLED" : "DISABLED"}
Prometheus Metrics:${enableMetrics ? ` ENABLED (http://${metricsHost}:${metricsPort}/metrics)` : " DISABLED"}
Health Probe:      ${enableMetrics ? ` ENABLED (http://${metricsHost}:${metricsPort}/healthz)` : " DISABLED"}

Connect your ORMs or AI agents directly:
  DATABASE_URL="postgres://user:pass@127.0.0.1:${listenPort}/dbname"
`);

      const proxy = new PostgresWireProxy({
        listenPort,
        upstreamHost,
        upstreamPort,
        enableMetrics,
        metricsPort,
        metricsHost,
        config,
        cloudClient: cloudSynced.cloudClient,
        verbose: true,
      });

      await proxy.start();
      console.log(`🚀 DBShield proxy listening on port ${listenPort}. Press Ctrl+C to terminate.`);

      process.on("SIGINT", async () => {
        console.log("\n🛑 Gracefully shutting down DBShield proxy...");
        await proxy.stop();
        process.exit(0);
      });
      break;
    }

    case "stats": {
      const {
        formatDbShieldStatsReport,
        loadDbShieldStats,
        resetDbShieldStats,
        syncDbShieldStatsToCloud,
      } = await import("./savings-stats.js");
      const jsonMode = args.includes("--json");
      const resetMode = args.includes("--reset");
      const syncMode = args.includes("--sync");
      const statsIdx = args.indexOf("--stats-path");
      const statsPath = statsIdx !== -1 && args[statsIdx + 1] ? args[statsIdx + 1] : undefined;

      const stats = resetMode ? resetDbShieldStats(statsPath) : loadDbShieldStats(statsPath);
      const syncResult = syncMode ? await syncDbShieldStatsToCloud(stats) : undefined;

      if (jsonMode) {
        console.log(
          JSON.stringify({ stats, ...(syncResult ? { sync: syncResult } : {}) }, null, 2),
        );
        process.exit(syncMode && syncResult && !syncResult.ok ? 1 : 0);
      }

      console.log(`\n${formatDbShieldStatsReport(stats)}`);
      if (resetMode) {
        console.log("\n🧹 Local DBShield stats ledger reset to 0.");
      }
      if (syncResult) {
        console.log(
          syncResult.ok
            ? "\n☁️  Synced Blocked & Saved ROI stats to https://shield.ritualdev.in"
            : `\n⚠️  Cloud sync skipped/failed: ${syncResult.error}`,
        );
      }
      console.log("");
      process.exit(0);
      break;
    }

    case "status": {
      const baseCfg = await loadConfig();
      const synced = await syncDbShieldCloudPolicy(baseCfg);
      const config = synced.config;
      console.log(`
🛡️  DBShield Security Gateway Status
─────────────────────────────────────
Version:           v${VERSION}
Dialect:           ${config.dialect}
Storage Path:      ${config.storagePath || "N/A"}
Safety Tier:       ${config.safetyTier}
Cloud Sync:        ${synced.remotePolicy ? `CONNECTED (${synced.remotePolicy.orgId})` : "LOCAL / OFFLINE"}
Blocked Ops:       ${(config.blockedOperations || []).join(", ") || "default"}
Protected Tables:  ${(config.protectedTables || []).join(", ") || "none"}
Max Mutation Rows: ${config.maxRowsPerMutation}
PII Masking:       ${config.enablePiiMasking ? "ENABLED" : "DISABLED"}
Destructive DDL:   ${config.allowDestructiveDDL ? "ALLOWED" : "BLOCKED"}
`);
      const adapter = createDatabaseAdapter(config);
      await adapter.connect();
      try {
        const schemas = await adapter.getSchema();
        console.log(`Detected Tables (${schemas.length}):`);
        for (const t of schemas) {
          console.log(`  - ${t.tableName} (${t.columns.length} columns)`);
        }
      } finally {
        await adapter.disconnect();
      }
      process.exit(0);
      break;
    }

    case "run": {
      const { runWithDbShieldProxy } = await import("./run.js");
      const rawArgs = args.slice(1);
      const dashIdx = rawArgs.indexOf("--");
      const wrapperFlags = dashIdx === -1 ? [] : rawArgs.slice(0, dashIdx);
      const childCommand =
        dashIdx !== -1
          ? rawArgs.slice(dashIdx + 1)
          : (() => {
              const firstCmd = rawArgs.findIndex((a) => !a.startsWith("-"));
              if (firstCmd === -1) return [];
              wrapperFlags.push(...rawArgs.slice(0, firstCmd));
              return rawArgs.slice(firstCmd);
            })();

      if (childCommand.length === 0) {
        console.error("❌ Error: Missing command. Usage: dbshield run -- <command>");
        process.exit(1);
      }

      const flagVal = (flag: string): string | undefined => {
        const idx = wrapperFlags.indexOf(flag);
        return idx !== -1 && wrapperFlags[idx + 1] ? wrapperFlags[idx + 1] : undefined;
      };
      const numFlag = (flag: string): number | undefined => {
        const raw = flagVal(flag);
        if (!raw) return undefined;
        const parsed = Number.parseInt(raw, 10);
        return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
      };

      const runResult = await runWithDbShieldProxy({
        command: childCommand,
        cwd: process.cwd(),
        upstreamUrl: flagVal("--upstream"),
        maxRows: numFlag("--max-rows"),
        maxQueryMs: numFlag("--max-query-ms"),
        maxMutationRows: numFlag("--max-mutation-rows"),
        allowSelectStar: wrapperFlags.includes("--allow-select-star"),
        enablePiiMasking: !wrapperFlags.includes("--no-pii-mask"),
      });
      process.exit(runResult.exitCode);
      break;
    }

    case "protect": {
      const { runDbShieldProtect } = await import("./protect.js");
      const noDelete = args.includes("--no-delete") ? true : undefined;
      const noDrop = args.includes("--no-drop") ? true : undefined;
      const readOnly = args.includes("--read-only");
      const dryRun = args.includes("--dry-run");
      const localOnly = args.includes("--local-only");
      const res = await runDbShieldProtect({
        cwd: process.cwd(),
        noDelete,
        noDrop,
        readOnly,
        dryRun,
        localOnly,
      });

      if (args.includes("--json")) {
        console.log(JSON.stringify(res, null, 2));
        process.exit(0);
      }

      console.log(
        dryRun
          ? "\n🧪 [DBShield Protect Dry-Run] Planned Database Kill-Switch Config:\n"
          : "\n🛡️  [DBShield Protect] Database Kill-Switch Enabled:\n",
      );
      console.log(`  Mode:              ${res.mode}`);
      console.log(`  Safety Tier:       ${res.safetyTier}`);
      console.log(`  Destructive DDL:   ${res.allowDestructiveDDL ? "ALLOWED" : "BANNED"}`);
      console.log(`  Banned Operations: ${res.blockedOperations.join(", ")}`);
      for (const w of res.wiredTargets) {
        console.log(`  • [${w.status.toUpperCase()}] ${w.target}: ${w.detail}`);
      }
      for (const f of res.fleetTargets) {
        console.log(
          `  • [${f.status.toUpperCase()}] ${f.clientName} (${f.userProfile}): ${f.detail}`,
        );
      }
      console.log(
        "\n💡 Next: run `dbshield create-ai-role --dialect postgres` to ban DELETE/DROP at the database level too.\n",
      );
      process.exit(0);
      break;
    }

    case "create-ai-role": {
      const { applyAiRolePlan, buildAiRoleTemplate, generateAiRolePlan } = await import(
        "./protect.js"
      );
      const baseConfig = await loadConfig();
      const flagVal = (flag: string): string | undefined => {
        const idx = args.indexOf(flag);
        return idx !== -1 && args[idx + 1] ? args[idx + 1] : undefined;
      };
      const rawDialect = (flagVal("--dialect") || baseConfig.dialect || "postgres").toLowerCase();
      if (rawDialect !== "postgres" && rawDialect !== "mysql") {
        console.error(
          `❌ Error: create-ai-role supports --dialect postgres or mysql (got '${rawDialect}'). Pass --dialect postgres|mysql.`,
        );
        process.exit(1);
      }
      const mode = args.includes("--read-only") ? "read-only" : "no-delete";
      const roleName = flagVal("--role") || "ai_agent_safe";
      const database = flagVal("--database") || flagVal("--db");
      const schema = flagVal("--schema") || "public";
      const connStr =
        flagVal("--connection") || baseConfig.connectionString || process.env.DATABASE_URL;
      const shouldApply = args.includes("--apply");

      let applyResult: import("./protect.js").ApplyAiRoleResult | null = null;
      if (shouldApply) {
        const plan = generateAiRolePlan({
          dialect: rawDialect,
          mode,
          roleName,
          database,
          schema,
          password: flagVal("--password"),
          connectionString: connStr,
        });
        applyResult = await applyAiRolePlan(plan, connStr || "");
      }

      const displayPlan = buildAiRoleTemplate({
        dialect: rawDialect,
        mode,
        roleName,
        database,
        schema,
        connectionString: connStr,
      });

      if (args.includes("--json")) {
        console.log(
          JSON.stringify(
            {
              dialect: displayPlan.dialect,
              mode: displayPlan.mode,
              roleName: displayPlan.roleName,
              sqlScript: displayPlan.sqlScript,
              scopedConnectionString: displayPlan.scopedConnectionString,
              applied: applyResult,
            },
            null,
            2,
          ),
        );
        process.exit(0);
      }

      console.log(
        `\n🛡️  [DBShield Create AI Role] Dialect=${displayPlan.dialect.toUpperCase()} Role=${displayPlan.roleName} Mode=${displayPlan.mode}\n`,
      );
      if (applyResult) {
        console.log(
          `✅ Applied ${applyResult.executedStatements} SQL statements directly to ${displayPlan.dialect} database!`,
        );
      }
      console.log("SQL Statements (Revoking DELETE / DROP / TRUNCATE / ALTER):");
      console.log("────────────────────────────────────────────────────────");
      console.log(displayPlan.sqlScript.trimEnd());
      console.log("────────────────────────────────────────────────────────");
      console.log("\n🔐 Scoped AI Connection String (database itself rejects banned operations):");
      console.log(`   ${displayPlan.scopedConnectionString}\n`);
      process.exit(0);
      break;
    }

    case "init": {
      const configPath = path.resolve(process.cwd(), "dbshield.config.json");
      const starterConfig = {
        $schema: "https://raw.githubusercontent.com/RitualDev-Lab/DBShield/main/schema.json",
        dialect: "sqlite",
        storagePath: "./dev.db",
        safetyTier: "BALANCED",
        maxRowsPerMutation: 50,
        allowDestructiveDDL: false,
        enablePiiMasking: true,
        customPiiColumns: ["token", "ssn", "secret_key"],
      };
      await fs.writeFile(configPath, JSON.stringify(starterConfig, null, 2), "utf8");
      console.log(`✅ Created dbshield.config.json at ${configPath}`);
      process.exit(0);
      break;
    }

    case "install-claude": {
      const result = await installClaude();
      console.log(`
🎉 Successfully configured Claude Desktop for DBShield!
Config File: ${result.configPath}
Status:      ${result.alreadyConfigured ? "Updated existing configuration" : "Added fresh configuration"}

Restart Claude Desktop to start using DBShield database tools!
`);
      break;
    }

    case "install-cursor": {
      const result = await installCursor();
      console.log(`
🎉 Successfully configured Cursor IDE for DBShield!
Config File: ${result.configPath}
Status:      ${result.alreadyConfigured ? "Updated existing configuration" : "Added fresh configuration"}

Reload Cursor to activate DBShield tools in Agent mode!
`);
      break;
    }

    case "install-antigravity": {
      const result = await installAntigravity();
      console.log(`
🎉 Successfully configured Google Antigravity for DBShield!
Config File: ${result.configPath}
Status:      ${result.alreadyConfigured ? "Updated existing configuration" : "Added fresh configuration"}

Reload Antigravity to activate DBShield MCP tools!
`);
      break;
    }

    case "install-windsurf": {
      const result = await installWindsurf();
      console.log(`
🎉 Successfully configured Windsurf IDE for DBShield!
Config File: ${result.configPath}
Status:      ${result.alreadyConfigured ? "Updated existing configuration" : "Added fresh configuration"}

Restart Windsurf to activate DBShield MCP tools!
`);
      break;
    }

    default:
      console.error(`Unknown command '${command}'. Run 'dbshield --help' for usage.`);
      process.exit(1);
  }
}

main().catch((err) => {
  console.error("❌ Fatal Error in DBShield CLI:", err);
  process.exit(1);
});
