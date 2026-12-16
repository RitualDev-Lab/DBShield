import net from "node:net";
import tls from "node:tls";
import { AuditLogger, SiemTelemetryStreamer } from "../audit/index.js";
import { DEFAULT_CONFIG } from "../config/index.js";
import { SqlGuardEngine } from "../guard/engine.js";
import { rewriteSqlWithRls } from "../guard/rls.js";
import { VirtualSchemaManager } from "../guard/virtual-schema.js";
import { type MetricsRegistry, MetricsServer, getGlobalMetrics } from "../metrics/index.js";
import { MigrationSafetyEngine } from "../migration/index.js";
import { type DbShieldCloudClient, syncDbShieldCloudPolicy } from "../remote-control-plane.js";
import { SemanticIntentGuard } from "../semantic/index.js";
import type { DBShieldConfig } from "../types/index.js";
import {
  encodeErrorResponse,
  encodePostgresQueryPacket,
  encodeReadyForQuery,
  encodeSslDenial,
  extractSqlFromPayload,
  parseBindMessage,
  parseExecuteMessage,
  parseFrontendFrame,
  parseParseMessage,
  parsePostgresRowDescription,
  reconstructParameterizedSql,
} from "./protocol.js";
import type { ProtocolWireMasker } from "./wire-masker.js";

export interface PostgresWireProxyOptions {
  listenPort?: number;
  listenHost?: string;
  upstreamHost?: string;
  upstreamPort?: number;
  config?: DBShieldConfig;
  logger?: AuditLogger;
  verbose?: boolean;
  enableMetrics?: boolean;
  metricsPort?: number;
  metricsHost?: string;
  metricsRegistry?: MetricsRegistry;
  enableReadReplicaRouting?: boolean;
  readReplicaHost?: string;
  readReplicaPort?: number;
  virtualSchema?: VirtualSchemaManager;
  wireMasker?: ProtocolWireMasker;
  tenantId?: string;
  rlsColumn?: string;
  role?: string;
  cloudClient?: DbShieldCloudClient | null;
  upstreamTls?:
    | boolean
    | {
        rejectUnauthorized?: boolean;
        ca?: string;
        cert?: string;
        key?: string;
        servername?: string;
        allowPlaintextFallback?: boolean;
      };
}

export interface ProxyStats {
  activeConnections: number;
  totalConnections: number;
  queriesProcessed: number;
  queriesAllowed: number;
  queriesIntercepted: number;
  routedToPrimary: number;
  routedToReplica: number;
}

export class PostgresWireProxy {
  private server: net.Server | null = null;
  private activeSockets = new Set<net.Socket>();
  private config: DBShieldConfig;
  private logger: AuditLogger;
  private sqlGuard: SqlGuardEngine;
  private migrationGuard: MigrationSafetyEngine;
  private semanticGuard: SemanticIntentGuard;
  private virtualSchema?: VirtualSchemaManager;
  private wireMasker?: ProtocolWireMasker;
  private tenantId?: string;
  private rlsColumn?: string;
  private role?: string;
  private cloudClient?: DbShieldCloudClient | null;
  private upstreamTls?: PostgresWireProxyOptions["upstreamTls"];
  private metricsServer: MetricsServer | null = null;
  private metricsRegistry: MetricsRegistry;

  public readonly listenPort: number;
  public readonly listenHost: string;
  public readonly upstreamHost: string;
  public readonly upstreamPort: number;
  public readonly verbose: boolean;
  public readonly enableMetrics: boolean;
  public readonly metricsPort: number;
  public readonly metricsHost: string;
  public readonly enableReadReplicaRouting: boolean;
  public readonly readReplicaHost?: string;
  public readonly readReplicaPort: number;

  private stats: ProxyStats = {
    activeConnections: 0,
    totalConnections: 0,
    queriesProcessed: 0,
    queriesAllowed: 0,
    queriesIntercepted: 0,
    routedToPrimary: 0,
    routedToReplica: 0,
  };

  constructor(options: PostgresWireProxyOptions = {}) {
    this.config = options.config || DEFAULT_CONFIG;
    this.listenPort = options.listenPort ?? 5433;
    this.listenHost = options.listenHost ?? "127.0.0.1";
    this.upstreamHost = options.upstreamHost ?? "127.0.0.1";
    this.upstreamPort = options.upstreamPort ?? 5432;
    this.verbose = options.verbose ?? false;
    this.enableMetrics = options.enableMetrics ?? this.config.enableMetrics ?? false;
    this.metricsPort = options.metricsPort ?? this.config.metricsPort ?? 9090;
    this.metricsHost = options.metricsHost ?? this.config.metricsHost ?? "127.0.0.1";
    this.metricsRegistry = options.metricsRegistry || getGlobalMetrics();
    this.enableReadReplicaRouting =
      options.enableReadReplicaRouting ?? this.config.enableReadReplicaRouting ?? false;
    this.readReplicaHost = options.readReplicaHost ?? this.config.readReplicaHost;
    this.readReplicaPort = options.readReplicaPort ?? this.config.readReplicaPort ?? 5432;

    this.logger = options.logger || new AuditLogger(this.config.auditLogPath);
    if (this.config.siemTelemetry?.enabled && !this.logger.getSiemStreamer()) {
      this.logger.setSiemStreamer(new SiemTelemetryStreamer(this.config.siemTelemetry));
    }
    this.sqlGuard = new SqlGuardEngine(this.config);
    this.migrationGuard = new MigrationSafetyEngine(this.config);
    this.semanticGuard = new SemanticIntentGuard(this.config);
    this.virtualSchema =
      options.virtualSchema ??
      (this.config.virtualSchema?.enabled
        ? new VirtualSchemaManager(this.config.virtualSchema)
        : undefined);
    this.wireMasker = options.wireMasker;
    this.tenantId = options.tenantId;
    this.rlsColumn = options.rlsColumn;
    this.role = options.role;
    this.cloudClient = options.cloudClient;
    this.upstreamTls = options.upstreamTls;
  }

  public getStats(): ProxyStats {
    return { ...this.stats };
  }

  /**
   * Start listening on TCP port for incoming PostgreSQL client connections.
   */
  public async start(): Promise<void> {
    if (this.cloudClient === undefined) {
      const synced = await syncDbShieldCloudPolicy(this.config);
      this.config = synced.config;
      this.cloudClient = synced.cloudClient;
      this.sqlGuard.updateConfig(this.config);
    }
    if (this.enableMetrics) {
      this.metricsServer = new MetricsServer({
        port: this.metricsPort,
        host: this.metricsHost,
        registry: this.metricsRegistry,
        proxyInfo: {
          listenPort: this.listenPort,
          upstreamHost: this.upstreamHost,
          upstreamPort: this.upstreamPort,
          safetyTier: this.config.safetyTier,
        },
      });
      await this.metricsServer.start();
    }

    return new Promise((resolve, reject) => {
      this.server = net.createServer((clientSocket) => {
        this.handleClientConnection(clientSocket);
      });
      this.server.unref();

      this.server.on("error", (err) => {
        reject(err);
      });

      this.server.listen(this.listenPort, this.listenHost, () => {
        resolve();
      });
    });
  }

  /**
   * Stop the proxy server and close all sockets.
   */
  public async stop(): Promise<void> {
    if (this.metricsServer) {
      await this.metricsServer.stop();
      this.metricsServer = null;
    }

    for (const s of this.activeSockets) {
      if (!s.destroyed) s.destroy();
    }
    this.activeSockets.clear();

    return new Promise((resolve) => {
      if (!this.server) {
        resolve();
        return;
      }
      const s = this.server;
      this.server = null;
      const timer = setTimeout(() => resolve(), 200);
      s.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  /**
   * Handle an individual incoming client TCP connection.
   */
  private handleClientConnection(clientSocket: net.Socket): void {
    this.stats.activeConnections++;
    this.stats.totalConnections++;
    this.metricsRegistry.connectionsActive.inc();
    this.metricsRegistry.connectionsTotal.inc();
    this.activeSockets.add(clientSocket);

    if (this.verbose) {
      console.log(
        `🔌 [CONNECT] Client connected from ${clientSocket.remoteAddress || "127.0.0.1"}`,
      );
    }

    let clientBuffer = Buffer.alloc(0);
    let expectingStartup = true;
    let inErrorState = false;
    let upstreamConnected = false;
    const queuedClientPackets: Buffer[] = [];
    // Per-connection Extended Query ('P'/'B'/'E') prepared statement & portal tracker (SEC-08)
    const preparedStatements = new Map<string, string>();
    const boundPortals = new Map<string, { statementName: string; reconstructedSql: string }>();
    const blockedPortals = new Set<string>();

    // Create upstream connection to target PostgreSQL server
    const rawUpstreamSocket = new net.Socket();
    let upstreamSocket: net.Socket | tls.TLSSocket = rawUpstreamSocket;
    this.activeSockets.add(rawUpstreamSocket);

    const bindUpstreamHandlers = (sock: net.Socket | tls.TLSSocket) => {
      sock.on("data", (data) => {
        if (!clientSocket.destroyed && activeQueryTarget === "primary") {
          writeMaskedBackend(data);
        }
      });
      sock.on("error", (err) => {
        if (!clientSocket.destroyed) {
          const errorPacket = encodeErrorResponse({
            severity: "FATAL",
            code: "08006",
            message: `[DBSHIELD_PROXY] Upstream PostgreSQL TLS/connection error (${this.upstreamHost}:${this.upstreamPort}): ${err.message}`,
          });
          clientSocket.write(errorPacket);
          clientSocket.end();
        }
      });
      sock.on("close", () => {
        this.activeSockets.delete(sock);
        if (!clientSocket.destroyed) {
          clientSocket.end();
        }
      });
    };

    const flushQueuedToUpstream = () => {
      upstreamConnected = true;
      while (queuedClientPackets.length > 0) {
        const pkt = queuedClientPackets.shift();
        if (pkt && !upstreamSocket.destroyed) upstreamSocket.write(pkt);
      }
    };

    if (this.upstreamTls) {
      const tlsCfg = typeof this.upstreamTls === "object" ? this.upstreamTls : {};
      rawUpstreamSocket.on("error", (err) => {
        if (!clientSocket.destroyed) {
          clientSocket.write(
            encodeErrorResponse({
              severity: "FATAL",
              code: "08006",
              message: `[DBSHIELD_PROXY] Failed to negotiate upstream TLS with ${this.upstreamHost}:${this.upstreamPort}: ${err.message}`,
            }),
          );
          clientSocket.end();
        }
      });
      rawUpstreamSocket.connect(this.upstreamPort, this.upstreamHost, () => {
        // Send PostgreSQL SSLRequest (length=8, code=80877103)
        const sslReq = Buffer.alloc(8);
        sslReq.writeInt32BE(8, 0);
        sslReq.writeInt32BE(80877103, 4);
        rawUpstreamSocket.once("data", (reply: Buffer) => {
          if (reply[0] === 0x53) {
            // 'S' -> upgrade raw TCP socket to TLS
            const tlsSock = tls.connect(
              {
                socket: rawUpstreamSocket,
                host: this.upstreamHost,
                servername: tlsCfg.servername || this.upstreamHost,
                rejectUnauthorized: tlsCfg.rejectUnauthorized ?? true,
                ...(tlsCfg.ca ? { ca: tlsCfg.ca } : {}),
                ...(tlsCfg.cert ? { cert: tlsCfg.cert } : {}),
                ...(tlsCfg.key ? { key: tlsCfg.key } : {}),
              },
              () => {
                upstreamSocket = tlsSock;
                this.activeSockets.add(tlsSock);
                bindUpstreamHandlers(tlsSock);
                flushQueuedToUpstream();
              },
            );
            tlsSock.on("error", (err) => {
              if (!clientSocket.destroyed) {
                clientSocket.write(
                  encodeErrorResponse({
                    severity: "FATAL",
                    code: "08006",
                    message: `[DBSHIELD_PROXY] Upstream TLS handshake failed: ${err.message}`,
                  }),
                );
                clientSocket.destroy();
              }
            });
          } else if (tlsCfg.allowPlaintextFallback) {
            bindUpstreamHandlers(rawUpstreamSocket);
            flushQueuedToUpstream();
          } else {
            clientSocket.write(
              encodeErrorResponse({
                severity: "FATAL",
                code: "08006",
                message: "[DBSHIELD_PROXY] Upstream PostgreSQL refused SSLRequest (TLS required)",
              }),
            );
            rawUpstreamSocket.destroy();
            clientSocket.end();
          }
        });
        rawUpstreamSocket.write(sslReq);
      });
    } else {
      bindUpstreamHandlers(rawUpstreamSocket);
      rawUpstreamSocket.connect(this.upstreamPort, this.upstreamHost, flushQueuedToUpstream);
    }

    // Optional Read-Replica upstream connection
    let replicaSocket: net.Socket | null = null;
    let replicaConnected = false;
    const queuedReplicaPackets: Buffer[] = [];
    let activeQueryTarget: "primary" | "replica" = "primary";

    if (this.enableReadReplicaRouting && this.readReplicaHost) {
      const activeReplica = new net.Socket();
      replicaSocket = activeReplica;
      this.activeSockets.add(activeReplica);

      activeReplica.connect(this.readReplicaPort, this.readReplicaHost, () => {
        replicaConnected = true;
        while (queuedReplicaPackets.length > 0) {
          const pkt = queuedReplicaPackets.shift();
          if (pkt && !activeReplica.destroyed) activeReplica.write(pkt);
        }
      });

      replicaSocket.on("data", (data) => {
        if (!clientSocket.destroyed && activeQueryTarget === "replica") {
          writeMaskedBackend(data);
        }
      });

      replicaSocket.on("error", () => {
        // Fallback gracefully to primary if replica is unreachable
      });

      replicaSocket.on("close", () => {
        if (replicaSocket) this.activeSockets.delete(replicaSocket);
      });
    }

    clientSocket.on("close", () => {
      this.activeSockets.delete(clientSocket);
      this.metricsRegistry.connectionsActive.dec();
      if (this.verbose) {
        console.log("🔌 [DISCONNECT] Client disconnected");
      }
      if (!upstreamSocket.destroyed) upstreamSocket.end();
      if (replicaSocket && !replicaSocket.destroyed) replicaSocket.end();
    });

    // Pipe upstream responses back to client with optional ProtocolWireMasker
    let backendBuffer = Buffer.alloc(0);
    let activeColumns: string[] = [];
    const writeMaskedBackend = (chunk: Buffer | string) => {
      const rawBuf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      if (!this.wireMasker) {
        clientSocket.write(rawBuf);
        return;
      }
      backendBuffer = Buffer.concat([backendBuffer, rawBuf]);
      const outParts: Buffer[] = [];
      while (backendBuffer.length >= 5) {
        const msgLen = backendBuffer.readInt32BE(1);
        const frameLen = 1 + msgLen;
        if (msgLen < 4 || frameLen > backendBuffer.length) break;
        const frame = backendBuffer.subarray(0, frameLen);
        backendBuffer = backendBuffer.subarray(frameLen);
        if (frame[0] === 0x54) {
          // 'T' RowDescription -> capture column names for subsequent 'D' rows
          activeColumns = parsePostgresRowDescription(frame);
          outParts.push(frame);
        } else if (frame[0] === 0x44) {
          // 'D' DataRow -> mask configured sensitive columns
          outParts.push(this.wireMasker.maskPostgresDataRow(frame, activeColumns));
        } else {
          if (frame[0] === 0x5a) activeColumns = []; // 'Z' ReadyForQuery resets result columns
          outParts.push(frame);
        }
      }
      if (outParts.length > 0) {
        clientSocket.write(Buffer.concat(outParts));
      }
    };

    const forwardToUpstream = (data: Buffer) => {
      if (upstreamConnected && !upstreamSocket.destroyed) {
        upstreamSocket.write(data);
      } else {
        queuedClientPackets.push(data);
      }
    };

    clientSocket.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      clientBuffer = Buffer.concat([clientBuffer, buf]);

      while (clientBuffer.length > 0) {
        let parsed: ReturnType<typeof parseFrontendFrame>;
        try {
          parsed = parseFrontendFrame(clientBuffer, expectingStartup);
        } catch (err) {
          if (!clientSocket.destroyed) {
            clientSocket.write(
              encodeErrorResponse({
                severity: "ERROR",
                code: "08P01",
                message: `Protocol violation: ${(err as Error).message}`,
              }),
            );
            clientSocket.destroy();
          }
          return;
        }
        if (!parsed) {
          // Incomplete frame, wait for more chunks
          break;
        }

        const { message, bytesConsumed } = parsed;
        clientBuffer = clientBuffer.subarray(bytesConsumed);

        if (expectingStartup) {
          if (message.type === "SSLRequest") {
            // Refuse SSL so client falls back to plaintext TCP over localhost
            clientSocket.write(encodeSslDenial());
            // Client will follow up with plaintext StartupMessage
            continue;
          }

          if (message.type === "StartupMessage") {
            expectingStartup = false;
            forwardToUpstream(message.raw);
            if (replicaSocket) {
              if (replicaConnected && !replicaSocket.destroyed) {
                replicaSocket.write(message.raw);
              } else {
                queuedReplicaPackets.push(message.raw);
              }
            }
            continue;
          }

          // Other startup messages (CancelRequest, etc.)
          forwardToUpstream(message.raw);
          continue;
        }

        // Post-startup message handling
        if (message.type === "Query" || message.type === "Parse") {
          this.stats.queriesProcessed++;
          const parsedStmt = message.type === "Parse" ? parseParseMessage(message.payload) : null;
          const sql = parsedStmt?.query ?? extractSqlFromPayload(message.type, message.payload);

          if (!sql || !sql.trim()) {
            forwardToUpstream(message.raw);
            continue;
          }

          if (parsedStmt) {
            preparedStatements.set(parsedStmt.statementName, parsedStmt.query);
          }

          // Evaluate SQL with DBShield guardrails
          const startTime = Date.now();
          const evaluation = this.evaluateQuery(sql);
          const durationSec = (Date.now() - startTime) / 1000;
          this.metricsRegistry.queryDurationSeconds.observe(durationSec, {
            operation: evaluation.operation,
          });

          if (!evaluation.allowed) {
            this.stats.queriesIntercepted++;
            inErrorState = message.type === "Parse";
            const primaryViolation = evaluation.violations[0];
            const ruleCode = primaryViolation?.code || "BLOCKED";

            this.metricsRegistry.queriesTotal.inc({
              status: "blocked",
              safety_tier: this.config.safetyTier,
              operation: evaluation.operation,
            });
            this.metricsRegistry.queriesBlockedTotal.inc({
              rule: ruleCode,
              severity: evaluation.riskLevel,
            });

            // Estimated cloud infrastructure savings
            const savings =
              evaluation.operation === "DDL_DROP" || evaluation.operation === "DDL_TRUNCATE"
                ? 100
                : evaluation.operation === "UPDATE" || evaluation.operation === "DELETE"
                  ? 50
                  : 10;
            this.metricsRegistry.costSavingsDollarsTotal.inc(undefined, savings);

            // Log security event
            this.logger.log({
              auditId: `audit-proxy-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
              timestamp: new Date().toISOString(),
              sql,
              status: "BLOCKED",
              riskLevel: evaluation.riskLevel,
              riskScore: evaluation.riskScore,
              operation: evaluation.operation,
              violations: evaluation.violations.map((v) => `${v.code}: ${v.message}`),
            });

            if (this.cloudClient) {
              void this.cloudClient
                .recordAuditEvent({
                  severity: evaluation.riskLevel === "CRITICAL" ? "critical" : "high",
                  category: ruleCode,
                  summary:
                    primaryViolation?.message || `Blocked ${evaluation.operation} in wire proxy`,
                  database: this.config.dialect,
                  action: "blocked",
                  agentId: "dbshield-wire-proxy",
                })
                .catch(() => {});

              if (
                this.config.requireApprovalForMutations &&
                (evaluation.operation.startsWith("DDL") ||
                  evaluation.operation === "DELETE" ||
                  evaluation.operation === "UPDATE")
              ) {
                void this.cloudClient
                  .submitApproval({
                    requestedBy: "dbshield-wire-proxy",
                    databaseName: this.config.dialect,
                    statementPreview: sql,
                    riskLevel: evaluation.riskLevel === "CRITICAL" ? "CRITICAL" : "HIGH",
                    reason:
                      primaryViolation?.message || "Blocked DDL/destructive SQL in wire proxy",
                  })
                  .catch(() => {});
              }
            }

            // Return native PostgreSQL ErrorResponse packet
            if (this.verbose) {
              console.error(
                `🛑 [INTERCEPTED] ${evaluation.operation} on [${evaluation.targetTables.join(", ") || "table"}]: ${primaryViolation?.message || "Policy violation"}`,
              );
            }

            const errorPacket = encodeErrorResponse({
              severity: "ERROR",
              code: "42501", // insufficient_privilege
              message: `[DBSHIELD_INTERCEPTED] ${primaryViolation?.message || "Query blocked by DBShield safety policy"}`,
              detail: `Risk Level: ${evaluation.riskLevel} | Safety Tier: ${this.config.safetyTier} | Target: ${evaluation.targetTables.join(", ") || "N/A"}`,
              hint:
                primaryViolation?.suggestion ||
                "Modify your query or adjust safety settings in dbshield.config.json.",
            });

            clientSocket.write(errorPacket);

            // For simple Query ('Q'), immediately send ReadyForQuery so client doesn't hang
            if (message.type === "Query") {
              clientSocket.write(encodeReadyForQuery("I"));
            }
            continue;
          }

          // Query is allowed
          this.stats.queriesAllowed++;
          if (this.config.auditOnly && evaluation.violations.length > 0 && this.cloudClient) {
            void this.cloudClient
              .recordAuditEvent({
                severity: evaluation.riskLevel === "CRITICAL" ? "critical" : "high",
                category: "break-glass",
                action: "break_glass_audit",
                summary: `[Break-Glass Audit-Only] ${evaluation.operation}: ${evaluation.violations
                  .map((v) => v.message)
                  .join("; ")
                  .slice(0, 260)}`,
                database: "postgres",
              })
              .catch(() => {});
          }
          this.metricsRegistry.queriesTotal.inc({
            status: "allowed",
            safety_tier: this.config.safetyTier,
            operation: evaluation.operation,
          });
          if (this.verbose) {
            const preview = sql.trim().replace(/\s+/g, " ");
            console.log(
              `✅ [FORWARDED] ${evaluation.operation} on [${evaluation.targetTables.join(", ") || "table"}] (${preview.substring(0, 60)}${preview.length > 60 ? "..." : ""})`,
            );
          }

          this.logger.log({
            auditId: `audit-proxy-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
            timestamp: new Date().toISOString(),
            sql,
            status: "SUCCESS",
            riskLevel: evaluation.riskLevel,
            riskScore: evaluation.riskScore,
            operation: evaluation.operation,
          });

          const outgoingPacket =
            message.type === "Query" && this.tenantId
              ? (() => {
                  const rls = rewriteSqlWithRls(sql, {
                    tenantId: this.tenantId!,
                    columnName: this.rlsColumn,
                  });
                  return rls.modified ? encodePostgresQueryPacket(rls.sql) : message.raw;
                })()
              : message.raw;

          const isSelect = evaluation.operation === "SELECT";
          const shouldRouteToReplica =
            this.enableReadReplicaRouting && Boolean(this.readReplicaHost) && isSelect;

          if (shouldRouteToReplica) {
            this.stats.routedToReplica++;
            if (replicaSocket && replicaConnected && !replicaSocket.destroyed) {
              activeQueryTarget = "replica";
              replicaSocket.write(outgoingPacket);
            } else {
              activeQueryTarget = "primary";
              forwardToUpstream(outgoingPacket);
            }
          } else {
            this.stats.routedToPrimary++;
            activeQueryTarget = "primary";
            forwardToUpstream(outgoingPacket);
          }
          continue;
        }

        if (inErrorState) {
          if (message.type === "Sync") {
            // Reset error state and send ReadyForQuery
            clientSocket.write(encodeReadyForQuery("I"));
            inErrorState = false;
            blockedPortals.clear();
          }
          // Discard Bind, Execute, Describe while in error state
          continue;
        }

        // Extended Query Bind ('B'): reconstruct bound SQL ($1, $2, ...) & re-evaluate guardrails (SEC-08)
        if (message.type === "Bind") {
          const bindMsg = parseBindMessage(message.payload);
          if (bindMsg) {
            const templateSql = preparedStatements.get(bindMsg.statementName);
            if (templateSql) {
              const reconstructedSql = reconstructParameterizedSql(templateSql, bindMsg.parameters);
              boundPortals.set(bindMsg.portalName, {
                statementName: bindMsg.statementName,
                reconstructedSql,
              });
              const bindEval = this.evaluateQuery(reconstructedSql);
              if (!bindEval.allowed) {
                this.stats.queriesIntercepted++;
                inErrorState = true;
                blockedPortals.add(bindMsg.portalName);
                const primaryViolation = bindEval.violations[0];
                this.logger.log({
                  auditId: `audit-proxy-bind-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
                  timestamp: new Date().toISOString(),
                  sql: reconstructedSql,
                  status: "BLOCKED",
                  riskLevel: bindEval.riskLevel,
                  riskScore: bindEval.riskScore,
                  operation: bindEval.operation,
                  violations: bindEval.violations.map((v) => `${v.code}: ${v.message}`),
                });
                clientSocket.write(
                  encodeErrorResponse({
                    severity: "ERROR",
                    code: "42501",
                    message: `[DBSHIELD_INTERCEPTED] Extended Query Bind blocked: ${primaryViolation?.message || "Policy violation"}`,
                    detail: `Risk Level: ${bindEval.riskLevel} | Statement: ${bindMsg.statementName || "(unnamed)"}`,
                  }),
                );
                continue;
              }
            }
          }
        }

        // Extended Query Execute ('E'): enforce block if portal was flagged
        if (message.type === "Execute") {
          const execMsg = parseExecuteMessage(message.payload);
          if (execMsg && blockedPortals.has(execMsg.portalName)) {
            clientSocket.write(
              encodeErrorResponse({
                severity: "ERROR",
                code: "42501",
                message: "[DBSHIELD_INTERCEPTED] Extended Query Execute blocked by DBShield policy",
              }),
            );
            continue;
          }
        }

        // Forward all other protocol packets (Sync, Bind, Execute, Terminate, Password, etc.)
        forwardToUpstream(message.raw);
      }
    });

    clientSocket.on("close", () => {
      this.stats.activeConnections = Math.max(0, this.stats.activeConnections - 1);
      if (!upstreamSocket.destroyed) {
        upstreamSocket.end();
      }
    });

    clientSocket.on("error", () => {
      if (!upstreamSocket.destroyed) {
        upstreamSocket.destroy();
      }
    });
  }

  /**
   * Evaluate a SQL query across all active DBShield guardrails:
   * 1. SqlGuardEngine (AST safety, unconstrained mutations, drops, tautologies)
   * 2. MigrationSafetyEngine (DDL table locking, non-concurrent index, breaking renames)
   * 3. SemanticIntentGuard (sensitive privilege & financial columns)
   */
  public evaluateQuery(sql: string) {
    // 1. Core AST Guard
    const astResult = this.sqlGuard.evaluate(sql);
    if (!astResult.allowed) {
      return astResult;
    }

    const allowByBreakGlass = Boolean(this.config.auditOnly);

    // 1b. Virtual Schema & Column RBAC Policy
    if (this.virtualSchema?.isEnabled()) {
      const vsEval = this.virtualSchema.evaluateAccess(sql, "postgres", this.role);
      if (!vsEval.allowed) {
        return {
          allowed: allowByBreakGlass,
          riskLevel: "CRITICAL" as const,
          riskScore: 95,
          operation: astResult.operation,
          targetTables: astResult.targetTables,
          violations: vsEval.violations,
          warnings: allowByBreakGlass
            ? [
                ...astResult.warnings,
                "[DBShield Break-Glass] Audit-only override bypassed Virtual Schema RBAC block.",
              ]
            : astResult.warnings,
          requiresDryRun: false,
        };
      }
    }

    // 2. Migration & DDL Guard
    if (this.config.enableMigrationGate && astResult.operation.startsWith("DDL_")) {
      const migrationReport = this.migrationGuard.validateMigration(sql, "postgres");
      if (!migrationReport.safe) {
        return {
          allowed: allowByBreakGlass,
          riskLevel: "CRITICAL" as const,
          riskScore: migrationReport.riskScore,
          operation: astResult.operation,
          targetTables: astResult.targetTables,
          violations: migrationReport.violations.map((v) => ({
            code: v.code,
            message: v.message,
            severity: v.severity,
            suggestion: migrationReport.safeMigrationPlan.join(" -> "),
          })),
          warnings: allowByBreakGlass
            ? [
                ...migrationReport.warnings,
                "[DBShield Break-Glass] Audit-only override bypassed Migration DDL gate.",
              ]
            : migrationReport.warnings,
          requiresDryRun: false,
        };
      }
    }

    // 3. Semantic Guard on sensitive columns
    if (
      this.config.enableSemanticGuard &&
      (astResult.operation === "UPDATE" || astResult.operation === "INSERT")
    ) {
      const semanticResult = this.semanticGuard.evaluate(sql);
      if (!semanticResult.allowed) {
        return {
          allowed: allowByBreakGlass,
          riskLevel: semanticResult.riskLevel,
          riskScore: 85,
          operation: astResult.operation,
          targetTables: astResult.targetTables,
          violations: [
            {
              code: semanticResult.code || "SEMANTIC_GUARD_BLOCKED",
              message:
                semanticResult.warnings[0] ||
                "Unauthorized modification of sensitive column without validated intent.",
              severity: semanticResult.riskLevel,
              suggestion: semanticResult.suggestion,
            },
          ],
          warnings: allowByBreakGlass
            ? [
                ...semanticResult.warnings,
                "[DBShield Break-Glass] Audit-only override bypassed Semantic Guard.",
              ]
            : semanticResult.warnings,
          requiresDryRun: false,
        };
      }
    }

    return astResult;
  }
}
