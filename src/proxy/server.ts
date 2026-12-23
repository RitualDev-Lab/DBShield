import { randomBytes } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import { PostgresAdapter } from "../adapters/postgres.js";
import { ApprovalQueue } from "../approval/queue.js";
import { AuditLogger, SiemTelemetryStreamer } from "../audit/index.js";
import { DEFAULT_CONFIG } from "../config/index.js";
import { SqlGuardEngine } from "../guard/engine.js";
import { rewriteSqlWithRls } from "../guard/rls.js";
import { VirtualSchemaManager } from "../guard/virtual-schema.js";
import { type MetricsRegistry, MetricsServer, getGlobalMetrics } from "../metrics/index.js";
import { MigrationSafetyEngine } from "../migration/index.js";
import { type DbShieldCloudClient, syncDbShieldCloudPolicy } from "../remote-control-plane.js";
import { recordDbShieldSaving } from "../savings-stats.js";
import { SemanticIntentGuard } from "../semantic/index.js";
import type { DBShieldConfig, DryRunResult } from "../types/index.js";
import {
  encodeCommandComplete,
  encodeErrorResponse,
  encodeNoticeResponse,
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
import { ProtocolWireMasker } from "./wire-masker.js";

const PG_BACKEND_FRAME_TYPES = new Set([
  0x52, // 'R' Authentication
  0x4b, // 'K' BackendKeyData
  0x5a, // 'Z' ReadyForQuery
  0x54, // 'T' RowDescription
  0x44, // 'D' DataRow
  0x43, // 'C' CommandComplete
  0x45, // 'E' ErrorResponse
  0x4e, // 'N' NoticeResponse
  0x53, // 'S' ParameterStatus
  0x31, // '1' ParseComplete
  0x32, // '2' BindComplete
  0x33, // '3' CloseComplete
  0x6e, // 'n' NoData
  0x74, // 't' ParameterDescription
  0x49, // 'I' EmptyQueryResponse
  0x47, // 'G' CopyInResponse
  0x48, // 'H' CopyOutResponse
  0x63, // 'c' CopyDone
  0x64, // 'd' CopyData
  0x56, // 'V' FunctionCallResponse
  0x57, // 'W' CopyBothResponse
  0x41, // 'A' NotificationResponse
]);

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
  maxRows?: number;
  maxQueryMs?: number;
  approvalQueue?: ApprovalQueue;
  dryRunExecutor?: (sql: string) => Promise<DryRunResult>;
  dryRunConnectionString?: string;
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
  private boundPort: number;
  private readonly maxRows: number;
  private readonly maxQueryMs: number;
  private readonly approvalQueue: ApprovalQueue;
  private readonly dryRunExecutor?: (sql: string) => Promise<DryRunResult>;
  private ownedDryRunAdapter?: PostgresAdapter;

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
    this.wireMasker =
      options.wireMasker ??
      (this.config.enablePiiMasking !== false
        ? new ProtocolWireMasker({
            salt:
              this.config.piiPseudonymSalt ||
              process.env.DBSHIELD_WIRE_SALT ||
              process.env.DBSHIELD_PII_SALT ||
              randomBytes(32).toString("hex"),
            enableFormatPreserving: this.config.enableFormatPreservingPii ?? true,
            maskedColumns:
              this.config.customPiiColumns && this.config.customPiiColumns.length > 0
                ? [
                    "email",
                    "phone",
                    "ssn",
                    "national_id",
                    "credit_card",
                    "card_number",
                    "api_key",
                    "secret",
                    "password",
                    "access_token",
                    "jwt",
                    ...this.config.customPiiColumns,
                  ]
                : undefined,
          })
        : undefined);
    this.tenantId = options.tenantId;
    this.rlsColumn = options.rlsColumn;
    this.role = options.role;
    this.cloudClient = options.cloudClient;
    this.upstreamTls = options.upstreamTls;
    this.boundPort = this.listenPort;
    this.maxRows = options.maxRows ?? this.config.maxRowsPerRead ?? 500;
    this.maxQueryMs = options.maxQueryMs ?? this.config.statementTimeoutMs ?? 5000;
    this.approvalQueue = options.approvalQueue ?? new ApprovalQueue();
    if (options.dryRunExecutor) {
      this.dryRunExecutor = options.dryRunExecutor;
    } else if (options.dryRunConnectionString) {
      const adapter = new PostgresAdapter(
        options.dryRunConnectionString,
        this.maxRows,
        this.config.maxRowsPerMutation,
        this.maxQueryMs,
      );
      this.ownedDryRunAdapter = adapter;
      let connected = false;
      this.dryRunExecutor = async (sql: string) => {
        if (!connected) {
          await adapter.connect();
          connected = true;
        }
        return await adapter.executeDryRun(sql);
      };
    }
  }

  public getListenPort(): number {
    return this.boundPort;
  }

  public getApprovalQueue(): ApprovalQueue {
    return this.approvalQueue;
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
        const addr = this.server?.address();
        if (addr && typeof addr === "object") {
          this.boundPort = addr.port;
        }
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

    if (this.ownedDryRunAdapter) {
      await this.ownedDryRunAdapter.disconnect().catch(() => {});
      this.ownedDryRunAdapter = undefined;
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

    // Pipe upstream responses back to client with live PII masking, row-cap, and timeout clearing
    let backendBuffer = Buffer.alloc(0);
    let activeColumns: string[] = [];
    let currentQueryRowCount = 0;
    let rowLimitHit = false;
    let activeQueryTimedOut = false;
    let queryTimeoutTimer: ReturnType<typeof setTimeout> | null = null;

    const clearQueryTimer = () => {
      if (queryTimeoutTimer) {
        clearTimeout(queryTimeoutTimer);
        queryTimeoutTimer = null;
      }
    };

    const armQueryTimer = () => {
      if (this.maxQueryMs <= 0) return;
      clearQueryTimer();
      activeQueryTimedOut = false;
      queryTimeoutTimer = setTimeout(() => {
        queryTimeoutTimer = null;
        if (activeQueryTimedOut || clientSocket.destroyed) return;
        activeQueryTimedOut = true;
        this.stats.queriesIntercepted++;
        recordDbShieldSaving({
          category: "runaway_query_killed",
          summary: `Killed runaway SQL query after ${this.maxQueryMs}ms hard timeout`,
        });
        this.metricsRegistry.queriesTotal.inc({
          status: "blocked",
          safety_tier: this.config.safetyTier,
          operation: "SELECT",
        });
        clientSocket.write(
          encodeErrorResponse({
            severity: "ERROR",
            code: "57014",
            message: `[DBSHIELD_INTERCEPTED] Blocked by DBShield: Query exceeded hard timeout (${this.maxQueryMs}ms) kill switch.`,
            detail: `Statement killed after ${this.maxQueryMs}ms to prevent runaway DB compute billing.`,
          }),
        );
        clientSocket.write(encodeReadyForQuery("I"));
        if (!upstreamSocket.destroyed) upstreamSocket.destroy();
        if (replicaSocket && !replicaSocket.destroyed) replicaSocket.destroy();
      }, this.maxQueryMs);
      queryTimeoutTimer.unref?.();
    };

    clientSocket.on("close", () => {
      clearQueryTimer();
      this.activeSockets.delete(clientSocket);
      this.metricsRegistry.connectionsActive.dec();
      if (this.verbose) {
        console.log("🔌 [DISCONNECT] Client disconnected");
      }
      if (!upstreamSocket.destroyed) upstreamSocket.end();
      if (replicaSocket && !replicaSocket.destroyed) replicaSocket.end();
    });

    const writeMaskedBackend = (chunk: Buffer | string) => {
      if (activeQueryTimedOut) return;
      const rawBuf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      if (!this.wireMasker && this.maxRows <= 0 && this.maxQueryMs <= 0) {
        clientSocket.write(rawBuf);
        return;
      }
      backendBuffer = Buffer.concat([backendBuffer, rawBuf]);
      const outParts: Buffer[] = [];
      while (backendBuffer.length > 0) {
        if (!PG_BACKEND_FRAME_TYPES.has(backendBuffer[0])) {
          // Non-standard raw frame fallback (e.g. legacy mock tests)
          outParts.push(backendBuffer);
          backendBuffer = Buffer.alloc(0);
          break;
        }
        if (backendBuffer.length < 5) break;
        const msgLen = backendBuffer.readInt32BE(1);
        const frameLen = 1 + msgLen;
        if (msgLen < 4 || frameLen > 64 * 1024 * 1024) {
          // Non-standard raw frame fallback (e.g. legacy mock tests)
          outParts.push(backendBuffer);
          backendBuffer = Buffer.alloc(0);
          break;
        }
        if (frameLen > backendBuffer.length) break;
        const frame = backendBuffer.subarray(0, frameLen);
        backendBuffer = backendBuffer.subarray(frameLen);
        if (frame[0] === 0x54) {
          // 'T' RowDescription -> reset row counter & capture column names for subsequent 'D' rows
          currentQueryRowCount = 0;
          rowLimitHit = false;
          activeColumns = parsePostgresRowDescription(frame);
          outParts.push(frame);
        } else if (frame[0] === 0x44) {
          // 'D' DataRow -> enforce hard maxRows cap, then mask PII columns
          currentQueryRowCount++;
          if (this.maxRows > 0 && currentQueryRowCount > this.maxRows) {
            if (!rowLimitHit) {
              rowLimitHit = true;
              this.stats.queriesIntercepted++;
              recordDbShieldSaving({
                category: "runaway_query_killed",
                summary: `Capped query output at ${this.maxRows} row(s) (maxRows)`,
              });
              outParts.push(
                encodeNoticeResponse(
                  `DBSHIELD_ROW_CAP: Query output capped at ${this.maxRows} row(s) to protect context and DB cost.`,
                ),
              );
            }
            continue;
          }
          if (this.wireMasker) {
            const maskedRow = this.wireMasker.maskPostgresDataRow(frame, activeColumns);
            if (!maskedRow.equals(frame)) {
              recordDbShieldSaving({
                category: "pii_masked",
                summary: `Masked PII wire column(s) [${activeColumns.join(", ")}]`,
              });
            }
            outParts.push(maskedRow);
          } else {
            outParts.push(frame);
          }
        } else if (frame[0] === 0x43 && rowLimitHit) {
          // 'C' CommandComplete -> emit capped row tag matching actual forwarded rows
          outParts.push(encodeCommandComplete(`SELECT ${this.maxRows}`));
        } else {
          if (frame[0] === 0x5a) {
            // 'Z' ReadyForQuery -> clear query timeout and reset row state
            clearQueryTimer();
            activeColumns = [];
            currentQueryRowCount = 0;
            rowLimitHit = false;
          }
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

    const applyAutoDryRun = async (
      sql: string,
      evaluation: ReturnType<PostgresWireProxy["evaluateQuery"]>,
      deferParameterizedParse = false,
    ): Promise<ReturnType<PostgresWireProxy["evaluateQuery"]>> => {
      const isMutation = evaluation.operation === "UPDATE" || evaluation.operation === "DELETE";
      const onlyNeedsDryRun =
        !evaluation.allowed && evaluation.requiresDryRun && evaluation.violations.length === 0;

      if (!this.dryRunExecutor || !isMutation || (!evaluation.allowed && !onlyNeedsDryRun)) {
        return evaluation;
      }
      if (deferParameterizedParse) {
        return onlyNeedsDryRun ? { ...evaluation, allowed: true } : evaluation;
      }

      const dryRun = await this.dryRunExecutor(sql);
      if (!dryRun.safe || dryRun.simulatedAffectedRows > this.config.maxRowsPerMutation) {
        const approval = this.approvalQueue.enqueue({
          sql,
          operation: evaluation.operation,
          riskLevel: "BLOCKED",
          riskScore: 85,
          targetTables: evaluation.targetTables,
          agentId: "dbshield-wire-proxy",
        });
        const dryMsg = dryRun.safe
          ? `Blocked by DBShield: Dry-run rollback counted ${dryRun.simulatedAffectedRows} affected row(s) (exceeds maxMutationRows=${this.config.maxRowsPerMutation}). Changes rolled back. Approval ID: ${approval.id}`
          : `Blocked by DBShield: Dry-run rollback failed (${dryRun.intentGap || dryRun.warnings[0] || "mutation rejected"}). Approval ID: ${approval.id}`;
        return {
          ...evaluation,
          allowed: false,
          riskLevel: "BLOCKED",
          riskScore: 85,
          violations: [
            {
              code: "EXCESSIVE_BLAST_RADIUS",
              message: dryMsg,
              severity: "BLOCKED",
              suggestion: `Approve via ${approval.id} or narrow the WHERE clause below ${this.config.maxRowsPerMutation} rows.`,
            },
          ],
        };
      }
      return onlyNeedsDryRun ? { ...evaluation, allowed: true } : evaluation;
    };

    let pumpingFrontend = false;
    let repumpNeeded = false;
    const pumpFrontendBuffer = async () => {
      if (pumpingFrontend) {
        repumpNeeded = true;
        return;
      }
      pumpingFrontend = true;
      try {
        do {
          repumpNeeded = false;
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
              const parsedStmt =
                message.type === "Parse" ? parseParseMessage(message.payload) : null;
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
              let evaluation = this.evaluateQuery(sql);
              const durationSec = (Date.now() - startTime) / 1000;
              this.metricsRegistry.queryDurationSeconds.observe(durationSec, {
                operation: evaluation.operation,
              });

              // Automatic Dry-Run Rollback for UPDATE/DELETE when dryRunExecutor is configured
              evaluation = await applyAutoDryRun(sql, evaluation, message.type === "Parse");

              if (!evaluation.allowed) {
                this.stats.queriesIntercepted++;
                inErrorState = message.type === "Parse";
                const primaryViolation = evaluation.violations[0];
                const ruleCode = primaryViolation?.code || "BLOCKED";
                const dryRunRowsSaved =
                  ruleCode === "EXCESSIVE_BLAST_RADIUS"
                    ? (() => {
                        const m = primaryViolation?.message.match(/counted (\d+) affected row/);
                        return m ? Number.parseInt(m[1], 10) : 0;
                      })()
                    : 0;
                recordDbShieldSaving({
                  category:
                    ruleCode === "EXCESSIVE_BLAST_RADIUS"
                      ? "rows_saved_rollback"
                      : ruleCode === "UNINDEXED_SCAN_DISALLOWED"
                        ? "runaway_query_killed"
                        : "destructive_sql_blocked",
                  rowsSaved: dryRunRowsSaved,
                  summary: primaryViolation?.message || `Blocked ${evaluation.operation}`,
                });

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
                        primaryViolation?.message ||
                        `Blocked ${evaluation.operation} in wire proxy`,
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

              if (message.type === "Query") {
                armQueryTimer();
              }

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
                  const reconstructedSql = reconstructParameterizedSql(
                    templateSql,
                    bindMsg.parameters,
                  );
                  boundPortals.set(bindMsg.portalName, {
                    statementName: bindMsg.statementName,
                    reconstructedSql,
                  });
                  let bindEval = this.evaluateQuery(reconstructedSql);
                  bindEval = await applyAutoDryRun(reconstructedSql, bindEval, false);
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
                    message:
                      "[DBSHIELD_INTERCEPTED] Extended Query Execute blocked by DBShield policy",
                  }),
                );
                continue;
              }
              armQueryTimer();
            }

            // Forward all other protocol packets (Sync, Bind, Execute, Terminate, Password, etc.)
            forwardToUpstream(message.raw);
          }
        } while (repumpNeeded && !clientSocket.destroyed);
      } finally {
        pumpingFrontend = false;
      }
    };

    clientSocket.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      clientBuffer = Buffer.concat([clientBuffer, buf]);
      void pumpFrontendBuffer();
    });

    clientSocket.on("close", () => {
      clearQueryTimer();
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
