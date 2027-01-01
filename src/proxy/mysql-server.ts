import { randomBytes } from "node:crypto";
import net from "node:net";
import { AuditLogger, SiemTelemetryStreamer } from "../audit/index.js";
import { DEFAULT_CONFIG } from "../config/index.js";
import { SqlGuardEngine } from "../guard/engine.js";
import { rewriteSqlWithRls } from "../guard/rls.js";
import { VirtualSchemaManager } from "../guard/virtual-schema.js";
import { type MetricsRegistry, getGlobalMetrics } from "../metrics/index.js";
import type { DBShieldConfig } from "../types/index.js";
import {
  MYSQL_COM_QUERY,
  MYSQL_COM_STMT_CLOSE,
  MYSQL_COM_STMT_EXECUTE,
  MYSQL_COM_STMT_PREPARE,
  decodeMysqlColumnDefName,
  decodeMysqlPacket,
  encodeMysqlErrorPacket,
  encodeMysqlQueryPacket,
  extractSqlFromMysqlPacket,
  hasCompleteMysqlPacket,
  isMysqlQueryPacket,
  parseMysqlStmtExecute,
  parseMysqlStmtPrepareOk,
  reconstructMysqlPreparedSql,
} from "./mysql-protocol.js";
import { ProtocolWireMasker } from "./wire-masker.js";

export interface MysqlWireProxyOptions {
  listenPort?: number;
  listenHost?: string;
  upstreamHost?: string;
  upstreamPort?: number;
  config?: DBShieldConfig;
  logger?: AuditLogger;
  verbose?: boolean;
  metricsRegistry?: MetricsRegistry;
  enableReadReplicaRouting?: boolean;
  readReplicaHost?: string;
  readReplicaPort?: number;
  virtualSchema?: VirtualSchemaManager;
  wireMasker?: ProtocolWireMasker;
  tenantId?: string;
  rlsColumn?: string;
  role?: string;
}

export interface MysqlProxyStats {
  activeConnections: number;
  totalConnections: number;
  queriesProcessed: number;
  queriesAllowed: number;
  queriesIntercepted: number;
  routedToPrimary: number;
  routedToReplica: number;
}

export class MysqlWireProxy {
  private server: net.Server | null = null;
  private activeSockets = new Set<net.Socket>();
  private config: DBShieldConfig;
  private logger: AuditLogger;
  private sqlGuard: SqlGuardEngine;
  private virtualSchema?: VirtualSchemaManager;
  private wireMasker?: ProtocolWireMasker;
  private tenantId?: string;
  private rlsColumn?: string;
  private role?: string;
  private metricsRegistry: MetricsRegistry;
  private boundPort: number;

  public readonly listenPort: number;
  public readonly listenHost: string;
  public readonly upstreamHost: string;
  public readonly upstreamPort: number;
  public readonly verbose: boolean;
  public readonly enableReadReplicaRouting: boolean;
  public readonly readReplicaHost?: string;
  public readonly readReplicaPort: number;

  private stats: MysqlProxyStats = {
    activeConnections: 0,
    totalConnections: 0,
    queriesProcessed: 0,
    queriesAllowed: 0,
    queriesIntercepted: 0,
    routedToPrimary: 0,
    routedToReplica: 0,
  };

  constructor(options: MysqlWireProxyOptions = {}) {
    this.config = {
      ...DEFAULT_CONFIG,
      dialect: "mysql",
      ...options.config,
    };
    this.listenPort = options.listenPort ?? this.config.mysqlProxyPort ?? 3307;
    this.listenHost = options.listenHost ?? "127.0.0.1";
    this.upstreamHost = options.upstreamHost ?? this.config.mysqlUpstreamHost ?? "127.0.0.1";
    this.upstreamPort = options.upstreamPort ?? this.config.mysqlUpstreamPort ?? 3306;
    this.verbose = options.verbose ?? false;
    this.metricsRegistry = options.metricsRegistry || getGlobalMetrics();
    this.enableReadReplicaRouting =
      options.enableReadReplicaRouting ?? this.config.enableReadReplicaRouting ?? false;
    this.readReplicaHost = options.readReplicaHost ?? this.config.readReplicaHost;
    this.readReplicaPort = options.readReplicaPort ?? this.config.readReplicaPort ?? 3306;

    this.logger = options.logger || new AuditLogger(this.config.auditLogPath);
    if (this.config.siemTelemetry?.enabled && !this.logger.getSiemStreamer()) {
      this.logger.setSiemStreamer(new SiemTelemetryStreamer(this.config.siemTelemetry));
    }
    this.sqlGuard = new SqlGuardEngine(this.config);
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
          })
        : undefined);
    this.tenantId = options.tenantId;
    this.rlsColumn = options.rlsColumn;
    this.role = options.role;
    this.boundPort = this.listenPort;
  }

  public getListenPort(): number {
    return this.boundPort;
  }

  public getStats(): MysqlProxyStats {
    return { ...this.stats };
  }

  public async start(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      this.server = net.createServer((clientSocket) => {
        this.handleClientConnection(clientSocket);
      });

      this.server.on("error", (err) => {
        reject(err);
      });

      this.server.listen(this.listenPort, this.listenHost, () => {
        const addr = this.server?.address();
        if (addr && typeof addr === "object") {
          this.boundPort = addr.port;
        }
        if (this.verbose) {
          console.log(
            `🛡️ [MYSQL_PROXY] Listening on ${this.listenHost}:${this.listenPort} -> Upstream MySQL ${this.upstreamHost}:${this.upstreamPort}`,
          );
        }
        resolve();
      });
    });
  }

  public async stop(): Promise<void> {
    for (const socket of this.activeSockets) {
      socket.destroy();
    }
    this.activeSockets.clear();

    return new Promise((resolve) => {
      if (!this.server) {
        resolve();
        return;
      }
      const s = this.server;
      this.server = null;
      s.close(() => resolve());
    });
  }

  private handleClientConnection(clientSocket: net.Socket): void {
    this.stats.activeConnections++;
    this.stats.totalConnections++;
    this.metricsRegistry.connectionsActive.inc();
    this.metricsRegistry.connectionsTotal.inc();
    this.activeSockets.add(clientSocket);

    let clientBuffer = Buffer.alloc(0);
    let upstreamConnected = false;
    const queuedClientPackets: Buffer[] = [];

    const upstreamSocket = new net.Socket();
    this.activeSockets.add(upstreamSocket);

    clientSocket.on("close", () => {
      this.activeSockets.delete(clientSocket);
      this.metricsRegistry.connectionsActive.dec();
      upstreamSocket.destroy();
    });

    upstreamSocket.on("close", () => {
      this.activeSockets.delete(upstreamSocket);
      clientSocket.destroy();
    });

    upstreamSocket.connect(this.upstreamPort, this.upstreamHost, () => {
      upstreamConnected = true;
      while (queuedClientPackets.length > 0) {
        const pkt = queuedClientPackets.shift();
        if (pkt) upstreamSocket.write(pkt);
      }
    });

    let upstreamBuffer = Buffer.alloc(0);
    let resultState: "idle" | "col_defs" | "rows" = "idle";
    let expectedCols = 0;
    let activeColumns: string[] = [];
    const pendingPrepareSqls: string[] = [];
    const preparedStatements = new Map<number, { sql: string; numParams: number }>();

    upstreamSocket.on("data", (data: Buffer | string) => {
      if (clientSocket.destroyed) return;
      const chunk = typeof data === "string" ? Buffer.from(data) : data;
      if (pendingPrepareSqls.length === 0 && !this.wireMasker) {
        clientSocket.write(chunk);
        return;
      }
      upstreamBuffer = Buffer.concat([upstreamBuffer, chunk]);
      const outParts: Buffer[] = [];
      while (hasCompleteMysqlPacket(upstreamBuffer)) {
        const pkt = decodeMysqlPacket(upstreamBuffer);
        if (!pkt) break;
        upstreamBuffer = upstreamBuffer.subarray(pkt.raw.length);
        const firstByte = pkt.payload[0];

        if (pendingPrepareSqls.length > 0 && resultState === "idle") {
          const prepareOk = parseMysqlStmtPrepareOk(pkt);
          if (prepareOk) {
            const sql = pendingPrepareSqls.shift()!;
            preparedStatements.set(prepareOk.stmtId, {
              sql,
              numParams: prepareOk.numParams,
            });
            outParts.push(pkt.raw);
            continue;
          }
          if (firstByte === 0xff) {
            pendingPrepareSqls.shift();
            outParts.push(pkt.raw);
            continue;
          }
        }

        if (!this.wireMasker) {
          outParts.push(pkt.raw);
          continue;
        }

        if (resultState === "idle") {
          // Non-resultset OK/ERR/EOF/Handshake packets start with 0x00, 0xfe, 0xff or > 250 in handshake
          if (
            pkt.payload.length >= 1 &&
            pkt.payload.length <= 3 &&
            firstByte >= 1 &&
            firstByte < 0xfb
          ) {
            resultState = "col_defs";
            expectedCols = firstByte;
            activeColumns = [];
          }
          outParts.push(pkt.raw);
        } else if (resultState === "col_defs") {
          if (firstByte === 0xfe && pkt.payload.length < 9) {
            resultState = "rows";
          } else {
            const colName = decodeMysqlColumnDefName(pkt.raw);
            if (colName !== null) activeColumns.push(colName);
            if (activeColumns.length >= expectedCols && expectedCols > 0) {
              // Next packet may be optional EOF (pre-CLIENT_DEPRECATE_EOF) or directly row
              resultState = "rows";
            }
          }
          outParts.push(pkt.raw);
        } else {
          // rows state
          if ((firstByte === 0xfe && pkt.payload.length < 9) || firstByte === 0xff) {
            resultState = "idle";
            activeColumns = [];
            expectedCols = 0;
            outParts.push(pkt.raw);
          } else {
            outParts.push(this.wireMasker.maskMysqlRowPacket(pkt.raw, activeColumns));
          }
        }
      }
      if (outParts.length > 0) {
        clientSocket.write(Buffer.concat(outParts));
      }
    });

    upstreamSocket.on("error", (err) => {
      if (!clientSocket.destroyed) {
        const errorPacket = encodeMysqlErrorPacket({
          sequenceId: 1,
          errorCode: 2003,
          message: `[DBSHIELD_PROXY] Failed to connect to upstream MySQL server at ${this.upstreamHost}:${this.upstreamPort}: ${err.message}`,
        });
        clientSocket.write(errorPacket);
        clientSocket.end();
      }
    });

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

      while (hasCompleteMysqlPacket(clientBuffer)) {
        const packet = decodeMysqlPacket(clientBuffer);
        if (!packet) break;

        // Advance buffer past this packet
        clientBuffer = clientBuffer.subarray(packet.raw.length);

        if (isMysqlQueryPacket(packet)) {
          this.stats.queriesProcessed++;

          const sql = extractSqlFromMysqlPacket(packet) || "";
          const rawGuardResult = this.sqlGuard.evaluate(sql);
          const vsResult = this.virtualSchema?.isEnabled()
            ? this.virtualSchema.evaluateAccess(sql, "mysql", this.role)
            : { allowed: true, violations: [] };
          const guardResult = !rawGuardResult.allowed
            ? rawGuardResult
            : !vsResult.allowed
              ? {
                  allowed: false,
                  riskLevel: "CRITICAL" as const,
                  riskScore: 95,
                  operation: rawGuardResult.operation,
                  targetTables: rawGuardResult.targetTables,
                  violations: vsResult.violations,
                  warnings: rawGuardResult.warnings,
                  requiresDryRun: false,
                }
              : rawGuardResult;

          if (!guardResult.allowed) {
            this.stats.queriesIntercepted++;
            this.metricsRegistry.queriesTotal.inc({ status: "blocked" });
            this.metricsRegistry.queriesBlockedTotal.inc({ rule: "BLOCKED" });

            const primaryViolation =
              guardResult.violations[0]?.message ||
              "Query blocked by DBShield SQL guardrail policy.";

            const errorPacket = encodeMysqlErrorPacket({
              sequenceId: packet.sequenceId + 1,
              errorCode: 1148,
              sqlState: "42000",
              message: `[DBSHIELD_MUTATION_GUARD] ${primaryViolation}`,
            });

            clientSocket.write(errorPacket);

            this.logger.log({
              auditId: `mysql-${Date.now()}`,
              timestamp: new Date().toISOString(),
              sql,
              operation: guardResult.operation,
              status: "BLOCKED",
              riskLevel: guardResult.riskLevel,
              riskScore: guardResult.riskScore,
              violations: guardResult.violations.map((v) => v.message),
            });
            continue;
          }

          this.stats.queriesAllowed++;
          this.metricsRegistry.queriesTotal.inc({ status: "allowed" });

          const isSelect = guardResult.operation === "SELECT";
          if (this.enableReadReplicaRouting && this.readReplicaHost && isSelect) {
            this.stats.routedToReplica++;
          } else {
            this.stats.routedToPrimary++;
          }

          if (packet.command === MYSQL_COM_STMT_PREPARE) {
            pendingPrepareSqls.push(sql);
          }

          const outgoingPacket =
            packet.command === MYSQL_COM_QUERY && this.tenantId
              ? (() => {
                  const rls = rewriteSqlWithRls(sql, {
                    tenantId: this.tenantId!,
                    columnName: this.rlsColumn,
                  });
                  return rls.modified
                    ? encodeMysqlQueryPacket(rls.sql, packet.sequenceId)
                    : packet.raw;
                })()
              : packet.raw;

          forwardToUpstream(outgoingPacket);
        } else if (packet.command === MYSQL_COM_STMT_EXECUTE) {
          this.stats.queriesProcessed++;
          const stmtId = packet.payload.length >= 5 ? packet.payload.readUInt32LE(1) : -1;
          const meta = preparedStatements.get(stmtId);
          const execInfo = parseMysqlStmtExecute(packet, meta?.numParams ?? 0);
          if (meta && execInfo) {
            const reconstructed = reconstructMysqlPreparedSql(meta.sql, execInfo.params);
            const rawGuard = this.sqlGuard.evaluate(reconstructed);
            const vsEval = this.virtualSchema?.isEnabled()
              ? this.virtualSchema.evaluateAccess(reconstructed, "mysql", this.role)
              : { allowed: true, violations: [] };
            if (!rawGuard.allowed || !vsEval.allowed) {
              this.stats.queriesIntercepted++;
              this.metricsRegistry.queriesTotal.inc({ status: "blocked" });
              this.metricsRegistry.queriesBlockedTotal.inc({ rule: "BLOCKED" });
              const reason =
                (!rawGuard.allowed
                  ? rawGuard.violations[0]?.message
                  : vsEval.violations[0]?.message) ||
                "Prepared statement execution blocked by DBShield guardrail.";
              clientSocket.write(
                encodeMysqlErrorPacket({
                  sequenceId: packet.sequenceId + 1,
                  errorCode: 1148,
                  sqlState: "42000",
                  message: `[DBSHIELD_MUTATION_GUARD] ${reason}`,
                }),
              );
              continue;
            }
          }
          this.stats.queriesAllowed++;
          this.metricsRegistry.queriesTotal.inc({ status: "allowed" });
          forwardToUpstream(packet.raw);
        } else {
          if (packet.command === MYSQL_COM_STMT_CLOSE && packet.payload.length >= 5) {
            preparedStatements.delete(packet.payload.readUInt32LE(1));
          }
          // Handshake, authentication, ping, or status packet
          forwardToUpstream(packet.raw);
        }
      }
    });
  }
}
