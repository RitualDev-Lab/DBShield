import { spawn } from "node:child_process";
import { DEFAULT_CONFIG, loadConfig } from "./config/index.js";
import { MysqlWireProxy, PostgresWireProxy } from "./proxy/index.js";
import type { DBShieldConfig, DryRunResult } from "./types/index.js";

export interface RewrittenDatabaseTarget {
  dialect: "postgres" | "mysql";
  upstreamHost: string;
  upstreamPort: number;
  rewrittenUrl: string;
  upstreamUrlForDryRun?: string;
}

export interface DbShieldRunOptions {
  command: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  upstreamUrl?: string;
  config?: DBShieldConfig;
  maxRows?: number;
  maxQueryMs?: number;
  maxMutationRows?: number;
  allowSelectStar?: boolean;
  enablePiiMasking?: boolean;
  dryRunExecutor?: (sql: string) => Promise<DryRunResult>;
  silent?: boolean;
}

export interface DbShieldRunResult {
  exitCode: number;
  proxyPort: number;
  dialect: "postgres" | "mysql";
  rewrittenDatabaseUrl: string;
}

/**
 * Computes the rewritten localhost proxy URL and extracts upstream host/port from DATABASE_URL.
 */
export function rewriteDatabaseUrlForProxy(
  rawUrl: string | undefined,
  proxyPort: number,
  fallbackUpstreamPort = 5432,
  fallbackDialect: "postgres" | "mysql" = "postgres",
): RewrittenDatabaseTarget {
  if (rawUrl && /^postgres(?:ql)?:\/\//i.test(rawUrl)) {
    const parsed = new URL(rawUrl);
    const upstreamHost = parsed.hostname || "127.0.0.1";
    const upstreamPort = parsed.port ? Number.parseInt(parsed.port, 10) || 5432 : 5432;
    parsed.hostname = "127.0.0.1";
    parsed.port = String(proxyPort);
    return {
      dialect: "postgres",
      upstreamHost,
      upstreamPort,
      rewrittenUrl: parsed.toString(),
      upstreamUrlForDryRun: rawUrl,
    };
  }

  if (rawUrl && /^mysql:\/\//i.test(rawUrl)) {
    const parsed = new URL(rawUrl);
    const upstreamHost = parsed.hostname || "127.0.0.1";
    const upstreamPort = parsed.port ? Number.parseInt(parsed.port, 10) || 3306 : 3306;
    parsed.hostname = "127.0.0.1";
    parsed.port = String(proxyPort);
    return {
      dialect: "mysql",
      upstreamHost,
      upstreamPort,
      rewrittenUrl: parsed.toString(),
    };
  }

  const scheme = fallbackDialect === "mysql" ? "mysql" : "postgres";
  const defaultUpPort = fallbackDialect === "mysql" ? 3306 : fallbackUpstreamPort;
  return {
    dialect: fallbackDialect,
    upstreamHost: "127.0.0.1",
    upstreamPort: defaultUpPort,
    rewrittenUrl: `${scheme}://127.0.0.1:${proxyPort}/dbshield`,
  };
}

/**
 * Starts an ephemeral DBShield wire proxy on a free port, rewrites DATABASE_URL in the
 * child process environment, runs the command, and cleanly tears down the proxy on exit.
 */
export async function runWithDbShieldProxy(
  options: DbShieldRunOptions,
): Promise<DbShieldRunResult> {
  if (!options.command || options.command.length === 0) {
    throw new Error("Missing command to execute. Usage: dbshield run -- <command>");
  }

  const cwd = options.cwd ?? process.cwd();
  const baseEnv = options.env ?? process.env;
  const loaded = options.config ?? (await loadConfig().catch(() => DEFAULT_CONFIG));

  const effectiveConfig: DBShieldConfig = {
    ...loaded,
    enablePiiMasking: options.enablePiiMasking ?? true,
    autoDryRunMutations: true,
    blockUnindexedSeqScan: !options.allowSelectStar,
    maxRowsPerRead: options.maxRows ?? loaded.maxRowsPerRead,
    maxRowsPerMutation: options.maxMutationRows ?? loaded.maxRowsPerMutation,
    statementTimeoutMs: options.maxQueryMs ?? loaded.statementTimeoutMs,
  };

  const rawUpstream =
    options.upstreamUrl || baseEnv.DATABASE_URL || loaded.connectionString || undefined;
  const fallbackDialect = loaded.dialect === "mysql" ? "mysql" : "postgres";
  const initialTarget = rewriteDatabaseUrlForProxy(
    rawUpstream,
    0,
    fallbackDialect === "mysql" ? effectiveConfig.mysqlUpstreamPort : effectiveConfig.upstreamPort,
    fallbackDialect,
  );

  const proxy =
    initialTarget.dialect === "mysql"
      ? new MysqlWireProxy({
          listenPort: 0,
          listenHost: "127.0.0.1",
          upstreamHost: initialTarget.upstreamHost,
          upstreamPort: initialTarget.upstreamPort,
          config: effectiveConfig,
          verbose: false,
        })
      : new PostgresWireProxy({
          listenPort: 0,
          listenHost: "127.0.0.1",
          upstreamHost: initialTarget.upstreamHost,
          upstreamPort: initialTarget.upstreamPort,
          enableMetrics: false,
          config: effectiveConfig,
          maxRows: effectiveConfig.maxRowsPerRead,
          maxQueryMs: effectiveConfig.statementTimeoutMs,
          dryRunExecutor: options.dryRunExecutor,
          dryRunConnectionString: initialTarget.upstreamUrlForDryRun,
          cloudClient: null,
          verbose: false,
        });

  await proxy.start();
  const proxyPort = proxy.getListenPort();
  const finalTarget = rewriteDatabaseUrlForProxy(
    rawUpstream,
    proxyPort,
    initialTarget.upstreamPort,
    initialTarget.dialect,
  );

  if (!options.silent) {
    console.error(
      `🛡️  [DBShield run] Proxy listening on 127.0.0.1:${proxyPort} (${finalTarget.dialect}, maxRows=${effectiveConfig.maxRowsPerRead}, maxQueryMs=${effectiveConfig.statementTimeoutMs}, maxMutationRows=${effectiveConfig.maxRowsPerMutation}, PII masking=ON)`,
    );
  }

  const childEnv: NodeJS.ProcessEnv = {
    ...baseEnv,
    DATABASE_URL: finalTarget.rewrittenUrl,
    ...(baseEnv.POSTGRES_URL ? { POSTGRES_URL: finalTarget.rewrittenUrl } : {}),
    ...(finalTarget.dialect === "postgres"
      ? { PGHOST: "127.0.0.1", PGPORT: String(proxyPort) }
      : {}),
    DBSHIELD_PROXY_PORT: String(proxyPort),
    DBSHIELD_PROXY_URL: finalTarget.rewrittenUrl,
    DBSHIELD_PROTECTED: "1",
  };

  try {
    const [cmd, ...cmdArgs] = options.command;
    const useShell = process.platform === "win32" && /\.(cmd|bat)$/i.test(cmd);
    const exitCode = await new Promise<number>((resolve, reject) => {
      const child = spawn(cmd, cmdArgs, {
        cwd,
        env: childEnv,
        stdio: "inherit",
        shell: useShell,
      });

      const forwardSignal = (sig: NodeJS.Signals) => {
        if (!child.killed) {
          try {
            child.kill(sig);
          } catch {
            // ignore
          }
        }
      };

      const onSigInt = () => forwardSignal("SIGINT");
      const onSigTerm = () => forwardSignal("SIGTERM");
      process.on("SIGINT", onSigInt);
      process.on("SIGTERM", onSigTerm);

      const cleanupListeners = () => {
        process.off("SIGINT", onSigInt);
        process.off("SIGTERM", onSigTerm);
      };

      child.on("error", (err) => {
        cleanupListeners();
        reject(err);
      });
      child.on("close", (code) => {
        cleanupListeners();
        resolve(typeof code === "number" ? code : 1);
      });
    });

    return {
      exitCode,
      proxyPort,
      dialect: finalTarget.dialect,
      rewrittenDatabaseUrl: finalTarget.rewrittenUrl,
    };
  } finally {
    await proxy.stop();
  }
}
