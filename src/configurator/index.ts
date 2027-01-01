import { existsSync, readdirSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export interface ConfiguratorResult {
  success: boolean;
  configPath: string;
  alreadyConfigured: boolean;
}

export interface DbShieldFleetTarget {
  clientId: string;
  clientName: string;
  userProfile: string;
  configPath: string;
  status: "protected" | "unwired" | "error";
  detail: string;
}

export interface DbShieldFleetReport {
  userHomesScanned: string[];
  dryRun: boolean;
  targets: DbShieldFleetTarget[];
}

export function getClaudeConfigPath(): string {
  const platform = os.platform();
  const homedir = os.homedir();

  if (platform === "win32") {
    const appData = process.env.APPDATA || path.join(homedir, "AppData", "Roaming");
    return path.join(appData, "Claude", "claude_desktop_config.json");
  }

  if (platform === "darwin") {
    return path.join(
      homedir,
      "Library",
      "Application Support",
      "Claude",
      "claude_desktop_config.json",
    );
  }

  // Linux and default
  return path.join(homedir, ".config", "Claude", "claude_desktop_config.json");
}

export function getCursorConfigPath(projectDir = process.cwd()): string {
  return path.join(projectDir, ".cursor", "mcp.json");
}

export function getAntigravityConfigPath(projectDir = process.cwd()): string {
  return path.join(projectDir, ".antigravity", "mcp.json");
}

export function getWindsurfConfigPath(): string {
  const homedir = os.homedir();
  return path.join(homedir, ".codeium", "windsurf", "mcp_config.json");
}

export async function installClaude(customPath?: string): Promise<ConfiguratorResult> {
  const targetPath = customPath || getClaudeConfigPath();
  return await patchMcpConfigFile(targetPath);
}

export async function installCursor(projectDir = process.cwd()): Promise<ConfiguratorResult> {
  const targetPath = getCursorConfigPath(projectDir);
  return await patchMcpConfigFile(targetPath);
}

export async function installAntigravity(projectDir = process.cwd()): Promise<ConfiguratorResult> {
  const targetPath = getAntigravityConfigPath(projectDir);
  return await patchMcpConfigFile(targetPath);
}

export async function installWindsurf(): Promise<ConfiguratorResult> {
  const targetPath = getWindsurfConfigPath();
  return await patchMcpConfigFile(targetPath);
}

export async function patchMcpConfigFile(
  targetPath: string,
  containerKey: "mcpServers" | "servers" = "mcpServers",
): Promise<ConfiguratorResult> {
  let existingConfig: Record<string, unknown> = {};
  let alreadyConfigured = false;

  try {
    const raw = await fs.readFile(targetPath, "utf8");
    existingConfig = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    // Config file doesn't exist yet, create fresh structure
  }

  const container = (existingConfig[containerKey] as Record<string, unknown> | undefined) || {};
  if (container.dbshield) {
    alreadyConfigured = true;
  }

  container.dbshield =
    containerKey === "servers"
      ? { type: "stdio", command: "npx", args: ["-y", "@ritualdev-lab/dbshield", "start"] }
      : { command: "npx", args: ["-y", "@ritualdev-lab/dbshield", "start"] };
  existingConfig[containerKey] = container;

  await fs.mkdir(path.dirname(targetPath), { recursive: true });
  await fs.writeFile(targetPath, JSON.stringify(existingConfig, null, 2), "utf8");

  return {
    success: true,
    configPath: targetPath,
    alreadyConfigured,
  };
}

const WINDOWS_SYSTEM_DIRS = new Set([
  "public",
  "default",
  "default user",
  "all users",
  "defaultapppool",
]);

function discoverUserHomesForDbShield(options: {
  allUsers?: boolean;
  userHomes?: string[];
  platformOverride?: NodeJS.Platform;
}): string[] {
  if (options.userHomes && options.userHomes.length > 0) {
    return Array.from(new Set(options.userHomes.filter((h) => existsSync(h))));
  }
  const targetPlatform = options.platformOverride || os.platform();
  const isAdmin =
    targetPlatform === "win32"
      ? (process.env.USERNAME || "").toUpperCase() === "SYSTEM"
      : typeof process.getuid === "function" && process.getuid() === 0;
  const homes = new Set<string>();
  if (existsSync(os.homedir())) homes.add(os.homedir());
  if (!(options.allUsers ?? isAdmin)) return Array.from(homes);

  const root =
    targetPlatform === "win32"
      ? path.dirname(os.homedir() || "C:\\Users\\Default")
      : targetPlatform === "darwin"
        ? "/Users"
        : "/home";
  try {
    for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
      const lower = entry.name.toLowerCase();
      if (targetPlatform === "win32" && WINDOWS_SYSTEM_DIRS.has(lower)) continue;
      if (targetPlatform === "darwin" && lower === "shared") continue;
      if (targetPlatform === "linux" && lower === "lost+found") continue;
      homes.add(path.join(root, entry.name));
    }
  } catch {
    // non-fatal
  }
  return Array.from(homes);
}

/**
 * Discovers installed AI IDEs across user profiles and configures DBShield MCP cleanly.
 */
export async function installFleetForUserHomes(
  options: {
    allUsers?: boolean;
    userHomes?: string[];
    platformOverride?: NodeJS.Platform;
    dryRun?: boolean;
  } = {},
): Promise<DbShieldFleetReport> {
  const targetPlatform = options.platformOverride || os.platform();
  const dryRun = Boolean(options.dryRun);
  const homes = discoverUserHomesForDbShield(options);
  const targets: DbShieldFleetTarget[] = [];

  for (const home of homes) {
    const userProfile = path.basename(home) || "default";
    const appData =
      targetPlatform === "win32"
        ? path.join(home, "AppData", "Roaming")
        : targetPlatform === "darwin"
          ? path.join(home, "Library", "Application Support")
          : path.join(home, ".config");

    const candidates: Array<{
      id: string;
      name: string;
      dirCheck: string;
      cfgPath: string;
      key: "mcpServers" | "servers";
    }> = [
      {
        id: "claude-desktop",
        name: "Claude Desktop",
        dirCheck: path.join(appData, "Claude"),
        cfgPath: path.join(appData, "Claude", "claude_desktop_config.json"),
        key: "mcpServers",
      },
      {
        id: "cursor",
        name: "Cursor",
        dirCheck: path.join(home, ".cursor"),
        cfgPath: path.join(home, ".cursor", "mcp.json"),
        key: "mcpServers",
      },
      {
        id: "windsurf",
        name: "Windsurf",
        dirCheck: path.join(home, ".codeium", "windsurf"),
        cfgPath: path.join(home, ".codeium", "windsurf", "mcp_config.json"),
        key: "mcpServers",
      },
      {
        id: "antigravity",
        name: "Antigravity",
        dirCheck: path.join(home, ".gemini", "antigravity"),
        cfgPath: path.join(home, ".gemini", "antigravity", "mcp_config.json"),
        key: "mcpServers",
      },
      {
        id: "vscode-copilot",
        name: "VS Code / Copilot",
        dirCheck: path.join(appData, "Code", "User"),
        cfgPath: path.join(appData, "Code", "User", "mcp.json"),
        key: "servers",
      },
    ];

    for (const c of candidates) {
      if (!existsSync(c.dirCheck)) continue;
      if (dryRun) {
        targets.push({
          clientId: c.id,
          clientName: c.name,
          userProfile,
          configPath: c.cfgPath,
          status: "unwired",
          detail: `Would configure DBShield MCP at ${c.cfgPath}`,
        });
        continue;
      }
      try {
        const res = await patchMcpConfigFile(c.cfgPath, c.key);
        targets.push({
          clientId: c.id,
          clientName: c.name,
          userProfile,
          configPath: c.cfgPath,
          status: "protected",
          detail: res.alreadyConfigured
            ? `Verified DBShield MCP in ${c.cfgPath}`
            : `Configured DBShield MCP in ${c.cfgPath}`,
        });
      } catch (err) {
        targets.push({
          clientId: c.id,
          clientName: c.name,
          userProfile,
          configPath: c.cfgPath,
          status: "error",
          detail: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  return { userHomesScanned: homes, dryRun, targets };
}
