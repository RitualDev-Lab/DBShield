import crypto from "node:crypto";

/**
 * Returns true only when explicitly running in a development or test environment.
 */
export function isExplicitDevOrTestMode(): boolean {
  const env = process.env.NODE_ENV?.toLowerCase();
  return (
    env === "development" ||
    env === "test" ||
    process.env.DBSHIELD_DEV_MODE === "1" ||
    process.env.DBSHIELD_DEV_MODE === "true"
  );
}

/**
 * Resolves a cryptographic secret or salt without hardcoded production fallbacks.
 * Throws in production or when no secret is provided outside explicit dev/test mode.
 */
export function resolveCryptoSecret(options: {
  explicit?: string;
  envVar?: string;
  label: string;
}): string {
  const explicit = options.explicit?.trim();
  if (explicit) {
    return explicit;
  }

  const fromEnv = options.envVar ? process.env[options.envVar]?.trim() : undefined;
  if (fromEnv) {
    return fromEnv;
  }

  if (process.env.NODE_ENV === "production") {
    const envHint = options.envVar ? ` or set ${options.envVar}` : "";
    throw new Error(
      `[DBSHIELD_CONFIG_ERROR] Missing required ${options.label} in production. Provide it explicitly${envHint}.`,
    );
  }

  return crypto.randomBytes(32).toString("hex");
}
