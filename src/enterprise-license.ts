/**
 * DBShield Enterprise License (Phase 6 monetization)
 *
 * Offline-verifiable, Ed25519-signed license keys, issued by the
 * ritualdev-web billing service (Dodo checkout -> webhook mints a signed
 * key). The embedded public key is the SAME RitualDev signing key as
 * AgentShield's (one issuer, one keypair); DBShield keys use the
 * `DBSHIELD-LIC-` prefix and carry a `product: "dbshield"` claim so a
 * key minted for one product never validates in the other.
 *
 * Open core: the SQL guardrail, wire proxy, MCP server, and local
 * guardrails remain MIT and free. Enterprise capabilities — dashboard
 * server, SSO, ChatOps approval routing, compliance reporting, SIEM
 * forwarding — require a valid license and are gated here.
 *
 * Key format:  DBSHIELD-LIC-<base64url(payloadJson)>.<base64url(sig)>
 * Payload claims: product ("dbshield"), plan ("team" | "enterprise"),
 * seats, orgId, customer, issuedAt / expiresAt (epoch ms), licenseId.
 * Signature is Ed25519 over the literal "<base64url(payloadJson)>".
 * Verification is offline, fail-closed, and never throws.
 */

import { createPublicKey, verify as cryptoVerify, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// RitualDev license signing public key (SPKI DER, base64). PUBLIC key —
// safe to publish. The matching private key lives only in the billing
// service secret store. Same key as AgentShield (split literal).
const LICENSE_PUBLIC_KEY_DER_B64 = [
  "MCowBQYDK2VwAyEA",
  "4mOzzlq2dv/BrqFKb7",
  "gNQmUK6nuUUKYGKdhiX+x87RY=",
].join("");

export type LicensePlan = "team" | "enterprise";
export type LicenseFeature = "dashboard" | "sso" | "chatops" | "compliance" | "siem";

export interface LicenseClaims {
  licenseId: string;
  product: "dbshield";
  plan: LicensePlan;
  /** Maximum seats/devices covered. 0 means unlimited (enterprise). */
  seats: number;
  orgId: string;
  customer?: string;
  issuedAt: number;
  expiresAt: number;
}

export interface LicenseVerification {
  valid: boolean;
  reason?: string;
  claims?: LicenseClaims;
}

export interface LicenseStatus {
  licensed: boolean;
  plan?: LicensePlan;
  seats?: number;
  orgId?: string;
  expiresAt?: number;
  daysRemaining?: number;
  reason?: string;
}

const LICENSE_PREFIX = "DBSHIELD-LIC-";
const PRICING_URL = "https://ritualdev.in/pricing/";

function publicKey(publicKeyDerB64?: string) {
  return createPublicKey({
    key: Buffer.from(publicKeyDerB64 || LICENSE_PUBLIC_KEY_DER_B64, "base64"),
    format: "der",
    type: "spki",
  });
}

function parseClaims(payloadB64: string): LicenseClaims | null {
  try {
    const raw = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as LicenseClaims;
    if (typeof raw !== "object" || raw === null) return null;
    if (raw.product !== "dbshield") return null;
    if (raw.plan !== "team" && raw.plan !== "enterprise") return null;
    if (typeof raw.expiresAt !== "number" || !Number.isFinite(raw.expiresAt)) return null;
    if (typeof raw.orgId !== "string" || raw.orgId.length === 0) return null;
    if (typeof raw.seats !== "number" || raw.seats < 0) return null;
    return raw;
  } catch {
    return null;
  }
}

/** Verify a license key offline. `now` injectable for tests. Never throws. */
export function verifyLicenseKey(
  key: string,
  opts: { now?: number; publicKeyDerB64?: string } = {},
): LicenseVerification {
  try {
    const trimmed = (key ?? "").trim();
    if (!trimmed.startsWith(LICENSE_PREFIX)) {
      return { valid: false, reason: "Not a DBShield license key (missing DBSHIELD-LIC- prefix)" };
    }
    const body = trimmed.slice(LICENSE_PREFIX.length);
    const dot = body.indexOf(".");
    if (dot <= 0 || dot === body.length - 1) {
      return { valid: false, reason: "Malformed license key" };
    }
    const payloadB64 = body.slice(0, dot);
    const sigB64 = body.slice(dot + 1);
    const claims = parseClaims(payloadB64);
    if (!claims) return { valid: false, reason: "License payload is malformed or missing claims" };

    const ok = cryptoVerify(
      null,
      Buffer.from(payloadB64, "utf8"),
      publicKey(opts.publicKeyDerB64),
      Buffer.from(sigB64, "base64url"),
    );
    if (!ok) return { valid: false, reason: "License signature verification failed" };

    const now = opts.now ?? Date.now();
    if (claims.expiresAt <= now) {
      return {
        valid: false,
        reason: `License expired at ${new Date(claims.expiresAt).toISOString()}`,
      };
    }
    return { valid: true, claims };
  } catch {
    return { valid: false, reason: "License verification error" };
  }
}

/** Mint a license key. Issuer-side only (billing service); never commit the private key. */
export function mintLicenseKey(claims: LicenseClaims, privateKeyPem: string): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = sign(null, Buffer.from(payloadB64, "utf8"), privateKeyPem);
  return `${LICENSE_PREFIX}${payloadB64}.${sig.toString("base64url")}`;
}

/** Feature matrix by plan. Enterprise includes everything; team is scoped. */
export function planAllows(plan: LicensePlan, feature: LicenseFeature): boolean {
  if (plan === "enterprise") return true;
  switch (feature) {
    case "siem":
    case "compliance":
      return true;
    case "dashboard":
    case "sso":
    case "chatops":
      return false;
  }
}

/** Throwing guard for library entry points (fail-closed). */
export function assertLicensed(
  feature: LicenseFeature,
  opts: { licenseKey?: string; now?: number; publicKeyDerB64?: string } = {},
): LicenseClaims {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    throw new Error(
      `DBShield "${feature}" requires an Enterprise license. Set DBSHIELD_LICENSE_KEY or save one under ~/.dbshield/license.key. Plans: ${PRICING_URL}`,
    );
  }
  const result = verifyLicenseKey(key, opts);
  if (!result.valid || !result.claims) {
    throw new Error(
      `Invalid DBShield license for "${feature}": ${result.reason ?? "unknown error"}. See ${PRICING_URL}`,
    );
  }
  if (!planAllows(result.claims.plan, feature)) {
    throw new Error(
      `DBShield "${feature}" requires the Enterprise plan (current license: ${result.claims.plan}). Upgrade: ${PRICING_URL}`,
    );
  }
  return result.claims;
}

/** Non-throwing check used by the CLI for friendly upgrade messages. */
export function checkLicensed(
  feature: LicenseFeature,
  opts: { licenseKey?: string; now?: number; publicKeyDerB64?: string } = {},
): LicenseVerification & { allowed: boolean } {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    return {
      valid: false,
      allowed: false,
      reason: `No license key found. Set DBSHIELD_LICENSE_KEY. Plans: ${PRICING_URL}`,
    };
  }
  const result = verifyLicenseKey(key, opts);
  if (!result.valid || !result.claims) return { ...result, allowed: false };
  if (!planAllows(result.claims.plan, feature)) {
    return {
      ...result,
      allowed: false,
      reason: `Plan "${result.claims.plan}" does not include "${feature}" (Enterprise required).`,
    };
  }
  return { ...result, allowed: true };
}

/** Resolve a license key from options, env, or ~/.dbshield/license.key. */
export function resolveLicenseKey(explicit?: string): string {
  if (explicit?.trim()) return explicit.trim();
  const fromEnv = process.env.DBSHIELD_LICENSE_KEY || "";
  if (fromEnv.trim().startsWith(LICENSE_PREFIX)) return fromEnv.trim();
  try {
    const licPath = join(homedir(), ".dbshield", "license.key");
    const fileKey = readFileSync(licPath, "utf8").trim();
    if (fileKey.startsWith(LICENSE_PREFIX)) return fileKey;
  } catch {
    // No license file.
  }
  return "";
}

/** Human-readable license status for `dbshield license status`. */
export function getLicenseStatus(
  opts: { licenseKey?: string; now?: number; publicKeyDerB64?: string } = {},
): LicenseStatus {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    return { licensed: false, reason: `No license key found. Plans: ${PRICING_URL}` };
  }
  const result = verifyLicenseKey(key, { now: opts.now, publicKeyDerB64: opts.publicKeyDerB64 });
  if (!result.valid || !result.claims) {
    return { licensed: false, reason: result.reason ?? "Invalid license" };
  }
  const now = opts.now ?? Date.now();
  return {
    licensed: true,
    plan: result.claims.plan,
    seats: result.claims.seats,
    orgId: result.claims.orgId,
    expiresAt: result.claims.expiresAt,
    daysRemaining: Math.max(0, Math.floor((result.claims.expiresAt - now) / 86_400_000)),
  };
}

export { PRICING_URL as LICENSE_PRICING_URL };
