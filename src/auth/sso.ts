import crypto from "node:crypto";
import { resolveCryptoSecret } from "../config/secrets.js";
import { type SharedStateStore, createConfiguredStateStore } from "../state/store.js";
import type { SsoConfig, SsoProvider, SsoUser } from "../types/index.js";

export interface SsoValidationResult {
  valid: boolean;
  user?: SsoUser;
  error?: string;
  errorCode?:
    | "EXPIRED"
    | "DOMAIN_NOT_ALLOWED"
    | "INSUFFICIENT_ROLE"
    | "INVALID_SIGNATURE"
    | "MALFORMED";
}

interface PendingStateEntry {
  expiresAt: number;
}

interface JwksCacheEntry {
  uri: string;
  keys: Array<Record<string, unknown>>;
  expiresAt: number;
}

const STATE_TTL_MS = 10 * 60 * 1000;
const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;

function normalizePemCertificate(cert: string): string {
  const trimmed = cert.trim();
  if (trimmed.includes("-----BEGIN CERTIFICATE-----")) {
    return trimmed;
  }
  const clean = trimmed.replace(/\s+/g, "");
  const lines = clean.match(/.{1,64}/g) || [clean];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----`;
}

function mapXmlDigestAlg(algorithmUri: string): string | null {
  const lower = algorithmUri.toLowerCase();
  if (lower.endsWith("#sha256") || lower.endsWith("/sha256")) return "sha256";
  if (lower.endsWith("#sha384") || lower.endsWith("/sha384")) return "sha384";
  if (lower.endsWith("#sha512") || lower.endsWith("/sha512")) return "sha512";
  if (lower.endsWith("#sha1") || lower.endsWith("/sha1")) return "sha1";
  return null;
}

function mapXmlSigAlg(algorithmUri: string): string | null {
  const lower = algorithmUri.toLowerCase();
  if (lower.includes("rsa-sha256") || lower.includes("ecdsa-sha256")) return "RSA-SHA256";
  if (lower.includes("rsa-sha384") || lower.includes("ecdsa-sha384")) return "RSA-SHA384";
  if (lower.includes("rsa-sha512") || lower.includes("ecdsa-sha512")) return "RSA-SHA512";
  if (lower.includes("rsa-sha1")) return "RSA-SHA1";
  return null;
}

function normalizeXmlForC14n(xml: string): string {
  return xml.replace(/\r\n?/g, "\n").replace(/<([A-Za-z_][\w:.-]*)([^>]*?)\s*\/>/g, "<$1$2></$1>");
}

function stripEnvelopedSignature(xml: string): string {
  return xml.replace(/<(?:[\w-]+:)?Signature\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?Signature>/i, "");
}

function findUniqueElementById(xml: string, id: string): string | null {
  const escapedId = id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const idRegex = new RegExp(`<([A-Za-z_][\\w:.-]*)\\b[^>]*\\bID=["']${escapedId}["'][^>]*>`, "g");
  const matches = Array.from(xml.matchAll(idRegex));
  if (matches.length !== 1) {
    return null;
  }

  const startMatch = matches[0];
  const startIdx = startMatch.index!;
  const tagName = startMatch[1];
  const escapedTag = tagName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tagScanner = new RegExp(`<(\\/)?${escapedTag}\\b[^>]*(\\/)?>`, "g");
  tagScanner.lastIndex = startIdx;

  let depth = 0;
  let match: RegExpExecArray | null;
  while ((match = tagScanner.exec(xml)) !== null) {
    const isClosing = Boolean(match[1]);
    const isSelfClosing = Boolean(match[2]);
    if (isSelfClosing) {
      if (depth === 0) {
        return xml.slice(startIdx, match.index + match[0].length);
      }
      continue;
    }
    if (!isClosing) {
      depth++;
    } else {
      depth--;
      if (depth === 0) {
        return xml.slice(startIdx, match.index + match[0].length);
      }
    }
  }
  return null;
}

export class SsoAuthenticator {
  private readonly config: SsoConfig;
  private readonly jwtSecret: string;
  private readonly signingKey: Buffer;
  private readonly pendingStates = new Map<string, PendingStateEntry>();
  private readonly consumedReplayIds = new Set<string>();
  private readonly store: SharedStateStore;
  private jwksCache: JwksCacheEntry | null = null;

  constructor(config: SsoConfig, store?: SharedStateStore) {
    this.jwtSecret = resolveCryptoSecret({
      explicit: config.jwtSecret,
      envVar: "DBSHIELD_SSO_JWT_SECRET",
      label: "SSO JWT signing secret (sso.jwtSecret)",
    });

    this.config = {
      ...config,
      provider: config.provider || "oidc",
      jwtSecret: this.jwtSecret,
    };
    this.store = store ?? createConfiguredStateStore();

    this.signingKey = Buffer.from(
      crypto.hkdfSync("sha256", this.jwtSecret, Buffer.alloc(0), "dbshield-sso-session-jwt", 32),
    );
  }

  public isEnabled(): boolean {
    return Boolean(this.config.enabled);
  }

  public getProvider(): SsoProvider {
    return this.config.provider;
  }

  /**
   * Generates the enterprise SSO redirect URL for initiating login with the identity provider.
   */
  public generateAuthUrl(state = crypto.randomBytes(16).toString("hex")): string {
    this.pruneExpiredStates();
    const entry = { expiresAt: Date.now() + STATE_TTL_MS };
    this.pendingStates.set(state, entry);
    void this.store
      .set(`sso:state:${state}`, JSON.stringify(entry), Math.ceil(STATE_TTL_MS / 1000))
      .catch(() => {});

    const clientId = encodeURIComponent(this.config.clientId || "dbshield-client-id");
    const redirectUri = encodeURIComponent(
      this.config.redirectUri || "http://localhost:3100/auth/callback",
    );
    const scope = encodeURIComponent("openid profile email");
    const encodedState = encodeURIComponent(state);

    switch (this.config.provider) {
      case "google": {
        return `https://accounts.google.com/o/oauth2/v2/auth?client_id=${clientId}&redirect_uri=${redirectUri}&response_type=code&scope=${scope}&state=${encodedState}&prompt=select_account`;
      }
      case "azure-ad": {
        const issuer = this.config.issuer || "https://login.microsoftonline.com/common/v2.0";
        const base = issuer.replace(/\/v2\.0\/?$/, "");
        return `${base}/oauth2/v2.0/authorize?client_id=${clientId}&response_type=code&redirect_uri=${redirectUri}&scope=${scope}&state=${encodedState}&response_mode=query`;
      }
      case "okta": {
        const issuer = (this.config.issuer || "https://dev-okta.okta.com").replace(/\/$/, "");
        return `${issuer}/v1/authorize?client_id=${clientId}&response_type=code&redirect_uri=${redirectUri}&scope=${scope}&state=${encodedState}`;
      }
      case "ping-identity": {
        const issuer = (this.config.issuer || "https://auth.pingone.com").replace(/\/$/, "");
        return `${issuer}/as/authorization.oauth2?client_id=${clientId}&response_type=code&redirect_uri=${redirectUri}&scope=${scope}&state=${encodedState}`;
      }
      case "saml": {
        const entrypoint = this.config.samlEntrypoint || "https://sso.enterprise.local/saml/login";
        return `${entrypoint}?SAMLRequest=${encodeURIComponent(this.buildMockSamlRequest())}&RelayState=${encodedState}`;
      }
      default: {
        const issuer = (this.config.issuer || "https://auth.enterprise.local").replace(/\/$/, "");
        return `${issuer}/protocol/openid-connect/auth?client_id=${clientId}&response_type=code&redirect_uri=${redirectUri}&scope=${scope}&state=${encodedState}`;
      }
    }
  }

  private pruneExpiredStates(): void {
    const now = Date.now();
    for (const [key, entry] of this.pendingStates.entries()) {
      if (entry.expiresAt <= now) {
        this.pendingStates.delete(key);
      }
    }
  }

  private validateAndConsumeState(
    state: string | undefined,
    expectedState: string | undefined,
    required: boolean,
  ): { valid: boolean; error?: string } {
    this.pruneExpiredStates();

    if (expectedState !== undefined) {
      if (!state) {
        return { valid: false, error: "Missing state parameter" };
      }
      const bufA = Buffer.from(state, "utf8");
      const bufB = Buffer.from(expectedState, "utf8");
      if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
        return { valid: false, error: "SSO state parameter mismatch" };
      }
      this.pendingStates.delete(state);
      return { valid: true };
    }

    if (!state) {
      return required
        ? { valid: false, error: "Missing required OIDC state parameter" }
        : { valid: true };
    }

    const entry = this.pendingStates.get(state);
    if (!entry || entry.expiresAt <= Date.now()) {
      this.pendingStates.delete(state);
      return { valid: false, error: "Invalid or expired SSO state parameter" };
    }

    this.pendingStates.delete(state);
    void this.store.del(`sso:state:${state}`).catch(() => {});
    return { valid: true };
  }

  private async validateAndConsumeStateAsync(
    state: string | undefined,
    expectedState: string | undefined,
    required: boolean,
  ): Promise<{ valid: boolean; error?: string }> {
    if (expectedState !== undefined || !state || this.pendingStates.has(state)) {
      return this.validateAndConsumeState(state, expectedState, required);
    }
    const stored = await this.store.get(`sso:state:${state}`);
    if (!stored) {
      return { valid: false, error: "Invalid or expired SSO state parameter" };
    }
    await this.store.del(`sso:state:${state}`);
    const entry = JSON.parse(stored) as PendingStateEntry;
    if (entry.expiresAt <= Date.now()) {
      return { valid: false, error: "Invalid or expired SSO state parameter" };
    }
    return { valid: true };
  }

  private async consumeReplayIdentifierAsync(
    replayId: string,
    ttlSeconds = 600,
  ): Promise<{ accepted: boolean; error?: string }> {
    const clean = replayId.trim();
    if (!clean) return { accepted: true };
    if (this.consumedReplayIds.has(clean)) {
      return { accepted: false, error: "SSO assertion/token replay detected" };
    }
    const ok = await this.store.setNx(`sso:replay:${clean}`, "1", ttlSeconds);
    if (!ok) {
      return { accepted: false, error: "SSO assertion/token replay detected" };
    }
    this.consumedReplayIds.add(clean);
    return { accepted: true };
  }

  public async revokeSessionTokenAsync(token: string, ttlSeconds = 86400): Promise<void> {
    const digest = crypto.createHash("sha256").update(token).digest("hex");
    await this.store.set(`sso:revoked:${digest}`, "1", ttlSeconds);
  }

  public async verifySessionTokenAsync(token: string): Promise<SsoValidationResult> {
    const base = this.verifySessionToken(token);
    if (!base.valid) return base;
    const digest = crypto.createHash("sha256").update(token).digest("hex");
    const revoked = await this.store.get(`sso:revoked:${digest}`);
    if (revoked !== null) {
      return { valid: false, error: "Session token has been revoked", errorCode: "EXPIRED" };
    }
    return base;
  }

  /**
   * Builds a simple base64-encoded SAML AuthnRequest for SAML 2.0 flow.
   */
  private buildMockSamlRequest(): string {
    const id = `_${crypto.randomBytes(16).toString("hex")}`;
    const issueInstant = new Date().toISOString();
    const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="${id}" Version="2.0" IssueInstant="${issueInstant}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${this.config.clientId || "dbshield"}</saml:Issuer></samlp:AuthnRequest>`;
    return Buffer.from(xml, "utf8").toString("base64");
  }

  /**
   * Creates a cryptographically signed session JWT using PBKDF2 key derivation.
   */
  public createSessionToken(user: SsoUser): string {
    const header = Buffer.from(JSON.stringify({ alg: "PBKDF2-SHA256", typ: "JWT" })).toString(
      "base64url",
    );
    const payload = Buffer.from(
      JSON.stringify({
        ...user,
        sub: user.id,
        iat: user.issuedAt,
        exp: user.expiresAt,
      }),
    ).toString("base64url");
    const signature = crypto
      .pbkdf2Sync(`${header}.${payload}`, this.signingKey, 10000, 32, "sha256")
      .toString("base64url");

    return `${header}.${payload}.${signature}`;
  }

  /**
   * Verifies a cryptographically signed session JWT. Rejects invalid signatures unconditionally.
   */
  public verifySessionToken(token: string): SsoValidationResult {
    if (!token || typeof token !== "string") {
      return { valid: false, error: "Empty or missing token", errorCode: "MALFORMED" };
    }

    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { valid: false, error: "Invalid JWT format", errorCode: "MALFORMED" };
    }

    const [headerB64, payloadB64, sig] = parts;

    try {
      const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as {
        alg?: string;
        typ?: string;
      };
      if (header.alg !== "PBKDF2-SHA256") {
        return {
          valid: false,
          error: "Unsupported or missing JWT signature algorithm",
          errorCode: "INVALID_SIGNATURE",
        };
      }
    } catch {
      return { valid: false, error: "Malformed JWT header", errorCode: "MALFORMED" };
    }

    const expectedSig = crypto
      .pbkdf2Sync(`${headerB64}.${payloadB64}`, this.signingKey, 10000, 32, "sha256")
      .toString("base64url");

    const sigBuf = Buffer.from(sig, "utf8");
    const expectedBuf = Buffer.from(expectedSig, "utf8");
    const validSignature =
      sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf);

    if (!validSignature) {
      return {
        valid: false,
        error: "Cryptographic signature mismatch",
        errorCode: "INVALID_SIGNATURE",
      };
    }

    try {
      const decoded = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
      const nowSec = Math.floor(Date.now() / 1000);

      const expiresAt =
        typeof decoded.exp === "number"
          ? decoded.exp
          : typeof decoded.expiresAt === "number"
            ? decoded.expiresAt
            : undefined;

      if (expiresAt === undefined || !Number.isFinite(expiresAt)) {
        return {
          valid: false,
          error: "Session token missing expiration",
          errorCode: "MALFORMED",
        };
      }

      if (expiresAt <= nowSec) {
        return { valid: false, error: "Session token has expired", errorCode: "EXPIRED" };
      }

      const issuedAt =
        typeof decoded.iat === "number"
          ? decoded.iat
          : typeof decoded.issuedAt === "number"
            ? decoded.issuedAt
            : nowSec;

      if (issuedAt > nowSec + 60) {
        return {
          valid: false,
          error: "Session token issuedAt is in the future",
          errorCode: "MALFORMED",
        };
      }

      const email = typeof decoded.email === "string" ? decoded.email : "";
      const roles: string[] = Array.isArray(decoded.roles) ? decoded.roles : ["developer"];

      const authzCheck = this.checkDomainAndRole(email, roles);
      if (!authzCheck.allowed) {
        return {
          valid: false,
          error: authzCheck.error,
          errorCode: authzCheck.errorCode,
        };
      }

      const user: SsoUser = {
        id: decoded.id || decoded.sub || `usr_${crypto.randomBytes(6).toString("hex")}`,
        email: email || "developer@enterprise.local",
        name: decoded.name || email.split("@")[0] || "SSO User",
        roles,
        provider: decoded.provider || this.config.provider,
        tenantId: decoded.tenantId,
        issuedAt,
        expiresAt,
      };

      return { valid: true, user };
    } catch (err) {
      return {
        valid: false,
        error: `Failed to decode JWT payload: ${String(err)}`,
        errorCode: "MALFORMED",
      };
    }
  }

  private checkDomainAndRole(
    email: string,
    roles: string[],
  ): { allowed: boolean; error?: string; errorCode?: "DOMAIN_NOT_ALLOWED" | "INSUFFICIENT_ROLE" } {
    if (this.config.allowedDomains && this.config.allowedDomains.length > 0) {
      const domain = email.split("@")[1]?.toLowerCase();
      const domainMatches =
        Boolean(domain) &&
        this.config.allowedDomains.some((allowed) => allowed.toLowerCase() === domain);

      if (!domainMatches) {
        return {
          allowed: false,
          error: `Domain '${domain || ""}' is not authorized. Allowed domains: ${this.config.allowedDomains.join(", ")}`,
          errorCode: "DOMAIN_NOT_ALLOWED",
        };
      }
    }

    if (this.config.allowedRoles && this.config.allowedRoles.length > 0) {
      const hasRole = roles.some((r) => this.config.allowedRoles!.includes(r));
      if (!hasRole) {
        return {
          allowed: false,
          error: `Assigned roles [${roles.join(", ")}] do not satisfy required [${this.config.allowedRoles.join(", ")}]`,
          errorCode: "INSUFFICIENT_ROLE",
        };
      }
    }

    return { allowed: true };
  }

  private async resolveOidcPublicKey(kid?: string): Promise<crypto.KeyObject | null> {
    if (this.config.oidcPublicKey) {
      return crypto.createPublicKey(this.config.oidcPublicKey);
    }

    let keys: Array<Record<string, unknown>> | undefined = this.config.jwks?.keys;

    if (!keys && this.config.jwksUri) {
      const now = Date.now();
      if (
        this.jwksCache &&
        this.jwksCache.uri === this.config.jwksUri &&
        this.jwksCache.expiresAt > now
      ) {
        keys = this.jwksCache.keys;
      } else {
        const res = await fetch(this.config.jwksUri, {
          headers: { Accept: "application/json" },
        });
        if (!res.ok) {
          return null;
        }
        const body = (await res.json()) as { keys?: Array<Record<string, unknown>> };
        if (Array.isArray(body.keys)) {
          keys = body.keys;
          this.jwksCache = {
            uri: this.config.jwksUri,
            keys,
            expiresAt: now + JWKS_CACHE_TTL_MS,
          };
        }
      }
    }

    if (!keys || keys.length === 0) {
      return null;
    }

    let jwk: Record<string, unknown> | undefined;
    if (kid) {
      jwk = keys.find((k) => k.kid === kid);
    } else if (keys.length === 1) {
      jwk = keys[0];
    } else {
      jwk = keys.find((k) => k.use === "sig") || keys[0];
    }

    if (!jwk) {
      return null;
    }

    return crypto.createPublicKey({
      key: jwk as unknown as crypto.webcrypto.JsonWebKey,
      format: "jwk",
    });
  }

  private async verifyOidcIdToken(idToken: string): Promise<{
    valid: boolean;
    claims?: Record<string, unknown>;
    error?: string;
  }> {
    const parts = idToken.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { valid: false, error: "Malformed OIDC id_token JWT" };
    }

    const [headerB64, payloadB64, sigB64] = parts;
    let header: { alg?: string; kid?: string };
    let payload: Record<string, unknown>;

    try {
      header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
      payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    } catch {
      return { valid: false, error: "Unparseable OIDC id_token header or payload" };
    }

    const alg = header?.alg;
    if (!alg || typeof alg !== "string" || alg.toLowerCase() === "none") {
      return { valid: false, error: "OIDC id_token missing or disallowed signing algorithm" };
    }

    const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "utf8");
    let sigBytes: Buffer;
    try {
      sigBytes = Buffer.from(sigB64, "base64url");
    } catch {
      return { valid: false, error: "Malformed OIDC id_token signature encoding" };
    }

    let signatureVerified = false;
    const hmacAlgs: Record<string, string> = {
      HS256: "sha256",
      HS384: "sha384",
      HS512: "sha512",
    };

    if (hmacAlgs[alg]) {
      if (!this.config.clientSecret) {
        return {
          valid: false,
          error: "OIDC clientSecret is required to verify HMAC-signed id_token",
        };
      }
      const expectedSig = crypto
        .createHmac(hmacAlgs[alg], this.config.clientSecret)
        .update(signingInput)
        .digest();
      signatureVerified =
        sigBytes.length === expectedSig.length && crypto.timingSafeEqual(sigBytes, expectedSig);
    } else {
      const asymAlgs: Record<
        string,
        { hash: string | null; dsaEncoding?: "ieee-p1363"; pss?: boolean }
      > = {
        RS256: { hash: "RSA-SHA256" },
        RS384: { hash: "RSA-SHA384" },
        RS512: { hash: "RSA-SHA512" },
        PS256: { hash: "RSA-SHA256", pss: true },
        PS384: { hash: "RSA-SHA384", pss: true },
        PS512: { hash: "RSA-SHA512", pss: true },
        ES256: { hash: "sha256", dsaEncoding: "ieee-p1363" },
        ES384: { hash: "sha384", dsaEncoding: "ieee-p1363" },
        ES512: { hash: "sha512", dsaEncoding: "ieee-p1363" },
        EdDSA: { hash: null },
      };

      const spec = asymAlgs[alg];
      if (!spec) {
        return { valid: false, error: `Unsupported OIDC id_token algorithm '${alg}'` };
      }

      const publicKey = await this.resolveOidcPublicKey(header.kid);
      if (!publicKey) {
        return {
          valid: false,
          error: "OIDC verification key / JWKS is not configured or matching key not found",
        };
      }

      try {
        if (spec.pss) {
          signatureVerified = crypto.verify(
            spec.hash,
            signingInput,
            {
              key: publicKey,
              padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
              saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
            },
            sigBytes,
          );
        } else if (spec.dsaEncoding) {
          signatureVerified = crypto.verify(
            spec.hash,
            signingInput,
            { key: publicKey, dsaEncoding: spec.dsaEncoding },
            sigBytes,
          );
        } else {
          signatureVerified = crypto.verify(spec.hash, signingInput, publicKey, sigBytes);
        }
      } catch {
        signatureVerified = false;
      }
    }

    if (!signatureVerified) {
      return { valid: false, error: "Invalid OIDC id_token signature" };
    }

    // Validate issuer (iss)
    if (!this.config.issuer) {
      return { valid: false, error: "OIDC issuer is not configured" };
    }
    const expectedIss = this.config.issuer.replace(/\/$/, "");
    const tokenIss = typeof payload.iss === "string" ? payload.iss.replace(/\/$/, "") : "";
    if (!tokenIss || tokenIss !== expectedIss) {
      return { valid: false, error: "OIDC id_token issuer (iss) mismatch" };
    }

    // Validate audience (aud)
    if (!this.config.clientId) {
      return { valid: false, error: "OIDC clientId is not configured" };
    }
    const aud = payload.aud;
    const audValid =
      aud === this.config.clientId ||
      (Array.isArray(aud) &&
        aud.includes(this.config.clientId) &&
        (payload.azp === undefined || payload.azp === this.config.clientId));
    if (!audValid) {
      return { valid: false, error: "OIDC id_token audience (aud) mismatch" };
    }

    // Validate expiration (exp) and not-before (nbf)
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= nowSec) {
      return { valid: false, error: "OIDC id_token is expired or missing exp claim" };
    }
    if (
      payload.nbf !== undefined &&
      (typeof payload.nbf !== "number" || payload.nbf > nowSec + 60)
    ) {
      return { valid: false, error: "OIDC id_token is not yet valid (nbf)" };
    }

    return { valid: true, claims: payload };
  }

  private verifySamlResponse(samlResponseB64: string): {
    valid: boolean;
    email?: string;
    name?: string;
    roles?: string[];
    error?: string;
  } {
    if (!this.config.samlCert) {
      return { valid: false, error: "SAML IdP certificate (samlCert) is not configured" };
    }

    let x509: crypto.X509Certificate;
    try {
      x509 = new crypto.X509Certificate(normalizePemCertificate(this.config.samlCert));
    } catch {
      return { valid: false, error: "Configured SAML IdP certificate is invalid" };
    }

    const nowMs = Date.now();
    if (nowMs < x509.validFromDate.getTime() || nowMs > x509.validToDate.getTime()) {
      return { valid: false, error: "Configured SAML IdP certificate is expired or not yet valid" };
    }

    let xml: string;
    try {
      xml = Buffer.from(samlResponseB64, "base64").toString("utf8");
    } catch {
      return { valid: false, error: "Invalid base64 SAMLResponse" };
    }

    if (!xml || !/<(?:[\w-]+:)?(?:Response|Assertion)\b/i.test(xml)) {
      return { valid: false, error: "Malformed SAMLResponse XML" };
    }

    const sigMatch = xml.match(
      /<(?:[\w-]+:)?Signature\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?Signature>/i,
    );
    if (!sigMatch) {
      return { valid: false, error: "SAMLResponse is missing required XML Signature" };
    }
    const sigBlock = sigMatch[0];

    // If an X509Certificate is embedded in KeyInfo, it must match configured samlCert
    const embeddedCertMatch = sigBlock.match(
      /<(?:[\w-]+:)?X509Certificate\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?X509Certificate>/i,
    );
    if (embeddedCertMatch) {
      try {
        const embeddedCert = new crypto.X509Certificate(
          normalizePemCertificate(embeddedCertMatch[1]),
        );
        if (
          embeddedCert.raw.length !== x509.raw.length ||
          !crypto.timingSafeEqual(embeddedCert.raw, x509.raw)
        ) {
          return {
            valid: false,
            error: "SAMLResponse embedded certificate does not match configured samlCert",
          };
        }
      } catch {
        return { valid: false, error: "Malformed X509Certificate in SAMLResponse" };
      }
    }

    const signedInfoMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignedInfo\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?SignedInfo>/i,
    );
    const sigValueMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignatureValue\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?SignatureValue>/i,
    );
    const sigMethodMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignatureMethod\b[^>]*Algorithm=["']([^"']+)["']/i,
    );
    const refMatch = sigBlock.match(
      /<(?:[\w-]+:)?Reference\b[^>]*URI=["']([^"']*)["'][^>]*>([\s\S]*?)<\/(?:[\w-]+:)?Reference>/i,
    );

    if (!signedInfoMatch || !sigValueMatch || !sigMethodMatch || !refMatch) {
      return { valid: false, error: "Incomplete XML-DSig elements in SAMLResponse" };
    }

    const signedInfoXml = signedInfoMatch[0];
    const signatureBytes = Buffer.from(sigValueMatch[1].replace(/\s+/g, ""), "base64");
    const sigAlg = mapXmlSigAlg(sigMethodMatch[1]);
    if (!sigAlg) {
      return { valid: false, error: `Unsupported SAML SignatureMethod: ${sigMethodMatch[1]}` };
    }

    const refUri = refMatch[1];
    const refBody = refMatch[2];
    const digestMethodMatch = refBody.match(
      /<(?:[\w-]+:)?DigestMethod\b[^>]*Algorithm=["']([^"']+)["']/i,
    );
    const digestValueMatch = refBody.match(
      /<(?:[\w-]+:)?DigestValue\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?DigestValue>/i,
    );

    if (!digestMethodMatch || !digestValueMatch) {
      return { valid: false, error: "Missing DigestMethod or DigestValue in SAML Reference" };
    }

    const digestAlg = mapXmlDigestAlg(digestMethodMatch[1]);
    if (!digestAlg) {
      return { valid: false, error: `Unsupported SAML DigestMethod: ${digestMethodMatch[1]}` };
    }
    const expectedDigest = Buffer.from(digestValueMatch[1].replace(/\s+/g, ""), "base64");

    // Verify SignatureValue over SignedInfo using configured certificate's public key
    const verifySig = (candidateXml: string): boolean => {
      try {
        const verifier = crypto.createVerify(sigAlg);
        verifier.update(candidateXml, "utf8");
        return verifier.verify(x509.publicKey, signatureBytes);
      } catch {
        return false;
      }
    };

    const sigValid = verifySig(normalizeXmlForC14n(signedInfoXml)) || verifySig(signedInfoXml);
    if (!sigValid) {
      return { valid: false, error: "Invalid SAMLResponse XML signature" };
    }

    // Resolve signed target element & verify Reference DigestValue (anti-XSW)
    let signedTarget: string | null = null;
    if (refUri === "") {
      signedTarget = stripEnvelopedSignature(xml);
    } else if (refUri.startsWith("#")) {
      const targetId = refUri.slice(1);
      const found = findUniqueElementById(xml, targetId);
      if (found) {
        signedTarget = stripEnvelopedSignature(found);
      }
    }

    if (!signedTarget) {
      return { valid: false, error: "Unable to uniquely resolve SAML Reference target" };
    }

    const matchesDigest = (candidateXml: string): boolean => {
      const computed = crypto.createHash(digestAlg).update(candidateXml, "utf8").digest();
      return (
        computed.length === expectedDigest.length &&
        crypto.timingSafeEqual(computed, expectedDigest)
      );
    };

    if (!matchesDigest(normalizeXmlForC14n(signedTarget)) && !matchesDigest(signedTarget)) {
      return { valid: false, error: "SAMLResponse Reference digest mismatch" };
    }

    // Extract Assertion strictly from the cryptographically verified signed target
    const assertionMatch = signedTarget.match(
      /<(?:[\w-]+:)?Assertion\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?Assertion>/i,
    );
    const verifiedAssertion = assertionMatch ? assertionMatch[0] : signedTarget;

    // Validate Assertion Conditions (NotBefore / NotOnOrAfter / Audience)
    const condMatch = verifiedAssertion.match(/<(?:[\w-]+:)?Conditions\b([^>]*)>/i);
    if (condMatch) {
      const attrs = condMatch[1];
      const notBefore = attrs.match(/\bNotBefore=["']([^"']+)["']/i)?.[1];
      const notOnOrAfter = attrs.match(/\bNotOnOrAfter=["']([^"']+)["']/i)?.[1];
      if (notBefore && Date.now() + 60_000 < Date.parse(notBefore)) {
        return { valid: false, error: "SAML Assertion is not yet valid (NotBefore)" };
      }
      if (notOnOrAfter && Date.now() >= Date.parse(notOnOrAfter)) {
        return { valid: false, error: "SAML Assertion has expired (NotOnOrAfter)" };
      }
    }

    if (this.config.clientId) {
      const audienceMatch = verifiedAssertion.match(
        /<(?:[\w-]+:)?Audience\b[^>]*>([^<]+)<\/(?:[\w-]+:)?Audience>/i,
      );
      if (audienceMatch && audienceMatch[1].trim() !== this.config.clientId) {
        return { valid: false, error: "SAML Assertion Audience mismatch" };
      }
    }

    const nameIdMatch = verifiedAssertion.match(
      /<(?:[\w-]+:)?NameID\b[^>]*>([^<]+)<\/(?:[\w-]+:)?NameID>/i,
    );
    const email = nameIdMatch?.[1]?.trim();
    if (!email) {
      return { valid: false, error: "Verified SAML Assertion missing NameID claim" };
    }

    const roles: string[] = [];
    const roleAttrMatches = verifiedAssertion.matchAll(
      /<(?:[\w-]+:)?Attribute\b[^>]*Name=["'](?:roles?|groups?)["'][^>]*>([\s\S]*?)<\/(?:[\w-]+:)?Attribute>/gi,
    );
    for (const attr of roleAttrMatches) {
      const valMatches = attr[1].matchAll(
        /<(?:[\w-]+:)?AttributeValue\b[^>]*>([^<]+)<\/(?:[\w-]+:)?AttributeValue>/gi,
      );
      for (const vm of valMatches) {
        const roleVal = vm[1].trim();
        if (roleVal) roles.push(roleVal);
      }
    }

    return {
      valid: true,
      email,
      roles: roles.length > 0 ? roles : ["developer"],
    };
  }

  /**
   * Handles authentication callback from IdP (validates OIDC id_token or SAMLResponse).
   * Fails closed if tokens/assertions are missing, unconfigured, or invalid.
   */
  public async handleCallback(params: {
    code?: string;
    id_token?: string;
    samlResponse?: string;
    state?: string;
    expectedState?: string;
    email?: string;
    roles?: string[];
    name?: string;
  }): Promise<{ success: boolean; user?: SsoUser; sessionToken?: string; error?: string }> {
    const nowSec = Math.floor(Date.now() / 1000);
    let email: string | undefined;
    let roles: string[] = ["developer"];
    let name: string | undefined;

    if (params.id_token) {
      const stateCheck = await this.validateAndConsumeStateAsync(
        params.state,
        params.expectedState,
        true,
      );
      if (!stateCheck.valid) {
        return { success: false, error: stateCheck.error };
      }

      const tokenCheck = await this.verifyOidcIdToken(params.id_token);
      if (!tokenCheck.valid || !tokenCheck.claims) {
        return { success: false, error: tokenCheck.error || "Invalid OIDC id_token" };
      }

      const claims = tokenCheck.claims;
      const oidcReplayId = String(claims.jti || `${claims.sub || ""}:${claims.exp || ""}`).trim();
      if (oidcReplayId) {
        const replayCheck = await this.consumeReplayIdentifierAsync(`oidc:${oidcReplayId}`, 600);
        if (!replayCheck.accepted) {
          return { success: false, error: replayCheck.error };
        }
      }
      if (typeof claims.email === "string" && claims.email.includes("@")) {
        email = claims.email;
      } else if (
        typeof claims.preferred_username === "string" &&
        claims.preferred_username.includes("@")
      ) {
        email = claims.preferred_username;
      }

      if (!email) {
        return { success: false, error: "Verified OIDC id_token is missing email claim" };
      }

      name =
        typeof claims.name === "string"
          ? claims.name
          : typeof claims.preferred_username === "string"
            ? claims.preferred_username
            : undefined;

      if (Array.isArray(claims.roles)) {
        roles = claims.roles.map(String);
      } else if (Array.isArray(claims.groups)) {
        roles = claims.groups.map(String);
      }
    } else if (params.samlResponse) {
      const stateCheck = await this.validateAndConsumeStateAsync(
        params.state,
        params.expectedState,
        false,
      );
      if (!stateCheck.valid) {
        return { success: false, error: stateCheck.error };
      }

      const samlCheck = this.verifySamlResponse(params.samlResponse);
      if (!samlCheck.valid || !samlCheck.email) {
        return { success: false, error: samlCheck.error || "Invalid SAMLResponse" };
      }

      const decodedSaml = Buffer.from(params.samlResponse, "base64").toString("utf8");
      const assertionId = decodedSaml.match(
        /<(?:\w+:)?Assertion\b[^>]*\bID=["']([^"']+)["']/i,
      )?.[1];
      const samlReplayKey =
        assertionId || crypto.createHash("sha256").update(decodedSaml).digest("hex");
      const replayCheck = await this.consumeReplayIdentifierAsync(`saml:${samlReplayKey}`, 600);
      if (!replayCheck.accepted) {
        return { success: false, error: replayCheck.error };
      }

      email = samlCheck.email;
      name = samlCheck.name;
      if (samlCheck.roles && samlCheck.roles.length > 0) {
        roles = samlCheck.roles;
      }
    } else {
      return {
        success: false,
        error: "Missing verified OIDC id_token or SAMLResponse in SSO callback",
      };
    }

    const authzCheck = this.checkDomainAndRole(email, roles);
    if (!authzCheck.allowed) {
      return { success: false, error: authzCheck.error };
    }

    const user: SsoUser = {
      id: `usr_${crypto.createHash("sha256").update(email).digest("hex").slice(0, 12)}`,
      email,
      name: name || email.split("@")[0],
      roles,
      provider: this.config.provider,
      issuedAt: nowSec,
      expiresAt: nowSec + 86400, // 24-hour enterprise session
    };

    const sessionToken = this.createSessionToken(user);
    return { success: true, user, sessionToken };
  }

  /**
   * Helper to create a fast development user session for testing or air-gapped environments.
   */
  public createDevSession(override?: Partial<SsoUser>): { user: SsoUser; sessionToken: string } {
    const nowSec = Math.floor(Date.now() / 1000);
    const user: SsoUser = {
      id: override?.id || "usr_dev_admin",
      email: override?.email || "admin@ritual.dev",
      name: override?.name || "Ritual Admin",
      roles: override?.roles || ["admin", "dba", "approver"],
      provider: override?.provider || this.config.provider || "okta",
      tenantId: override?.tenantId || "tenant-enterprise-01",
      issuedAt: nowSec,
      expiresAt: nowSec + 86400,
    };

    const sessionToken = this.createSessionToken(user);
    return { user, sessionToken };
  }
}
