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

function stripEnvelopedSignature(xml: string, expectedSig?: ParsedXmlElement): string | null {
  const sigs = findXmlElements(xml, "Signature");
  if (sigs.length === 0) return xml;
  if (sigs.length > 1) return null;
  const sig = sigs[0];
  if (expectedSig && sig.full !== expectedSig.full) {
    return null;
  }
  return xml.slice(0, sig.start) + xml.slice(sig.end);
}

function hasUnsafeXmlConstructs(xml: string): boolean {
  if (/<!--|<!DOCTYPE|<!ENTITY|<!ELEMENT|<!ATTLIST|<!\[CDATA\[/i.test(xml)) {
    return true;
  }
  // Reject any processing instructions other than a standard leading <?xml ...?> declaration
  const strippedLeadingDecl = xml.replace(/^\s*<\?xml\b[^?>]*\?>/i, "");
  if (/<\?/.test(strippedLeadingDecl)) {
    return true;
  }
  return false;
}

function isAllowedXmlTransform(algUri: string): boolean {
  const lower = algUri.trim().toLowerCase();
  return (
    lower === "http://www.w3.org/2000/09/xmldsig#enveloped-signature" ||
    lower === "http://www.w3.org/2001/10/xml-exc-c14n#" ||
    lower === "http://www.w3.org/2001/10/xml-exc-c14n#withcomments" ||
    lower === "http://www.w3.org/tr/2001/rec-xml-c14n-20010315" ||
    lower === "http://www.w3.org/tr/2001/rec-xml-c14n-20010315#withcomments"
  );
}

interface ParsedXmlElement {
  full: string;
  attrs: string;
  inner: string;
  start: number;
  end: number;
}

/**
 * Linear-time XML element scanner supporting optional namespace prefixes (`ds:`, `saml:`, etc.).
 * Avoids polynomial backtracking on malformed or adversarial XML inputs.
 */
function findXmlElements(xml: string, localTagName: string): ParsedXmlElement[] {
  const results: ParsedXmlElement[] = [];
  const targetLower = localTagName.toLowerCase();
  const len = xml.length;
  let i = 0;

  while (i < len) {
    const openIdx = xml.indexOf("<", i);
    if (openIdx === -1) break;
    if (xml.startsWith("<!--", openIdx)) {
      const endComment = xml.indexOf("-->", openIdx + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }
    if (
      openIdx + 1 < len &&
      (xml[openIdx + 1] === "/" || xml[openIdx + 1] === "?" || xml[openIdx + 1] === "!")
    ) {
      const gt = xml.indexOf(">", openIdx + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    let nameEnd = openIdx + 1;
    while (nameEnd < len && /[\w:.-]/.test(xml[nameEnd])) nameEnd++;
    const fullTag = xml.slice(openIdx + 1, nameEnd);
    const colonIdx = fullTag.indexOf(":");
    const localName = (colonIdx === -1 ? fullTag : fullTag.slice(colonIdx + 1)).toLowerCase();

    const gtIdx = xml.indexOf(">", nameEnd);
    if (gtIdx === -1) break;

    if (localName !== targetLower || (nameEnd < gtIdx && !/[\s/>]/.test(xml[nameEnd]))) {
      i = gtIdx + 1;
      continue;
    }

    const attrs = xml.slice(nameEnd, gtIdx).replace(/\/$/, "");
    if (xml[gtIdx - 1] === "/") {
      results.push({
        full: xml.slice(openIdx, gtIdx + 1),
        attrs,
        inner: "",
        start: openIdx,
        end: gtIdx + 1,
      });
      i = gtIdx + 1;
      continue;
    }

    let depth = 1;
    let cursor = gtIdx + 1;
    let closedEnd = -1;
    while (cursor < len && depth > 0) {
      const nextLt = xml.indexOf("<", cursor);
      if (nextLt === -1) break;
      const isClose = xml[nextLt + 1] === "/";
      const tagStart = isClose ? nextLt + 2 : nextLt + 1;
      let tEnd = tagStart;
      while (tEnd < len && /[\w:.-]/.test(xml[tEnd])) tEnd++;
      const tagToken = xml.slice(tagStart, tEnd);
      const cIdx = tagToken.indexOf(":");
      const lName = (cIdx === -1 ? tagToken : tagToken.slice(cIdx + 1)).toLowerCase();
      const nextGt = xml.indexOf(">", tEnd);
      if (nextGt === -1) break;
      if (lName === targetLower && (tEnd === nextGt || /[\s/>]/.test(xml[tEnd]))) {
        if (isClose) {
          depth--;
          if (depth === 0) {
            closedEnd = nextGt + 1;
            results.push({
              full: xml.slice(openIdx, closedEnd),
              attrs,
              inner: xml.slice(gtIdx + 1, nextLt),
              start: openIdx,
              end: closedEnd,
            });
            break;
          }
        } else if (xml[nextGt - 1] !== "/") {
          depth++;
        }
      }
      cursor = nextGt + 1;
    }
    i = closedEnd !== -1 ? closedEnd : gtIdx + 1;
  }

  return results;
}

function readXmlAttr(attrs: string, attrName: string): string | undefined {
  const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`(?:^|\\s)${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i").exec(attrs);
  if (!match) return undefined;
  return match[1] ?? match[2] ?? "";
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
    assertionId?: string;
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

    if (!xml || xml.length > 512 * 1024 || !/<(?:[\w-]+:)?(?:Response|Assertion)\b/i.test(xml)) {
      return { valid: false, error: "Malformed SAMLResponse XML" };
    }

    if (hasUnsafeXmlConstructs(xml)) {
      return {
        valid: false,
        error:
          "SAMLResponse contains disallowed XML comments, DTD/entities, CDATA, or processing instructions",
      };
    }

    // Require exactly one Signature and exactly one Assertion in the entire SAML payload (anti-XSW)
    const allSignatures = findXmlElements(xml, "Signature");
    if (allSignatures.length !== 1) {
      return {
        valid: false,
        error:
          allSignatures.length === 0
            ? "SAMLResponse is missing required XML Signature"
            : "SAMLResponse contains multiple XML Signatures (rejected)",
      };
    }
    const allAssertions = findXmlElements(xml, "Assertion");
    if (allAssertions.length !== 1) {
      return {
        valid: false,
        error: "SAMLResponse must contain exactly one Assertion element",
      };
    }

    const sigEl = allSignatures[0];
    const sigBlock = sigEl.full;
    if (findXmlElements(sigEl.inner, "Assertion").length > 0) {
      return { valid: false, error: "Unexpected Assertion nested inside XML Signature" };
    }

    // If an X509Certificate is embedded in KeyInfo, it must match configured samlCert
    const embeddedCerts = findXmlElements(sigBlock, "X509Certificate");
    if (embeddedCerts.length > 1) {
      return { valid: false, error: "Multiple X509Certificate elements in SAMLResponse" };
    }
    const embeddedCertEl = embeddedCerts[0];
    if (embeddedCertEl) {
      try {
        const embeddedCert = new crypto.X509Certificate(
          normalizePemCertificate(embeddedCertEl.inner),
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

    // Parse SignedInfo strictly within Signature, and SignatureMethod/Reference strictly within SignedInfo!
    // Prevents an attacker from placing an unsigned <Reference> before <SignedInfo> inside <Signature>.
    const signedInfoEls = findXmlElements(sigEl.inner, "SignedInfo");
    const sigValueEls = findXmlElements(sigEl.inner, "SignatureValue");
    if (signedInfoEls.length !== 1 || sigValueEls.length !== 1) {
      return { valid: false, error: "Incomplete or ambiguous XML-DSig SignedInfo/SignatureValue" };
    }
    const signedInfoEl = signedInfoEls[0];
    const sigValueEl = sigValueEls[0];

    const sigMethodEls = findXmlElements(signedInfoEl.inner, "SignatureMethod");
    const refEls = findXmlElements(signedInfoEl.inner, "Reference");
    const totalRefsInSig = findXmlElements(sigEl.inner, "Reference");
    if (sigMethodEls.length !== 1 || refEls.length !== 1 || totalRefsInSig.length !== 1) {
      return {
        valid: false,
        error: "XML-DSig SignedInfo must contain exactly one SignatureMethod and one Reference",
      };
    }

    const sigMethodEl = sigMethodEls[0];
    const refEl = refEls[0];
    const sigMethodAlg = readXmlAttr(sigMethodEl.attrs, "Algorithm");
    const refUri = readXmlAttr(refEl.attrs, "URI");

    if (!sigMethodAlg || refUri === undefined) {
      return { valid: false, error: "Incomplete XML-DSig elements in SAMLResponse" };
    }

    for (const transformEl of findXmlElements(refEl.inner, "Transform")) {
      const tAlg = readXmlAttr(transformEl.attrs, "Algorithm") || "";
      if (!isAllowedXmlTransform(tAlg)) {
        return { valid: false, error: `Unsupported XML-DSig Transform Algorithm: ${tAlg}` };
      }
    }

    const signedInfoXml = signedInfoEl.full;
    const signatureBytes = Buffer.from(sigValueEl.inner.replace(/\s+/g, ""), "base64");
    const sigAlg = mapXmlSigAlg(sigMethodAlg);
    if (!sigAlg) {
      return { valid: false, error: `Unsupported SAML SignatureMethod: ${sigMethodAlg}` };
    }

    const refBody = refEl.inner;
    const digestMethodEls = findXmlElements(refBody, "DigestMethod");
    const digestValueEls = findXmlElements(refBody, "DigestValue");
    const digestMethodEl = digestMethodEls.length === 1 ? digestMethodEls[0] : undefined;
    const digestValueEl = digestValueEls.length === 1 ? digestValueEls[0] : undefined;
    const digestMethodAlg = digestMethodEl
      ? readXmlAttr(digestMethodEl.attrs, "Algorithm")
      : undefined;

    if (!digestMethodAlg || !digestValueEl) {
      return { valid: false, error: "Missing DigestMethod or DigestValue in SAML Reference" };
    }

    const digestAlg = mapXmlDigestAlg(digestMethodAlg);
    if (!digestAlg) {
      return { valid: false, error: `Unsupported SAML DigestMethod: ${digestMethodAlg}` };
    }
    const expectedDigest = Buffer.from(digestValueEl.inner.replace(/\s+/g, ""), "base64");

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
      signedTarget = stripEnvelopedSignature(xml, sigEl);
    } else if (refUri.startsWith("#") && refUri.length > 1) {
      const targetId = refUri.slice(1);
      const found = findUniqueElementById(xml, targetId);
      if (found) {
        const targetLocalNameMatch = found.match(/^<(?:[\w-]+:)?([A-Za-z_][\w.-]*)\b/);
        const targetLocalName = targetLocalNameMatch?.[1]?.toLowerCase();
        if (targetLocalName === "assertion" || targetLocalName === "response") {
          signedTarget = stripEnvelopedSignature(found, sigEl);
        }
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
    const verifiedAssertions = findXmlElements(signedTarget, "Assertion");
    if (verifiedAssertions.length !== 1) {
      return { valid: false, error: "Verified SAML target must contain exactly one Assertion" };
    }
    const assertionEl = verifiedAssertions[0];
    const verifiedAssertion = assertionEl.full;
    const assertionId = readXmlAttr(assertionEl.attrs, "ID");

    // Validate Assertion Conditions (NotBefore / NotOnOrAfter / Audience)
    const condEl = findXmlElements(verifiedAssertion, "Conditions")[0];
    if (condEl) {
      const notBefore = readXmlAttr(condEl.attrs, "NotBefore");
      const notOnOrAfter = readXmlAttr(condEl.attrs, "NotOnOrAfter");
      if (notBefore) {
        const nbMs = Date.parse(notBefore);
        if (Number.isNaN(nbMs) || Date.now() + 60_000 < nbMs) {
          return { valid: false, error: "SAML Assertion is not yet valid (NotBefore)" };
        }
      }
      if (notOnOrAfter) {
        const noaMs = Date.parse(notOnOrAfter);
        if (Number.isNaN(noaMs) || Date.now() >= noaMs) {
          return { valid: false, error: "SAML Assertion has expired (NotOnOrAfter)" };
        }
      }
    }

    if (this.config.clientId) {
      const audiences = findXmlElements(verifiedAssertion, "Audience").map((a) => a.inner.trim());
      if (audiences.length > 0 && !audiences.includes(this.config.clientId)) {
        return { valid: false, error: "SAML Assertion Audience mismatch" };
      }
    }

    const subjectEl = findXmlElements(verifiedAssertion, "Subject")[0];
    const nameIdEl = subjectEl
      ? findXmlElements(subjectEl.inner, "NameID")[0]
      : findXmlElements(verifiedAssertion, "NameID")[0];
    const email = nameIdEl?.inner?.trim();
    if (!email) {
      return { valid: false, error: "Verified SAML Assertion missing NameID claim" };
    }

    const roles: string[] = [];
    for (const stmtEl of findXmlElements(verifiedAssertion, "AttributeStatement")) {
      for (const attrEl of findXmlElements(stmtEl.inner, "Attribute")) {
        const attrName = (readXmlAttr(attrEl.attrs, "Name") || "").toLowerCase();
        if (
          attrName !== "role" &&
          attrName !== "roles" &&
          attrName !== "group" &&
          attrName !== "groups"
        ) {
          continue;
        }
        for (const valEl of findXmlElements(attrEl.inner, "AttributeValue")) {
          const roleVal = valEl.inner.trim();
          if (roleVal) roles.push(roleVal);
        }
      }
    }

    return {
      valid: true,
      email,
      roles: roles.length > 0 ? roles : ["developer"],
      assertionId,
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
      const samlReplayKey =
        samlCheck.assertionId || crypto.createHash("sha256").update(decodedSaml).digest("hex");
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
