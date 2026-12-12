import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import {
  type LicenseClaims,
  assertLicensed,
  checkLicensed,
  getLicenseStatus,
  mintLicenseKey,
  planAllows,
  verifyLicenseKey,
} from "../src/enterprise-license.js";

/** Test-only keypair: minting uses the test private key, verifying must
 *  be told the test public key (the embedded RitualDev key stays untouched). */
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pubB64 = publicKey.export({ format: "der", type: "spki" }).toString("base64");
const privPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();

const now = Date.parse("2026-12-12T00:00:00Z");
const claims = (over: Partial<LicenseClaims> = {}): LicenseClaims => ({
  licenseId: "lic-test-1",
  product: "dbshield",
  plan: "enterprise",
  seats: 0,
  orgId: "org-test",
  issuedAt: now,
  expiresAt: now + 365 * 86_400_000,
  ...over,
});

describe("Phase 6 DBShield enterprise license", () => {
  it("verifies a correctly signed enterprise key and reports status", () => {
    const key = mintLicenseKey(claims(), privPem);
    assert.ok(key.startsWith("DBSHIELD-LIC-"));
    const v = verifyLicenseKey(key, { now, publicKeyDerB64: pubB64 });
    assert.equal(v.valid, true);
    assert.equal(v.claims?.plan, "enterprise");
    assert.equal(v.claims?.product, "dbshield");

    const status = getLicenseStatus({ licenseKey: key, now, publicKeyDerB64: pubB64 });
    assert.equal(status.licensed, true);
    assert.equal(status.daysRemaining, 365);
  });

  it("rejects tampered, expired, wrong-product, and malformed keys (fail closed)", () => {
    const good = mintLicenseKey(claims(), privPem);
    const tampered = `${good.slice(0, -3)}xxx`;
    assert.equal(verifyLicenseKey(tampered, { now, publicKeyDerB64: pubB64 }).valid, false);

    const expired = mintLicenseKey(claims({ expiresAt: now - 1 }), privPem);
    const ev = verifyLicenseKey(expired, { now, publicKeyDerB64: pubB64 });
    assert.equal(ev.valid, false);
    assert.match(ev.reason ?? "", /expired/);

    // Wrong product claim must not validate even with a valid signature.
    const wrongProduct = mintLicenseKey(
      { ...claims(), product: "agentshield" } as unknown as LicenseClaims,
      privPem,
    );
    assert.equal(verifyLicenseKey(wrongProduct, { now, publicKeyDerB64: pubB64 }).valid, false);

    assert.equal(verifyLicenseKey("not-a-key", { now }).valid, false);
    assert.equal(verifyLicenseKey("", { now }).valid, false);
    // AgentShield-prefixed key must not validate here.
    assert.equal(verifyLicenseKey("ASHIELD-LIC-abc.def", { now }).valid, false);
  });

  it("enforces the feature matrix: dashboard/sso/chatops are enterprise-only", () => {
    assert.equal(planAllows("enterprise", "dashboard"), true);
    assert.equal(planAllows("team", "dashboard"), false);
    assert.equal(planAllows("team", "sso"), false);
    assert.equal(planAllows("team", "chatops"), false);
    assert.equal(planAllows("team", "siem"), true);
    assert.equal(planAllows("team", "compliance"), true);
  });

  it("assertLicensed throws without a key and for under-plan keys", () => {
    assert.throws(
      () => assertLicensed("dashboard", { licenseKey: "", publicKeyDerB64: pubB64 }),
      /requires an Enterprise license/,
    );

    const teamKey = mintLicenseKey(claims({ plan: "team", seats: 5 }), privPem);
    assert.throws(
      () => assertLicensed("dashboard", { licenseKey: teamKey, now, publicKeyDerB64: pubB64 }),
      /requires the Enterprise plan/,
    );
    const ok = assertLicensed("siem", { licenseKey: teamKey, now, publicKeyDerB64: pubB64 });
    assert.equal(ok.plan, "team");

    const check = checkLicensed("dashboard", { licenseKey: teamKey, now, publicKeyDerB64: pubB64 });
    assert.equal(check.allowed, false);
    const checkEnt = checkLicensed("dashboard", {
      licenseKey: mintLicenseKey(claims(), privPem),
      now,
      publicKeyDerB64: pubB64,
    });
    assert.equal(checkEnt.allowed, true);
  });

  it("embedded production public key is wired (no key -> not licensed, no throw)", () => {
    const status = getLicenseStatus({ licenseKey: "" });
    assert.equal(status.licensed, false);
    assert.match(status.reason ?? "", /No license key/);
  });
});
