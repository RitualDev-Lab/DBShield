import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  type LicenseClaims,
  assertLicensed,
  checkLicensed,
  getLicenseStatus,
  mintLicenseKey,
  planAllows,
  resolveLicenseKey,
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

  it("rejects structurally malformed payloads and garbage signatures (fail closed)", () => {
    const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64url");
    const fakeKey = (payloadB64: string) => `DBSHIELD-LIC-${payloadB64}.sig`;
    // Missing dot / empty signature / empty payload.
    assert.equal(verifyLicenseKey("DBSHIELD-LIC-nodot", { now }).valid, false);
    assert.equal(verifyLicenseKey("DBSHIELD-LIC-", { now }).valid, false);
    assert.equal(verifyLicenseKey("DBSHIELD-LIC-.sig", { now }).valid, false);
    // Payload is not JSON, or is JSON but not an object.
    assert.equal(verifyLicenseKey(fakeKey(b64("not json")), { now }).valid, false);
    assert.equal(verifyLicenseKey(fakeKey(b64("42")), { now }).valid, false);
    assert.equal(verifyLicenseKey(fakeKey(b64("null")), { now }).valid, false);
    // Each claim guard in parseClaims.
    assert.equal(
      verifyLicenseKey(fakeKey(b64(JSON.stringify({ ...claims(), plan: "pro" }))), { now }).valid,
      false,
    );
    assert.equal(
      verifyLicenseKey(fakeKey(b64(JSON.stringify({ ...claims(), expiresAt: "soon" }))), { now })
        .valid,
      false,
    );
    assert.equal(
      verifyLicenseKey(fakeKey(b64(JSON.stringify({ ...claims(), orgId: "" }))), { now }).valid,
      false,
    );
    assert.equal(
      verifyLicenseKey(fakeKey(b64(JSON.stringify({ ...claims(), seats: -1 }))), { now }).valid,
      false,
    );
    assert.equal(
      verifyLicenseKey(fakeKey(b64(JSON.stringify({ ...claims(), seats: "5" }))), { now }).valid,
      false,
    );
    // Well-formed claims but invalid signature encoding (embedded key path).
    assert.equal(verifyLicenseKey(fakeKey(b64(JSON.stringify(claims()))), { now }).valid, false);
    // Invalid explicit public key must fail closed, never throw.
    const good = mintLicenseKey(claims(), privPem);
    assert.equal(verifyLicenseKey(good, { now, publicKeyDerB64: "!!!not-base64!!!" }).valid, false);
  });

  it("resolveLicenseKey: explicit wins, env fallback, home-file fallback", () => {
    const prevEnv = process.env.DBSHIELD_LICENSE_KEY;
    try {
      assert.equal(resolveLicenseKey("  DBSHIELD-LIC-explicit.key  "), "DBSHIELD-LIC-explicit.key");
      process.env.DBSHIELD_LICENSE_KEY = "DBSHIELD-LIC-from-env";
      assert.equal(resolveLicenseKey(), "DBSHIELD-LIC-from-env");
      // Explicit argument still beats env; blank explicit falls through to env.
      assert.equal(resolveLicenseKey("DBSHIELD-LIC-arg"), "DBSHIELD-LIC-arg");
      assert.equal(resolveLicenseKey("   "), "DBSHIELD-LIC-from-env");
      process.env.DBSHIELD_LICENSE_KEY = undefined;
      // Non-DBShield env values are ignored (then falls to the home file).
      process.env.DBSHIELD_LICENSE_KEY = "ASHIELD-LIC-other-product";
      assert.equal(resolveLicenseKey(), "");

      // Home file: ~/.dbshield/license.key
      const homeDir = process.env.HOME || process.env.USERPROFILE || tmpdir();
      const licDir = join(homeDir, ".dbshield");
      const licPath = join(licDir, "license.key");
      const backupPath = `${licPath}.phase6-backup`;
      let hadFile = false;
      try {
        writeFileSync(backupPath, "backup", "utf8");
        hadFile = true;
      } catch {
        hadFile = false;
      }
      try {
        mkdirSync(licDir, { recursive: true });
        writeFileSync(licPath, "DBSHIELD-LIC-from-file\n", "utf8");
        process.env.DBSHIELD_LICENSE_KEY = undefined;
        assert.equal(resolveLicenseKey(), "DBSHIELD-LIC-from-file");
      } finally {
        try {
          rmSync(licPath, { force: true });
          if (hadFile) rmSync(backupPath, { force: true });
        } catch {
          // best effort cleanup
        }
      }
      // Env with a DBShield key still beats an absent home file.
      process.env.DBSHIELD_LICENSE_KEY = "DBSHIELD-LIC-env-again";
      assert.equal(resolveLicenseKey(), "DBSHIELD-LIC-env-again");
      // No key anywhere -> empty string (fail closed, no throw).
      process.env.DBSHIELD_LICENSE_KEY = undefined;
      assert.equal(resolveLicenseKey(), "");
    } finally {
      if (prevEnv === undefined) process.env.DBSHIELD_LICENSE_KEY = undefined;
      else process.env.DBSHIELD_LICENSE_KEY = prevEnv;
    }
  });

  it("checkLicensed/assertLicensed/getLicenseStatus cover invalid-key and no-key paths", () => {
    const prevEnv = process.env.DBSHIELD_LICENSE_KEY;
    try {
      process.env.DBSHIELD_LICENSE_KEY = undefined;
      const noKey = checkLicensed("dashboard");
      assert.equal(noKey.allowed, false);
      assert.match(noKey.reason ?? "", /No license key found/);

      const garbage = checkLicensed("dashboard", { licenseKey: "DBSHIELD-LIC-bad.sig" });
      assert.equal(garbage.allowed, false);
      assert.equal(garbage.valid, false);

      assert.throws(
        () => assertLicensed("siem", { licenseKey: "DBSHIELD-LIC-bad.sig" }),
        /Invalid DBShield license/,
      );

      const badStatus = getLicenseStatus({ licenseKey: "DBSHIELD-LIC-bad.sig" });
      assert.equal(badStatus.licensed, false);
      assert.ok(badStatus.reason);

      // Enterprise plan allows every feature; team plan via assert returns claims.
      const entKey = mintLicenseKey(claims(), privPem);
      for (const f of ["dashboard", "sso", "chatops", "compliance", "siem"] as const) {
        assert.equal(
          checkLicensed(f, { licenseKey: entKey, now, publicKeyDerB64: pubB64 }).allowed,
          true,
        );
      }
      const teamClaims = assertLicensed("compliance", {
        licenseKey: mintLicenseKey(claims({ plan: "team", seats: 3 }), privPem),
        now,
        publicKeyDerB64: pubB64,
      });
      assert.equal(teamClaims.seats, 3);
    } finally {
      if (prevEnv === undefined) process.env.DBSHIELD_LICENSE_KEY = undefined;
      else process.env.DBSHIELD_LICENSE_KEY = prevEnv;
    }
  });
});
