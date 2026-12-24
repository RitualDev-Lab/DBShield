import assert from "node:assert";
import crypto from "node:crypto";
import http from "node:http";
import test from "node:test";
import { ApprovalQueue } from "../src/approval/queue.js";
import { SsoAuthenticator } from "../src/auth/sso.js";
import { DashboardServer } from "../src/dashboard/server.js";
import type { DBShieldConfig, SsoConfig } from "../src/types/index.js";

const baseConfig: DBShieldConfig = {
  dialect: "sqlite",
  safetyTier: "BALANCED",
  maxMutationRows: 10,
  requireApproval: true,
  piiMasking: true,
};

function createSelfSignedX509Cert(): { privateKey: string; certPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const now = new Date();
  const later = new Date(now.getTime() + 86_400_000);
  return buildSelfSignedCert(publicKey, privateKey, now, later);
}

function encodeLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLen(content.length), content]);
}
function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const s = `${String(date.getUTCFullYear()).slice(-2)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, "ascii"));
}
function buildSelfSignedCert(
  publicKey: crypto.KeyObject,
  privateKey: crypto.KeyObject,
  notBefore: Date,
  notAfter: Date,
): { privateKey: string; certPem: string } {
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const oidRsaSha256 = Buffer.from([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
  ]);
  const cnAttr = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0x06, Buffer.from([0x55, 0x04, 0x03])),
      derTlv(0x0c, Buffer.from("dbshield-test-idp", "utf8")),
    ]),
  );
  const rdnName = derTlv(0x30, derTlv(0x31, cnAttr));
  const validity = derTlv(0x30, Buffer.concat([derUtcTime(notBefore), derUtcTime(notAfter)]));
  const tbs = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0xa0, derTlv(0x02, Buffer.from([0x02]))),
      derTlv(0x02, Buffer.from([0x01])),
      oidRsaSha256,
      rdnName,
      validity,
      rdnName,
      spki,
    ]),
  );
  const sig = crypto.sign("RSA-SHA256", tbs, privateKey);
  const sigBitStr = derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
  const certDer = derTlv(0x30, Buffer.concat([tbs, oidRsaSha256, sigBitStr]));
  const b64 = certDer.toString("base64");
  const lines = b64.match(/.{1,64}/g)?.join("\n") || b64;
  return {
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    certPem: `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----`,
  };
}

test("DashboardServer blocks cross-origin reads, CSRF approvals, and DNS rebinding in local mode", async () => {
  const queue = new ApprovalQueue();
  const dashboard = new DashboardServer(baseConfig, queue);
  await dashboard.start(0, "127.0.0.1");
  const port = dashboard.getPort();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const req = queue.enqueue({
      sql: "DELETE FROM users WHERE role = 'guest';",
      operation: "DELETE",
      riskLevel: "CRITICAL",
      riskScore: 95,
      targetTables: ["users"],
    });

    // 1. Cross-origin GET /api/approvals must return 403 and no wildcard CORS
    const evilGet = await fetch(`${baseUrl}/api/approvals`, {
      headers: { Origin: "https://evil.example" },
    });
    assert.strictEqual(evilGet.status, 403);
    assert.strictEqual(evilGet.headers.get("access-control-allow-origin"), null);

    // 2. Cross-origin preflight OPTIONS must return 403 and no wildcard CORS
    const evilOptions = await fetch(`${baseUrl}/api/approvals`, {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example" },
    });
    assert.strictEqual(evilOptions.status, 403);
    assert.strictEqual(evilOptions.headers.get("access-control-allow-origin"), null);

    // 3. Cross-site Sec-Fetch-Site request must return 403
    const secFetchPost = await fetch(`${baseUrl}/api/approvals/${req.id}/approve`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "cross-site" },
    });
    assert.strictEqual(secFetchPost.status, 403);
    assert.strictEqual(queue.get(req.id)?.status, "PENDING");

    // 4. Local POST /approve without X-DBShield-Csrf token (e.g. HTML form CSRF) must return 403
    const csrfMissingPost = await fetch(`${baseUrl}/api/approvals/${req.id}/approve`, {
      method: "POST",
    });
    assert.strictEqual(csrfMissingPost.status, 403);
    assert.strictEqual(queue.get(req.id)?.status, "PENDING");

    // 5. DNS-rebinding Host header must return 403
    const rebindStatus = await new Promise<number>((resolve, reject) => {
      const r = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/approvals",
          method: "GET",
          headers: {
            Host: `attacker-rebind.example:${port}`,
            "X-DBShield-Csrf": dashboard.getLocalCsrfToken(),
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode || 0);
        },
      );
      r.on("error", reject);
      r.end();
    });
    assert.strictEqual(rebindStatus, 403);

    // 6. Valid local CSRF token succeeds
    const okApprove = await fetch(`${baseUrl}/api/approvals/${req.id}/approve`, {
      method: "POST",
      headers: {
        Origin: baseUrl,
        "X-DBShield-Csrf": dashboard.getLocalCsrfToken(),
      },
    });
    assert.strictEqual(okApprove.status, 200);
    assert.strictEqual(queue.get(req.id)?.status, "APPROVED");
  } finally {
    await dashboard.stop();
  }
});

test("SsoAuthenticator blocks forged Reference-outside-SignedInfo and multi-Assertion SAML XSW attacks", async () => {
  const { privateKey, certPem } = createSelfSignedX509Cert();
  const ssoConfig: SsoConfig = {
    enabled: true,
    provider: "saml",
    clientId: "dbshield-sp",
    samlCert: certPem,
    jwtSecret: "dbshield-test-jwt-secret-32chars-min!",
  };
  const auth = new SsoAuthenticator(ssoConfig);

  const nowIso = new Date().toISOString();
  const expIso = new Date(Date.now() + 300_000).toISOString();
  const legitAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_legit_1" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID>lowpriv@corp.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${expIso}"><saml:AudienceRestriction><saml:Audience>dbshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="roles"><saml:AttributeValue>developer</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
  const legitDigest = crypto.createHash("sha256").update(legitAssertion, "utf8").digest("base64");
  const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_legit_1"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${legitDigest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signedInfo, "utf8");
  const sigB64 = signer.sign(privateKey).toString("base64");

  const forgedAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged_admin" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID>ceo@corp.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${expIso}"><saml:AudienceRestriction><saml:Audience>dbshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="roles"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
  const forgedDigest = crypto.createHash("sha256").update(forgedAssertion, "utf8").digest("base64");

  // Attack 1: Unsigned <ds:Reference> injected BEFORE <ds:SignedInfo> inside <ds:Signature> pointing to forged Assertion
  const forgedRefXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Reference URI="#_forged_admin"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${forgedDigest}</ds:DigestValue></ds:Reference>${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${forgedAssertion}</samlp:Response>`;
  const state1 = new URL(auth.generateAuthUrl()).searchParams.get("RelayState") || undefined;
  const res1 = await auth.handleCallback({
    samlResponse: Buffer.from(forgedRefXml, "utf8").toString("base64"),
    state: state1,
  });
  assert.strictEqual(res1.success, false);

  // Attack 2: Two assertions in Response (unsigned admin assertion + legit signed assertion)
  const twoAssertionsXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${forgedAssertion}${legitAssertion}</samlp:Response>`;
  const state2 = new URL(auth.generateAuthUrl()).searchParams.get("RelayState") || undefined;
  const res2 = await auth.handleCallback({
    samlResponse: Buffer.from(twoAssertionsXml, "utf8").toString("base64"),
    state: state2,
  });
  assert.strictEqual(res2.success, false);

  // Attack 3: XML comment injection attempt
  const commentXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${legitAssertion}<!--evil--></samlp:Response>`;
  const state3 = new URL(auth.generateAuthUrl()).searchParams.get("RelayState") || undefined;
  const res3 = await auth.handleCallback({
    samlResponse: Buffer.from(commentXml, "utf8").toString("base64"),
    state: state3,
  });
  assert.strictEqual(res3.success, false);

  // Genuine unmodified assertion succeeds strictly with low-privilege claims
  const legitResponseXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${legitAssertion}</samlp:Response>`;
  const stateOk = new URL(auth.generateAuthUrl()).searchParams.get("RelayState") || undefined;
  const resOk = await auth.handleCallback({
    samlResponse: Buffer.from(legitResponseXml, "utf8").toString("base64"),
    state: stateOk,
  });
  assert.strictEqual(resOk.success, true);
  assert.strictEqual(resOk.user?.email, "lowpriv@corp.test");
  assert.deepStrictEqual(resOk.user?.roles, ["developer"]);
});
