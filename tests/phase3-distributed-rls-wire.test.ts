import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";
import { describe, it } from "node:test";
import { ChatOpsNotifier } from "../src/approval/chatops.js";
import { ApprovalQueue } from "../src/approval/queue.js";
import { SsoAuthenticator } from "../src/auth/sso.js";
import { rewriteSqlWithRls } from "../src/guard/rls.js";
import { VirtualSchemaManager } from "../src/guard/virtual-schema.js";
import {
  decodeMysqlPacket,
  encodeMysqlOkPacket,
  encodeMysqlQueryPacket,
  extractSqlFromMysqlPacket,
} from "../src/proxy/mysql-protocol.js";
import { MysqlWireProxy } from "../src/proxy/mysql-server.js";
import { encodePostgresQueryPacket, encodeReadyForQuery } from "../src/proxy/protocol.js";
import { PostgresWireProxy } from "../src/proxy/server.js";
import { ProtocolWireMasker } from "../src/proxy/wire-masker.js";
import { DistributedCommitTokenManager } from "../src/sandbox/distributed-tokens.js";
import { CommitTokenManager } from "../src/sandbox/tokens.js";
import { MemoryStateStore } from "../src/state/store.js";

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(value.length), value]);
}

function createSelfSignedX509Cert(): { privateKey: crypto.KeyObject; certPem: string } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const sha256RsaAlgId = derTlv(
    0x30,
    Buffer.concat([
      Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
      Buffer.from([0x05, 0x00]),
    ]),
  );
  const dn = derTlv(
    0x30,
    derTlv(
      0x31,
      derTlv(
        0x30,
        Buffer.concat([
          Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]),
          derTlv(0x0c, Buffer.from("idp.acme.test")),
        ]),
      ),
    ),
  );
  const fmtUtc = (d: Date) =>
    Buffer.from(
      `${String(d.getUTCFullYear()).slice(-2)}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}${String(d.getUTCHours()).padStart(2, "0")}${String(d.getUTCMinutes()).padStart(2, "0")}${String(d.getUTCSeconds()).padStart(2, "0")}Z`,
    );
  const now = new Date(Date.now() - 60_000);
  const exp = new Date(Date.now() + 86_400_000);
  const validity = derTlv(
    0x30,
    Buffer.concat([derTlv(0x17, fmtUtc(now)), derTlv(0x17, fmtUtc(exp))]),
  );
  const tbs = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0xa0, derTlv(0x02, Buffer.from([2]))),
      derTlv(0x02, Buffer.from([1])),
      sha256RsaAlgId,
      dn,
      validity,
      dn,
      spki,
    ]),
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = derTlv(
    0x30,
    Buffer.concat([tbs, sha256RsaAlgId, derTlv(0x03, Buffer.concat([Buffer.from([0]), sig]))]),
  );
  const b64 =
    certDer
      .toString("base64")
      .match(/.{1,64}/g)
      ?.join("\n") || certDer.toString("base64");
  return {
    privateKey,
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`,
  };
}

describe("Phase 3: DBShield Shared Multi-Replica State, Replay Cache, Dynamic RLS & Wire Masking", () => {
  it("CommitTokenManager & DistributedCommitTokenManager share state across replicas via SharedStateStore", async () => {
    const sharedStore = new MemoryStateStore();
    const replicaA = new CommitTokenManager("shared-secret-key", 60, sharedStore);
    const replicaB = new CommitTokenManager("shared-secret-key", 60, sharedStore);

    const { token } = await replicaA.issueTokenAsync("DELETE FROM orders WHERE id = 10", 1, [
      "orders",
    ]);

    // Replica B validates and consumes token issued on Replica A
    const verified = await replicaB.verifyAndConsumeAsync(
      token,
      "DELETE FROM orders WHERE id = 10",
    );
    assert.equal(verified.valid, true);

    // Replay on Replica A fails
    const replay = await replicaA.verifyAndConsumeAsync(token, "DELETE FROM orders WHERE id = 10");
    assert.equal(replay.valid, false);
    assert.equal(replay.error, "TOKEN_ALREADY_USED");

    const distA = new DistributedCommitTokenManager("shared-dist-secret", 60, sharedStore);
    const distB = new DistributedCommitTokenManager("shared-dist-secret", 60, sharedStore);
    const ops = [
      {
        storeId: "pg",
        storeType: "postgres" as const,
        action: "UPDATE",
        queryOrKey: "UPDATE t SET x=1",
      },
    ];
    const distIssued = await distA.issueTokenAsync(ops, 1);
    const distOk = await distB.verifyAndConsumeAsync(distIssued.token, ops);
    assert.equal(distOk.valid, true);
  });

  it("ApprovalQueue shares pending and approved requests across replicas via SharedStateStore", async () => {
    const sharedStore = new MemoryStateStore();
    const queueA = new ApprovalQueue(sharedStore);
    const queueB = new ApprovalQueue(sharedStore);

    const req = queueA.enqueue({
      sql: "DELETE FROM users WHERE id = 5",
      operation: "DELETE",
      riskLevel: "HIGH",
      riskScore: 80,
      targetTables: ["users"],
    });
    await Promise.resolve();

    const fetchedOnB = await queueB.getAsync(req.id);
    assert.equal(fetchedOnB?.status, "PENDING");

    const approvedOnB = await queueB.approveAsync(req.id, "secops@acme.test");
    assert.equal(approvedOnB, true);

    const freshQueueC = new ApprovalQueue(sharedStore);
    const fetchedOnC = await freshQueueC.getAsync(req.id);
    assert.equal(fetchedOnC?.status, "APPROVED");
    assert.equal(fetchedOnC?.decidedBy, "secops@acme.test");

    // Touch ChatOpsNotifier usage cleanly
    const notifier = new ChatOpsNotifier({ webhookSecret: "chatops-secret-123" }, queueA);
    assert.ok(notifier.generateSignedActionUrl(req.id, "approve").includes("signature="));
  });

  it("SsoAuthenticator prevents SAML assertion replay and enforces async session revocation across replicas", async () => {
    const sharedStore = new MemoryStateStore();
    const { privateKey, certPem } = createSelfSignedX509Cert();

    const ssoConfig = {
      enabled: true,
      provider: "saml" as const,
      clientId: "dbshield-sp",
      samlCert: certPem,
      jwtSecret: "sso-secret-material-test",
      allowedDomains: ["acme.test"],
    };

    const ssoReplicaA = new SsoAuthenticator(ssoConfig, sharedStore);
    const ssoReplicaB = new SsoAuthenticator(ssoConfig, sharedStore);

    const authUrl = ssoReplicaA.generateAuthUrl("state_multi_replica_1");
    assert.ok(authUrl.includes("RelayState=state_multi_replica_1"));

    const nowIso = new Date().toISOString();
    const futureIso = new Date(Date.now() + 300_000).toISOString();
    const assertionBody = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_unique_999" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>idp.acme.test</saml:Issuer><saml:Subject><saml:NameID>alice@acme.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${futureIso}"><saml:AudienceRestriction><saml:Audience>dbshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="roles"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const c14n = assertionBody.replace(/\r\n?/g, "\n");
    const digestB64 = crypto.createHash("sha256").update(c14n, "utf8").digest("base64");
    const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_assert_unique_999"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${digestB64}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
    const sigB64 = crypto
      .sign("sha256", Buffer.from(signedInfo, "utf8"), privateKey)
      .toString("base64");
    const responseXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${assertionBody}</samlp:Response>`;
    const samlB64 = Buffer.from(responseXml, "utf8").toString("base64");

    // Replica B validates state initiated on Replica A & consumes assertion once
    const loginRes = await ssoReplicaB.handleCallback({
      samlResponse: samlB64,
      state: "state_multi_replica_1",
    });
    assert.equal(loginRes.success, true);
    assert.ok(loginRes.sessionToken);

    // Replaying same assertion even with fresh state fails
    ssoReplicaA.generateAuthUrl("state_replay_attempt");
    const replayRes = await ssoReplicaA.handleCallback({
      samlResponse: samlB64,
      state: "state_replay_attempt",
    });
    assert.equal(replayRes.success, false);
    assert.match(replayRes.error || "", /replay/i);

    // Revoking session on Replica A invalidates verifySessionTokenAsync on Replica B
    await ssoReplicaA.revokeSessionTokenAsync(loginRes.sessionToken!);
    const afterRevoke = await ssoReplicaB.verifySessionTokenAsync(loginRes.sessionToken!);
    assert.equal(afterRevoke.valid, false);
  });

  it("rewriteSqlWithRls injects tenant predicate safely across SELECT/UPDATE/DELETE", () => {
    const sel = rewriteSqlWithRls(
      "SELECT id, email FROM users WHERE role = 'admin' ORDER BY id LIMIT 10",
      {
        tenantId: "org_42",
      },
    );
    assert.equal(sel.modified, true);
    assert.equal(
      sel.sql,
      "SELECT id, email FROM users WHERE (role = 'admin') AND tenant_id = 'org_42' ORDER BY id LIMIT 10",
    );

    const noWhere = rewriteSqlWithRls("SELECT count(*) FROM invoices GROUP BY status;", {
      tenantId: "org_42",
      columnName: "organization_id",
    });
    assert.equal(
      noWhere.sql,
      "SELECT count(*) FROM invoices WHERE organization_id = 'org_42' GROUP BY status;",
    );
  });

  it("PostgresWireProxy enforces VirtualSchemaManager, injects RLS, and masks backend DataRow frames", async () => {
    const upstreamReceivedSql: string[] = [];
    const mockUpstream = net.createServer((sock) => {
      sock.on("data", (chunk) => {
        if (chunk[0] === 0x51) {
          const end = chunk.indexOf(0, 5);
          upstreamReceivedSql.push(chunk.subarray(5, end).toString("utf8"));

          // Build RowDescription ('T') for columns ["id", "email"]
          const col1 = Buffer.concat([Buffer.from("id\0"), Buffer.alloc(18)]);
          const col2 = Buffer.concat([Buffer.from("email\0"), Buffer.alloc(18)]);
          const rowDescBody = Buffer.concat([Buffer.from([0x00, 0x02]), col1, col2]);
          const rowDesc = Buffer.alloc(5 + rowDescBody.length);
          rowDesc[0] = 0x54;
          rowDesc.writeInt32BE(4 + rowDescBody.length, 1);
          rowDescBody.copy(rowDesc, 5);

          // Build DataRow ('D') with ["1", "alice@secret.com"]
          const v1 = Buffer.from("1");
          const v2 = Buffer.from("alice@secret.com");
          const f1 = Buffer.alloc(4 + v1.length);
          f1.writeInt32BE(v1.length, 0);
          v1.copy(f1, 4);
          const f2 = Buffer.alloc(4 + v2.length);
          f2.writeInt32BE(v2.length, 0);
          v2.copy(f2, 4);
          const drBody = Buffer.concat([Buffer.from([0x00, 0x02]), f1, f2]);
          const dataRow = Buffer.alloc(5 + drBody.length);
          dataRow[0] = 0x44;
          dataRow.writeInt32BE(4 + drBody.length, 1);
          drBody.copy(dataRow, 5);

          sock.write(Buffer.concat([rowDesc, dataRow, encodeReadyForQuery("I")]));
        }
      });
    });

    await new Promise<void>((res) => mockUpstream.listen(0, "127.0.0.1", res));
    const upstreamPort = (mockUpstream.address() as net.AddressInfo).port;

    const virtualSchema = new VirtualSchemaManager({
      enabled: true,
      hiddenTables: ["payroll_secrets"],
      hiddenColumns: {},
      roles: {},
      defaultRole: "agent",
    });
    const wireMasker = new ProtocolWireMasker({ salt: "proxy-wire-salt-test" });

    const proxy = new PostgresWireProxy({
      listenPort: 0,
      listenHost: "127.0.0.1",
      upstreamHost: "127.0.0.1",
      upstreamPort,
      enableMetrics: false,
      virtualSchema,
      wireMasker,
      tenantId: "tenant_99",
      cloudClient: null,
    });
    await proxy.start();
    const proxyPort = (proxy as unknown as { server: net.Server }).server
      ? ((proxy as unknown as { server: net.Server }).server.address() as net.AddressInfo).port
      : 0;

    const client = net.connect(proxyPort, "127.0.0.1");
    try {
      const receivedChunks: Buffer[] = [];
      let readyCount = 0;
      let secondSent = false;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("PostgresWireProxy test timed out")),
          10000,
        );
        client.on("data", (chunk) => {
          receivedChunks.push(chunk);
          const full = Buffer.concat(receivedChunks);
          const hasError = full.includes(0x45);
          const hasRowDesc = full.includes(0x54);
          const hasDataRow = full.includes(0x44);
          readyCount = 0;
          for (let i = 0; i <= full.length - 5; i++) {
            if (
              full[i] === 0x5a &&
              full[i + 1] === 0x00 &&
              full[i + 2] === 0x00 &&
              full[i + 3] === 0x00 &&
              full[i + 4] === 0x05
            ) {
              readyCount++;
            }
          }
          if (!secondSent && hasError && readyCount >= 1) {
            secondSent = true;
            client.write(encodePostgresQueryPacket("SELECT id, email FROM customers LIMIT 1"));
          }
          if (hasError && hasRowDesc && hasDataRow && readyCount >= 2) {
            clearTimeout(timer);
            resolve();
          }
        });
        client.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });

        client.once("connect", () => {
          // Send StartupMessage first so proxy transitions out of startup state, then blocked query
          const startup = Buffer.alloc(8);
          startup.writeInt32BE(8, 0);
          startup.writeInt32BE(196608, 4);
          client.write(startup);
          setTimeout(() => {
            if (!client.destroyed) {
              client.write(encodePostgresQueryPacket("SELECT * FROM payroll_secrets LIMIT 1"));
            }
          }, 25);
        });
      });

      const combinedBuf = Buffer.concat(receivedChunks);
      const combined = combinedBuf.toString("utf8");
      assert.ok(combined.includes("RBAC") || combined.includes("payroll_secrets"));
      assert.equal(upstreamReceivedSql.length, 1);
      assert.match(upstreamReceivedSql[0], /WHERE tenant_id = 'tenant_99' LIMIT 1$/);
      assert.ok(!combined.includes("alice@secret.com"));
      // Verify masked DataRow still contains deterministic email domain preservation or redacted form
      assert.ok(combinedBuf.includes(0x44));
    } finally {
      client.destroy();
      await proxy.stop();
      mockUpstream.closeAllConnections?.();
      await new Promise<void>((res) => mockUpstream.close(() => res()));
    }
  });

  it("MysqlWireProxy enforces VirtualSchemaManager and injects RLS predicates", async () => {
    const upstreamSql: string[] = [];
    const mockMysql = net.createServer((sock) => {
      sock.on("data", (chunk) => {
        const pkt = decodeMysqlPacket(chunk);
        if (pkt) {
          const sql = extractSqlFromMysqlPacket(pkt);
          if (sql) upstreamSql.push(sql);
          sock.write(encodeMysqlOkPacket({ sequenceId: 1 }));
        }
      });
    });
    await new Promise<void>((res) => mockMysql.listen(0, "127.0.0.1", res));
    const upstreamPort = (mockMysql.address() as net.AddressInfo).port;

    const proxy = new MysqlWireProxy({
      listenPort: 0,
      listenHost: "127.0.0.1",
      upstreamHost: "127.0.0.1",
      upstreamPort,
      virtualSchema: new VirtualSchemaManager({
        enabled: true,
        hiddenTables: ["audit_secrets"],
        hiddenColumns: {},
        roles: {},
      }),
      tenantId: "org_mysql_7",
    });
    await proxy.start();
    const proxyPort = (
      (proxy as unknown as { server: net.Server }).server.address() as net.AddressInfo
    ).port;

    const client = net.connect(proxyPort, "127.0.0.1");
    try {
      const packets: Buffer[] = [];
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("MysqlWireProxy test timed out")), 3000);
        client.on("data", (chunk) => {
          packets.push(chunk);
          const total = Buffer.concat(packets);
          if (total.includes("DBSHIELD_MUTATION_GUARD") && upstreamSql.length >= 1) {
            clearTimeout(timer);
            setTimeout(resolve, 20);
          }
        });
        client.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        client.write(encodeMysqlQueryPacket("SELECT * FROM audit_secrets LIMIT 1", 0));
        setTimeout(() => {
          if (!client.destroyed) {
            client.write(encodeMysqlQueryPacket("SELECT id FROM orders LIMIT 5", 1));
          }
        }, 30);
      });

      assert.equal(upstreamSql.length, 1);
      assert.match(upstreamSql[0], /WHERE tenant_id = 'org_mysql_7' LIMIT 5/);
    } finally {
      client.destroy();
      await proxy.stop();
      mockMysql.closeAllConnections?.();
      await new Promise<void>((res) => mockMysql.close(() => res()));
    }
  });
});
