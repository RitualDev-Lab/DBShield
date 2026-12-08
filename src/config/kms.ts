import crypto from "node:crypto";

export type KmsProviderType = "aws-kms" | "gcp-kms" | "vault" | "local-wrap";

export interface KmsConfig {
  provider: KmsProviderType;
  keyId: string;
  keyVersion?: string;
  endpoint?: string;
  region?: string;
  authToken?: string;
  namespace?: string;
  masterWrapSecret?: string;
  transport?: KmsTransport;
}

export interface KmsTransport {
  generateDataKey?(keyId: string): Promise<{ plaintextKey: Buffer; encryptedKey: string }>;
  decryptDataKey?(encryptedKey: string, keyId: string): Promise<Buffer>;
}

export interface EncryptedEnvelope {
  v: 1;
  provider: KmsProviderType;
  keyId: string;
  keyVersion: string;
  wrappedDek: string;
  iv: string;
  tag: string;
  ciphertext: string;
  aad?: string;
  createdAt: string;
}

export class KmsEnvelopeCipher {
  private readonly config: KmsConfig;
  private keyVersion: string;

  constructor(config: KmsConfig) {
    this.config = config;
    this.keyVersion = config.keyVersion || "v1";
  }

  public getKeyVersion(): string {
    return this.keyVersion;
  }

  private async wrapDekWithRemoteOrLocal(dek: Buffer): Promise<string> {
    const provider = this.config.provider;
    if (provider === "vault" && this.config.endpoint) {
      const url = `${this.config.endpoint.replace(/\/+$/, "")}/v1/transit/encrypt/${encodeURIComponent(this.config.keyId)}`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.config.authToken ? { "X-Vault-Token": this.config.authToken } : {}),
          ...(this.config.namespace ? { "X-Vault-Namespace": this.config.namespace } : {}),
        },
        body: JSON.stringify({ plaintext: dek.toString("base64") }),
      });
      if (!res.ok) throw new Error(`Vault transit wrap failed with HTTP ${res.status}`);
      const json = (await res.json()) as { data?: { ciphertext?: string } };
      if (!json.data?.ciphertext) throw new Error("Vault transit response missing ciphertext");
      return json.data.ciphertext;
    }

    if (provider === "aws-kms" && this.config.endpoint) {
      const res = await fetch(this.config.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "TrentService.Encrypt",
          ...(this.config.authToken ? { Authorization: `Bearer ${this.config.authToken}` } : {}),
        },
        body: JSON.stringify({
          KeyId: this.config.keyId,
          Plaintext: dek.toString("base64"),
        }),
      });
      if (!res.ok) throw new Error(`AWS KMS Encrypt failed with HTTP ${res.status}`);
      const json = (await res.json()) as { CiphertextBlob?: string };
      if (!json.CiphertextBlob) throw new Error("AWS KMS Encrypt response missing CiphertextBlob");
      return json.CiphertextBlob;
    }

    if (provider === "gcp-kms" && this.config.endpoint) {
      const url = `${this.config.endpoint.replace(/\/+$/, "")}/${this.config.keyId}:encrypt`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.config.authToken ? { Authorization: `Bearer ${this.config.authToken}` } : {}),
        },
        body: JSON.stringify({ plaintext: dek.toString("base64") }),
      });
      if (!res.ok) throw new Error(`GCP KMS encrypt failed with HTTP ${res.status}`);
      const json = (await res.json()) as { ciphertext?: string };
      if (!json.ciphertext) throw new Error("GCP KMS response missing ciphertext");
      return json.ciphertext;
    }

    const wrapSecret = this.config.masterWrapSecret || process.env.DBSHIELD_KMS_MASTER_KEY;
    if (!wrapSecret) {
      throw new Error(
        `KMS provider '${provider}' requires either an endpoint or DBSHIELD_KMS_MASTER_KEY / masterWrapSecret.`,
      );
    }
    const salt = crypto.randomBytes(16);
    const kek = crypto.scryptSync(wrapSecret, salt, 32, { N: 16384, r: 8, p: 1 });
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", kek, iv);
    const enc = Buffer.concat([c.update(dek), c.final()]);
    const tag = c.getAuthTag();
    return `${this.keyVersion}:scrypt:${salt.toString("base64")}:${iv.toString("base64")}:${tag.toString("base64")}:${enc.toString("base64")}`;
  }

  private async unwrapDek(wrappedDek: string, envelopeVersion: string): Promise<Buffer> {
    if (this.config.transport?.decryptDataKey) {
      return this.config.transport.decryptDataKey(wrappedDek, this.config.keyId);
    }

    const provider = this.config.provider;
    if (provider === "vault" && this.config.endpoint) {
      const url = `${this.config.endpoint.replace(/\/+$/, "")}/v1/transit/decrypt/${encodeURIComponent(this.config.keyId)}`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.config.authToken ? { "X-Vault-Token": this.config.authToken } : {}),
          ...(this.config.namespace ? { "X-Vault-Namespace": this.config.namespace } : {}),
        },
        body: JSON.stringify({ ciphertext: wrappedDek }),
      });
      if (!res.ok) throw new Error(`Vault transit decrypt failed with HTTP ${res.status}`);
      const json = (await res.json()) as { data?: { plaintext?: string } };
      if (!json.data?.plaintext) throw new Error("Vault decrypt missing plaintext");
      return Buffer.from(json.data.plaintext, "base64");
    }

    if (provider === "aws-kms" && this.config.endpoint) {
      const res = await fetch(this.config.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-amz-json-1.1",
          "X-Amz-Target": "TrentService.Decrypt",
          ...(this.config.authToken ? { Authorization: `Bearer ${this.config.authToken}` } : {}),
        },
        body: JSON.stringify({ CiphertextBlob: wrappedDek, KeyId: this.config.keyId }),
      });
      if (!res.ok) throw new Error(`AWS KMS Decrypt failed with HTTP ${res.status}`);
      const json = (await res.json()) as { Plaintext?: string };
      if (!json.Plaintext) throw new Error("AWS KMS Decrypt missing Plaintext");
      return Buffer.from(json.Plaintext, "base64");
    }

    if (provider === "gcp-kms" && this.config.endpoint) {
      const url = `${this.config.endpoint.replace(/\/+$/, "")}/${this.config.keyId}:decrypt`;
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.config.authToken ? { Authorization: `Bearer ${this.config.authToken}` } : {}),
        },
        body: JSON.stringify({ ciphertext: wrappedDek }),
      });
      if (!res.ok) throw new Error(`GCP KMS decrypt failed with HTTP ${res.status}`);
      const json = (await res.json()) as { plaintext?: string };
      if (!json.plaintext) throw new Error("GCP KMS decrypt missing plaintext");
      return Buffer.from(json.plaintext, "base64");
    }

    const wrapSecret = this.config.masterWrapSecret || process.env.DBSHIELD_KMS_MASTER_KEY;
    if (!wrapSecret) {
      throw new Error("Missing masterWrapSecret / DBSHIELD_KMS_MASTER_KEY for envelope unwrap");
    }
    const parts = wrappedDek.split(":");
    let ver: string;
    let salt: Buffer | string;
    let ivB64: string;
    let tagB64: string;
    let encB64: string;
    if (parts.length === 6 && parts[1] === "scrypt") {
      [ver, , , ivB64, tagB64, encB64] = parts;
      salt = Buffer.from(parts[2], "base64");
    } else if (parts.length === 4) {
      [ver, ivB64, tagB64, encB64] = parts;
      salt = `dbshield-kms:${ver || envelopeVersion}`;
    } else {
      throw new Error("Malformed local wrapped DEK format");
    }
    const kek = crypto.scryptSync(wrapSecret, salt, 32, { N: 16384, r: 8, p: 1 });
    const d = crypto.createDecipheriv("aes-256-gcm", kek, Buffer.from(ivB64, "base64"));
    d.setAuthTag(Buffer.from(tagB64, "base64"));
    return Buffer.concat([d.update(Buffer.from(encB64, "base64")), d.final()]);
  }

  public async encryptEnvelope(
    plaintext: string | Buffer,
    aad?: string,
  ): Promise<EncryptedEnvelope> {
    let dek: Buffer;
    let wrappedDek: string;

    if (this.config.transport?.generateDataKey) {
      const generated = await this.config.transport.generateDataKey(this.config.keyId);
      dek = generated.plaintextKey;
      wrappedDek = generated.encryptedKey;
    } else {
      dek = crypto.randomBytes(32);
      wrappedDek = await this.wrapDekWithRemoteOrLocal(dek);
    }

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv);
    if (aad) cipher.setAAD(Buffer.from(aad, "utf8"));
    const input = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
    const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      v: 1,
      provider: this.config.provider,
      keyId: this.config.keyId,
      keyVersion: this.keyVersion,
      wrappedDek,
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      ...(aad ? { aad } : {}),
      createdAt: new Date().toISOString(),
    };
  }

  public async decryptEnvelope(envelope: EncryptedEnvelope): Promise<Buffer> {
    const dek = await this.unwrapDek(envelope.wrappedDek, envelope.keyVersion);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      dek,
      Buffer.from(envelope.iv, "base64"),
    );
    if (envelope.aad) decipher.setAAD(Buffer.from(envelope.aad, "utf8"));
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
    return Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]);
  }

  public async rotateEnvelope(
    envelope: EncryptedEnvelope,
    newKeyVersion: string,
  ): Promise<EncryptedEnvelope> {
    const plain = await this.decryptEnvelope(envelope);
    this.keyVersion = newKeyVersion;
    return this.encryptEnvelope(plain, envelope.aad);
  }
}
