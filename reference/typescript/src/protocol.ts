// Business Agent Protocol reference helpers.
// Zero dependencies: Node.js builtins only (node:crypto).
// Runs directly on Node >= 22.6 via native type stripping (erasable types only).
//
// Wire shapes are exactly those of the normative JSON Schemas in schemas/:
//   signature  {algorithm, key_id, value, signed_at}   value = base64url
//   hash       {algorithm: "sha-256", value: <lowercase hex>}
//   signing key {key_id, algorithm, public_key, status, ...}
//               public_key = base64url raw Ed25519 public key (32 bytes)
// Canonicalization: spec/CANONICALIZATION.md (JCS-compatible subset).
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { KeyObject } from "node:crypto";

export const PROTOCOL_VERSION = "0.1";
export const CAPABILITY_ID = "appointment.reserve";
export const BUSINESS_DOMAIN = "northwind-studio.example.com";
export const BUSINESS_LEGAL_NAME = "Northwind Studio LLC (example)";
// Canonical public origin used in discovery/policies/terms URLs (schemas
// require https:// URLs). The reference server itself listens on localhost;
// clients map endpoint URL paths onto the base URL they connected to.
export const PUBLIC_ORIGIN = `https://${BUSINESS_DOMAIN}`;

export const ERROR_CATEGORIES = [
  "validation",
  "consent",
  "payment",
  "capacity",
  "policy",
  "transient",
  "business_fault",
  "agent_fault",
] as const;
export type ErrorCategory = (typeof ERROR_CATEGORIES)[number];

export interface Signature {
  algorithm: "Ed25519";
  key_id: string;
  value: string; // base64url
  signed_at: string; // ISO 8601 date-time
}

export interface Hash {
  algorithm: "sha-256";
  value: string; // lowercase hex
}

export interface Money {
  amount_minor: number; // integer minor units, e.g. cents
  currency: string; // ISO 4217
}

export interface SigningKey {
  key_id: string;
  algorithm: "Ed25519";
  public_key: string; // base64url raw public key
  use?: "discovery" | "quote" | "receipt" | "event";
  status: "pending" | "active" | "retiring" | "retired" | "revoked";
  revoked_at?: string;
  revocation_reason?: "compromise" | "loss" | "superseded" | "cessation";
  valid_from?: string;
  valid_until?: string;
}

/**
 * Canonical JSON (normative: spec/CANONICALIZATION.md).
 * The BAP canonical form is the RFC 8785 (JCS) canonical form restricted to
 * the subset BAP signed objects use: object keys sorted lexicographically by
 * UTF-16 code unit recursively, arrays in order, no whitespace, JSON string
 * escaping, integers only (no non-integer numbers in signed/hashed objects),
 * UTF-8 encoding. On that subset these rules produce byte-identical output
 * to RFC 8785.
 */
export function canonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer or unsafe number in signed/hashed object");
    return String(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("lone surrogate in signed/hashed object");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate in signed/hashed object");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}

export function sha256Hash(value: unknown): Hash {
  return {
    algorithm: "sha-256",
    value: createHash("sha256").update(canonical(value), "utf8").digest("hex"),
  };
}

/**
 * commitment_hash = {algorithm:"sha-256", value: SHA-256 hex of the canonical
 * quote object with the `signature` and `commitment_hash` fields removed}
 * (spec/CANONICALIZATION.md section 3).
 */
export function commitmentHash(quote: Record<string, unknown>): Hash {
  const { signature: _sig, commitment_hash: _hash, ...rest } = quote;
  return sha256Hash(rest);
}

export function hashesEqual(a: unknown, b: unknown): boolean {
  const ha = a as Hash | undefined;
  const hb = b as Hash | undefined;
  return Boolean(ha && hb && ha.algorithm === "sha-256" && hb.algorithm === "sha-256" && ha.value === hb.value);
}

export interface KeyPair {
  key_id: string;
  privateKey: KeyObject | null;
  status: SigningKey["status"];
  valid_from?: string;
  valid_until?: string;
  revoked_at?: string;
  revocation_reason?: SigningKey["revocation_reason"];
  /** base64url raw Ed25519 public key, as published in discovery signing_keys. */
  public_key: string;
}

export function generateKeyPair(key_id: string): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  // JWK export of an Ed25519 key gives x = base64url raw public key.
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("failed to export Ed25519 public key");
  return { key_id, privateKey, public_key: jwk.x, status: "active" };
}

export function signingKey(key: KeyPair, use?: SigningKey["use"]): SigningKey {
  return {
    key_id: key.key_id,
    algorithm: "Ed25519",
    public_key: key.public_key,
    ...(use ? { use } : {}),
    status: key.status,
    ...(key.valid_from ? { valid_from: key.valid_from } : {}),
    ...(key.valid_until ? { valid_until: key.valid_until } : {}),
    ...(key.revoked_at ? { revoked_at: key.revoked_at } : {}),
    ...(key.revocation_reason ? { revocation_reason: key.revocation_reason } : {}),
  };
}
export const publicSigningKeys = (keys: KeyPair[], use?: SigningKey["use"]): SigningKey[] =>
  keys.map((k) => signingKey(k, use));

function publicKeyObject(public_key: string): KeyObject {
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
}

/** Return a copy of `doc` with a schema-shaped `signature` over the canonical unsigned doc. */
export function signDoc<T extends Record<string, unknown>>(doc: T, key: KeyPair): T & { signature: Signature } {
  const { signature: _prior, ...unsigned } = doc;
  if (!key.privateKey) throw new Error(`signing key ${key.key_id} has no private material`);
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  const signature: Signature = {
    algorithm: "Ed25519",
    key_id: key.key_id,
    value,
    signed_at: new Date().toISOString(),
  };
  return { ...unsigned, signature } as T & { signature: Signature };
}

/** Verify a signed doc against a base64url raw Ed25519 public key. */
export function verifyDoc(doc: Record<string, unknown>, public_key: string): boolean {
  const sig = doc.signature as Signature | undefined;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), publicKeyObject(public_key), Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}

// --- persistent signing keys (docs/KEY-CUSTODY.md) -------------------------
// Key file JSON: {version:1, keys:[{key_id, algorithm:"Ed25519",
// status:"active"|"retiring"|"retired"|"revoked"|"pending", public_key,
// private_key_pem (active signer; omit for public-only history),
// valid_from, valid_until, revoked_at, revocation_reason}]}
// Env private key (PEM, \n-escaped ok) overrides file; key file is
// generated once (0600) if named but absent; neither => ephemeral dev key.
function keyFromPrivate(keyId: string, privateKey: KeyObject, meta: Record<string, any> = {}): KeyPair {
  const publicKey = createPublicKey(privateKey);
  return { key_id: keyId, privateKey, public_key: publicKey.export({ format: "jwk" }).x,
    status: meta.status ?? "active", valid_from: meta.valid_from, valid_until: meta.valid_until,
    revoked_at: meta.revoked_at, revocation_reason: meta.revocation_reason };
}
function parsePrivateKey(material: string, label: string): KeyObject {
  const text = String(material).replace(/\\n/g, "\n").trim();
  try {
    return text.includes("BEGIN") ? createPrivateKey(text)
      : createPrivateKey({ key: Buffer.from(text, "base64"), format: "der", type: "pkcs8" });
  } catch { throw new Error(`${label}: private key material is not a valid Ed25519 PKCS8 PEM/DER key`); }
}
function serializeKeys(keys: KeyPair[]) {
  return { version: 1, keys: keys.map((k) => ({
    key_id: k.key_id, algorithm: "Ed25519", status: k.status, public_key: k.public_key,
    ...(k.privateKey ? { private_key_pem: k.privateKey.export({ format: "pem", type: "pkcs8" }) } : {}),
    ...(k.valid_from ? { valid_from: k.valid_from } : {}),
    ...(k.valid_until ? { valid_until: k.valid_until } : {}),
    ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}),
    ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
  })) };
}
function writeKeyFile(file: string, data: unknown) {
  mkdirSync(dirname(resolve(file)), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, file); chmodSync(file, 0o600);
}
function keysFromEntries(entries: any, label: string): KeyPair[] {
  if (!Array.isArray(entries) || !entries.length) throw new Error(`${label}: key file has no keys[]`);
  const seen = new Set();
  const keys: KeyPair[] = entries.map((e: any) => {
    if (!e?.key_id || seen.has(e.key_id)) throw new Error(`${label}: duplicate/missing key_id in key file`);
    seen.add(e.key_id);
    if (e.private_key_pem) {
      const k = keyFromPrivate(e.key_id, parsePrivateKey(e.private_key_pem, label), e);
      if (e.public_key && e.public_key !== k.public_key) throw new Error(`${label}: public_key mismatch for ${e.key_id}`);
      return k;
    }
    if (!e.public_key) throw new Error(`${label}: key ${e.key_id} has neither private_key_pem nor public_key`);
    return { key_id: e.key_id, privateKey: null, public_key: e.public_key, status: e.status ?? "retired",
      valid_from: e.valid_from, valid_until: e.valid_until, revoked_at: e.revoked_at, revocation_reason: e.revocation_reason };
  });
  const actives = keys.filter((k) => k.status === "active");
  if (actives.length !== 1 || !actives[0].privateKey) throw new Error(`${label}: exactly one active key with private material required`);
  return keys;
}
export function loadKeySet({ file, privateKeyPem, keyId, label }: { file?: string; privateKeyPem?: string; keyId: string; label: string }): { keys: KeyPair[]; active: KeyPair; source: string } {
  if (privateKeyPem) {
    const keys = [keyFromPrivate(keyId, parsePrivateKey(privateKeyPem, label), { valid_from: new Date().toISOString() })];
    return { keys, active: keys[0], source: "env" };
  }
  if (file) {
    if (!existsSync(file)) {
      const { privateKey } = generateKeyPairSync("ed25519");
      const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
      writeKeyFile(file, serializeKeys(keys));
      console.error(`[${label}] generated persistent signing key ${keyId} at ${file} (0600) — back it up, never commit it`);
      return { keys, active: keys[0], source: "file-generated" };
    }
    const mode = statSync(file).mode & 0o777;
    if (mode & 0o077) console.error(`[${label}] WARNING: key file ${file} mode ${mode.toString(8)} is group/world accessible; chmod 600`);
    const keys = keysFromEntries(JSON.parse(readFileSync(file, "utf8")).keys, label);
    return { keys, active: keys.find((k) => k.status === "active")!, source: "file" };
  }
  const { privateKey } = generateKeyPairSync("ed25519");
  console.error(`[${label}] WARNING: ephemeral signing key (set a key file/env for persistence; see docs/KEY-CUSTODY.md)`);
  const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
  return { keys, active: keys[0], source: "ephemeral" };
}

/** Export a key pair's private material as PKCS8 PEM (for durable storage). */
export function exportPrivateKeyPem(key: KeyPair): string {
  if (!key.privateKey) throw new Error(`signing key ${key.key_id} has no private material to export`);
  return key.privateKey.export({ format: "pem", type: "pkcs8" }) as string;
}

/** Rebuild an active key pair from stored PKCS8 PEM private material. */
export function keyPairFromPrivateKeyPem(key_id: string, private_key_pem: string): KeyPair {
  const privateKey = parsePrivateKey(private_key_pem, "stored signing key");
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`stored signing key ${key_id} is not an Ed25519 key`);
  }
  return keyFromPrivate(key_id, privateKey);
}
