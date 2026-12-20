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
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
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
  status: "active" | "retiring" | "revoked";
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
  privateKey: KeyObject;
  /** base64url raw Ed25519 public key, as published in discovery signing_keys. */
  public_key: string;
}

export function generateKeyPair(key_id: string): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  // JWK export of an Ed25519 key gives x = base64url raw public key.
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("failed to export Ed25519 public key");
  return { key_id, privateKey, public_key: jwk.x };
}

export function signingKey(key: KeyPair, use?: SigningKey["use"]): SigningKey {
  return {
    key_id: key.key_id,
    algorithm: "Ed25519",
    public_key: key.public_key,
    ...(use ? { use } : {}),
    status: "active",
  };
}

function publicKeyObject(public_key: string): KeyObject {
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
}

/** Return a copy of `doc` with a schema-shaped `signature` over the canonical unsigned doc. */
export function signDoc<T extends Record<string, unknown>>(doc: T, key: KeyPair): T & { signature: Signature } {
  const { signature: _prior, ...unsigned } = doc;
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
