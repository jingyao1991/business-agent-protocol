// Canonicalization, hashing, and Ed25519 signing for BAP Draft 0.1.
// Normative rules: spec/CANONICALIZATION.md. Zero dependencies (node:crypto).
import { createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { Hash, Signature, SigningKey } from "./types.ts";

/**
 * Canonical JSON: the RFC 8785 (JCS) form restricted to the subset BAP
 * signed objects use — object keys sorted lexicographically by UTF-16 code
 * unit recursively, arrays in order, no whitespace, integers only in
 * signed/hashed objects. Byte-identical to RFC 8785 on that subset.
 */
export function canonicalize(value: unknown): string {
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
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonicalize(k) + ":" + canonicalize(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}

/** Alias matching the reference implementation's name. */
export const canonical = canonicalize;

export function sha256Hash(value: unknown): Hash {
  return {
    algorithm: "sha-256",
    value: createHash("sha256").update(canonicalize(value), "utf8").digest("hex"),
  };
}

/**
 * commitment_hash = SHA-256 of the canonical quote with the `signature`
 * and `commitment_hash` fields removed (spec/CANONICALIZATION.md §3).
 */
export function commitmentHash(quote: Record<string, unknown>): Hash {
  const { signature: _sig, commitment_hash: _hash, ...rest } = quote;
  return sha256Hash(rest);
}

/**
 * capability_hash = SHA-256 of the canonical capability semantic projection
 * (cycle 4; spec/MUST-IGNORE-AND-VERSIONING.md §4.2). Descriptive/volatile
 * fields (title, description, tags, examples, rate_limits, sla, extensions)
 * are excluded; price/consent/identity-bearing fields are included. The hash
 * is bound in signed discovery and inside the signed quote.
 */
export const CAPABILITY_SEMANTIC_FIELDS = [
  "capability_id", "version", "action_type", "business", "input_schema",
  "output_schema", "pricing", "commitment", "approval_requirement",
  "data_required", "idempotency", "scopes", "vertical_profiles",
  "error_codes", "deprecated", "deprecation_date",
] as const;
export function capabilityHash(capability: Record<string, unknown>): Hash {
  const projection = Object.fromEntries(
    CAPABILITY_SEMANTIC_FIELDS.filter((k) => capability[k] !== undefined)
      .map((k) => [k, capability[k]]));
  return sha256Hash(projection);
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
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("failed to export Ed25519 public key");
  return { key_id, privateKey, public_key: jwk.x };
}

/** The discovery-document signing_keys entry for a key pair. */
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

/**
 * Sign a document: returns a copy with a schema-shaped `signature` over the
 * canonical document minus any prior `signature` field.
 */
export function sign<T extends Record<string, unknown>>(doc: T, key: KeyPair): T & { signature: Signature } {
  const { signature: _prior, ...unsigned } = doc;
  const value = cryptoSign(null, Buffer.from(canonicalize(unsigned), "utf8"), key.privateKey).toString("base64url");
  const signature: Signature = {
    algorithm: "Ed25519",
    key_id: key.key_id,
    value,
    signed_at: new Date().toISOString(),
  };
  return { ...unsigned, signature } as T & { signature: Signature };
}

/** Alias with a more explicit name. */
export const signDocument = sign;

/**
 * Verify a signed document against a base64url raw Ed25519 public key.
 * Returns false (never throws) on any mismatch or malformed input.
 */
export function verify(doc: Record<string, unknown>, public_key: string): boolean {
  const sig = doc.signature as Signature | undefined;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    return cryptoVerify(
      null,
      Buffer.from(canonicalize(unsigned), "utf8"),
      publicKeyObject(public_key),
      Buffer.from(sig.value, "base64url"),
    );
  } catch {
    return false;
  }
}

/** Alias with a more explicit name. */
export const verifyDocument = verify;
