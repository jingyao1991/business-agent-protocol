// Canonicalization, hashing, and signing (Ed25519/ES256/RS256) for Merchant Agent Protocol Draft 0.1.
// Normative rules: spec/CANONICALIZATION.md. Zero dependencies (node:crypto).
import { constants, createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { Hash, Signature, SigningAlgorithm, SigningKey } from "./types.ts";

/**
 * Canonical JSON: the RFC 8785 (JCS) form restricted to the subset Merchant Agent Protocol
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
  if (Array.isArray(value)) {
    // Holes / extra properties are not JSON values: map() would skip a
    // hole and emit invalid canonical text, and named properties would
    // be silently dropped from the signed bytes.
    if (Object.keys(value).length !== value.length ||
        Object.getOwnPropertySymbols(value).length !== 0) {
      throw new Error("array is not a plain JSON array in signed/hashed object");
    }
    return "[" + value.map(canonicalize).join(",") + "]";
  }
  if (typeof value === "object") {
    // Only plain JSON objects canonicalize. A Date/Map/Set/class
    // instance has no (or partial) enumerable entries and would
    // otherwise collapse to "{}" -- silently dropping signed terms.
    const proto = Object.getPrototypeOf(value);
    if ((proto !== Object.prototype && proto !== null) ||
        Object.getOwnPropertySymbols(value).length !== 0) {
      throw new Error("value is not a plain JSON object in signed/hashed object");
    }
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
  // Closed hash objects (cycle 18): extra fields are unknown critical
  // terms, never ignored — equality requires exactly {algorithm, value}.
  const closed = (h: Hash) => Object.keys(h).length === 2 &&
    Object.prototype.hasOwnProperty.call(h, "algorithm") &&
    Object.prototype.hasOwnProperty.call(h, "value");
  return Boolean(ha && hb && closed(ha) && closed(hb) &&
    ha.algorithm === "sha-256" && hb.algorithm === "sha-256" &&
    typeof ha.value === "string" && /^[0-9a-f]{64}$/.test(ha.value) &&
    ha.value === hb.value);
}

export type { SigningAlgorithm };

export interface KeyPair {
  key_id: string;
  algorithm: SigningAlgorithm;
  privateKey: KeyObject;
  /**
   * Published `public_key` value (spec/CANONICALIZATION.md §2.1):
   * Ed25519 = base64url of the 32 raw bytes (JWK `x`); ES256/RS256 =
   * base64url of the DER SubjectPublicKeyInfo (SPKI).
   */
  public_key: string;
}

/**
 * Strict unpadded base64url decoding (spec/CANONICALIZATION.md §2.1):
 * rejects padding, non-alphabet characters, impossible lengths, and
 * non-canonical trailing bits (re-encoding must round-trip). Node's
 * Buffer decoder alone accepts all of those, which is a parser
 * differential against strict verifiers. Returns null on any defect.
 */
export function decodeBase64UrlStrict(value: unknown): Buffer | null {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}

/**
 * Generate a signing key pair. Ed25519 is the default and RECOMMENDED;
 * ES256 (ECDSA P-256 + SHA-256) and RS256 (RSASSA-PKCS1-v1_5 + SHA-256,
 * 2048-bit) exist for businesses whose KMS/HSM cannot do Ed25519.
 */
export function generateKeyPair(key_id: string, algorithm: SigningAlgorithm = "Ed25519"): KeyPair {
  const { privateKey, publicKey } =
    algorithm === "Ed25519" ? generateKeyPairSync("ed25519")
    : algorithm === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" })
    : generateKeyPairSync("rsa", { modulusLength: 2048 });
  const public_key = algorithm === "Ed25519"
    ? (publicKey.export({ format: "jwk" }) as { x?: string }).x
    : publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  if (!public_key) throw new Error(`failed to export ${algorithm} public key`);
  return { key_id, algorithm, privateKey, public_key };
}

/** The discovery-document signing_keys entry for a key pair. */
export function signingKey(key: KeyPair, use?: SigningKey["use"]): SigningKey {
  return {
    key_id: key.key_id,
    algorithm: key.algorithm,
    public_key: key.public_key,
    ...(use ? { use } : {}),
    status: "active",
  };
}

/**
 * Import a published `public_key` for `algorithm`, enforcing the §2.1
 * encoding exactly: Ed25519 raw 32 bytes; ES256 SPKI naming P-256;
 * RS256 SPKI naming RSA with modulus >= 2048 bits. A key whose SPKI
 * names a different algorithm/curve than claimed is rejected, never
 * reinterpreted. Throws on any defect.
 */
function publicKeyObject(algorithm: SigningAlgorithm, public_key: string): KeyObject {
  const bytes = decodeBase64UrlStrict(public_key);
  if (!bytes) throw new Error("public_key is not strict unpadded base64url");
  if (algorithm === "Ed25519") {
    if (bytes.length !== 32) throw new Error("Ed25519 public_key must decode to 32 bytes");
    return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
  }
  const key = createPublicKey({ key: bytes, format: "der", type: "spki" });
  // Re-export must round-trip: rejects trailing garbage / non-canonical DER
  // that a lenient parser might accept differently from another verifier.
  if (!key.export({ format: "der", type: "spki" }).equals(bytes)) {
    throw new Error("public_key SPKI is not canonical DER");
  }
  if (algorithm === "ES256") {
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new Error("ES256 public_key must be an EC P-256 SPKI");
    }
  } else {
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    const exponent = key.asymmetricKeyDetails?.publicExponent;
    if (key.asymmetricKeyType !== "rsa" || bits < 2048 ||
        typeof exponent !== "bigint" || exponent < 3n || exponent % 2n === 0n) {
      throw new Error("RS256 public_key must be an RSA SPKI with modulus >= 2048 bits and odd exponent >= 3");
    }
    const n = decodeBase64UrlStrict(
      (key.export({ format: "jwk" }) as { n?: string }).n ?? "");
    if (!n || n.length === 0 || n[n.length - 1] % 2 === 0) {
      throw new Error("RS256 public_key modulus must be odd");
    }
  }
  return key;
}

/**
 * Sign a document: returns a copy with a schema-shaped `signature` over the
 * canonical document minus any prior `signature` field. ES256 signatures
 * are the JOSE raw form R||S (64 bytes), not ASN.1 DER.
 */
export function sign<T extends Record<string, unknown>>(doc: T, key: KeyPair): T & { signature: Signature } {
  const { signature: _prior, ...unsigned } = doc;
  const message = Buffer.from(canonicalize(unsigned), "utf8");
  const expectedType = key.algorithm === "Ed25519" ? "ed25519" : key.algorithm === "ES256" ? "ec" : "rsa";
  if (key.privateKey.asymmetricKeyType !== expectedType) {
    throw new Error(`private key type ${key.privateKey.asymmetricKeyType} does not match algorithm ${key.algorithm}`);
  }
  const value = (
    key.algorithm === "Ed25519" ? cryptoSign(null, message, key.privateKey)
    : key.algorithm === "ES256"
      ? cryptoSign("sha256", message, { key: key.privateKey, dsaEncoding: "ieee-p1363" })
      : cryptoSign("sha256", message, { key: key.privateKey, padding: constants.RSA_PKCS1_PADDING })
  ).toString("base64url");
  const signature: Signature = {
    algorithm: key.algorithm,
    key_id: key.key_id,
    value,
    signed_at: new Date().toISOString(),
  };
  return { ...unsigned, signature } as T & { signature: Signature };
}

/** Alias with a more explicit name. */
export const signDocument = sign;

/**
 * Verify a signed document against a published `public_key` value. The
 * algorithm is taken from `signature.algorithm`; callers that resolved
 * the key from a signing_keys entry MUST also check that entry's
 * algorithm equals it (or use verifyWithSigningKey) so a key cannot be
 * reinterpreted under a different algorithm than it was published with.
 * Returns false (never throws) on any mismatch or malformed input,
 * including unknown/`none` algorithms and non-strict base64url.
 */
export function verify(doc: Record<string, unknown>, public_key: string): boolean {
  const sig = doc.signature as Signature | undefined;
  // Closed signature object: fields outside {algorithm,key_id,value,
  // signed_at} are unsigned (the whole signature object is removed
  // before hashing) and must never ride along as mutable terms.
  if (!sig || typeof sig !== "object" || Array.isArray(sig) ||
      Object.keys(sig).some((k) =>
        !["algorithm", "key_id", "value", "signed_at"].includes(k)) ||
      typeof sig.key_id !== "string" || !sig.key_id ||
      (sig.signed_at !== undefined && typeof sig.signed_at !== "string") ||
      typeof sig.value !== "string") return false;
  if (sig.algorithm !== "Ed25519" && sig.algorithm !== "ES256" && sig.algorithm !== "RS256") return false;
  const sigBytes = decodeBase64UrlStrict(sig.value);
  if (!sigBytes) return false;
  if ((sig.algorithm === "Ed25519" || sig.algorithm === "ES256") && sigBytes.length !== 64) return false;
  if (sig.algorithm === "RS256" && sigBytes.length < 256) return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    const key = publicKeyObject(sig.algorithm, public_key);
    if (sig.algorithm === "RS256") {
      const modulusBytes = Math.ceil((key.asymmetricKeyDetails?.modulusLength ?? 0) / 8);
      if (sigBytes.length !== modulusBytes) return false;
    }
    const message = Buffer.from(canonicalize(unsigned), "utf8");
    return sig.algorithm === "Ed25519" ? cryptoVerify(null, message, key, sigBytes)
      : sig.algorithm === "ES256"
        ? cryptoVerify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
        : cryptoVerify("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
  } catch {
    return false;
  }
}

/** Alias with a more explicit name. */
export const verifyDocument = verify;

/**
 * Verify against a published signing_keys entry: the entry's key_id and
 * algorithm must both match the document's signature, so the key is
 * used exactly as published. Returns false on any mismatch.
 */
export function verifyWithSigningKey(
  doc: Record<string, unknown>,
  key: Pick<SigningKey, "key_id" | "algorithm" | "public_key">,
): boolean {
  const sig = doc.signature as Signature | undefined;
  if (!sig || sig.key_id !== key.key_id || sig.algorithm !== key.algorithm) return false;
  return verify(doc, key.public_key);
}
