import type { KeyObject } from "node:crypto";
import type { Hash, Signature, SigningAlgorithm, SigningKey } from "./types.ts";
/**
 * Canonical JSON: the RFC 8785 (JCS) form restricted to the subset Merchant Agent Protocol
 * signed objects use — object keys sorted lexicographically by UTF-16 code
 * unit recursively, arrays in order, no whitespace, integers only in
 * signed/hashed objects. Byte-identical to RFC 8785 on that subset.
 */
export declare function canonicalize(value: unknown): string;
/** Alias matching the reference implementation's name. */
export declare const canonical: typeof canonicalize;
export declare function sha256Hash(value: unknown): Hash;
/**
 * commitment_hash = SHA-256 of the canonical quote with the `signature`
 * and `commitment_hash` fields removed (spec/CANONICALIZATION.md §3).
 */
export declare function commitmentHash(quote: Record<string, unknown>): Hash;
/**
 * capability_hash = SHA-256 of the canonical capability semantic projection
 * (cycle 4; spec/MUST-IGNORE-AND-VERSIONING.md §4.2). Descriptive/volatile
 * fields (title, description, tags, examples, rate_limits, sla, extensions)
 * are excluded; price/consent/identity-bearing fields are included. The hash
 * is bound in signed discovery and inside the signed quote.
 */
export declare const CAPABILITY_SEMANTIC_FIELDS: readonly ["capability_id", "version", "action_type", "business", "input_schema", "output_schema", "pricing", "commitment", "approval_requirement", "data_required", "idempotency", "scopes", "vertical_profiles", "error_codes", "deprecated", "deprecation_date"];
export declare function capabilityHash(capability: Record<string, unknown>): Hash;
export declare function hashesEqual(a: unknown, b: unknown): boolean;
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
export declare function decodeBase64UrlStrict(value: unknown): Buffer | null;
/**
 * Generate a signing key pair. Ed25519 is the default and RECOMMENDED;
 * ES256 (ECDSA P-256 + SHA-256) and RS256 (RSASSA-PKCS1-v1_5 + SHA-256,
 * 2048-bit) exist for businesses whose KMS/HSM cannot do Ed25519.
 */
export declare function generateKeyPair(key_id: string, algorithm?: SigningAlgorithm): KeyPair;
/** The discovery-document signing_keys entry for a key pair. */
export declare function signingKey(key: KeyPair, use?: SigningKey["use"]): SigningKey;
/**
 * Sign a document: returns a copy with a schema-shaped `signature` over the
 * canonical document minus any prior `signature` field. ES256 signatures
 * are the JOSE raw form R||S (64 bytes), not ASN.1 DER.
 */
export declare function sign<T extends Record<string, unknown>>(doc: T, key: KeyPair): T & {
    signature: Signature;
};
/** Alias with a more explicit name. */
export declare const signDocument: typeof sign;
/**
 * Verify a signed document against a published `public_key` value. The
 * algorithm is taken from `signature.algorithm`; callers that resolved
 * the key from a signing_keys entry MUST also check that entry's
 * algorithm equals it (or use verifyWithSigningKey) so a key cannot be
 * reinterpreted under a different algorithm than it was published with.
 * Returns false (never throws) on any mismatch or malformed input,
 * including unknown/`none` algorithms and non-strict base64url.
 */
export declare function verify(doc: Record<string, unknown>, public_key: string): boolean;
/** Alias with a more explicit name. */
export declare const verifyDocument: typeof verify;
/**
 * Verify against a published signing_keys entry: the entry's key_id and
 * algorithm must both match the document's signature, so the key is
 * used exactly as published. Returns false on any mismatch.
 */
export declare function verifyWithSigningKey(doc: Record<string, unknown>, key: Pick<SigningKey, "key_id" | "algorithm" | "public_key">): boolean;
