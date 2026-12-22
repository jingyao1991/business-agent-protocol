// Shared strict signature verification for Merchant Agent Protocol Draft 0.1.
//
// Normative rules: spec/CANONICALIZATION.md §1 (canonical JSON) and §2.1
// (algorithms and key/signature encodings). This is the one verifier the
// registry, gateway, PAP/MCP/A2A adapters, kit, and example servers
// share, so an ES256/RS256-only business verifies identically everywhere
// an Ed25519 one does; the TypeScript/Python SDKs, the reference
// TypeScript implementation, and the conformance validator implement the
// same rules independently and must agree with this module. The same
// three algorithms and encodings apply to business signing_keys and to
// presented agent/principal keys (agent_signing_key, signer_authority,
// mandate principal_signing_key): no key class is Ed25519-only.
//
// Exactly three algorithms exist. `none` and every other value are
// refused wherever a signature or key is accepted, and a key is never
// reinterpreted under a different algorithm than it was published with:
// signature.algorithm must equal the signing_keys entry's algorithm.
//
//   Ed25519  public_key = 32 raw bytes; signature = 64 bytes
//   ES256    public_key = DER SPKI naming EC P-256 (91 bytes);
//            signature = ECDSA P-256 + SHA-256, JOSE raw R||S (64 bytes);
//            ASN.1 DER signatures are rejected, never transcoded
//   RS256    public_key = DER SPKI naming RSA, modulus >= 2048 bits;
//            signature = RSASSA-PKCS1-v1_5 + SHA-256, modulus-sized;
//            PSS (PS256) must not verify as RS256
//
// Both public_key and signature.value are strict unpadded base64url:
// padding, non-alphabet characters, impossible lengths, and
// non-canonical trailing bits (re-encoding the decoded bytes must
// reproduce the string exactly) are all rejected. Node's Buffer decoder
// alone accepts every one of those, which would be a parser differential
// against strict verifiers.
//
// Zero dependencies: Node.js builtins only (node:crypto).
import { constants, createPublicKey, verify as cryptoVerify } from "node:crypto";

export const SIGNING_ALGORITHMS = ["Ed25519", "ES256", "RS256"];

/**
 * Canonical JSON (spec/CANONICALIZATION.md §1): the RFC 8785 (JCS) form
 * restricted to the subset Merchant Agent Protocol signed/hashed objects use — object keys
 * sorted lexicographically by UTF-16 code unit recursively, arrays in
 * order, no whitespace, safe integers only, no lone surrogates.
 * Byte-identical to the copies in the registry/gateway/adapters/SDKs.
 * Throws on any value outside the subset.
 */
export function canonical(value) {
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

/**
 * Strict unpadded base64url decoding (§2.1). Returns the decoded Buffer,
 * or null on padding, non-alphabet characters, impossible lengths
 * (length % 4 === 1), empty/non-string input, or non-canonical trailing
 * bits (the re-encoding must reproduce the input exactly).
 */
export function decodeBase64UrlStrict(value) {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}

/** Alias under the name the registry/gateway/adapters use for this decoder. */
export const strictB64UrlDecode = decodeBase64UrlStrict;

/**
 * Import a published `public_key` for `algorithm`, enforcing the §2.1
 * encoding exactly. Returns a KeyObject, or null on any defect:
 * - Ed25519: strict base64url decoding to exactly 32 raw bytes.
 * - ES256/RS256: strict base64url DER SPKI that round-trips byte-for-byte
 *   (rejects trailing garbage and non-canonical DER a lenient parser
 *   might accept differently from another verifier) and names the exact
 *   algorithm: EC P-256 for ES256 (P-384 etc. rejected; a compressed
 *   point does not round-trip Node's uncompressed re-export), RSA with
 *   an odd modulus of >= 2048 bits and an odd public exponent >= 3 for
 *   RS256 (an RSA-PSS SPKI names a different key type and is rejected).
 */
function publicKeyObject(algorithm, publicKeyB64Url) {
  const keyBytes = decodeBase64UrlStrict(publicKeyB64Url);
  if (!keyBytes) return null;
  try {
    if (algorithm === "Ed25519") {
      if (keyBytes.length !== 32) return null;
      return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url }, format: "jwk" });
    }
    const key = createPublicKey({ key: keyBytes, format: "der", type: "spki" });
    if (!key.export({ format: "der", type: "spki" }).equals(keyBytes)) return null;
    if (algorithm === "ES256") {
      if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return null;
    } else { // RS256
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      const exponent = key.asymmetricKeyDetails?.publicExponent;
      if (key.asymmetricKeyType !== "rsa" || bits < 2048) return null;
      if (typeof exponent !== "bigint" || exponent < 3n || exponent % 2n === 0n) return null;
      // Odd modulus: the low bit of the JWK `n` value's last byte.
      const n = decodeBase64UrlStrict(key.export({ format: "jwk" }).n);
      if (!n || n.length === 0 || n[n.length - 1] % 2 === 0) return null;
    }
    return key;
  } catch {
    return null;
  }
}

/**
 * Verify one signature over raw bytes.
 *
 *   verifySignature(algorithm, publicKeyB64Url, bytes, sigB64Url)
 *
 * `algorithm` is one of "Ed25519" | "ES256" | "RS256" (anything else,
 * including "none", is refused); `publicKeyB64Url` is the published
 * §2.1 `public_key` encoding for that algorithm; `bytes` is the exact
 * signed byte string (Buffer/Uint8Array; a string is taken as UTF-8);
 * `sigB64Url` is the strict unpadded base64url signature in the JOSE
 * encoding for the algorithm (Ed25519/ES256 exactly 64 bytes — a DER
 * ES256 signature is rejected by length and encoding, never transcoded;
 * RS256 exactly modulus-sized, verified as PKCS#1 v1.5 so a PSS
 * signature does not verify). Returns false, never throws, on any
 * mismatch or malformed input.
 */
export function verifySignature(algorithm, publicKeyB64Url, bytes, sigB64Url) {
  if (!SIGNING_ALGORITHMS.includes(algorithm)) return false;
  const sigBytes = decodeBase64UrlStrict(sigB64Url);
  if (!sigBytes) return false;
  if ((algorithm === "Ed25519" || algorithm === "ES256") && sigBytes.length !== 64) return false;
  if (algorithm === "RS256" && sigBytes.length < 256) return false;
  const message = typeof bytes === "string" ? Buffer.from(bytes, "utf8")
    : bytes instanceof Uint8Array ? Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : null;
  if (!message) return false;
  const key = publicKeyObject(algorithm, publicKeyB64Url);
  if (!key) return false;
  if (algorithm === "RS256" &&
      sigBytes.length !== Math.ceil((key.asymmetricKeyDetails?.modulusLength ?? 0) / 8)) return false;
  try {
    return algorithm === "Ed25519" ? cryptoVerify(null, message, key, sigBytes)
      : algorithm === "ES256"
        ? cryptoVerify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
        : cryptoVerify("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
  } catch {
    return false;
  }
}

/**
 * Signing-key status policy (docs/KEY-CUSTODY.md, mirroring the SDKs and
 * the conformance validator): live documents (discovery, quote) verify
 * only under an `active` key; archival documents (receipt, lifecycle
 * event, cancellation) may also verify under retiring/retired keys
 * signed at or before `valid_until` (when published), or a revoked key
 * signed strictly before `revoked_at` (a revoked key with no parseable
 * `revoked_at` verifies nothing). `pending` and unknown statuses never
 * verify. A missing status counts as `active` unless
 * `requireExplicitStatus` is set (the registry's stricter listing rule:
 * a discovery signer must publish status:"active" explicitly).
 * The governing timestamp is the signed body timestamp (updated_at/
 * issued_at/executed_at/occurred_at/approved_at), never the
 * unauthenticated signature.signed_at (KNOWN-ISSUES #5, cycle 19).
 */

// Governing timestamp for key-status policy: the SIGNED body timestamp,
// never signature.signed_at (unauthenticated, inside the removed object;
// KNOWN-ISSUES #5, cycle 19). Fail closed (NaN) when absent.
function governingMs(doc) {
  for (const f of ["updated_at","issued_at","executed_at","occurred_at","approved_at"]) {
    if (typeof doc?.[f] === "string") return Date.parse(doc[f]);
  }
  return Number.NaN;
}

function keyUsable(key, doc, { archival, requireExplicitStatus }) {
  const status = key.status ?? (requireExplicitStatus ? undefined : "active");
  const signedMs = governingMs(doc);
  if (key.valid_from !== undefined) { const fromMs = Date.parse(key.valid_from); if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) return false; }
  switch (status) {
    case "active":
      return true;
    case "retiring":
    case "retired": {
      if (!archival) return false;
      if (key.valid_until === undefined) return true;
      const untilMs = Date.parse(key.valid_until);
      return !Number.isNaN(untilMs) && !Number.isNaN(signedMs) && signedMs <= untilMs;
    }
    case "revoked": {
      if (!archival || !key.revoked_at) return false;
      const revokedMs = Date.parse(key.revoked_at);
      return !Number.isNaN(revokedMs) && !Number.isNaN(signedMs) && signedMs < revokedMs;
    }
    default: // pending, unknown, or (when required) missing: never
      return false;
  }
}

/**
 * Verify a signed document against a published signing-key set.
 *
 *   verifyDocument(doc, keys, { archival = false,
 *                               requireExplicitStatus = false } = {})
 *
 * `doc` carries a top-level `signature` {algorithm, key_id, value,
 * signed_at}; the signed bytes are the canonical JSON (§1) of the
 * document minus `signature`. `keys` is the published `signing_keys`
 * array ({key_id, algorithm, public_key, status, valid_until,
 * revoked_at}). Exactly one key may carry the signature's `key_id`
 * (an unpublished or duplicated key_id is ambiguous and fails closed,
 * even if the duplicates name different algorithms), that key's
 * `algorithm` must equal `signature.algorithm`, its status must satisfy
 * the live/archival policy above, and the signature must verify under
 * §2.1 strict encodings. Returns false, never throws, on any defect.
 */
export function verifyDocument(doc, keys, { archival = false, requireExplicitStatus = false } = {}) {
  const sig = doc?.signature;
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) return false;
  if (!SIGNING_ALGORITHMS.includes(sig.algorithm)) return false;
  if (typeof sig.key_id !== "string" || !sig.key_id || typeof sig.value !== "string") return false;
  const candidates = (Array.isArray(keys) ? keys : []).filter(
    (k) => k && typeof k === "object" && k.key_id === sig.key_id,
  );
  if (candidates.length !== 1) return false;
  const key = candidates[0];
  if (key.algorithm !== sig.algorithm) return false;
  if (!keyUsable(key, doc, { archival, requireExplicitStatus })) return false;
  const { signature: _ignored, ...unsigned } = doc;
  let message;
  try {
    message = Buffer.from(canonical(unsigned), "utf8");
  } catch {
    return false;
  }
  return verifySignature(sig.algorithm, key.public_key, message, sig.value);
}

/**
 * Verify a signed document against ONE presented signing key — the
 * agent/principal counterpart of verifyDocument's published key set.
 *
 *   verifyWithSigningKey(doc, key)
 *
 * `key` is a presented agent_signing_key / principal_signing_key entry
 * ({key_id, algorithm, public_key, status?}). The signature's key_id
 * AND algorithm must both equal the key's (a signature can never
 * reinterpret a presented key under another algorithm, and a key_id
 * mismatch fails even when the signature bytes would verify), the
 * encodings are the strict §2.1 ones for Ed25519/ES256/RS256 alike
 * (DER-form ES256 and PSS-as-RS256 signatures are refused), and a
 * presented status, when present, must be "active" — a pending,
 * retiring, retired, revoked, or unknown-status presented key proves
 * nothing live (spec/CORE-PROFILE.md agent_signing_key shape). This
 * proves key possession only; binding the key to a platform/principal
 * identity is the caller's signer-authority/mandate check. Returns
 * false, never throws, on any defect.
 */
export function verifyWithSigningKey(doc, key) {
  if (!key || typeof key !== "object" || Array.isArray(key)) return false;
  if (typeof key.key_id !== "string" || !key.key_id) return false;
  if (!SIGNING_ALGORITHMS.includes(key.algorithm)) return false;
  if (typeof key.public_key !== "string" || !key.public_key) return false;
  if (key.status !== undefined && key.status !== "active") return false;
  return verifyDocument(doc, [{
    key_id: key.key_id, algorithm: key.algorithm,
    public_key: key.public_key, status: "active",
  }]);
}
