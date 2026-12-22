// Merchant Agent Protocol reference helpers.
// Zero dependencies: Node.js builtins only (node:crypto).
// Runs directly on Node >= 22.6 via native type stripping (erasable types only).
//
// Wire shapes are exactly those of the normative JSON Schemas in schemas/:
//   signature  {algorithm, key_id, value, signed_at}   value = base64url
//   hash       {algorithm: "sha-256", value: <lowercase hex>}
//   signing key {key_id, algorithm, public_key, status, ...}
//               algorithm = Ed25519 | ES256 | RS256 for business,
//               agent, and principal keys alike (CANONICALIZATION §2.1);
//               public_key = strict unpadded base64url: Ed25519 32 raw
//               bytes, ES256/RS256 DER SubjectPublicKeyInfo. This
//               reference server signs Ed25519 (RECOMMENDED) but
//               verifies all three, strict-equivalent to the shared
//               identity/verify.mjs verifier.
// Canonicalization: spec/CANONICALIZATION.md (JCS-compatible subset).
import { constants, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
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

export const SIGNING_ALGORITHMS = ["Ed25519", "ES256", "RS256"] as const;
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

export interface Signature {
  algorithm: SigningAlgorithm;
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
  algorithm: SigningAlgorithm;
  /** Strict unpadded base64url (§2.1): Ed25519 raw 32 bytes; ES256/RS256 DER SPKI. */
  public_key: string;
  use?: "discovery" | "quote" | "receipt" | "event";
  status: "pending" | "active" | "retiring" | "retired" | "revoked";
  revoked_at?: string;
  revocation_reason?: "compromise" | "loss" | "superseded" | "cessation";
  valid_from?: string;
  valid_until?: string;
}

/**
 * Canonical JSON (normative: spec/CANONICALIZATION.md).
 * The Merchant Agent Protocol canonical form is the RFC 8785 (JCS) canonical form restricted to
 * the subset Merchant Agent Protocol signed objects use: object keys sorted lexicographically by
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

/**
 * Duplicate JSON object key in well-formed JSON text. Carries the
 * registered code merchant-agent-protocol.validation.duplicate_keys (400, not retryable).
 */
export class DuplicateJsonKeyError extends SyntaxError {
  readonly code = "merchant-agent-protocol.validation.duplicate_keys";
  readonly key: string;
  constructor(key: string) {
    super(`duplicate JSON object key ${JSON.stringify(key)}; duplicate keys are rejected before canonicalization`);
    this.name = "DuplicateJsonKeyError";
    this.key = key;
  }
}

/**
 * Parse JSON text, rejecting duplicate object keys at any depth
 * before canonicalization or signature verification (KNOWN-ISSUES
 * #9: last-wins vs first-wins parsers would otherwise see different
 * signed documents). Malformed JSON throws the platform SyntaxError
 * unchanged, preserving existing malformed-JSON error codes;
 * duplicates in well-formed JSON throw DuplicateJsonKeyError. Key
 * comparison is on the decoded key ("a" collides with "\u0061").
 */
export function parseJsonStrict(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const stack: Array<{ keys: Set<string> | null; expectingKey: boolean }> = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "{") stack.push({ keys: new Set(), expectingKey: true });
    else if (ch === "[") stack.push({ keys: null, expectingKey: false });
    else if (ch === "}" || ch === "]") stack.pop();
    else if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top?.keys) top.expectingKey = true;
    } else if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (top?.keys && top.expectingKey) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.keys.has(key)) throw new DuplicateJsonKeyError(key);
        top.keys.add(key);
        top.expectingKey = false;
      }
      i = j;
    }
  }
  return value;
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
  // Closed hash objects (cycle 18): extra fields are unknown critical
  // terms, never ignored — equality requires exactly {algorithm, value}.
  const closed = (h: Hash) => Object.keys(h).length === 2 &&
    Object.prototype.hasOwnProperty.call(h, "algorithm") &&
    Object.prototype.hasOwnProperty.call(h, "value");
  return Boolean(ha && hb && closed(ha) && closed(hb) &&
    ha.algorithm === "sha-256" && hb.algorithm === "sha-256" &&
    typeof ha.value === "string" && ha.value === hb.value);
}

export interface KeyPair {
  key_id: string;
  privateKey: KeyObject | null;
  status: SigningKey["status"];
  valid_from?: string;
  valid_from?: string;
  valid_until?: string;
  revoked_at?: string;
  revocation_reason?: SigningKey["revocation_reason"];
  /** This reference implementation's own signing keys are Ed25519. */
  algorithm: "Ed25519";
  /** base64url raw Ed25519 public key, as published in discovery signing_keys. */
  public_key: string;
}

export function generateKeyPair(key_id: string): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  // JWK export of an Ed25519 key gives x = base64url raw public key.
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("failed to export Ed25519 public key");
  return { key_id, algorithm: "Ed25519", privateKey, public_key: jwk.x, status: "active" };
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

// --- strict signature verification (CANONICALIZATION §2.1) ----------------
// Shared-equivalent to identity/verify.mjs (this package stays standalone
// TypeScript, so the rules are implemented here and must agree with the
// shared verifier and conformance/vectors/signatures.json): exactly
// Ed25519/ES256/RS256 (`none` and everything else refused), strict
// unpadded base64url (padding / non-alphabet / non-canonical trailing
// bits rejected), signature.algorithm bound to the key entry's algorithm
// and key_id, ES256 = ECDSA P-256+SHA-256 JOSE raw R||S with a DER SPKI
// P-256 public key (ASN.1 DER signatures and other curves rejected),
// RS256 = RSASSA-PKCS1-v1_5+SHA-256 with a DER SPKI RSA >= 2048-bit
// public key (PSS signatures rejected). Applies to business, agent, and
// principal keys alike.

/** Strict unpadded base64url decoding; null on any non-canonical form. */
export function decodeBase64UrlStrict(value: unknown): Buffer | null {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}

function publicKeyObject(algorithm: SigningAlgorithm, public_key: string): KeyObject | null {
  const keyBytes = decodeBase64UrlStrict(public_key);
  if (!keyBytes) return null;
  try {
    if (algorithm === "Ed25519") {
      if (keyBytes.length !== 32) return null;
      return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
    }
    const key = createPublicKey({ key: keyBytes, format: "der", type: "spki" });
    // SPKI must round-trip byte-for-byte: trailing garbage / non-canonical
    // DER a lenient parser might accept differently is rejected.
    if (!key.export({ format: "der", type: "spki" }).equals(keyBytes)) return null;
    if (algorithm === "ES256") {
      if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return null;
    } else {
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      const exponent = key.asymmetricKeyDetails?.publicExponent;
      if (key.asymmetricKeyType !== "rsa" || bits < 2048) return null;
      if (typeof exponent !== "bigint" || exponent < 3n || exponent % 2n === 0n) return null;
      const n = decodeBase64UrlStrict((key.export({ format: "jwk" }) as { n?: string }).n);
      if (!n || n.length === 0 || n[n.length - 1] % 2 === 0) return null; // odd modulus
    }
    return key;
  } catch {
    return null;
  }
}

/** Verify one signature over raw bytes under a published §2.1 public_key. */
export function verifySignature(
  algorithm: unknown, public_key: unknown, bytes: Buffer | Uint8Array | string, value: unknown,
): boolean {
  if (!(SIGNING_ALGORITHMS as readonly unknown[]).includes(algorithm)) return false;
  const alg = algorithm as SigningAlgorithm;
  const sigBytes = decodeBase64UrlStrict(value);
  if (!sigBytes) return false;
  if ((alg === "Ed25519" || alg === "ES256") && sigBytes.length !== 64) return false;
  if (alg === "RS256" && sigBytes.length < 256) return false;
  if (typeof public_key !== "string") return false;
  const key = publicKeyObject(alg, public_key);
  if (!key) return false;
  if (alg === "RS256" &&
      sigBytes.length !== Math.ceil((key.asymmetricKeyDetails?.modulusLength ?? 0) / 8)) return false;
  const message = typeof bytes === "string" ? Buffer.from(bytes, "utf8")
    : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  try {
    return alg === "Ed25519" ? verify(null, message, key, sigBytes)
      : alg === "ES256" ? verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
      : verify("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
  } catch {
    return false;
  }
}

export interface PresentedSigningKey {
  key_id: string;
  algorithm: SigningAlgorithm;
  public_key: string;
  status?: string;
  valid_from?: string;
  valid_until?: string;
  revoked_at?: string;
}

/** Key-status policy, mirroring identity/verify.mjs: live documents only
 *  under `active`; archival also under retiring/retired signed at/before
 *  valid_until, or revoked signed strictly before revoked_at. Missing
 *  status counts as active unless requireExplicitStatus. */

// Governing timestamp for key-status policy: the SIGNED body timestamp,
// never signature.signed_at (unauthenticated, inside the removed object;
// KNOWN-ISSUES #5, cycle 19). Fail closed (NaN) when absent.
function governingMs(doc: Record<string, unknown>) {
  for (const f of ["updated_at","issued_at","executed_at","occurred_at","approved_at"]) {
    if (typeof doc?.[f] === "string") return Date.parse(doc[f]);
  }
  return Number.NaN;
}

function keyUsable(key: PresentedSigningKey, doc: Record<string, unknown>,
    opts: { archival?: boolean; requireExplicitStatus?: boolean }): boolean {
  const status = key.status ?? (opts.requireExplicitStatus ? undefined : "active");
  const signedMs = governingMs(doc);
  if (key.valid_from !== undefined) { const fromMs = Date.parse(key.valid_from); if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) return false; }
  switch (status) {
    case "active": return true;
    case "retiring":
    case "retired": {
      if (!opts.archival) return false;
      if (key.valid_until === undefined) return true;
      const untilMs = Date.parse(key.valid_until);
      return !Number.isNaN(untilMs) && !Number.isNaN(signedMs) && signedMs <= untilMs;
    }
    case "revoked": {
      if (!opts.archival || !key.revoked_at) return false;
      const revokedMs = Date.parse(key.revoked_at);
      return !Number.isNaN(revokedMs) && !Number.isNaN(signedMs) && signedMs < revokedMs;
    }
    default: return false;
  }
}

/**
 * Verify a signed doc against a published signing-key set (business
 * discovery/quote/receipt): exactly one entry may carry the signature's
 * key_id, its algorithm must equal signature.algorithm, its status must
 * satisfy the live/archival policy, and the signature must verify under
 * strict §2.1 encodings. Never throws.
 */
export function verifyDocument(
  doc: Record<string, unknown>, keys: unknown,
  opts: { archival?: boolean; requireExplicitStatus?: boolean } = {},
): boolean {
  const sig = doc?.signature as Signature | undefined;
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) return false;
  if (!(SIGNING_ALGORITHMS as readonly unknown[]).includes(sig.algorithm)) return false;
  if (typeof sig.key_id !== "string" || !sig.key_id || typeof sig.value !== "string") return false;
  const candidates = (Array.isArray(keys) ? keys : []).filter(
    (k): k is PresentedSigningKey =>
      Boolean(k) && typeof k === "object" && (k as PresentedSigningKey).key_id === sig.key_id,
  );
  if (candidates.length !== 1) return false;
  const key = candidates[0];
  if (key.algorithm !== sig.algorithm) return false;
  if (!keyUsable(key, doc, opts)) return false;
  const { signature: _ignored, ...unsigned } = doc;
  let message: Buffer;
  try {
    message = Buffer.from(canonical(unsigned), "utf8");
  } catch {
    return false;
  }
  return verifySignature(sig.algorithm, key.public_key, message, sig.value);
}

/**
 * Verify a signed doc against ONE presented agent/principal key
 * (agent_signing_key / principal_signing_key): signature key_id AND
 * algorithm must equal the key's, a presented status must be "active",
 * and strict §2.1 encodings apply for all three algorithms. Proves key
 * possession only. Never throws.
 */
export function verifyWithSigningKey(doc: Record<string, unknown>, key: unknown): boolean {
  if (!key || typeof key !== "object" || Array.isArray(key)) return false;
  const k = key as PresentedSigningKey;
  if (typeof k.key_id !== "string" || !k.key_id) return false;
  if (!(SIGNING_ALGORITHMS as readonly unknown[]).includes(k.algorithm)) return false;
  if (typeof k.public_key !== "string" || !k.public_key) return false;
  if (k.status !== undefined && k.status !== "active") return false;
  return verifyDocument(doc, [{ ...k, status: "active" }]);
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

/**
 * Verify a signed doc. `key` is a published signing_keys array (business
 * documents; pass {archival:true} for receipts/events), one presented
 * agent/principal key entry, or — legacy call sites only — a bare
 * public_key string, whose algorithm the CALLER names via `algorithm`
 * (default Ed25519; never taken from signature.algorithm alone, so a
 * document cannot reinterpret a presented key). Prefer the entry/array
 * forms: they bind key_id and algorithm.
 */
export function verifyDoc(
  doc: Record<string, unknown>,
  key: string | PresentedSigningKey | PresentedSigningKey[],
  algorithm: SigningAlgorithm | { archival?: boolean; requireExplicitStatus?: boolean } = "Ed25519",
): boolean {
  if (Array.isArray(key)) {
    return verifyDocument(doc, key, typeof algorithm === "object" ? algorithm : {});
  }
  if (key && typeof key === "object") return verifyWithSigningKey(doc, key);
  const sig = doc?.signature as Signature | undefined;
  if (!sig || typeof sig.key_id !== "string" || !sig.key_id) return false;
  const alg = typeof algorithm === "string" ? algorithm : "Ed25519";
  return verifyDocument(doc, [{ key_id: sig.key_id, algorithm: alg, public_key: key, status: "active" }]);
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
  return { key_id: keyId, algorithm: "Ed25519", privateKey, public_key: publicKey.export({ format: "jwk" }).x,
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
    return { key_id: e.key_id, algorithm: "Ed25519", privateKey: null, public_key: e.public_key, status: e.status ?? "retired",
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
