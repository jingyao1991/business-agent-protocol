#!/usr/bin/env node
// Merchant Agent Protocol — verified registry prototype.
// Zero dependencies: Node.js builtins only.
//
// A registry listing is earned, never declared: submitting a domain makes
// the registry fetch the signed discovery document, verify it, and run the
// public conformance validator (conformance/validate.mjs) against the live
// endpoint. Only businesses currently passing are listed as verified.
// Badges are signed, expire after 90 days by default, and must be re-proven.
//
// Seeding is honest or it does not happen: the bundled seed.json lists the
// authors' own reference/demo implementations (fictional businesses, example
// domains) as status:"reference" entries, served separately from listings
// (GET /reference, GET /listings?status=reference). They are never verified
// listings, never adopters (Draft 0.1: zero known adopters, stated with a
// date in /registry.json counts), and never issued a badge. The loader
// rejects any seed entry claiming otherwise. See README "Seeded reference
// entries".
//
//   node server.mjs                 # listens on PORT (default 8790)
//   REGISTRY_DOMAIN=registry.example.com node server.mjs
//
// Environment:
//   PORT                        listen port (default 8790)
//   HOST                        bind address (default 127.0.0.1 loopback;
//                               HOST=0.0.0.0 opts into network exposure)
//   REGISTRY_ENVIRONMENT        test|production (default: NODE_ENV=
//                               production ? production : test). Production
//                               requires REGISTRY_STATE_FILE + persistent
//                               badge key and refuses REGISTRY_ALLOW_LOCAL.
//   REGISTRY_STATE_FILE         JSON listings store (atomic rewrite, 0600);
//                               listings survive restart. Required in
//                               production (cycle-17 R8).
//   REGISTRY_DOMAIN             this registry's domain (default registry.example.com)
//   REGISTRY_KEY_ID             badge-signing key id (default registry-2026-1)
//   REGISTRY_KEY_FILE           persistent badge key file, generated once 0600
//   REGISTRY_PRIVATE_KEY_PEM    badge private key via env/KMS (overrides file)
//   REGISTRY_TTL_MS             badge validity (default 90 days)
//   REGISTRY_ALLOW_LOCAL=1      accept http://127.0.0.1 base_url overrides
//                               (local development / tests ONLY; production
//                               registries must leave this off — see README)
//   REGISTRY_SEED_FILE          seed file path (default: bundled seed.json
//                               beside this file; "none" disables seeding)
//   REGISTRY_TRUSTED_PROXIES    comma-separated exact proxy IPs/CIDRs.
//                               Only when the socket peer is in this list
//                               is X-Forwarded-For honoured (last entry =
//                               proxy-observed client) for rate-limit
//                               buckets. Default: none — XFF is ignored
//                               and the socket address is the bucket key,
//                               so submitters behind one proxy share the
//                               per-IP budget (fail-safe) until the
//                               operator names that proxy here.
//   REGISTRY_REVERIFY_TRANSIENT_GRACE_MS
//                               how long transient reverify failures
//                               (unreachable / validator error /
//                               conformance lost) may persist before
//                               suspension (default 24h; cycle 20)
//   REGISTRY_REVERIFY_BACKOFF_BASE_MS
//                               first backoff between transient-failure
//                               reverifies, doubling to a 6h cap
//                               (default 15m). Unauthenticated reverify
//                               can trigger re-proof, never suspension
//                               on a transient failure inside grace.
//   REGISTRY_ALLOW_PRODUCTION_PROBES
//                               comma-separated exact hosts the OPERATOR
//                               allows mutating validator probes against
//                               despite a non-test discovery declaration
//                               (KNOWN-ISSUES #7). Operator configuration
//                               only: a submitter can never supply this
//                               via the API. Each use is loudly logged.
//                               Default: none.
//
// SSRF guard (security-review R2): discovery/capabilities fetches go
// through identity/guarded-fetch.mjs — DNS resolved by the registry,
// every answer must be globally routable, connection pinned to the
// validated addresses (SNI/cert against the submitted domain, no
// pooling, redirects refused, byte/time caps). The validator subprocess
// applies the same guard independently. The only relaxation is the
// REGISTRY_ALLOW_LOCAL loopback mode above, which still requires
// loopback-only DNS answers.
//
// Storage: in-memory by default (test/dev); REGISTRY_STATE_FILE persists
// listings to a JSON file (atomic rewrite) and is required in production.
// Cycle 18: a state file is single-writer enforced — createRegistry takes
// an exclusive `<state>.lock` (owner pid + token); a second process (or a
// second instance in this process) on the same file fails closed at
// startup instead of racing last-writer-wins and losing listings. A lock
// whose owner pid is dead is reclaimed; a lock held by a live pid (or a
// fresh unreadable lock, which may be mid-creation) is never stolen.
// Every persist re-checks lock ownership, so if an operator deletes the
// lock and starts a successor, the predecessor's writes fail closed.
// This remains a prototype of the verification semantics, not a
// transparency log. See README.md.
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { verifyDocument } from "../identity/verify.mjs";
import { guardedFetch, isLoopbackHost } from "../identity/guarded-fetch.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../identity/strict-json.mjs";
// Shared abuse brake (cycle 20): IPv6 /64 rate-limit buckets.
import { rateLimitBucketKey } from "../identity/rate-limit.mjs";

const VALIDATOR_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "conformance", "validate.mjs");
export const VALIDATOR_VERSION = "0.1.0";
export const DEFAULT_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
export const DEFAULT_SEED_FILE = join(dirname(fileURLToPath(import.meta.url)), "seed.json");
export const SEED_KINDS = ["reference_business", "example_business", "gateway"];
const LEVELS = ["L1", "L2", "L3", "L4"];
// Hard bounds on every attacker-influenced byte stream and stored field.
// A submission is {domain, base_url}; a discovery/capabilities document and
// a validator report are small JSON. Anything larger is refused, never
// buffered whole (memory DoS) or copied into a listing (storage/response
// amplification). createRegistry options can shrink these for tests.
export const MAX_REQUEST_BYTES = 16 * 1024;
export const MAX_RESPONSE_BYTES = 256 * 1024;
export const MAX_VALIDATOR_OUTPUT_BYTES = 1024 * 1024;
export const VERIFICATION_RATE_LIMIT = 10; // attempts/hour/IP+domain pair (submit + reverify share the bucket)
export const VERIFICATION_RATE_LIMIT_PER_IP = 30; // attempts/hour/IP across ALL domains (anti-Sybil rotation)
export const VERIFICATION_RATE_LIMIT_PER_DOMAIN = 30; // attempts/hour/domain across ALL IPs
export const MAX_CONCURRENT_VERIFICATIONS = 4; // validator subprocesses are the scarce resource
export const DEFAULT_REVERIFY_TRANSIENT_GRACE_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_REVERIFY_BACKOFF_BASE_MS = 15 * 60 * 1000;
export const MAX_REVERIFY_BACKOFF_MS = 6 * 60 * 60 * 1000;
// Failure classes on reverify (cycle 20). Transient = availability or
// behaviour that a brief outage/deploy can cause; an unauthenticated
// caller timing reverify into that window must not suspend a listing.
// Material = signed-document facts (domain mismatch, broken signature,
// oversized identity fields, validator/discovery mismatch): immediate
// suspension, as before. Transient failures suspend only when they
// persist past the grace window across backoff-spaced attempts.
export const TRANSIENT_REVERIFY_ERRORS = ["discovery_unreachable", "validator_error", "conformance_failed"];
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000;
const MAX_RATE_LIMIT_KEYS = 10_000; // distinct IP:domain buckets retained within a window
const MAX_HISTORY_ENTRIES = 100;
const MAX_DETAIL_CHARS = 512;
const clip = (s, max = MAX_DETAIL_CHARS) => String(s ?? "").slice(0, max);

// --- canonical JSON + signing (spec/CANONICALIZATION.md, independent impl) --
function canonical(value) {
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
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
// Discovery signatures verify through the shared strict verifier
// (identity/verify.mjs, CANONICALIZATION §2.1): Ed25519, ES256, and
// RS256 businesses list on equal footing. The registry's status rule is
// the strict one -- the signer must be the exactly-one published key
// with the signature's key_id, its algorithm must match the signature,
// and its status must be explicitly "active" (requireExplicitStatus).


// --- persistent signing keys (docs/KEY-CUSTODY.md) -------------------------
// Key file JSON: {version:1, keys:[{key_id, algorithm:"Ed25519",
// status:"active"|"retiring"|"retired"|"revoked"|"pending", public_key,
// private_key_pem (active signer; omit for public-only history),
// valid_from, valid_until, revoked_at, revocation_reason}]}
// Env private key (PEM, \n-escaped ok) overrides file; key file is
// generated once (0600) if named but absent; neither => ephemeral dev key.
function keyFromPrivate(keyId, privateKey, meta = {}) {
  const publicKey = createPublicKey(privateKey);
  return { key_id: keyId, privateKey, public_key: publicKey.export({ format: "jwk" }).x,
    status: meta.status ?? "active", valid_from: meta.valid_from, valid_until: meta.valid_until,
    revoked_at: meta.revoked_at, revocation_reason: meta.revocation_reason };
}
function parsePrivateKey(material, label) {
  const text = String(material).replace(/\\n/g, "\n").trim();
  try {
    return text.includes("BEGIN") ? createPrivateKey(text)
      : createPrivateKey({ key: Buffer.from(text, "base64"), format: "der", type: "pkcs8" });
  } catch { throw new Error(`${label}: private key material is not a valid Ed25519 PKCS8 PEM/DER key`); }
}
function serializeKeys(keys) {
  return { version: 1, keys: keys.map((k) => ({
    key_id: k.key_id, algorithm: "Ed25519", status: k.status, public_key: k.public_key,
    ...(k.privateKey ? { private_key_pem: k.privateKey.export({ format: "pem", type: "pkcs8" }) } : {}),
    ...(k.valid_from ? { valid_from: k.valid_from } : {}),
    ...(k.valid_until ? { valid_until: k.valid_until } : {}),
    ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}),
    ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
  })) };
}
function writeKeyFile(file, data) {
  mkdirSync(dirname(resolve(file)), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, file); chmodSync(file, 0o600);
}
function keysFromEntries(entries, label) {
  if (!Array.isArray(entries) || !entries.length) throw new Error(`${label}: key file has no keys[]`);
  const seen = new Set();
  const keys = entries.map((e) => {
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
function loadKeySet({ file, privateKeyPem, keyId, label }) {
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
    return { keys, active: keys.find((k) => k.status === "active"), source: "file" };
  }
  const { privateKey } = generateKeyPairSync("ed25519");
  console.error(`[${label}] WARNING: ephemeral signing key (set a key file/env for persistence; see docs/KEY-CUSTODY.md)`);
  const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
  return { keys, active: keys[0], source: "ephemeral" };
}
const publicSigningKeys = (keys, use) => keys.map((k) => ({
  key_id: k.key_id, algorithm: "Ed25519", public_key: k.public_key, ...(use ? { use } : {}), status: k.status,
  ...(k.valid_from ? { valid_from: k.valid_from } : {}), ...(k.valid_until ? { valid_until: k.valid_until } : {}),
  ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}), ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
}));

// --- registry ----------------------------------------------------------------
// --- trusted-proxy client IP (cycle 18) -----------------------------------
// Rate-limit buckets key on the client IP. The socket peer is the only
// unspoofable source; X-Forwarded-For is honoured ONLY when the socket
// peer is an operator-configured trusted proxy (exact IP or CIDR), and
// then only its LAST entry (the address that proxy observed; earlier
// entries are client-spoofable). Default: no trusted proxies, XFF ignored
// — unchanged fail-safe behaviour (all submitters behind one proxy share
// one per-IP budget) until the operator opts in by naming the proxy.
const normalizeIp = (ip) => {
  const text = String(ip ?? "").trim().toLowerCase();
  return text.startsWith("::ffff:") && isIP(text.slice(7)) === 4 ? text.slice(7) : text;
};
function ipToBigInt(ip) {
  const text = normalizeIp(ip);
  const version = isIP(text);
  if (version === 4) {
    return { version, bits: 32,
      value: text.split(".").reduce((acc, octet) => (acc << 8n) | BigInt(octet), 0n) };
  }
  if (version === 6) {
    let body = text;
    if (body.includes(".")) { // embedded IPv4 tail, e.g. ::ffff:1.2.3.4 (normalized above only for ::ffff:)
      const idx = body.lastIndexOf(":");
      const v4 = body.slice(idx + 1).split(".").map(Number);
      body = body.slice(0, idx + 1) +
        ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
    }
    const [head, tail] = body.split("::");
    const headParts = head ? head.split(":") : [];
    const tailParts = tail ? tail.split(":") : [];
    const parts = body.includes("::")
      ? [...headParts, ...Array(8 - headParts.length - tailParts.length).fill("0"), ...tailParts]
      : body.split(":");
    if (parts.length !== 8) return null;
    return { version, bits: 128,
      value: parts.reduce((acc, part) => (acc << 16n) | BigInt(parseInt(part || "0", 16)), 0n) };
  }
  return null;
}
/** Parse operator trusted-proxy entries (exact IPs / CIDRs). Fail closed
 *  on anything malformed: a typo must not silently widen or narrow trust. */
export function parseTrustedProxies(entries) {
  const parsed = [];
  for (const raw of entries ?? []) {
    const entry = String(raw).trim();
    if (!entry) continue;
    const [addr, prefixText, ...rest] = entry.split("/");
    const base = ipToBigInt(addr);
    if (!base || rest.length || (prefixText !== undefined &&
        (!/^\d+$/.test(prefixText) || Number(prefixText) > base.bits))) {
      throw new Error(`trustedProxies: ${JSON.stringify(raw)} is not an exact IP or CIDR`);
    }
    const prefix = prefixText === undefined ? base.bits : Number(prefixText);
    // Refuse trust-everything CIDRs: /0 (or near) makes XFF fully spoofable (cycle 19).
    if (prefix < (base.bits === 32 ? 8 : 16)) {
      throw new Error(`trustedProxies: ${JSON.stringify(raw)} prefix too broad (min /8 v4, /16 v6)`);
    }
    const shift = BigInt(base.bits - prefix);
    parsed.push({ version: base.version, prefix,
      network: shift === 0n ? base.value : (base.value >> shift) << shift });
  }
  return parsed;
}
function ipIsTrustedProxy(ip, trustedProxies) {
  const parsed = ipToBigInt(ip);
  if (!parsed) return false;
  return trustedProxies.some((t) => {
    if (t.version !== parsed.version) return false;
    const shift = BigInt(parsed.bits - t.prefix);
    return shift === 0n ? parsed.value === t.network
      : (parsed.value >> shift) === (t.network >> shift);
  });
}
/** Bucket key for a request: last XFF entry only via a trusted proxy,
 *  then bucketed (cycle 20: IPv6 by /64 prefix, so rotating host
 *  addresses inside one /64 cannot mint fresh verification budgets;
 *  IPv4 exact). Trusted-proxy matching above uses the exact socket
 *  address -- only the returned bucket key is widened. */
export function clientIpFor(req, trustedProxies) {
  const socketIp = normalizeIp(req.socket?.remoteAddress ?? "unknown");
  if (trustedProxies.length && ipIsTrustedProxy(socketIp, trustedProxies)) {
    const last = String(req.headers?.["x-forwarded-for"] ?? "").split(",").at(-1).trim();
    if (isIP(last)) return rateLimitBucketKey(last);
  }
  return rateLimitBucketKey(socketIp || "unknown");
}

export function createRegistry(options = {}) {
  const now = options.now ?? (() => Date.now());
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const registryDomain = options.registryDomain ?? "registry.example.com";
  const keyId = options.keyId ?? "registry-2026-1";
  const allowLocalBaseUrls = options.allowLocalBaseUrls ?? false;
  // Operator-configured production-probe override hosts (exact match
  // against the submitted domain). Validated at startup: a malformed
  // entry fails closed instead of silently never matching (or matching
  // more than intended).
  const allowProductionProbeHosts = new Set((options.allowProductionProbeHosts ?? []).map((h) => {
    const host = String(h).trim().toLowerCase().replace(/\.$/, "");
    if (!host || /[\s/:@*?#]/.test(host)) {
      throw new Error(`allowProductionProbeHosts: ${JSON.stringify(h)} is not an exact bare host`);
    }
    return host;
  }));
  const validatorTimeoutMs = options.validatorTimeoutMs ?? 60_000;
  const trustedProxies = parseTrustedProxies(options.trustedProxies ?? []);
  // Programmatic test injection only (never env/API/submitter): mock DNS
  // / transport for the SSRF guard, so private/rebinding answers can be
  // tested without real DNS. An injected transport must connect only to
  // the validated addresses it is handed (guarded-fetch contract).
  const outboundDnsLookup = options.outboundDnsLookup;
  const outboundTransport = options.outboundTransport;
  const validatorPath = options.validatorPath ?? VALIDATOR_PATH;
  const positiveInt = (v, fallback) => (Number.isSafeInteger(v) && v > 0 ? v : fallback);
  const maxRequestBytes = positiveInt(options.maxRequestBytes, MAX_REQUEST_BYTES);
  const maxResponseBytes = positiveInt(options.maxResponseBytes, MAX_RESPONSE_BYTES);
  const maxValidatorOutputBytes = positiveInt(options.maxValidatorOutputBytes, MAX_VALIDATOR_OUTPUT_BYTES);
  const verificationRateLimit = positiveInt(options.verificationRateLimit, VERIFICATION_RATE_LIMIT);
  const verificationRateLimitPerIp = positiveInt(
    options.verificationRateLimitPerIp, VERIFICATION_RATE_LIMIT_PER_IP);
  const verificationRateLimitPerDomain = positiveInt(
    options.verificationRateLimitPerDomain, VERIFICATION_RATE_LIMIT_PER_DOMAIN);
  const maxConcurrentVerifications = positiveInt(options.maxConcurrentVerifications, MAX_CONCURRENT_VERIFICATIONS);
  const reverifyTransientGraceMs = positiveInt(
    options.reverifyTransientGraceMs, DEFAULT_REVERIFY_TRANSIENT_GRACE_MS);
  const reverifyBackoffBaseMs = positiveInt(
    options.reverifyBackoffBaseMs, DEFAULT_REVERIFY_BACKOFF_BASE_MS);
  const keySet = options.keySet ?? (options.keyPair
    ? { keys: [keyFromPrivate(keyId, options.keyPair.privateKey)], active: null, source: "injected" }
    : loadKeySet({ file: options.keyFile, privateKeyPem: options.privateKeyPem, keyId, label: "registry" }));
  if (!keySet.active) keySet.active = keySet.keys.find((k) => k.status === "active");
  const privateKey = keySet.active.privateKey;
  const registryPublicKey = keySet.active.public_key;
  // Cycle-17 R6/R8/R10 posture: environment is explicit, production
  // requires persistent badge key + persistent listings state and refuses
  // the loopback base_url relaxation. (Bind host is main()'s HOST, default
  // loopback; createRegistry callers own their listen() call.)
  const environment = options.environment ?? "test";
  if (environment !== "test" && environment !== "production") {
    throw new Error(`registry environment must be "test" or "production", got ${JSON.stringify(environment)}`);
  }
  const stateFile = options.stateFile ? resolve(options.stateFile) : null;
  if (environment === "production") {
    const missing = [];
    if (!stateFile) missing.push("REGISTRY_STATE_FILE (persistent listings state)");
    if (keySet.source === "ephemeral") missing.push(
      "REGISTRY_KEY_FILE or REGISTRY_PRIVATE_KEY_PEM (persistent badge-signing key; ephemeral keys are dev-only)");
    if (allowLocalBaseUrls) missing.push("REGISTRY_ALLOW_LOCAL unset (loopback base_url overrides are dev-only)");
    if (missing.length) {
      throw new Error(`registry environment=production requires: ${missing.join("; ")}`);
    }
  }

  /** domain -> listing record. Loaded from REGISTRY_STATE_FILE when set
   *  (fail-closed on corrupt/oversized state); every mutation rewrites
   *  the file atomically BEFORE applying in memory, so a failed persist
   *  changes nothing. Without a state file this is in-memory only and
   *  production refuses to start (above). */
  const listings = new Map();
  if (stateFile && existsSync(stateFile)) {
    if (statSync(stateFile).size > 16 * 1024 * 1024) {
      throw new Error(`REGISTRY_STATE_FILE ${stateFile}: exceeds 16 MiB cap; refusing to start`);
    }
    let parsed;
    try { parsed = JSON.parse(readFileSync(stateFile, "utf8")); }
    catch (err) { throw new Error(`REGISTRY_STATE_FILE ${stateFile}: corrupt JSON (${err.message}); refusing to start with partial state`); }
    if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.listings) ||
        parsed.listings.length > 10_000) {
      throw new Error(`REGISTRY_STATE_FILE ${stateFile}: expected {version:1, listings:[...]} (max 10000); refusing to start`);
    }
    for (const listing of parsed.listings) {
      // A listing that cannot prove when it was verified, at what
      // level, and when it lapses must never load as "verified"
      // (Date.parse of a missing expires_at is NaN, and now() > NaN
      // is false — corrupt state would otherwise verify forever).
      if (!listing || typeof listing.domain !== "string" ||
          !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(listing.domain) ||
          listings.has(listing.domain) || !Array.isArray(listing.history) ||
          !LEVELS.includes(listing.level) ||
          !Number.isFinite(Date.parse(listing.verified_at)) ||
          !Number.isFinite(Date.parse(listing.expires_at)) ||
          !listing.badge || typeof listing.badge !== "object" ||
          listing.badge.domain !== listing.domain ||
          listing.badge.level !== listing.level) {
        throw new Error(`REGISTRY_STATE_FILE ${stateFile}: malformed or duplicate listing entry; refusing to start`);
      }
      listings.set(listing.domain, listing);
    }
  }
  // Single-writer lock (acquired below, after state load validation, so a
  // construction failure never leaks it; no persist can happen before
  // createRegistry returns, so acquiring after load is race-free for
  // writes: the loser of a startup race fails before serving).
  let stateLock = null; // { path, token, release() }
  function assertStateLockOwned() {
    if (!stateFile) return;
    let owner = null;
    try { owner = JSON.parse(readFileSync(stateLock.path, "utf8")); } catch { /* missing/corrupt */ }
    if (!stateLock || owner?.token !== stateLock.token) {
      throw new Error("registry state lock lost (another registry owns the state file); refusing to write");
    }
  }
  function persistListings(next) {
    if (!stateFile) return;
    assertStateLockOwned();
    mkdirSync(dirname(stateFile), { recursive: true, mode: 0o700 });
    const tmp = `${stateFile}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ version: 1, listings: [...next.values()] }, null, 2) + "\n",
      { mode: 0o600 });
    renameSync(tmp, stateFile);
    chmodSync(stateFile, 0o600);
  }
  /** Persist-then-apply one listing mutation. Returns an error result
   *  (500, nothing changed) or null on success. */
  function commitListing(domain, listing) {
    const next = new Map(listings);
    next.set(domain, listing);
    try { persistListings(next); }
    catch (err) {
      return { httpStatus: 500, body: { error: "registry_state_persist_failed",
        detail: clip(`could not persist listing state; no change was applied (${err.message})`), domain } };
    }
    listings.set(domain, listing);
    return null;
  }
  /** `${ip}:${domain}` -> [attempt timestamps] anti-spam rate limit.
   *  Submit and reverify share one bucket: both spawn the validator, so
   *  alternating endpoints must not double the allowance. Entries expire
   *  with the window (lazy sweep on each attempt + periodic sweeper), so
   *  distinct IP/domain pairs cannot grow this map without bound. */
  const verificationAttempts = new Map(); // `${ip}:${domain}` pair bucket
  const verificationAttemptsByIp = new Map(); // ip across all domains (Sybil rotation)
  const verificationAttemptsByDomain = new Map(); // domain across all IPs
  let inFlightVerifications = 0;
  const inFlightDomains = new Set(); // one verification per domain at a time (no listing races)

  const iso = (ms) => new Date(ms).toISOString();

  function signDoc(doc) {
    const { signature, ...unsigned } = doc;
    return {
      ...unsigned,
      signature: {
        algorithm: "Ed25519",
        key_id: keyId,
        value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
        signed_at: iso(now()),
      },
    };
  }

  /** Derived status: a verified listing past expires_at is lapsed, always. */
  function statusOf(listing) {
    if (listing.suspended) return "suspended";
    const expiresAt = Date.parse(listing.expires_at);
    if (!Number.isFinite(expiresAt) || now() > expiresAt) return "lapsed";
    return "verified";
  }

  function publicListing(listing) {
    const status = statusOf(listing);
    return {
      ...listing,
      kind: "listing", // vs seeded kind reference_business/example_business/gateway
      status,
      verified: status === "verified",
      // A badge only asserts while the listing is currently verified.
      badge: status === "verified" ? listing.badge : null,
      badge_url: `/badge/${listing.domain}.svg`,
      listing_url: `/listings/${listing.domain}`,
    };
  }

  function pruneRateLimitState() {
    const cutoff = now() - RATE_LIMIT_WINDOW_MS;
    for (const map of [verificationAttempts, verificationAttemptsByIp, verificationAttemptsByDomain]) {
      for (const [key, stamps] of map) {
        const recent = stamps.filter((t) => t > cutoff);
        if (recent.length) map.set(key, recent);
        else map.delete(key); // expired state is dropped, not kept forever
      }
    }
  }
  // Periodic sweep so state also expires while the registry is idle.
  const rateLimitSweeper = setInterval(pruneRateLimitState, 60_000);
  rateLimitSweeper.unref?.();

  /** True (and records nothing) when any verification budget is exceeded:
   *  per-(IP+domain) pair, per-IP across all domains (rotating domains
   *  from one address is Sybil-cheap otherwise), and per-domain across
   *  all IPs (rotating addresses against one victim domain). Otherwise
   *  records the attempt in all three buckets atomically (synchronous).
   *  Rejected attempts do not extend their own window. */
  function rateLimited(ip, domain) {
    pruneRateLimitState();
    const buckets = [
      [verificationAttempts, `${ip}:${domain}`, verificationRateLimit],
      [verificationAttemptsByIp, String(ip), verificationRateLimitPerIp],
      [verificationAttemptsByDomain, domain, verificationRateLimitPerDomain],
    ];
    for (const [map, key, limit] of buckets) {
      if ((map.get(key) ?? []).length >= limit) return true;
      if (!map.has(key) && map.size >= MAX_RATE_LIMIT_KEYS) return true;
    }
    for (const [map, key] of buckets) {
      const recent = map.get(key) ?? [];
      recent.push(now());
      map.set(key, recent);
    }
    return false;
  }

  /**
   * Gate one verification (submit or reverify) on concurrency + rate limit.
   * Synchronous check-and-increment: no await between check and claim, so
   * concurrent requests cannot both slip past the cap. Returns
   * { release } or { httpStatus, body } (429; the caller must not verify,
   * and a busy/rate-limited reverify must never suspend the listing).
   */
  function beginVerification(ip, domain) {
    if (inFlightDomains.has(domain) || inFlightVerifications >= maxConcurrentVerifications) {
      return { httpStatus: 429, body: { error: "verification_busy", detail: "a verification is already in flight for this domain or the registry concurrency cap is reached; retry later", domain } };
    }
    if (rateLimited(ip, domain)) {
      return { httpStatus: 429, body: { error: "rate_limited", detail: "too many verification attempts for this domain; retry later", domain } };
    }
    inFlightVerifications++;
    inFlightDomains.add(domain);
    let released = false;
    return { release() {
      if (released) return;
      released = true;
      inFlightVerifications--;
      inFlightDomains.delete(domain);
    } };
  }

  function resolveBase(domain, baseUrl) {
    if (baseUrl === undefined || baseUrl === null || baseUrl === "") {
      return { base: `https://${domain}` };
    }
    let url;
    try { url = new URL(baseUrl); } catch { return { error: "base_url is not a valid URL" }; }
    if (url.username || url.password) return { error: "base_url must not contain credentials" };
    if (url.hash || url.search || (url.pathname && url.pathname !== "/")) {
      return { error: "base_url must be a bare origin (no path, query, or fragment)" };
    }
    const isLocal = ["127.0.0.1", "localhost", "::1"].includes(url.hostname);
    if (isLocal && allowLocalBaseUrls) return { base: url.origin };
    // Production rule: the endpoint must be the domain itself, over HTTPS
    // on port 443. Anything else would let a submitter get someone else's
    // domain listed, or point the registry at internal services / scan
    // ports on the resolved address (SSRF, R2 — DNS answers are also
    // guard-checked and pinned at fetch time).
    if (url.protocol !== "https:" || url.hostname !== domain || (url.port && url.port !== "443")) {
      return { error: "base_url must be https://<domain> on port 443 (local overrides are disabled on this registry)" };
    }
    return { base: url.origin };
  }

  /**
   * Fetch JSON from the business origin under the SSRF guard
   * (identity/guarded-fetch.mjs, R2): DNS answers must all be globally
   * routable and the connection is pinned to the validated addresses
   * with SNI/cert verification against the submitted domain, so a
   * domain resolving inward (or rebinding between fetches) is refused
   * before connecting — never a check-then-fetch race. Redirects are
   * failures, never hops; bodies are byte-capped. The loopback mode is
   * used only for REGISTRY_ALLOW_LOCAL base URLs and still requires
   * loopback-only DNS answers. Throws (guard code in the message) on
   * policy refusal / over-cap body; returns {status, ok, json, redirect}.
   */
  async function fetchJson(url, base) {
    // Defence in depth: fetches are constructed on the pinned base
    // origin; anything else is refused before DNS/connect.
    if (new URL(url).origin !== new URL(base).origin) {
      throw new Error(`origin_mismatch: refusing to fetch ${new URL(url).origin} for base ${new URL(base).origin}`);
    }
    const local = allowLocalBaseUrls && isLoopbackHost(new URL(base).hostname);
    const res = await guardedFetch(url, {
      mode: local ? "loopback" : "public",
      label: "business endpoint",
      headers: { accept: "application/json" },
      timeoutMs: 15_000,
      maxBytes: maxResponseBytes,
      userAgent: "merchant-agent-protocol-registry/0.1",
      dnsLookup: outboundDnsLookup,
      transport: outboundTransport,
    }).catch((err) => {
      // Surface the stable guard code in the detail a submitter sees
      // (e.g. "non_public_address: ... resolves to ...; refusing").
      throw new Error(err?.code ? `${err.code}: ${err.message}` : err.message);
    });
    if (res.redirect) return { status: res.status, ok: false, json: null, redirect: true };
    let json = null;
    // Strict: a discovery document with duplicate keys is not a
    // document this registry will verify or list (KNOWN-ISSUES #9);
    // it fails exactly like a non-JSON body.
    try { json = parseJsonStrict(res.body.toString("utf8")); } catch { /* non-JSON or duplicate keys */ }
    return { status: res.status, ok: res.ok, json, redirect: false };
  }

  /** Run the public conformance validator; returns its JSON report.
   *  Stdout and stderr are each byte-capped: a flooding child is killed
   *  and reported, never buffered without bound. */
  function runValidator(base, domain) {
    return new Promise((resolve) => {
      // Test-mode gate plumbing (KNOWN-ISSUES #7): the validator itself
      // refuses mutating probes unless the signed discovery declares
      // environment:"test" (or loopback). The only override path is the
      // operator-configured exact-host list above -- never anything a
      // submitter sent -- and using it is loudly logged here and in the
      // validator report the badge hashes.
      const override = domain && allowProductionProbeHosts.has(domain) ? domain : null;
      if (override) {
        console.error(`[registry] WARNING: REGISTRY_ALLOW_PRODUCTION_PROBES override for ${override}: ` +
          `validator will run MUTATING quote/approve/execute/cancel/dispute probes against https://${override}`);
      }
      const child = spawn(process.execPath,
        [validatorPath, base, "--require", "L1", "--json",
          ...(override ? [`--allow-production-probes=${override}`] : [])], {
        stdio: ["ignore", "pipe", "pipe"],
        // Minimal environment: the validator child must not inherit the
        // registry's secrets (REGISTRY_PRIVATE_KEY_PEM, tokens) or
        // NODE_OPTIONS code-injection surface. It needs no env at all.
        env: {},
      });
      const stdoutChunks = [];
      const stderrChunks = [];
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let overflow = false;
      let settled = false;
      const settle = (value) => { if (!settled) { settled = true; clearTimeout(timer); resolve(value); } };
      const timer = setTimeout(() => child.kill("SIGKILL"), validatorTimeoutMs);
      child.stdout.on("data", (d) => {
        stdoutBytes += d.length;
        if (stdoutBytes > maxValidatorOutputBytes) { overflow = true; child.kill("SIGKILL"); return; }
        stdoutChunks.push(d);
      });
      child.stderr.on("data", (d) => {
        stderrBytes += d.length;
        if (stderrBytes > maxValidatorOutputBytes) { overflow = true; child.kill("SIGKILL"); return; }
        stderrChunks.push(d);
      });
      child.on("error", (err) => settle({ error: `validator failed to start: ${err.message}` }));
      child.on("close", () => {
        if (overflow) return settle({ error: `validator output exceeded ${maxValidatorOutputBytes} bytes` });
        const stdout = Buffer.concat(stdoutChunks).toString("utf8");
        const stderr = Buffer.concat(stderrChunks).toString("utf8");
        try { settle({ report: JSON.parse(stdout) }); }
        catch { settle({ error: `validator produced no report: ${clip(stderr.trim() || stdout.trim() || "no output")}` }); }
      });
    });
  }

  // --- bounded listing fields -------------------------------------------------
  // Everything copied from a discovery document into a listing (or signed
  // into a badge) is count- and length-bounded. Identity fields that exceed
  // the bounds reject the submission rather than being silently truncated
  // (a truncated legal_name would misstate who was verified); the
  // best-effort capability index drops oversized entries instead.
  const boundedName = (v) => (v === undefined || v === null ? null
    : typeof v === "string" && v.length <= 200 ? v : undefined);
  function boundedStringArray(v, maxItems, maxLen) {
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v) || v.length > maxItems) return null;
    if (v.some((s) => typeof s !== "string" || !s.length || s.length > maxLen)) return null;
    return [...v];
  }
  /** Normalized listing fields from a discovery doc, or null if oversized/mistyped. */
  function listingFields(d) {
    const legalName = boundedName(d.business?.legal_name);
    const displayName = boundedName(d.business?.display_name);
    const profiles = boundedStringArray(d.vertical_profiles, 16, 64);
    const actionTypes = boundedStringArray(d.supported_action_types, 32, 64);
    const signingKeys = d.signing_keys ?? [];
    if (legalName === undefined || displayName === undefined || !profiles || !actionTypes ||
        !Array.isArray(signingKeys) || signingKeys.length > 16 ||
        signingKeys.some((k) => typeof k?.key_id !== "string" || !k.key_id.length || k.key_id.length > 128)) {
      return null;
    }
    return {
      legalName, displayName, profiles, actionTypes,
      signingKeyIds: signingKeys.map((k) => k.key_id),
      // Self-declared level is only recorded when it is a real level;
      // arbitrary strings are dropped, never stored or echoed.
      claimedLevel: LEVELS.includes(d.conformance_level) ? d.conformance_level : null,
    };
  }
  function boundedCapabilities(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const c of raw) {
      if (out.length >= 128) break;
      if (typeof c?.capability_id !== "string" || !c.capability_id.length || c.capability_id.length > 128) continue;
      if (c.action_type !== undefined && c.action_type !== null &&
          (typeof c.action_type !== "string" || c.action_type.length > 64)) continue;
      if (c.title !== undefined && c.title !== null &&
          (typeof c.title !== "string" || c.title.length > 200)) continue;
      out.push({ capability_id: c.capability_id, action_type: c.action_type ?? null, title: c.title ?? null });
    }
    return out;
  }

  // --- seeded reference entries (honest seeding) ------------------------------
  // An empty registry signals a dead ecosystem, but a registry padded with
  // fake "verified" listings is worse: it would spend the exact trust the
  // badge exists to certify. So seeds live OUTSIDE the listings map, keyed
  // by entry id (two Northwind implementations share one fictional domain),
  // with status "reference", verified/adopter/real_business forced false,
  // level and badge forced null. They are excluded from verified search,
  // status=all, adopter/verified counts and badge issuance; the only ways
  // to see them are GET /reference[/:id] and GET /listings?status=reference,
  // both labelled. The loader is fail-closed: a seed file that tries to
  // claim verification, a badge, a level, or a real (non-example) domain
  // is rejected at startup, so seeding can never become a back door around
  // POST /listings. A real business earns a listing the same way whether
  // or not a seed entry shares its (example) domain.
  const DEFAULT_SEED_NOTE = "Reference/demo entries are the protocol authors' own implementations with fictional businesses. They are not verified listings, not adopters, and carry no badge.";
  const SEED_ENTRY_KEYS = new Set(["id", "kind", "status", "verified", "adopter", "real_business",
    "display_name", "legal_name", "domain", "description", "source_path", "run_command",
    "local_base_url", "vertical_profiles", "supported_action_types", "capabilities",
    "local_conformance_note"]);
  const SEED_DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(example\.com|example)$/i;
  const seedError = (msg) => new Error(`registry seed: ${msg}`);
  const seedString = (v, max, label, required = false) => {
    if (v === undefined || v === null) {
      if (required) throw seedError(`${label} is required`);
      return null;
    }
    if (typeof v !== "string" || v.length > max || (required && !v.length)) {
      throw seedError(`${label} must be a string of at most ${max} chars`);
    }
    return v;
  };
  function normalizeSeedEntry(raw, seenIds) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw seedError("each entry must be an object");
    for (const k of Object.keys(raw)) {
      if (!SEED_ENTRY_KEYS.has(k)) {
        throw seedError(`entry ${raw.id ?? "?"}: unknown field "${k}" (seed entries cannot carry badge/level/verification fields)`);
      }
    }
    // Honesty fields may only ever say "not verified": anything else is a
    // fake listing trying to enter through the seed file.
    if (raw.status !== undefined && raw.status !== "reference") throw seedError(`entry ${raw.id ?? "?"}: status must be "reference", got ${JSON.stringify(raw.status)}`);
    for (const flag of ["verified", "adopter", "real_business"]) {
      if (raw[flag] !== undefined && raw[flag] !== false) throw seedError(`entry ${raw.id ?? "?"}: ${flag} must be false for a seed entry`);
    }
    if (typeof raw.id !== "string" || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(raw.id)) throw seedError(`entry id must be a slug, got ${JSON.stringify(raw.id)}`);
    if (seenIds.has(raw.id)) throw seedError(`duplicate entry id "${raw.id}"`);
    seenIds.add(raw.id);
    if (!SEED_KINDS.includes(raw.kind)) throw seedError(`entry ${raw.id}: kind must be one of ${SEED_KINDS.join("|")}`);
    const displayName = seedString(raw.display_name, 200, `entry ${raw.id}: display_name`, true);
    const legalName = boundedName(raw.legal_name);
    if (legalName === undefined) throw seedError(`entry ${raw.id}: legal_name must be a string of at most 200 chars or null`);
    let domain = null;
    if (raw.domain !== undefined && raw.domain !== null) {
      if (typeof raw.domain !== "string" || !SEED_DOMAIN_RE.test(raw.domain)) {
        throw seedError(`entry ${raw.id}: seed domain must be a fictional example domain (*.example.com), got ${JSON.stringify(raw.domain)} — a real business earns a listing via POST /listings, never via seeding`);
      }
      domain = raw.domain.toLowerCase();
    }
    const localBaseUrl = seedString(raw.local_base_url, 64, `entry ${raw.id}: local_base_url`);
    if (localBaseUrl !== null && !/^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(localBaseUrl)) {
      throw seedError(`entry ${raw.id}: local_base_url must be http://127.0.0.1:<port> (seeds point at local runs, never at a live deployment)`);
    }
    const profiles = boundedStringArray(raw.vertical_profiles, 16, 64);
    const actionTypes = boundedStringArray(raw.supported_action_types, 32, 64);
    if (!profiles || !actionTypes) throw seedError(`entry ${raw.id}: vertical_profiles/supported_action_types exceed bounds`);
    const rawCaps = raw.capabilities ?? [];
    if (!Array.isArray(rawCaps) || rawCaps.length > 32) throw seedError(`entry ${raw.id}: capabilities must be an array of at most 32`);
    const capabilities = rawCaps.map((c) => {
      if (!c || typeof c !== "object" || Array.isArray(c) ||
          Object.keys(c).some((k) => !["capability_id", "action_type", "title"].includes(k))) {
        throw seedError(`entry ${raw.id}: capability entries carry only capability_id/action_type/title`);
      }
      return {
        capability_id: seedString(c.capability_id, 128, `entry ${raw.id}: capability_id`, true),
        action_type: seedString(c.action_type, 64, `entry ${raw.id}: capability action_type`),
        title: seedString(c.title, 200, `entry ${raw.id}: capability title`),
      };
    });
    return {
      id: raw.id,
      kind: raw.kind,
      status: "reference",
      verified: false,
      adopter: false,
      real_business: false,
      display_name: displayName,
      legal_name: legalName,
      domain,
      description: seedString(raw.description, 1000, `entry ${raw.id}: description`, true),
      source_path: seedString(raw.source_path, 200, `entry ${raw.id}: source_path`),
      run_command: seedString(raw.run_command, 200, `entry ${raw.id}: run_command`),
      local_base_url: localBaseUrl,
      vertical_profiles: profiles,
      supported_action_types: actionTypes,
      capabilities,
      local_conformance_note: seedString(raw.local_conformance_note, 500, `entry ${raw.id}: local_conformance_note`),
      // Forced, never read from the file: no registry-verified level, no
      // badge, no verification timestamps. Local validator passes are
      // described in local_conformance_note, not encoded as a level.
      level: null,
      badge: null,
      verified_at: null,
      expires_at: null,
    };
  }
  function normalizeSeedEntries(raw) {
    if (!Array.isArray(raw) || raw.length > 64) throw seedError("entries must be an array of at most 64");
    const seenIds = new Set();
    return raw.map((e) => normalizeSeedEntry(e, seenIds));
  }
  function loadSeed() {
    if (options.seedEntries !== undefined && options.seedFile !== undefined) {
      throw seedError("pass seedEntries or seedFile, not both");
    }
    if (options.seedEntries !== undefined) {
      // Injected entries state no adopter count: only a seed file may make
      // that dated claim, so known_adopters stays null here.
      return { enabled: true, source: "injected", entries: normalizeSeedEntries(options.seedEntries),
        knownAdopters: null, knownAdoptersAsOf: null, note: DEFAULT_SEED_NOTE };
    }
    const seedFile = options.seedFile; // undefined = bundled default
    if (seedFile === null || seedFile === "" || seedFile === "none" || seedFile === "off") {
      return { enabled: false, source: "disabled", entries: [], knownAdopters: null,
        knownAdoptersAsOf: null, note: "Seeding disabled by the operator; no reference entries are served." };
    }
    const explicit = typeof seedFile === "string";
    const path = explicit ? seedFile : DEFAULT_SEED_FILE;
    if (!existsSync(path)) {
      if (explicit) throw seedError(`seed file not found: ${path}`);
      return { enabled: false, source: "default-missing", entries: [], knownAdopters: null,
        knownAdoptersAsOf: null, note: "No bundled seed.json found; no reference entries are served." };
    }
    let doc;
    try { doc = JSON.parse(readFileSync(path, "utf8")); }
    catch (err) { throw seedError(`cannot parse ${path}: ${err.message}`); }
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw seedError(`${path}: top level must be an object`);
    for (const k of Object.keys(doc)) {
      if (!["version", "note", "known_adopters", "known_adopters_as_of", "entries"].includes(k)) {
        throw seedError(`${path}: unknown top-level field "${k}"`);
      }
    }
    if (doc.version !== 1) throw seedError(`${path}: version must be 1`);
    if (!Number.isSafeInteger(doc.known_adopters) || doc.known_adopters < 0) {
      throw seedError(`${path}: known_adopters must be a non-negative integer (stated explicitly, never inferred from listings)`);
    }
    if (typeof doc.known_adopters_as_of !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(doc.known_adopters_as_of)) {
      throw seedError(`${path}: known_adopters_as_of must be a YYYY-MM-DD date (the adopter count is a dated statement, not a live computation)`);
    }
    return { enabled: true, source: explicit ? "file" : "bundled",
      entries: normalizeSeedEntries(doc.entries),
      knownAdopters: doc.known_adopters, knownAdoptersAsOf: doc.known_adopters_as_of,
      note: seedString(doc.note, 1000, "seed note") ?? DEFAULT_SEED_NOTE };
  }
  const seed = loadSeed();
  const referenceEntries = seed.entries;
  const seedsForDomain = (domain) => referenceEntries.filter((e) => e.domain === domain);
  const seedHint = (domain) => {
    const matches = seedsForDomain(domain);
    return matches.length ? {
      reference_entries: matches.map((e) => ({ id: e.id, status: "reference", reference_url: `/reference/${e.id}` })),
      detail: "this domain appears only as a seeded reference/demo entry, which is not a verified listing and carries no badge; see reference_entries",
    } : {};
  };
  function publicSeed(entry) {
    return { ...entry, reference_url: `/reference/${entry.id}`, listing_url: null, badge_url: null };
  }
  /** Honest counts: verified/lapsed/suspended are live listing states;
   *  reference_entries counts seeds; known_adopters is the seed file's
   *  dated statement (null when seeding is off), never derived by counting
   *  listings or seeds — a submitted example domain is not an adopter. */
  function registryCounts() {
    const byStatus = { verified: 0, lapsed: 0, suspended: 0 };
    for (const listing of listings.values()) byStatus[statusOf(listing)]++;
    return {
      verified_listings: byStatus.verified,
      lapsed_listings: byStatus.lapsed,
      suspended_listings: byStatus.suspended,
      total_listings: listings.size,
      reference_entries: referenceEntries.length,
      known_adopters: seed.knownAdopters,
      known_adopters_as_of: seed.knownAdoptersAsOf,
    };
  }
  const seedMeta = () => ({
    seeding_enabled: seed.enabled,
    seed_source: seed.source,
    note: seed.note,
    reference_entries_are_verified_listings: false,
    reference_entries_are_adopters: false,
    badges_issued_for_reference_entries: false,
  });
  const SUBMISSION_INFO = {
    submit: "POST /listings {domain}",
    requirements: [
      "serve a signed discovery document at https://<domain>/.well-known/merchant-agent-protocol.json whose business.domain matches the submitted domain",
      "pass the public conformance validator (conformance/validate.mjs) against the live endpoint; the listing level is what the validator achieves, never self-declared",
      "declare environment:\"test\" in signed discovery for a sandbox endpoint to earn transactable levels: quote/approve/execute/cancel/dispute probes are refused against production or undeclared endpoints — a quote may hold capacity/inventory — so only read-only discovery/capabilities checks run, capping the level at L1; a test endpoint must create no real bookings/charges and accept sandbox tokens",
      "re-prove before the badge expires (POST /reverify/:domain); lapsed/suspended listings leave verified search; a transient reverify failure (unreachable/validator error/conformance lost) does not suspend inside the grace window — it marks the listing degraded with exponential backoff, and suspends only if it persists past grace; signed-document failures (domain mismatch, broken signature) suspend immediately",
      "declare policies.abuse_policy hold tiers (signed/unsigned) to earn L4: absent/invalid/unsupported abuse_policy caps the validator level at L3, and the signed badge records the declaration and whether tier probes ran",
    ],
    seeding_is_not_a_submission_path: "seed.json lists only the protocol authors' in-repo reference/demo implementations. Businesses must not be added there; a listing is earned via POST /listings or not at all.",
  };

  /**
   * The verification pipeline. Returns { listing } on success or
   * { error, detail } — a business that cannot be verified is not listed.
   */
  async function verifyBusiness(domain, base) {
    // 1. Discovery document: domain control + signature (trust layer L1).
    let disc;
    try { disc = await fetchJson(`${base}/.well-known/merchant-agent-protocol.json`, base); }
    catch (err) { return { error: "discovery_unreachable", detail: clip(err.message) }; }
    const d = disc.json;
    if (!disc.ok || !d || typeof d !== "object" || Array.isArray(d)) {
      return { error: "discovery_unreachable",
        detail: `GET /.well-known/merchant-agent-protocol.json -> ${disc.status}${disc.redirect ? " (redirects are not followed; serve the document from the submitted origin)" : ""}` };
    }
    if (d.business?.domain !== domain) {
      return { error: "identity.domain_mismatch", detail: clip(`document domain ${d.business?.domain ?? "(missing)"} != ${domain}`) };
    }
    const fields = listingFields(d);
    if (!fields) {
      return { error: "discovery_fields_too_large", detail: "discovery document fields exceed registry bounds (names <=200 chars, <=16 profiles/signing keys, <=32 action types)" };
    }
    if (!verifyDocument(d, d.signing_keys, { requireExplicitStatus: true })) {
      return { error: "discovery_signature_invalid", detail: "discovery document signature does not verify against its published key" };
    }

    // Declared environment, read only after the discovery signature
    // verified above: absent/invalid is recorded as null (= not test).
    const environment = d.environment === "test" || d.environment === "production" ? d.environment : null;
    // Discovery binding (cycle 20): the badge signs the hash + protocol
    // versions of this exact document, so it cannot be replayed against
    // a different discovery document/version than the one verified.
    let discoveryHash;
    try {
      // Semantic hash: canonical discovery minus signature/updated_at
      // (regenerated per fetch by reference servers). The validator
      // computes the same projection; cross-check below refuses a
      // badge when the two fetches saw different semantics.
      const { signature, updated_at, ...semantic } = d;
      discoveryHash = { algorithm: "sha-256", value: sha256Hex(semantic) };
    }
    catch { return { error: "discovery_fields_too_large", detail: "discovery document is not canonicalizable JSON" }; }
    const protocolVersion = typeof d.merchant_agent_protocol_version === "string" &&
      d.merchant_agent_protocol_version.length <= 32 ? d.merchant_agent_protocol_version : null;
    const protocolVersions = Array.isArray(d.protocol_versions)
      ? d.protocol_versions.filter((v) => typeof v === "string" && v.length <= 32).slice(0, 16) : [];

    // 2. Conformance: the public validator, behaviourally, against the live
    //    endpoint. The level is what the validator achieved — the business's
    //    self-declared conformance_level is recorded but never trusted.
    const { report, error } = await runValidator(base, domain);
    if (error) return { error: "validator_error", detail: clip(error) };
    if (!report || typeof report !== "object" || Array.isArray(report) ||
        !Number.isSafeInteger(report.passed) || report.passed < 0 ||
        !Number.isSafeInteger(report.total) || report.total < 0 ||
        (report.results !== undefined && (!Array.isArray(report.results) || report.results.length > 256))) {
      return { error: "validator_error", detail: "validator report is malformed or oversized" };
    }
    const failingChecks = (report.results ?? []).filter((r) => !r?.pass)
      .slice(0, 32).map((r) => clip(`${r?.level}: ${r?.name}`, 200));
    // Cross-check the validator's own view against the discovery this
    // registry fetched: a domain that flips content between the two
    // fetches (split-horizon DNS, content switching) must not earn a
    // badge whose environment/probes describe a different document
    // than the listing, nor a level earned against another business.
    // Fields are checked when present (the in-repo validator always
    // emits them); ssrf_guard must be the mode this registry expects.
    const expectedGuard = allowLocalBaseUrls && isLoopbackHost(new URL(base).hostname)
      ? "loopback" : "public";
    if ((report.business_domain !== undefined && report.business_domain !== domain) ||
        ("environment" in report && report.environment !== environment) ||
        (report.ssrf_guard !== undefined && report.ssrf_guard !== expectedGuard) ||
        (report.discovery_hash !== undefined &&
          report.discovery_hash?.value !== discoveryHash.value) ||
        (report.merchant_agent_protocol_version !== undefined &&
          report.merchant_agent_protocol_version !== protocolVersion)) {
      return { error: "validator_report_mismatch",
        detail: clip(`validator report (business_domain=${report.business_domain ?? "?"}, ` +
          `environment=${report.environment ?? "?"}, ssrf_guard=${report.ssrf_guard ?? "?"}, ` +
          `discovery_hash=${report.discovery_hash?.value ?? "?"}, ` +
          `protocol=${report.merchant_agent_protocol_version ?? "?"}) ` +
          `does not match registry discovery (domain=${domain}, ` +
          `environment=${environment ?? "undeclared"}, ssrf_guard=${expectedGuard}, ` +
          `discovery_hash=${discoveryHash.value}, protocol=${protocolVersion ?? "undeclared"}); refusing to list`) };
    }
    // Sanitized abuse-tier summary from the validator report (bounded,
    // known fields only; an old/fake validator without it records null
    // rather than a claim). Signed into the badge below.
    const abuseSummary = (() => {
      const a = report.abuse_policy;
      if (!a || typeof a !== "object" || Array.isArray(a)) return null;
      const posInt = (v) => Number.isSafeInteger(v) && v >= 1 && v <= 1_000_000 ? v : null;
      return {
        declared: a.declared === true, valid: a.valid === true,
        source: ["discovery", "capability"].includes(a.source) ? a.source : null,
        signed_quote_requests: ["optional", "required", "unsupported"].includes(a.signed_quote_requests)
          ? a.signed_quote_requests : null,
        unsigned_live_holds_per_ip: posInt(a.unsigned_live_holds_per_ip),
        signed_live_holds_per_agent: posInt(a.signed_live_holds_per_agent),
        unsigned_hold_ttl_seconds: posInt(a.unsigned_hold_ttl_seconds),
        signed_hold_ttl_seconds: posInt(a.signed_hold_ttl_seconds),
        unsigned_global_hold_percent: Number.isSafeInteger(a.unsigned_global_hold_percent) &&
          a.unsigned_global_hold_percent >= 1 && a.unsigned_global_hold_percent <= 100
          ? a.unsigned_global_hold_percent : null,
        contention_adaptive: typeof a.contention_adaptive === "boolean" ? a.contention_adaptive : null,
        probes: ["ran", "refused", "not_applicable_absent_invalid_or_unsupported"].includes(a.probes)
          ? a.probes : null,
      };
    })();
    if (!LEVELS.includes(report.achieved)) {
      return { error: "conformance_failed", detail: clip(`achieved ${report.achieved}; failing: ${failingChecks.join("; ") || "unknown"}`) };
    }
    let reportHash;
    try { reportHash = { algorithm: "sha-256", value: sha256Hex(report) }; }
    catch { return { error: "validator_error", detail: "validator report is not canonicalizable JSON" }; }

    // 3. Capability index for search (best-effort; validator already proved
    //    capabilities are listed and typed at L2+). Path is mapped onto the
    //    pinned origin and the fetch refuses redirects / over-cap bodies,
    //    so this cannot be bounced elsewhere either.
    let capabilities = [];
    try {
      const capsPath = new URL(d.endpoints?.capabilities ?? "").pathname.replace(/\/$/, "");
      if (capsPath && capsPath.length <= 512) {
        const capsRes = await fetchJson(base + capsPath, base);
        capabilities = boundedCapabilities(capsRes.json?.capabilities);
      }
    } catch { /* search index only; verification above is what counts */ }

    const verifiedAt = now();
    const badge = signDoc({
      type: "merchant-agent-protocol.conformance_badge",
      registry: registryDomain,
      domain,
      level: report.achieved,
      // What the badge actually exercised: a production/undeclared
      // endpoint is probed read-only and capped at L1 by the validator;
      // the signed badge says so instead of implying transactability.
      environment,
      mutating_probes: report.mutating_probes === "ran" ? "ran" : "refused",
      // Quote probes are gated with the mutating set (R4); the badge
      // says whether quotability was actually exercised.
      quote_probes: report.quote_probes === "ran" ? "ran" : "refused",
      profiles: fields.profiles,
      // Bound to the exact discovery document + protocol version
      // exercised (cycle 20); environment above says test/production/
      // undeclared, so a test-mode badge never reads as production.
      discovery_hash: discoveryHash,
      merchant_agent_protocol_version: protocolVersion,
      protocol_versions: protocolVersions,
      abuse_policy: abuseSummary,
      validator_version: VALIDATOR_VERSION,
      verified_at: iso(verifiedAt),
      expires_at: iso(verifiedAt + ttlMs),
      report_hash: reportHash,
    });

    return {
      listing: {
        domain,
        business: {
          legal_name: fields.legalName,
          display_name: fields.displayName,
        },
        base_url: base,
        discovery_url: `${base}/.well-known/merchant-agent-protocol.json`,
        discovery_hash: discoveryHash,
        merchant_agent_protocol_version: protocolVersion,
        protocol_versions: protocolVersions,
        abuse_policy: abuseSummary,
        // Transient-reverify state (cycle 20): null when healthy; a
        // degraded-but-verified listing carries the failure streak,
        // grace deadline, and backoff here instead of being suspended.
        reverification: null,
        signing_key_ids: fields.signingKeyIds,
        claimed_level: fields.claimedLevel, // self-declared; never trusted
        level: report.achieved,             // validator-achieved
        environment,                        // signed discovery declaration (null = undeclared/not test)
        vertical_profiles: fields.profiles,
        supported_action_types: fields.actionTypes,
        capabilities,
        validator: {
          version: VALIDATOR_VERSION,
          passed: report.passed,
          total: report.total,
          skipped: Number.isSafeInteger(report.skipped) && report.skipped >= 0 ? report.skipped : 0,
          mutating_probes: report.mutating_probes === "ran" ? "ran" : "refused",
          quote_probes: report.quote_probes === "ran" ? "ran" : "refused",
          // Only ever the operator-configured exact host, echoed from the
          // report; bounded to the submitted domain or null.
          production_probe_override: report.production_probe_override === domain ? domain : null,
          report_hash: reportHash,
          failing_checks: failingChecks,
        },
        verified_at: iso(verifiedAt),
        expires_at: iso(verifiedAt + ttlMs),
        suspended: null,
        badge,
      },
    };
  }

  // Backoff gate shared by reverify and by submit against an
  // already-listed domain (cycle 22): inside the backoff window an
  // unauthenticated caller neither re-runs the validator nor counts
  // toward suspension, whichever endpoint it chooses (cycle 20).
  function reverifyBackoffGate(domain, existing) {
    const backoffUntil = Date.parse(existing.reverification?.backoff_until ?? "");
    if (!Number.isFinite(backoffUntil) || now() >= backoffUntil) return null;
    return { httpStatus: 429, body: { error: "reverify_backoff",
      detail: "transient reverify failure recorded; retry after backoff (listing unchanged, not suspended)",
      domain, status: statusOf(existing),
      retry_after_seconds: Math.ceil((backoffUntil - now()) / 1000),
      backoff_until: existing.reverification.backoff_until,
      grace_until: existing.reverification.grace_until ?? null } };
  }

  // Failure transition for a verification of an already-listed domain,
  // shared by reverify and submit (cycle 22: submit previously left a
  // materially-failing listing verified with its badge standing, and
  // ignored the transient backoff entirely). Transient failures mark
  // degraded inside grace and suspend only past it; material failures
  // suspend immediately. Returns { listing } or { commitError }.
  function applyVerificationFailure(domain, existing, result) {
    const atMs = now();
    if (TRANSIENT_REVERIFY_ERRORS.includes(result.error)) {
      const prior = existing.reverification ?? null;
      const firstMs = Date.parse(prior?.first_transient_failure_at ?? "");
      const graceUntilMs = (Number.isFinite(firstMs) ? firstMs : atMs) + reverifyTransientGraceMs;
      if (atMs < graceUntilMs) {
        // Grace: degraded, still verified (badge stands until its
        // own expiry; expiry is NOT extended), backoff doubles.
        const failures = (prior?.consecutive_transient_failures ?? 0) + 1;
        const backoffMs = Math.min(
          reverifyBackoffBaseMs * 2 ** (failures - 1), MAX_REVERIFY_BACKOFF_MS);
        const degraded = { ...existing,
          reverification: {
            consecutive_transient_failures: failures,
            first_transient_failure_at: prior?.first_transient_failure_at ?? iso(atMs),
            last_transient_failure_at: iso(atMs),
            last_error: result.error,
            grace_until: iso(graceUntilMs),
            backoff_until: iso(atMs + backoffMs),
          },
          history: [...existing.history,
            { event: "reverify_transient_failure", at: iso(atMs),
              reason: result.error, consecutive: failures }].slice(-MAX_HISTORY_ENTRIES) };
        const commitError = commitListing(domain, degraded);
        return commitError ? { commitError } : { listing: degraded };
      }
      // Persisted past grace across backoff-spaced attempts: now
      // it is a material, sustained failure — suspend.
      const suspendedListing = { ...existing,
        suspended: { at: iso(atMs), reason: result.error,
          detail: clip(`${result.detail} (transient failure persisted past ` +
            `${Math.round(reverifyTransientGraceMs / 1000)}s grace; ` +
            `${(prior?.consecutive_transient_failures ?? 0) + 1} consecutive failures)`) },
        history: [...existing.history,
          { event: "suspended", at: iso(atMs), reason: result.error }].slice(-MAX_HISTORY_ENTRIES) };
      const commitError = commitListing(domain, suspendedListing);
      return commitError ? { commitError } : { listing: suspendedListing };
    }
    // Material failure on re-test: suspend immediately, badge withdrawn,
    // public incident note in history (DISCOVERY-AND-VERIFICATION §8).
    const suspendedListing = { ...existing,
      suspended: { at: iso(atMs), reason: result.error, detail: clip(result.detail) },
      history: [...existing.history,
        { event: "suspended", at: iso(atMs), reason: result.error }].slice(-MAX_HISTORY_ENTRIES) };
    const commitError = commitListing(domain, suspendedListing);
    return commitError ? { commitError } : { listing: suspendedListing };
  }

  async function submit(domain, baseUrl, ip) {
    const { base, error } = resolveBase(domain, baseUrl);
    if (error) return { httpStatus: 400, body: { error: "invalid_base_url", detail: error } };
    const existing = listings.get(domain);
    // A submit against the listed base is a re-verification in
    // everything but name (in production base is always
    // https://<domain>): it honours the same backoff gate and, on
    // failure, the same degraded/suspend transitions as reverify
    // (cycle 22). A different base (local-dev migration) neither
    // gates on nor mutates the existing listing on failure — a
    // caller-chosen dead local endpoint must not suspend a listing
    // it never proved anything about.
    const sameBase = existing && base === existing.base_url;
    if (sameBase) {
      const backoff = reverifyBackoffGate(domain, existing);
      if (backoff) return backoff;
    }
    const gate = beginVerification(ip, domain);
    if (!gate.release) return gate; // 429 rate-limited / busy; nothing verified
    try {
      const result = await verifyBusiness(domain, base);
      if (result.error) {
        if (sameBase) {
          const { listing, commitError } =
            applyVerificationFailure(domain, existing, result);
          if (commitError) return commitError;
          return { httpStatus: 422, body: { error: result.error,
            detail: clip(result.detail), domain, status: statusOf(listing) } };
        }
        // Verified-only: unverifiable businesses are rejected, not listed.
        return { httpStatus: 422, body: { error: result.error, detail: clip(result.detail), domain } };
      }
      const listing = {
        ...result.listing,
        first_listed_at: existing?.first_listed_at ?? result.listing.verified_at,
        history: [
          ...(existing?.history ?? []),
          { event: existing ? "reverified" : "listed", at: result.listing.verified_at, level: result.listing.level },
        ].slice(-MAX_HISTORY_ENTRIES),
      };
      const commitError = commitListing(domain, listing);
      if (commitError) return commitError;
      return { httpStatus: existing ? 200 : 201, body: publicListing(listing) };
    } finally { gate.release(); }
  }

  async function reverify(domain, ip) {
    const existing = listings.get(domain);
    if (!existing) return { httpStatus: 404, body: { error: "not_listed", domain, ...seedHint(domain) } };
    // Backoff before any budget/validator spend (cycle 20).
    const backoff = reverifyBackoffGate(domain, existing);
    if (backoff) return backoff;
    // Same rate limit + concurrency cap as submit: reverify spawns the
    // validator against a third party, so an unauthenticated caller must
    // not be able to drive it in a loop (registry/business DoS, forced
    // suspension churn). A 429 here changes no listing state.
    const gate = beginVerification(ip, domain);
    if (!gate.release) return gate;
    try {
      const result = await verifyBusiness(domain, existing.base_url);
      if (result.error) {
        const { listing, commitError } =
          applyVerificationFailure(domain, existing, result);
        if (commitError) return commitError;
        return { httpStatus: 200, body: publicListing(listing) };
      }
      const listing = {
        ...result.listing,
        first_listed_at: existing.first_listed_at,
        history: [...existing.history,
          { event: "reverified", at: result.listing.verified_at, level: result.listing.level }].slice(-MAX_HISTORY_ENTRIES),
      };
      const commitError = commitListing(domain, listing);
      if (commitError) return commitError;
      return { httpStatus: 200, body: publicListing(listing) };
    } finally { gate.release(); }
  }

  function badgeSvg(listing, domain) {
    // A seeded reference entry never gets a badge: with no earned listing
    // the SVG says "reference only", in grey, with no level. An earned
    // listing for the same domain takes precedence — it was verified.
    const isReference = !listing && seedsForDomain(domain).length > 0;
    const status = listing ? statusOf(listing) : isReference ? "reference" : "unlisted";
    const label = "Merchant Agent Protocol";
    // Environment is part of the claim (cycle 20): a badge earned
    // against environment:"test" must say so in the image itself, not
    // only in the signed record — "L4 verified" alone reads as
    // production transactability. Degraded (transient reverify failure
    // inside grace) is surfaced too, never hidden behind "verified".
    const envLabel = listing?.environment === "test" ? "test"
      : listing?.environment === "production" ? "production" : "undeclared";
    const degraded = status === "verified" &&
      (listing?.reverification?.consecutive_transient_failures ?? 0) > 0;
    const value = !listing ? (isReference ? "reference only" : "not listed")
      : status === "verified" ? `${listing.level} verified (${envLabel}${degraded ? ", reverify degraded" : ""})`
      : status; // lapsed | suspended
    const color = status === "verified" ? "#1a7f37" : status === "suspended" ? "#cf222e"
      : isReference ? "#6e7781" : "#9e6a03";
    const esc = (s) => String(s).replace(/[<>&"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));
    const w = 46 + value.length * 7;
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">` +
      `<title>${esc(listing?.domain ?? domain ?? "")} — Merchant Agent Protocol ${esc(value)}${listing ? `, environment ${envLabel}, protocol ${esc(listing.merchant_agent_protocol_version ?? listing.badge?.merchant_agent_protocol_version ?? "undeclared")}, discovery sha256:${esc((listing.discovery_hash?.value ?? listing.badge?.discovery_hash?.value ?? "").slice(0, 16))}, expires ${esc(listing.expires_at)}` : ""}` +
      `${isReference ? ". Seeded reference/demo entry: not a verified listing, no badge issued" : ""}. ` +
      `A badge image proves nothing; check the live registry record.</title>` +
      `<rect width="46" height="20" fill="#24292f"/><rect x="46" width="${w - 46}" height="20" fill="${color}"/>` +
      `<text x="23" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>` +
      `<text x="${46 + (w - 46) / 2}" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(value)}</text></svg>`;
  }

  // --- single-writer state lock (cycle 18) ----------------------------------
  // Two registries on one state file used to race last-writer-wins: each
  // held its own in-memory listings and rewrote the whole file per
  // mutation, silently losing the other's listings. Now the second
  // starter fails closed. Reclaim rules: owner pid dead -> reclaim; owner
  // pid alive (including this process) -> refuse; unreadable lock younger
  // than 30s -> refuse (may be mid-creation); older unreadable -> reclaim.
  // PID reuse by an unrelated live process fails closed too — the error
  // names the lock file for the operator to remove after verifying no
  // registry is running. The lock is released on server close / process
  // exit, and only if the token still matches (never delete a successor's).
  if (stateFile) {
    const lockPath = `${stateFile}.lock`;
    const token = randomUUID();
    mkdirSync(dirname(stateFile), { recursive: true, mode: 0o700 });
    const pidAlive = (pid) => {
      if (!Number.isSafeInteger(pid) || pid <= 0) return false;
      try { process.kill(pid, 0); return true; }
      catch (err) { return err.code === "EPERM"; }
    };
    let acquired = false;
    for (let attempt = 0; attempt < 4 && !acquired; attempt++) {
      try {
        const fd = openSync(lockPath, "wx", 0o600);
        try {
          writeFileSync(fd, JSON.stringify(
            { pid: process.pid, token, started_at: new Date().toISOString() }) + "\n");
        } finally { closeSync(fd); }
        acquired = true;
      } catch (err) {
        if (err.code !== "EEXIST") throw err;
        let owner = null, mtimeMs = 0;
        try {
          owner = JSON.parse(readFileSync(lockPath, "utf8"));
          mtimeMs = statSync(lockPath).mtimeMs;
        } catch { /* unreadable: judged by age below */ }
        const ownerPid = owner?.pid;
        const reclaimable = owner
          ? !pidAlive(ownerPid)
          : Date.now() - mtimeMs > 30_000;
        if (!reclaimable) {
          throw new Error(
            `REGISTRY_STATE_FILE ${stateFile} is already owned by another registry ` +
            `(lock ${lockPath}${ownerPid ? `, owner pid ${ownerPid}` : ""}); refusing to start ` +
            `a second writer. Stop the other registry first; if none is running, remove the lock file.`);
        }
        try { unlinkSync(lockPath); } catch { /* raced reclaim: loop retries O_EXCL */ }
      }
    }
    if (!acquired) {
      throw new Error(`REGISTRY_STATE_FILE ${stateFile}: could not acquire state lock ${lockPath}; refusing to start`);
    }
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      try {
        const owner = JSON.parse(readFileSync(lockPath, "utf8"));
        if (owner?.token === token) unlinkSync(lockPath);
      } catch { /* already gone/replaced: nothing of ours to remove */ }
    };
    stateLock = { path: lockPath, token, release };
    process.once("exit", release);
  }

  // --- HTTP layer -------------------------------------------------------------
  function send(res, status, body, contentType = "application/json") {
    res.writeHead(status, { "content-type": contentType, "cache-control": "no-store" });
    res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
  }
  /** Read a JSON request body under a hard byte cap. Bytes past the cap
   *  are counted and discarded (never buffered), then the request is
   *  refused 413 — memory stays bounded however large the body is. */
  async function readJson(req) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total <= maxRequestBytes) chunks.push(chunk);
    }
    if (total > maxRequestBytes) {
      throw Object.assign(new Error(`request body exceeded ${maxRequestBytes} bytes`),
        { httpStatus: 413, errorCode: "request_too_large" });
    }
    if (!total) return {};
    try { return parseJsonStrict(Buffer.concat(chunks).toString("utf8")); } catch (err) {
      // Duplicate keys get their registered code; other malformed
      // JSON keeps the existing null -> caller-error behaviour.
      if (isDuplicateJsonKeyError(err)) {
        throw Object.assign(
          new Error(`request body contains duplicate JSON object key ${JSON.stringify(err.key)} (merchant-agent-protocol.validation.duplicate_keys)`),
          { httpStatus: 400, errorCode: "duplicate_keys" });
      }
      return null;
    }
  }
  const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
  const safeDecode = (v) => { try { return decodeURIComponent(v); } catch { return null; } };

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://registry.local");
      const path = url.pathname.replace(/\/$/, "") || "/";

      if (req.method === "GET" && (path === "/" || path === "/registry.json")) {
        return send(res, 200, {
          registry: registryDomain,
          description: "Verified-only Merchant Agent Protocol registry (prototype). Listings are earned by passing the public conformance validator; badges expire and must be re-proven. Seeded reference entries (GET /reference) are the authors' fictional demo implementations — not verified listings, not adopters, no badges. Conformance proves protocol behaviour, not business quality.",
          counts: registryCounts(),
          seeding: seedMeta(),
          submission: SUBMISSION_INFO,
          badge_ttl_days: Math.round(ttlMs / 86400000),
          validator_version: VALIDATOR_VERSION,
          limits: {
            max_request_bytes: maxRequestBytes,
            max_response_bytes: maxResponseBytes,
            max_validator_output_bytes: maxValidatorOutputBytes,
            verification_rate_limit_per_hour_per_ip_domain: verificationRateLimit,
            verification_rate_limit_per_hour_per_ip: verificationRateLimitPerIp,
            verification_rate_limit_per_hour_per_domain: verificationRateLimitPerDomain,
            environment,
            trusted_proxy_count: trustedProxies.length,
            rate_limit_ip_bucket: "ipv4-exact/ipv6-/64",
            state_persistence: stateFile ? "file" : "in-memory (test/dev only)",
            state_lock: stateFile ? "single-writer (exclusive lock file)" : "none (in-memory)",
            key_source: keySet.source ?? "injected",
            max_concurrent_verifications: maxConcurrentVerifications,
            reverify_transient_grace_ms: reverifyTransientGraceMs,
            reverify_backoff_base_ms: reverifyBackoffBaseMs,
            reverify_backoff_max_ms: MAX_REVERIFY_BACKOFF_MS,
            reverify_transient_errors: TRANSIENT_REVERIFY_ERRORS,
            redirects_followed: false,
            ssrf_guard: allowLocalBaseUrls
              ? "public DNS + validated-IP pinning (loopback base_url overrides enabled by operator)"
              : "public DNS + validated-IP pinning; private/rebinding answers refused",
          },
          signing_keys: publicSigningKeys(keySet.keys),
          endpoints: {
            submit: "POST /listings {domain}",
            search: "GET /listings?capability=&action_type=&level=&status=verified|lapsed|suspended|all|reference",
            reference_entries: "GET /reference (seeded reference/demo entries, never verified listings)",
            reference_entry: "GET /reference/:id",
            listing: "GET /listings/:domain",
            badge: "GET /badge/:domain.svg",
            reverify: "POST /reverify/:domain",
          },
        });
      }

      if (req.method === "POST" && path === "/listings") {
        const body = await readJson(req);
        if (!body || typeof body.domain !== "string" || !DOMAIN_RE.test(body.domain)) {
          return send(res, 400, { error: "invalid_domain", detail: "POST {domain: \"business.example.com\"}" });
        }
        const domain = body.domain.toLowerCase();
        const { httpStatus, body: out } = await submit(domain, body.base_url, clientIpFor(req, trustedProxies));
        return send(res, httpStatus, out);
      }

      if (req.method === "GET" && path === "/listings") {
        const capability = url.searchParams.get("capability");
        const actionType = url.searchParams.get("action_type");
        const level = url.searchParams.get("level")?.toUpperCase();
        const status = url.searchParams.get("status") ?? "verified"; // verified-only by default
        if (level && !LEVELS.includes(level)) return send(res, 400, { error: "invalid_level", detail: "level must be L1|L2|L3|L4" });
        if (!["verified", "lapsed", "suspended", "all", "reference"].includes(status)) {
          return send(res, 400, { error: "invalid_status", detail: "status must be verified|lapsed|suspended|all|reference" });
        }
        if (status === "reference") {
          // Seeds only, explicitly asked for. They carry no registry-verified
          // level, so a level filter honestly matches none of them.
          const results = (level ? [] : referenceEntries.map(publicSeed))
            .filter((e) => !actionType || e.supported_action_types.includes(actionType) ||
              e.capabilities.some((c) => c.action_type === actionType))
            .filter((e) => !capability || e.capabilities.some((c) => c.capability_id === capability))
            .sort((a, b) => a.id.localeCompare(b.id));
          return send(res, 200, { count: results.length, listings: results,
            meta: { status_filter: status, ...registryCounts(), ...seedMeta() } });
        }
        const results = [...listings.values()]
          .map(publicListing)
          .filter((l) => status === "all" || l.status === status)
          .filter((l) => !level || LEVELS.indexOf(l.level) >= LEVELS.indexOf(level))
          .filter((l) => !actionType || l.supported_action_types.includes(actionType) ||
            l.capabilities.some((c) => c.action_type === actionType))
          .filter((l) => !capability || l.capabilities.some((c) => c.capability_id === capability))
          // No pay-to-rank: deterministic alphabetical order, always.
          // status=all means all listings; seeds are never mixed in.
          .sort((a, b) => a.domain.localeCompare(b.domain));
        return send(res, 200, { count: results.length, listings: results,
          meta: { status_filter: status, ...registryCounts(), ...seedMeta() } });
      }

      if (req.method === "GET" && path === "/reference") {
        const entries = referenceEntries.map(publicSeed).sort((a, b) => a.id.localeCompare(b.id));
        return send(res, 200, { count: entries.length, entries,
          meta: { ...registryCounts(), ...seedMeta() } });
      }

      const referenceMatch = path.match(/^\/reference\/(.+)$/);
      if (req.method === "GET" && referenceMatch) {
        const id = safeDecode(referenceMatch[1]);
        if (id === null) return send(res, 400, { error: "invalid_path", detail: "malformed percent-encoding" });
        const entry = referenceEntries.find((e) => e.id === id);
        if (!entry) return send(res, 404, { error: "reference_not_found", id });
        return send(res, 200, publicSeed(entry));
      }

      const listingMatch = path.match(/^\/listings\/(.+)$/);
      if (req.method === "GET" && listingMatch) {
        const decodedListing = safeDecode(listingMatch[1]);
        if (decodedListing === null) return send(res, 400, { error: "invalid_path", detail: "malformed percent-encoding" });
        const domain = decodedListing.toLowerCase();
        const listing = listings.get(domain);
        if (!listing) return send(res, 404, { error: "not_listed", domain, ...seedHint(domain) });
        return send(res, 200, publicListing(listing));
      }

      const badgeMatch = path.match(/^\/badge\/(.+)\.svg$/);
      if (req.method === "GET" && badgeMatch) {
        const decodedBadge = safeDecode(badgeMatch[1]);
        if (decodedBadge === null) return send(res, 400, { error: "invalid_path", detail: "malformed percent-encoding" });
        const domain = decodedBadge.toLowerCase();
        return send(res, 200, badgeSvg(listings.get(domain) ?? null, domain), "image/svg+xml");
      }

      const reverifyMatch = path.match(/^\/reverify\/(.+)$/);
      if (req.method === "POST" && reverifyMatch) {
        await readJson(req); // body is ignored, but still byte-capped (413 if oversized)
        const decodedReverify = safeDecode(reverifyMatch[1]);
        if (decodedReverify === null) return send(res, 400, { error: "invalid_path", detail: "malformed percent-encoding" });
        const domain = decodedReverify.toLowerCase();
        if (!DOMAIN_RE.test(domain)) {
          return send(res, 400, { error: "invalid_domain", detail: "POST /reverify/business.example.com" });
        }
        const { httpStatus, body } = await reverify(domain, clientIpFor(req, trustedProxies));
        return send(res, httpStatus, body);
      }

      return send(res, 404, { error: "not_found", path, correlation_id: `corr_${randomUUID()}` });
    } catch (err) {
      if (err.httpStatus) return send(res, err.httpStatus, { error: err.errorCode ?? "bad_request", detail: clip(err.message) });
      return send(res, 500, { error: "registry_error", detail: clip(err.message) });
    }
  });
  server.on("close", () => { clearInterval(rateLimitSweeper); stateLock?.release(); });

  return { server, listings, registryDomain, keyId: keySet.active.key_id, registryPublicKey,
    referenceEntries: referenceEntries.map(publicSeed), counts: registryCounts, seedMeta,
    signingKeys: publicSigningKeys(keySet.keys), keySource: keySet.source, statusOf,
    // Introspection for tests/ops: proves rate-limit state expires and
    // verification concurrency is capped, without exposing the maps.
    rateLimitStateSize: () => verificationAttempts.size,
    rateLimitBucketSizes: () => ({ pair: verificationAttempts.size,
      ip: verificationAttemptsByIp.size, domain: verificationAttemptsByDomain.size }),
    environment, stateFile, trustedProxyCount: trustedProxies.length,
    releaseStateLock: () => stateLock?.release(),
    inFlightVerifications: () => inFlightVerifications };
}

// --- main ----------------------------------------------------------------------
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const registry = createRegistry({
    registryDomain: process.env.REGISTRY_DOMAIN ?? "registry.example.com",
    keyId: process.env.REGISTRY_KEY_ID ?? "registry-2026-1",
    keyFile: process.env.REGISTRY_KEY_FILE ?? process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE,
    privateKeyPem: process.env.REGISTRY_PRIVATE_KEY_PEM ?? process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM,
    ttlMs: process.env.REGISTRY_TTL_MS ? Number(process.env.REGISTRY_TTL_MS) : DEFAULT_TTL_MS,
    allowLocalBaseUrls: process.env.REGISTRY_ALLOW_LOCAL === "1",
    allowProductionProbeHosts: (process.env.REGISTRY_ALLOW_PRODUCTION_PROBES ?? "")
      .split(",").map((h) => h.trim()).filter(Boolean),
    seedFile: process.env.REGISTRY_SEED_FILE, // unset = bundled seed.json; "none" disables
    environment: process.env.REGISTRY_ENVIRONMENT ??
      process.env.MERCHANT_AGENT_PROTOCOL_ENVIRONMENT ??
      (["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) ? "production" : "test"),
    stateFile: process.env.REGISTRY_STATE_FILE,
    trustedProxies: (process.env.REGISTRY_TRUSTED_PROXIES ?? "")
      .split(",").map((h) => h.trim()).filter(Boolean),
    reverifyTransientGraceMs: process.env.REGISTRY_REVERIFY_TRANSIENT_GRACE_MS
      ? Number(process.env.REGISTRY_REVERIFY_TRANSIENT_GRACE_MS) : undefined,
    reverifyBackoffBaseMs: process.env.REGISTRY_REVERIFY_BACKOFF_BASE_MS
      ? Number(process.env.REGISTRY_REVERIFY_BACKOFF_BASE_MS) : undefined,
  });
  const { server, registryDomain } = registry;
  const port = Number(process.env.PORT ?? 8790);
  const host = process.env.HOST?.trim() || "127.0.0.1";
  const displayHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  server.listen(port, host, () => {
    console.log(`Merchant Agent Protocol verified registry (${registryDomain}) listening on http://${displayHost}:${server.address().port}`);
    console.log(`Submit: POST /listings {"domain":"business.example.com"}  Search: GET /listings?capability=...`);
    const counts = registry.counts();
    console.log(`Seeded reference entries: ${counts.reference_entries} (reference/demo only — not verified listings, no badges); known adopters: ${counts.known_adopters ?? "not stated (seeding off)"}${counts.known_adopters_as_of ? ` as of ${counts.known_adopters_as_of}` : ""}`);
    if (process.env.REGISTRY_ALLOW_LOCAL === "1") console.log("WARNING: local base_url overrides enabled (development only)");
    if (process.env.REGISTRY_ALLOW_PRODUCTION_PROBES) {
      console.log(`WARNING: production-probe override configured for: ${process.env.REGISTRY_ALLOW_PRODUCTION_PROBES} (mutating validator probes allowed against these exact hosts)`);
    }
  });
}
