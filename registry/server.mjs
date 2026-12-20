#!/usr/bin/env node
// Business Agent Protocol — verified registry prototype.
// Zero dependencies: Node.js builtins only.
//
// A registry listing is earned, never declared: submitting a domain makes
// the registry fetch the signed discovery document, verify it, and run the
// public conformance validator (conformance/validate.mjs) against the live
// endpoint. Only businesses currently passing are listed as verified.
// Badges are signed, expire after 90 days by default, and must be re-proven.
//
//   node server.mjs                 # listens on PORT (default 8790)
//   REGISTRY_DOMAIN=registry.example.com node server.mjs
//
// Environment:
//   PORT                        listen port (default 8790)
//   REGISTRY_DOMAIN             this registry's domain (default registry.example.com)
//   REGISTRY_KEY_ID             badge-signing key id (default registry-2026-1)
//   REGISTRY_KEY_FILE           persistent badge key file, generated once 0600
//   REGISTRY_PRIVATE_KEY_PEM    badge private key via env/KMS (overrides file)
//   REGISTRY_TTL_MS             badge validity (default 90 days)
//   REGISTRY_ALLOW_LOCAL=1      accept http://127.0.0.1 base_url overrides
//                               (local development / tests ONLY; production
//                               registries must leave this off — see README)
//
// Storage is an in-memory Map by design: this is a prototype of the
// verification semantics, not production persistence. See README.md.
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";

const VALIDATOR_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "conformance", "validate.mjs");
export const VALIDATOR_VERSION = "0.1.0";
export const DEFAULT_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days
const LEVELS = ["L1", "L2", "L3", "L4"];
// Hard bounds on every attacker-influenced byte stream and stored field.
// A submission is {domain, base_url}; a discovery/capabilities document and
// a validator report are small JSON. Anything larger is refused, never
// buffered whole (memory DoS) or copied into a listing (storage/response
// amplification). createRegistry options can shrink these for tests.
export const MAX_REQUEST_BYTES = 16 * 1024;
export const MAX_RESPONSE_BYTES = 256 * 1024;
export const MAX_VALIDATOR_OUTPUT_BYTES = 1024 * 1024;
export const VERIFICATION_RATE_LIMIT = 10; // attempts/hour/IP/domain (submit + reverify share the bucket)
export const MAX_CONCURRENT_VERIFICATIONS = 4; // validator subprocesses are the scarce resource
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
function verifyDoc(doc, publicKeyB64Url) {
  const sig = doc?.signature;
  if (!sig?.value || sig.algorithm !== "Ed25519" || typeof sig.key_id !== "string") return false;
  const { signature, ...unsigned } = doc;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key, Buffer.from(sig.value, "base64url"));
  } catch { return false; }
}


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
export function createRegistry(options = {}) {
  const now = options.now ?? (() => Date.now());
  const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
  const registryDomain = options.registryDomain ?? "registry.example.com";
  const keyId = options.keyId ?? "registry-2026-1";
  const allowLocalBaseUrls = options.allowLocalBaseUrls ?? false;
  const validatorTimeoutMs = options.validatorTimeoutMs ?? 60_000;
  const validatorPath = options.validatorPath ?? VALIDATOR_PATH;
  const positiveInt = (v, fallback) => (Number.isSafeInteger(v) && v > 0 ? v : fallback);
  const maxRequestBytes = positiveInt(options.maxRequestBytes, MAX_REQUEST_BYTES);
  const maxResponseBytes = positiveInt(options.maxResponseBytes, MAX_RESPONSE_BYTES);
  const maxValidatorOutputBytes = positiveInt(options.maxValidatorOutputBytes, MAX_VALIDATOR_OUTPUT_BYTES);
  const verificationRateLimit = positiveInt(options.verificationRateLimit, VERIFICATION_RATE_LIMIT);
  const maxConcurrentVerifications = positiveInt(options.maxConcurrentVerifications, MAX_CONCURRENT_VERIFICATIONS);
  const keySet = options.keySet ?? (options.keyPair
    ? { keys: [keyFromPrivate(keyId, options.keyPair.privateKey)], active: null, source: "injected" }
    : loadKeySet({ file: options.keyFile, privateKeyPem: options.privateKeyPem, keyId, label: "registry" }));
  if (!keySet.active) keySet.active = keySet.keys.find((k) => k.status === "active");
  const privateKey = keySet.active.privateKey;
  const registryPublicKey = keySet.active.public_key;

  /** domain -> listing record (in-memory; see README for production notes) */
  const listings = new Map();
  /** `${ip}:${domain}` -> [attempt timestamps] anti-spam rate limit.
   *  Submit and reverify share one bucket: both spawn the validator, so
   *  alternating endpoints must not double the allowance. Entries expire
   *  with the window (lazy sweep on each attempt + periodic sweeper), so
   *  distinct IP/domain pairs cannot grow this map without bound. */
  const verificationAttempts = new Map();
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
    if (now() > Date.parse(listing.expires_at)) return "lapsed";
    return "verified";
  }

  function publicListing(listing) {
    const status = statusOf(listing);
    return {
      ...listing,
      status,
      // A badge only asserts while the listing is currently verified.
      badge: status === "verified" ? listing.badge : null,
      badge_url: `/badge/${listing.domain}.svg`,
      listing_url: `/listings/${listing.domain}`,
    };
  }

  function pruneRateLimitState() {
    const cutoff = now() - RATE_LIMIT_WINDOW_MS;
    for (const [key, stamps] of verificationAttempts) {
      const recent = stamps.filter((t) => t > cutoff);
      if (recent.length) verificationAttempts.set(key, recent);
      else verificationAttempts.delete(key); // expired state is dropped, not kept forever
    }
  }
  // Periodic sweep so state also expires while the registry is idle.
  const rateLimitSweeper = setInterval(pruneRateLimitState, 60_000);
  rateLimitSweeper.unref?.();

  /** True (and records nothing) when this IP+domain is over the hourly
   *  verification budget; otherwise records the attempt. Rejected attempts
   *  do not extend their own window. */
  function rateLimited(ip, domain) {
    pruneRateLimitState();
    const key = `${ip}:${domain}`;
    const recent = verificationAttempts.get(key) ?? [];
    if (recent.length >= verificationRateLimit) return true;
    if (!verificationAttempts.has(key) && verificationAttempts.size >= MAX_RATE_LIMIT_KEYS) return true;
    recent.push(now());
    verificationAttempts.set(key, recent);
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
    const isLocal = ["127.0.0.1", "localhost", "::1"].includes(url.hostname);
    if (isLocal && allowLocalBaseUrls) return { base: url.origin };
    // Production rule: the endpoint must be the domain itself, over HTTPS.
    // Anything else would let a submitter get someone else's domain listed
    // (or point the registry at internal services — SSRF).
    if (url.protocol !== "https:" || url.hostname !== domain) {
      return { error: "base_url must be https://<domain> (local overrides are disabled on this registry)" };
    }
    return { base: url.origin };
  }

  /**
   * Fetch JSON from the business origin with redirects refused and the
   * body byte-capped. A 3xx is a failure, never a hop: following it would
   * let a submitted domain bounce the registry to an internal service or
   * another tenant's origin (SSRF), defeating resolveBase's origin pin.
   * Throws on an over-cap body; returns {status, ok, json, redirect}.
   */
  async function fetchJson(url) {
    const res = await fetch(url, {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      return { status: res.status, ok: false, json: null, redirect: true };
    }
    // Defence in depth: even if a fetch implementation followed a hop,
    // only the pinned origin's answer counts.
    if (res.url && new URL(res.url).origin !== new URL(url).origin) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`response came from a different origin than ${new URL(url).origin}; refusing`);
    }
    const declared = Number(res.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > maxResponseBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`response exceeded ${maxResponseBytes} bytes`);
    }
    const chunks = [];
    let total = 0;
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > maxResponseBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`response exceeded ${maxResponseBytes} bytes`);
        }
        chunks.push(value);
      }
    }
    let json = null;
    try { json = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* non-JSON */ }
    return { status: res.status, ok: res.ok, json, redirect: false };
  }

  /** Run the public conformance validator; returns its JSON report.
   *  Stdout and stderr are each byte-capped: a flooding child is killed
   *  and reported, never buffered without bound. */
  function runValidator(base) {
    return new Promise((resolve) => {
      const child = spawn(process.execPath, [validatorPath, base, "--require", "L1", "--json"], {
        stdio: ["ignore", "pipe", "pipe"],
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

  /**
   * The verification pipeline. Returns { listing } on success or
   * { error, detail } — a business that cannot be verified is not listed.
   */
  async function verifyBusiness(domain, base) {
    // 1. Discovery document: domain control + signature (trust layer L1).
    let disc;
    try { disc = await fetchJson(`${base}/.well-known/business-agent.json`); }
    catch (err) { return { error: "discovery_unreachable", detail: clip(err.message) }; }
    const d = disc.json;
    if (!disc.ok || !d || typeof d !== "object" || Array.isArray(d)) {
      return { error: "discovery_unreachable",
        detail: `GET /.well-known/business-agent.json -> ${disc.status}${disc.redirect ? " (redirects are not followed; serve the document from the submitted origin)" : ""}` };
    }
    if (d.business?.domain !== domain) {
      return { error: "identity.domain_mismatch", detail: clip(`document domain ${d.business?.domain ?? "(missing)"} != ${domain}`) };
    }
    const fields = listingFields(d);
    if (!fields) {
      return { error: "discovery_fields_too_large", detail: "discovery document fields exceed registry bounds (names <=200 chars, <=16 profiles/signing keys, <=32 action types)" };
    }
    const matches = (d.signing_keys ?? []).filter((k) => k.key_id === d.signature?.key_id);
    const signingKey = matches.length === 1 && matches[0].algorithm === "Ed25519" && matches[0].status === "active"
      ? matches[0] : null; // duplicate key_id is ambiguous: fail closed
    if (!signingKey?.public_key || !verifyDoc(d, signingKey.public_key)) {
      return { error: "discovery_signature_invalid", detail: "discovery document signature does not verify against its published key" };
    }

    // 2. Conformance: the public validator, behaviourally, against the live
    //    endpoint. The level is what the validator achieved — the business's
    //    self-declared conformance_level is recorded but never trusted.
    const { report, error } = await runValidator(base);
    if (error) return { error: "validator_error", detail: clip(error) };
    if (!report || typeof report !== "object" || Array.isArray(report) ||
        !Number.isSafeInteger(report.passed) || report.passed < 0 ||
        !Number.isSafeInteger(report.total) || report.total < 0 ||
        (report.results !== undefined && (!Array.isArray(report.results) || report.results.length > 256))) {
      return { error: "validator_error", detail: "validator report is malformed or oversized" };
    }
    const failingChecks = (report.results ?? []).filter((r) => !r?.pass)
      .slice(0, 32).map((r) => clip(`${r?.level}: ${r?.name}`, 200));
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
        const capsRes = await fetchJson(base + capsPath);
        capabilities = boundedCapabilities(capsRes.json?.capabilities);
      }
    } catch { /* search index only; verification above is what counts */ }

    const verifiedAt = now();
    const badge = signDoc({
      type: "bap.conformance_badge",
      registry: registryDomain,
      domain,
      level: report.achieved,
      profiles: fields.profiles,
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
        discovery_url: `${base}/.well-known/business-agent.json`,
        discovery_hash: { algorithm: "sha-256", value: sha256Hex(d) },
        signing_key_ids: fields.signingKeyIds,
        claimed_level: fields.claimedLevel, // self-declared; never trusted
        level: report.achieved,             // validator-achieved
        vertical_profiles: fields.profiles,
        supported_action_types: fields.actionTypes,
        capabilities,
        validator: {
          version: VALIDATOR_VERSION,
          passed: report.passed,
          total: report.total,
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

  async function submit(domain, baseUrl, ip) {
    const { base, error } = resolveBase(domain, baseUrl);
    if (error) return { httpStatus: 400, body: { error: "invalid_base_url", detail: error } };
    const gate = beginVerification(ip, domain);
    if (!gate.release) return gate; // 429 rate-limited / busy; nothing verified
    try {
      const result = await verifyBusiness(domain, base);
      if (result.error) {
        // Verified-only: unverifiable businesses are rejected, not listed.
        return { httpStatus: 422, body: { error: result.error, detail: clip(result.detail), domain } };
      }
      const existing = listings.get(domain);
      const listing = {
        ...result.listing,
        first_listed_at: existing?.first_listed_at ?? result.listing.verified_at,
        history: [
          ...(existing?.history ?? []),
          { event: existing ? "reverified" : "listed", at: result.listing.verified_at, level: result.listing.level },
        ].slice(-MAX_HISTORY_ENTRIES),
      };
      listings.set(domain, listing);
      return { httpStatus: existing ? 200 : 201, body: publicListing(listing) };
    } finally { gate.release(); }
  }

  async function reverify(domain, ip) {
    const existing = listings.get(domain);
    if (!existing) return { httpStatus: 404, body: { error: "not_listed", domain } };
    // Same rate limit + concurrency cap as submit: reverify spawns the
    // validator against a third party, so an unauthenticated caller must
    // not be able to drive it in a loop (registry/business DoS, forced
    // suspension churn). A 429 here changes no listing state.
    const gate = beginVerification(ip, domain);
    if (!gate.release) return gate;
    try {
      const result = await verifyBusiness(domain, existing.base_url);
      if (result.error) {
        // Material failure on re-test: suspend immediately, badge withdrawn,
        // public incident note in history (DISCOVERY-AND-VERIFICATION §8).
        existing.suspended = { at: iso(now()), reason: result.error, detail: clip(result.detail) };
        existing.history = [...existing.history,
          { event: "suspended", at: iso(now()), reason: result.error }].slice(-MAX_HISTORY_ENTRIES);
        return { httpStatus: 200, body: publicListing(existing) };
      }
      const listing = {
        ...result.listing,
        first_listed_at: existing.first_listed_at,
        history: [...existing.history,
          { event: "reverified", at: result.listing.verified_at, level: result.listing.level }].slice(-MAX_HISTORY_ENTRIES),
      };
      listings.set(domain, listing);
      return { httpStatus: 200, body: publicListing(listing) };
    } finally { gate.release(); }
  }

  function badgeSvg(listing) {
    const status = listing ? statusOf(listing) : "unlisted";
    const label = "BAP";
    const value = !listing ? "not listed"
      : status === "verified" ? `${listing.level} verified`
      : status; // lapsed | suspended
    const color = status === "verified" ? "#1a7f37" : status === "suspended" ? "#cf222e" : "#9e6a03";
    const esc = (s) => String(s).replace(/[<>&"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));
    const w = 46 + value.length * 7;
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(label)}: ${esc(value)}">` +
      `<title>${esc(listing?.domain ?? "")} — BAP ${esc(value)}${listing ? `, expires ${esc(listing.expires_at)}` : ""}. ` +
      `A badge image proves nothing; check the live registry record.</title>` +
      `<rect width="46" height="20" fill="#24292f"/><rect x="46" width="${w - 46}" height="20" fill="${color}"/>` +
      `<text x="23" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>` +
      `<text x="${46 + (w - 46) / 2}" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(value)}</text></svg>`;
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
    try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return null; }
  }
  const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://registry.local");
      const path = url.pathname.replace(/\/$/, "") || "/";

      if (req.method === "GET" && (path === "/" || path === "/registry.json")) {
        return send(res, 200, {
          registry: registryDomain,
          description: "Verified-only Business Agent Protocol registry (prototype). Listings are earned by passing the public conformance validator; badges expire and must be re-proven. Conformance proves protocol behaviour, not business quality.",
          badge_ttl_days: Math.round(ttlMs / 86400000),
          validator_version: VALIDATOR_VERSION,
          limits: {
            max_request_bytes: maxRequestBytes,
            max_response_bytes: maxResponseBytes,
            max_validator_output_bytes: maxValidatorOutputBytes,
            verification_rate_limit_per_hour_per_ip_domain: verificationRateLimit,
            max_concurrent_verifications: maxConcurrentVerifications,
            redirects_followed: false,
          },
          signing_keys: publicSigningKeys(keySet.keys),
          endpoints: {
            submit: "POST /listings {domain}",
            search: "GET /listings?capability=&action_type=&level=&status=verified|lapsed|suspended|all",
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
        const { httpStatus, body: out } = await submit(domain, body.base_url, req.socket.remoteAddress ?? "unknown");
        return send(res, httpStatus, out);
      }

      if (req.method === "GET" && path === "/listings") {
        const capability = url.searchParams.get("capability");
        const actionType = url.searchParams.get("action_type");
        const level = url.searchParams.get("level")?.toUpperCase();
        const status = url.searchParams.get("status") ?? "verified"; // verified-only by default
        if (level && !LEVELS.includes(level)) return send(res, 400, { error: "invalid_level", detail: "level must be L1|L2|L3|L4" });
        const results = [...listings.values()]
          .map(publicListing)
          .filter((l) => status === "all" || l.status === status)
          .filter((l) => !level || LEVELS.indexOf(l.level) >= LEVELS.indexOf(level))
          .filter((l) => !actionType || l.supported_action_types.includes(actionType) ||
            l.capabilities.some((c) => c.action_type === actionType))
          .filter((l) => !capability || l.capabilities.some((c) => c.capability_id === capability))
          // No pay-to-rank: deterministic alphabetical order, always.
          .sort((a, b) => a.domain.localeCompare(b.domain));
        return send(res, 200, { count: results.length, listings: results });
      }

      const listingMatch = path.match(/^\/listings\/(.+)$/);
      if (req.method === "GET" && listingMatch) {
        const domain = decodeURIComponent(listingMatch[1]).toLowerCase();
        const listing = listings.get(domain);
        if (!listing) return send(res, 404, { error: "not_listed", domain });
        return send(res, 200, publicListing(listing));
      }

      const badgeMatch = path.match(/^\/badge\/(.+)\.svg$/);
      if (req.method === "GET" && badgeMatch) {
        const domain = decodeURIComponent(badgeMatch[1]).toLowerCase();
        return send(res, 200, badgeSvg(listings.get(domain) ?? null), "image/svg+xml");
      }

      const reverifyMatch = path.match(/^\/reverify\/(.+)$/);
      if (req.method === "POST" && reverifyMatch) {
        await readJson(req); // body is ignored, but still byte-capped (413 if oversized)
        const domain = decodeURIComponent(reverifyMatch[1]).toLowerCase();
        if (!DOMAIN_RE.test(domain)) {
          return send(res, 400, { error: "invalid_domain", detail: "POST /reverify/business.example.com" });
        }
        const { httpStatus, body } = await reverify(domain, req.socket.remoteAddress ?? "unknown");
        return send(res, httpStatus, body);
      }

      return send(res, 404, { error: "not_found", path, correlation_id: `corr_${randomUUID()}` });
    } catch (err) {
      if (err.httpStatus) return send(res, err.httpStatus, { error: err.errorCode ?? "bad_request", detail: clip(err.message) });
      return send(res, 500, { error: "registry_error", detail: clip(err.message) });
    }
  });
  server.on("close", () => clearInterval(rateLimitSweeper));

  return { server, listings, registryDomain, keyId: keySet.active.key_id, registryPublicKey,
    signingKeys: publicSigningKeys(keySet.keys), keySource: keySet.source, statusOf,
    // Introspection for tests/ops: proves rate-limit state expires and
    // verification concurrency is capped, without exposing the maps.
    rateLimitStateSize: () => verificationAttempts.size,
    inFlightVerifications: () => inFlightVerifications };
}

// --- main ----------------------------------------------------------------------
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { server, registryDomain } = createRegistry({
    registryDomain: process.env.REGISTRY_DOMAIN ?? "registry.example.com",
    keyId: process.env.REGISTRY_KEY_ID ?? "registry-2026-1",
    keyFile: process.env.REGISTRY_KEY_FILE ?? process.env.BAP_KEY_FILE,
    privateKeyPem: process.env.REGISTRY_PRIVATE_KEY_PEM ?? process.env.BAP_PRIVATE_KEY_PEM,
    ttlMs: process.env.REGISTRY_TTL_MS ? Number(process.env.REGISTRY_TTL_MS) : DEFAULT_TTL_MS,
    allowLocalBaseUrls: process.env.REGISTRY_ALLOW_LOCAL === "1",
  });
  const port = Number(process.env.PORT ?? 8790);
  server.listen(port, () => {
    console.log(`BAP verified registry (${registryDomain}) listening on http://127.0.0.1:${server.address().port}`);
    console.log(`Submit: POST /listings {"domain":"business.example.com"}  Search: GET /listings?capability=...`);
    if (process.env.REGISTRY_ALLOW_LOCAL === "1") console.log("WARNING: local base_url overrides enabled (development only)");
  });
}
