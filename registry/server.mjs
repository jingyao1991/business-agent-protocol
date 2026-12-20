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
  const keySet = options.keySet ?? (options.keyPair
    ? { keys: [keyFromPrivate(keyId, options.keyPair.privateKey)], active: null, source: "injected" }
    : loadKeySet({ file: options.keyFile, privateKeyPem: options.privateKeyPem, keyId, label: "registry" }));
  if (!keySet.active) keySet.active = keySet.keys.find((k) => k.status === "active");
  const privateKey = keySet.active.privateKey;
  const registryPublicKey = keySet.active.public_key;

  /** domain -> listing record (in-memory; see README for production notes) */
  const listings = new Map();
  /** `${ip}:${domain}` -> [timestamps] simple anti-spam rate limit */
  const submissions = new Map();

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

  function rateLimited(ip, domain) {
    const key = `${ip}:${domain}`;
    const cutoff = now() - 60 * 60 * 1000;
    const recent = (submissions.get(key) ?? []).filter((t) => t > cutoff);
    recent.push(now());
    submissions.set(key, recent);
    return recent.length > 10; // >10 submissions/hour/IP/domain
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

  async function fetchJson(url) {
    const res = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(15_000) });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { status: res.status, ok: res.ok, json };
  }

  /** Run the public conformance validator; returns its JSON report. */
  function runValidator(base) {
    return new Promise((resolve) => {
      const child = spawn(process.execPath, [VALIDATOR_PATH, base, "--require", "L1", "--json"], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => child.kill("SIGKILL"), validatorTimeoutMs);
      child.stdout.on("data", (d) => { stdout += d; });
      child.stderr.on("data", (d) => { stderr += d; });
      child.on("error", (err) => { clearTimeout(timer); resolve({ error: `validator failed to start: ${err.message}` }); });
      child.on("close", () => {
        clearTimeout(timer);
        try { resolve({ report: JSON.parse(stdout) }); }
        catch { resolve({ error: `validator produced no report: ${stderr.trim() || stdout.trim() || "no output"}` }); }
      });
    });
  }

  /**
   * The verification pipeline. Returns { listing } on success or
   * { error, detail } — a business that cannot be verified is not listed.
   */
  async function verifyBusiness(domain, base) {
    // 1. Discovery document: domain control + signature (trust layer L1).
    let disc;
    try { disc = await fetchJson(`${base}/.well-known/business-agent.json`); }
    catch (err) { return { error: "discovery_unreachable", detail: err.message }; }
    const d = disc.json;
    if (!disc.ok || !d || typeof d !== "object") {
      return { error: "discovery_unreachable", detail: `GET /.well-known/business-agent.json -> ${disc.status}` };
    }
    if (d.business?.domain !== domain) {
      return { error: "identity.domain_mismatch", detail: `document domain ${d.business?.domain ?? "(missing)"} != ${domain}` };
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
    if (error) return { error: "validator_error", detail: error };
    if (!LEVELS.includes(report.achieved)) {
      const failing = (report.results ?? []).filter((r) => !r.pass).map((r) => `${r.level}: ${r.name}`);
      return { error: "conformance_failed", detail: `achieved ${report.achieved}; failing: ${failing.join("; ") || "unknown"}` };
    }

    // 3. Capability index for search (best-effort; validator already proved
    //    capabilities are listed and typed at L2+).
    let capabilities = [];
    try {
      const capsPath = new URL(d.endpoints?.capabilities ?? "").pathname.replace(/\/$/, "");
      if (capsPath) {
        const capsRes = await fetchJson(base + capsPath);
        capabilities = (capsRes.json?.capabilities ?? []).map((c) => ({
          capability_id: c.capability_id,
          action_type: c.action_type,
          title: c.title,
        })).filter((c) => c.capability_id);
      }
    } catch { /* search index only; verification above is what counts */ }

    const verifiedAt = now();
    const reportHash = { algorithm: "sha-256", value: sha256Hex(report) };
    const badge = signDoc({
      type: "bap.conformance_badge",
      registry: registryDomain,
      domain,
      level: report.achieved,
      profiles: d.vertical_profiles ?? [],
      validator_version: VALIDATOR_VERSION,
      verified_at: iso(verifiedAt),
      expires_at: iso(verifiedAt + ttlMs),
      report_hash: reportHash,
    });

    return {
      listing: {
        domain,
        business: {
          legal_name: d.business.legal_name ?? null,
          display_name: d.business.display_name ?? null,
        },
        base_url: base,
        discovery_url: `${base}/.well-known/business-agent.json`,
        discovery_hash: { algorithm: "sha-256", value: sha256Hex(d) },
        signing_key_ids: (d.signing_keys ?? []).map((k) => k.key_id).filter(Boolean),
        claimed_level: d.conformance_level ?? null, // self-declared; never trusted
        level: report.achieved,                     // validator-achieved
        vertical_profiles: d.vertical_profiles ?? [],
        supported_action_types: d.supported_action_types ?? [],
        capabilities,
        validator: {
          version: VALIDATOR_VERSION,
          passed: report.passed,
          total: report.total,
          report_hash: reportHash,
          failing_checks: (report.results ?? []).filter((r) => !r.pass).map((r) => `${r.level}: ${r.name}`),
        },
        verified_at: iso(verifiedAt),
        expires_at: iso(verifiedAt + ttlMs),
        suspended: null,
        badge,
      },
    };
  }

  async function submit(domain, baseUrl) {
    const { base, error } = resolveBase(domain, baseUrl);
    if (error) return { httpStatus: 400, body: { error: "invalid_base_url", detail: error } };
    const result = await verifyBusiness(domain, base);
    if (result.error) {
      // Verified-only: unverifiable businesses are rejected, not listed.
      return { httpStatus: 422, body: { error: result.error, detail: result.detail, domain } };
    }
    const existing = listings.get(domain);
    const listing = {
      ...result.listing,
      first_listed_at: existing?.first_listed_at ?? result.listing.verified_at,
      history: [
        ...(existing?.history ?? []),
        { event: existing ? "reverified" : "listed", at: result.listing.verified_at, level: result.listing.level },
      ],
    };
    listings.set(domain, listing);
    return { httpStatus: existing ? 200 : 201, body: publicListing(listing) };
  }

  async function reverify(domain) {
    const existing = listings.get(domain);
    if (!existing) return { httpStatus: 404, body: { error: "not_listed", domain } };
    const result = await verifyBusiness(domain, existing.base_url);
    if (result.error) {
      // Material failure on re-test: suspend immediately, badge withdrawn,
      // public incident note in history (DISCOVERY-AND-VERIFICATION §8).
      existing.suspended = { at: iso(now()), reason: result.error, detail: result.detail };
      existing.history.push({ event: "suspended", at: iso(now()), reason: result.error });
      return { httpStatus: 200, body: publicListing(existing) };
    }
    const listing = {
      ...result.listing,
      first_listed_at: existing.first_listed_at,
      history: [...existing.history, { event: "reverified", at: result.listing.verified_at, level: result.listing.level }],
    };
    listings.set(domain, listing);
    return { httpStatus: 200, body: publicListing(listing) };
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
  async function readJson(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (!chunks.length) return {};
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
        if (rateLimited(req.socket.remoteAddress ?? "unknown", domain)) {
          return send(res, 429, { error: "rate_limited", detail: "too many submissions for this domain; retry later" });
        }
        const { httpStatus, body: out } = await submit(domain, body.base_url);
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
        const domain = decodeURIComponent(reverifyMatch[1]).toLowerCase();
        const { httpStatus, body } = await reverify(domain);
        return send(res, httpStatus, body);
      }

      return send(res, 404, { error: "not_found", path, correlation_id: `corr_${randomUUID()}` });
    } catch (err) {
      return send(res, 500, { error: "registry_error", detail: err.message });
    }
  });

  return { server, listings, registryDomain, keyId: keySet.active.key_id, registryPublicKey, signingKeys: publicSigningKeys(keySet.keys), keySource: keySet.source, statusOf };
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
