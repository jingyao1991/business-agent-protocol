#!/usr/bin/env node
// Merchant Agent Protocol conformance validator.
// Zero dependencies: Node.js builtins only. This is an independent
// implementation of the checking side — it shares no code with the
// reference server, so a pass means the wire protocol agrees, not the code.
// Object shapes checked are those of the normative schemas in schemas/.
//
// Usage:
//   node validate.mjs <base-url> [--require L1|L2|L3|L4] [--json]
//                     [--allow-production-probes=<host>]
//                     [--allow-private-addresses]
//
// Levels (spec/CORE.md section 12):
//   L1 discoverable   signed discovery document, identity, endpoints, policies
//   L2 quotable       typed capabilities, binding signed quote, approval hash binding
//   L3 transactable   idempotent execute, signed receipt, error taxonomy
//   L4 full lifecycle status follow-up, idempotent cancel, dispute evidence
//                    bundle + cycle-18 abuse tiers (declared abuse_policy,
//                    signed-quote tier honoured, forged signed request
//                    rejected never downgraded, unsigned hold tier within
//                    its declared TTL). Abuse tiers are extension-tier for
//                    the Core Profile (CORE-PROFILE §9), so absent/invalid/
//                    unsupported abuse_policy caps the level at L3, never
//                    L4; the report/badge surface the declaration either
//                    way. Tier probes are quote probes: same test-mode
//                    gate as every mutating probe, at most one extra live
//                    hold, and the validator never floods to a declared
//                    cap (cap enforcement is cycle18-abuse's job).
//
// Test-mode gate (KNOWN-ISSUES #7, docs/0.2-PROPOSAL.md): the quote /
// approve / execute / cancel / dispute probes are mutating — a quote may
// hold capacity/inventory until expiry (security-review R4: quote probes
// are gated, not assumed read-only; see spec/DISCOVERY-AND-VERIFICATION
// §7) and approve/execute/cancel/dispute create and cancel a real
// transaction
// on whatever endpoint they run against, so they run only when the
// endpoint is loopback, or its *signed* discovery document declares
// environment:"test" (signature verified — an unsigned "test" claim is
// worthless), or the operator passes --allow-production-probes=<host>
// naming this exact host (loudly logged on stderr and in the report).
// Absent/invalid environment means NOT test (fail-safe for 0.1 endpoints
// predating the field). When probes are refused, only genuinely
// read-only checks (discovery, capabilities) still run and refused
// checks are reported as skipped, capping the achieved level honestly —
// a production endpoint can earn L1 here, never a quotable/transactable
// badge by omission.
//
// SSRF guard (security-review R2): every call resolves DNS itself,
// requires every A/AAAA answer to be globally routable, and pins the
// connection to the validated addresses (custom lookup, SNI/cert
// against the hostname, no pooling, redirects never followed) — the
// registry runs this validator against submitter-chosen domains, so a
// domain resolving inward must never be connected to, and rebinding
// between calls is re-validated per call. Non-loopback bases must be
// https on port 443. Loopback bases (local dev) must resolve only to
// loopback. --allow-private-addresses is the explicit operator opt-in
// for a staging/LAN target the operator themselves named (loudly
// logged, recorded in the report; registries must never pass it for
// submitter-chosen domains). This is an independent copy of the
// identity/guarded-fetch.mjs policy: the validator stays one
// self-contained file sharing no code with the servers it checks.
//
// Exit code: 0 if the achieved level meets --require (default L4), else 1;
// 2 on usage errors (unknown flag, bad --require, malformed override).
import { constants, createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { lookup as dnsLookupDefault } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { brotliDecompress, gunzip, inflate } from "node:zlib";
import { pathToFileURL } from "node:url";

// CLI entry only when run directly; importing this module (e.g. the
// canonical-vector runner checking the validator's own canonicalizer,
// KNOWN-ISSUES #15) must not start a validation run.
const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
const USAGE = "usage: node validate.mjs <base-url> [--require L1|L2|L3|L4] [--json] [--allow-production-probes=<host>] [--allow-private-addresses]";

// --- test-mode probe gate (pure; exported for conformance/validate.test.mjs)
const normalizeHost = (h) => String(h ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
function isLoopbackHost(hostname) {
  // Exact loopback only (cycle 23): localhost, 127.0.0.1, ::1.
  // *.localhost / other 127.0.0.0/8 spellings (URL-normalized or not)
  // get no probe-gate or domain-binding exemption.
  const h = normalizeHost(hostname);
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}
/**
 * Decide whether mutating probes may run. Returns
 * { allowed, host, environment, reason, override } where environment is
 * the declared value ("test"|"production"|null when absent/invalid) and
 * override is the exact host the operator named, or null.
 */
function probeGate({ baseUrl, discovery, discoverySignatureValid, allowProductionProbes = [] }) {
  let host = "";
  let protocol = "";
  try { const u = new URL(baseUrl); host = normalizeHost(u.hostname); protocol = u.protocol; }
  catch { /* unparseable: no host, no trust */ }
  const declared = discovery?.environment;
  const environment = declared === "test" || declared === "production" ? declared : null;
  const override = host && allowProductionProbes.map(normalizeHost).includes(host) ? host : null;
  if (host && isLoopbackHost(host) && environment !== "production") {
    return { allowed: true, host, environment, override,
      reason: "exact loopback endpoint (local development); mutating probes (incl. quote) allowed" };
  }
  // Cycle 23: a discovery declaring environment:"production" gets no
  // loopback exemption -- mutating probes need the operator override
  // naming the exact host, loopback or not.
  // "test" is trusted only over HTTPS with a valid signature: the
  // signing key travels inside the document, so over plain HTTP a
  // network attacker could substitute a self-signed discovery declaring
  // test (endpoints still pointing at the production actions) and
  // unlock mutating probes against a production business.
  if (host && protocol === "https:" && environment === "test" && discoverySignatureValid) {
    return { allowed: true, host, environment, override,
      reason: "signed discovery declares environment:\"test\"; mutating probes (incl. quote) allowed" };
  }
  if (override) {
    return { allowed: true, host, environment, override,
      reason: `OPERATOR OVERRIDE --allow-production-probes=${override}: mutating probes (incl. quote) allowed against a non-test endpoint` };
  }
  const why = environment === "test"
    ? `discovery declares environment:"test" but it is not trusted here (${!discoverySignatureValid ? "signature does not verify" : "not served over HTTPS from a parseable host"})`
    : environment === "production"
      ? "signed discovery declares environment:\"production\""
      : "discovery declares no environment (absent/invalid means not test)";
  return { allowed: false, host, environment, override: null,
    reason: `${why}; refusing quote/approve/execute/cancel/dispute probes against ${host || "(unparseable base URL)"} ` +
      `(pass --allow-production-probes=${host || "<host>"} only if creating and cancelling a real transaction there is acceptable)` };
}

function parseArgs(argv) {
  const out = { base: "", requireLevel: "L4", asJson: false, allowProductionProbes: [], allowPrivateAddresses: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") out.asJson = true;
    else if (a === "--allow-private-addresses") out.allowPrivateAddresses = true;
    else if (a === "--require") {
      const v = (argv[++i] ?? "").toUpperCase();
      if (!["L1", "L2", "L3", "L4"].includes(v)) return { error: `--require must be L1|L2|L3|L4, got ${JSON.stringify(argv[i] ?? "")}` };
      out.requireLevel = v;
    } else if (a.startsWith("--allow-production-probes=")) {
      // Exact bare host only: a scheme/port/path/wildcard here would turn
      // a deliberate, host-named override into a blanket one.
      const host = normalizeHost(a.slice("--allow-production-probes=".length));
      if (!host || /[\s/:@*?#]/.test(host)) {
        return { error: `--allow-production-probes=<host> must name one exact bare host (no scheme, port, path, or wildcard), got ${JSON.stringify(a)}` };
      }
      out.allowProductionProbes.push(host);
    } else if (a.startsWith("--")) return { error: `unknown flag ${JSON.stringify(a)}` };
    else if (!out.base) out.base = a.replace(/\/$/, "");
    else return { error: `unexpected extra argument ${JSON.stringify(a)}` };
  }
  if (!out.base) return { error: "missing <base-url>" };
  let baseUrl;
  try { baseUrl = new URL(out.base); } catch { return { error: `<base-url> is not a valid URL: ${JSON.stringify(out.base)}` }; }
  if (baseUrl.protocol !== "http:" && baseUrl.protocol !== "https:") {
    return { error: "<base-url> must use http or https" };
  }
  if (baseUrl.username || baseUrl.password || baseUrl.hash || baseUrl.search) {
    return { error: "<base-url> must not contain credentials, a query, or a fragment" };
  }
  return out;
}
const parsed = isMain ? parseArgs(process.argv.slice(2)) : { base: "", requireLevel: "L4", asJson: false, allowProductionProbes: [], allowPrivateAddresses: false };
if (isMain && parsed.error) {
  console.error(`validator: ${parsed.error}\n${USAGE}`);
  process.exit(2);
}
const { base, requireLevel, asJson, allowProductionProbes, allowPrivateAddresses } = parsed;

const ERROR_CATEGORIES = new Set([
  "validation", "consent", "payment", "capacity",
  "policy", "transient", "business_fault", "agent_fault",
]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// --- independent canonical-JSON + signature verification -------------------
// Merchant Agent Protocol canonical form (spec/CANONICALIZATION.md): RFC 8785 (JCS) restricted
// to the subset signed objects use — sorted keys, no whitespace, integers.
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
  if (Array.isArray(value)) {
    if (Object.keys(value).length !== value.length ||
        Object.getOwnPropertySymbols(value).length) {
      throw new Error("sparse array / array with extra properties is not canonicalizable");
    }
    return "[" + value.map(canonical).join(",") + "]";
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("only plain JSON objects are canonicalizable");
    }
    if (Object.getOwnPropertySymbols(value).length) {
      throw new Error("symbol-keyed properties are not canonicalizable");
    }
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
// Strict JSON parse (independent copy of the receiver rule): duplicate
// object keys at any depth reject before canonicalization/signature
// verification -- a business emitting duplicates must not be able to
// show this validator a different document than another receiver
// sees (KNOWN-ISSUES #9). Malformed JSON throws the platform
// SyntaxError unchanged; duplicates throw with
// code "merchant-agent-protocol.validation.duplicate_keys".
function parseJsonStrict(text) {
  const value = JSON.parse(text);
  const stack = []; // {keys:Set|null, expectingKey} per container
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "{") stack.push({ keys: new Set(), expectingKey: true });
    else if (ch === "[") stack.push({ keys: null, expectingKey: false });
    else if (ch === "}" || ch === "]") stack.pop();
    else if (ch === ",") { const t = stack[stack.length - 1]; if (t?.keys) t.expectingKey = true; }
    else if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const t = stack[stack.length - 1];
      if (t?.keys && t.expectingKey) {
        const key = JSON.parse(text.slice(i, j + 1)); // decoded key
        if (t.keys.has(key)) {
          throw Object.assign(
            new SyntaxError(`duplicate JSON object key ${JSON.stringify(key)}`),
            { code: "merchant-agent-protocol.validation.duplicate_keys", key });
        }
        t.keys.add(key);
        t.expectingKey = false;
      }
      i = j;
    }
  }
  return value;
}
// commitment_hash = {algorithm:"sha-256", value: SHA-256 hex of canonical
// quote minus signature/commitment_hash} (spec/CANONICALIZATION.md).
const commitmentHash = (quote) => {
  const { signature, commitment_hash, ...rest } = quote ?? {};
  return { algorithm: "sha-256", value: sha256Hex(rest) };
};
const hashesEqual = (a, b) => {
  const closed = (h) => h && typeof h === "object" && !Array.isArray(h) &&
    Object.keys(h).length === 2 && h.algorithm === "sha-256" &&
    typeof h.value === "string" && /^[0-9a-f]{64}$/.test(h.value);
  return Boolean(closed(a) && closed(b) && a.value === b.value);
};
// Strict unpadded base64url (spec/CANONICALIZATION.md section 2.1):
// padding, foreign alphabets, impossible lengths, and non-canonical
// trailing bits all reject -- Buffer's decoder alone accepts them.
function decodeB64UrlStrict(value) {
  if (typeof value !== "string" || !value || value.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}
// Verify Ed25519 (raw 32-byte key), ES256 (ECDSA P-256+SHA-256, JOSE
// raw R||S signature, SPKI key), or RS256 (RSASSA-PKCS1-v1_5+SHA-256,
// modulus >= 2048 bits, SPKI key). The published key entry's algorithm
// must equal signature.algorithm: a key is never reinterpreted under a
// different algorithm than it was published with.
function verifyDoc(doc, keyEntry) {
  const sig = doc?.signature;
  if (!sig || typeof sig !== "object" || Array.isArray(sig) ||
      Object.keys(sig).some((k) =>
        !["algorithm", "key_id", "value", "signed_at"].includes(k)) ||
      (sig.signed_at !== undefined && typeof sig.signed_at !== "string")) return false;
  if (!sig?.value || typeof sig.key_id !== "string" || !sig.key_id) return false;
  if (!["Ed25519", "ES256", "RS256"].includes(sig.algorithm)) return false;
  if (!keyEntry || keyEntry.algorithm !== sig.algorithm || keyEntry.key_id !== sig.key_id) return false;
  const sigBytes = decodeB64UrlStrict(sig.value);
  const keyBytes = decodeB64UrlStrict(keyEntry.public_key);
  if (!sigBytes || !keyBytes) return false;
  if ((sig.algorithm === "Ed25519" || sig.algorithm === "ES256") && sigBytes.length !== 64) return false;
  if (sig.algorithm === "RS256" && sigBytes.length < 256) return false;
  const { signature, ...unsigned } = doc;
  try {
    let key;
    if (sig.algorithm === "Ed25519") {
      if (keyBytes.length !== 32) return false;
      key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: keyEntry.public_key }, format: "jwk" });
    } else {
      key = createPublicKey({ key: keyBytes, format: "der", type: "spki" });
      if (!key.export({ format: "der", type: "spki" }).equals(keyBytes)) return false;
      if (sig.algorithm === "ES256" &&
          (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1")) return false;
      if (sig.algorithm === "RS256") {
        const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
        if (key.asymmetricKeyType !== "rsa" || bits < 2048) return false;
        if (sigBytes.length !== Math.ceil(bits / 8)) return false;
        // Identity-verifier parity: odd modulus, odd exponent >= 3
        // (an even modulus/exponent is never a legitimate RSA key).
        const jwk = key.export({ format: "jwk" });
        const n = decodeB64UrlStrict(jwk.n), e = decodeB64UrlStrict(jwk.e);
        if (!n?.length || !e?.length || n[n.length - 1] % 2 === 0 ||
            e[e.length - 1] % 2 === 0) return false;
        let exponent = 0n;
        for (const byte of e) exponent = (exponent << 8n) | BigInt(byte);
        if (exponent < 3n) return false;
      }
    }
    const message = Buffer.from(canonical(unsigned), "utf8");
    return sig.algorithm === "Ed25519" ? verify(null, message, key, sigBytes)
      : sig.algorithm === "ES256" ? verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
      : verify("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
  } catch { return false; }
}
// Signing-key status policy (schemas/discovery.schema.json,
// docs/KEY-CUSTODY.md): live documents (discovery, quote) must be
// signed by a published, *active* key matching signature.key_id --
// not merely the first active key, and never a pending/retiring/
// retired/revoked one. Archival documents (receipt, lifecycle event,
// evidence bundle) may verify under retiring/retired keys signed at
// or before valid_until, or a revoked key signed strictly before
// revoked_at (revoked without revoked_at verifies nothing).

// Governing timestamp for key-status policy: the SIGNED body timestamp,
// never signature.signed_at (unauthenticated, inside the removed object;
// KNOWN-ISSUES #5, cycle 19). Fail closed (NaN) when absent.
function governingMs(doc) {
  for (const f of ["updated_at","issued_at","executed_at","occurred_at","approved_at"]) {
    if (typeof doc?.[f] === "string") return Date.parse(doc[f]);
  }
  return Number.NaN;
}

function keyUsableFor(key, doc, kind) {
  const signedMs = governingMs(doc);
  if (key?.valid_from !== undefined) { const fromMs = Date.parse(key.valid_from); if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) return false; }
  switch (key?.status) {
    case "active": {
      if (key.valid_until === undefined) return true;
      const untilMs = Date.parse(key.valid_until);
      return !Number.isNaN(untilMs) && !Number.isNaN(signedMs) && signedMs <= untilMs;
    }
    case "retiring":
    case "retired": {
      if (kind !== "archival") return false;
      if (key.valid_until === undefined) return true;
      const untilMs = Date.parse(key.valid_until);
      return !Number.isNaN(untilMs) && !Number.isNaN(signedMs) && signedMs <= untilMs;
    }
    case "revoked": {
      if (kind !== "archival" || !key.revoked_at) return false;
      const revokedMs = Date.parse(key.revoked_at);
      return !Number.isNaN(revokedMs) && !Number.isNaN(signedMs) && signedMs < revokedMs;
    }
    default: return false; // pending or unknown: never
  }
}
// Key-use split (cycle 23): `purpose` is the document class
// (discovery|quote|receipt|event|grant); a key published with a
// different/unknown `use` never verifies it. Absent use = all.
// `archival` separately controls retiring/retired/revoked policy
// (evidence quotes verify archival under purpose "quote").
function verifyBusinessDoc(signingKeys, doc, purpose, archival = false) {
  const matches = (signingKeys ?? []).filter((k) => k?.key_id === doc?.signature?.key_id);
  if (matches.length !== 1) return false; // unpublished or ambiguous key_id
  const key = matches[0];
  if (!["discovery", "quote", "receipt", "event", "grant"].includes(purpose)) return false;
  if (key.use !== undefined && key.use !== purpose) return false;
  return keyUsableFor(key, doc, archival ? "archival" : "live") &&
    verifyDoc(doc, key);
}
// Lifecycle-event chain integrity for one receipt subject (cycle 23):
// every event names this receipt + business, event_hash recomputes
// over the envelope minus signature/event_hash, event_ids are unique
// UUIDs, sequences strictly increase, and each previous_event_hash
// links to the prior event's event_hash. Signature verification alone
// (the pre-cycle-23 check) passes a list with dropped, reordered, or
// duplicated events, since each envelope is individually signed.
// Returns an issue string, or null when the chain is intact. The first
// event's previous_event_hash is not required to be null (retention
// may have trimmed earlier subject events).
function eventChainIssue(events, receiptId, businessDomain) {
  if (!Array.isArray(events) || !events.length) return "no lifecycle events";
  const seen = new Set();
  let priorHash = null;
  let priorSequence = -1;
  for (const e of events) {
    if (!e || typeof e !== "object" || Array.isArray(e)) return "event is not an object";
    if (!UUID.test(e.event_id ?? "") || seen.has(e.event_id)) return "duplicate/malformed event_id";
    seen.add(e.event_id);
    if (e.subject?.receipt_id !== receiptId ||
        e.subject?.business?.domain !== businessDomain) {
      return `event ${e.event_type} subject is not this receipt/business`;
    }
    if (!Number.isSafeInteger(e.sequence) || e.sequence <= priorSequence) {
      return `event ${e.event_type} sequence does not strictly increase`;
    }
    priorSequence = e.sequence;
    const { signature, event_hash, ...unsigned } = e;
    let recomputed = null;
    try { recomputed = { algorithm: "sha-256", value: sha256Hex(unsigned) }; } catch { /* below */ }
    if (!hashesEqual(event_hash, recomputed)) {
      return `event ${e.event_type} event_hash does not recompute`;
    }
    if (priorHash && !hashesEqual(e.previous_event_hash, priorHash)) {
      return `event ${e.event_type} previous_event_hash does not link to the prior event`;
    }
    priorHash = event_hash;
  }
  return null;
}
function signDoc(doc, keyId, privateKey) {
  const { signature, ...unsigned } = doc;
  return {
    ...unsigned,
    signature: {
      algorithm: "Ed25519",
      key_id: keyId,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString(),
    },
  };
}

// --- harness ----------------------------------------------------------------
const results = []; // {level, name, pass, detail, skipped?}
// Details echo server-controlled strings (ids, codes, statuses): strip
// control characters (terminal-escape / fake-PASS-line injection in text
// mode) and clip, so a hostile endpoint cannot forge report lines or
// bloat the JSON report a registry stores.
const cleanDetail = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 512);
function check(level, name, pass, detail = "") {
  results.push({ level, name, pass: Boolean(pass), detail: cleanDetail(detail) });
  return Boolean(pass);
}
// A check that was deliberately not run (test-mode gate). pass:false so
// it caps the achieved level; skipped:true so consumers can tell
// "refused for safety" from "endpoint failed".
function skip(level, name, reason) {
  results.push({ level, name, pass: false, skipped: true, detail: cleanDetail(`SKIPPED (not run): ${reason}`) });
  return false;
}
const MAX_RESPONSE_BYTES = 1024 * 1024;

// --- SSRF guard (R2; independent copy of identity/guarded-fetch.mjs) -------
// Public = globally routable unicast. Private/loopback/link-local/CGNAT/
// documentation/benchmarking/multicast/reserved and transition forms
// embedding a non-public IPv4 are refused (same classification as
// identity/resolver.mjs isPublicIp, re-implemented here).
const IPV4_BLOCKED = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24],
  ["192.0.2.0", 24], ["192.31.196.0", 24], ["192.52.193.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["192.175.48.0", 24],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24],
  ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const ipv4ToInt = (t) => {
  const parts = String(t).split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return null;
    n = n * 256 + Number(part);
  }
  return n >>> 0;
};
function isPublicIp(address) {
  const fam = isIP(String(address));
  if (fam === 4) {
    const n = ipv4ToInt(address);
    if (n === null) return false;
    return !IPV4_BLOCKED.some(([base, prefix]) => {
      const mask = (0xffffffff << (32 - prefix)) >>> 0;
      return (n & mask) === (ipv4ToInt(base) & mask);
    });
  }
  if (fam !== 6 || String(address).includes("%")) return false;
  let rest = String(address).toLowerCase();
  const lastColon = rest.lastIndexOf(":");
  if (lastColon !== -1 && rest.slice(lastColon + 1).includes(".")) {
    const v4 = ipv4ToInt(rest.slice(lastColon + 1));
    if (v4 === null) return false;
    rest = `${rest.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = rest.split("::");
  if (halves.length > 2) return false;
  const parseHalf = (h) => h === "" ? [] : h.split(":").map((g) =>
    /^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : null);
  const left = parseHalf(halves[0]);
  const right = halves.length === 2 ? parseHalf(halves[1]) : [];
  if (left.includes(null) || right.includes(null)) return false;
  const g = halves.length === 1 ? left
    : [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  if (g.length !== 8) return false;
  const embedded = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  // v4-mapped / NAT64 judged by the embedded IPv4 (mapped-private blocked).
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isPublicIp(embedded);
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return isPublicIp(embedded);
  // Local-use NAT64 64:ff9b:1::/48 embeds the IPv4 at bits 48+, not
  // the tail; judging the tail waves through metadata/loopback
  // embeddings. Not globally routable: refuse outright.
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0x1) return false;
  if ((g[0] & 0xe000) !== 0x2000) return false; // global unicast 2000::/3 only
  if (g[0] === 0x2001 && (g[1] === 0 || g[1] === 1 || g[1] === 2 || g[1] === 0xdb8 ||
      (g[1] >= 0x10 && g[1] <= 0x2f))) return false; // Teredo/assignments/bench/doc/ORCHID
  if (g[0] === 0x2002) return false; // 6to4 embeds an unvetted IPv4
  if (g[0] === 0x3fff && g[1] < 0x1000) return false; // documentation
  return true;
}
const isLoopbackIp = (ip) => ip === "::1" || (isIP(ip) === 4 && ip.split(".")[0] === "127");
class SsrfGuardError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
const guardReject = (code, message) => { throw new SsrfGuardError(code, message); };
const NON_PUBLIC_SUFFIXES = [".localhost", ".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];

// Guarded caller for one base URL. Mode: "loopback" for loopback bases,
// "private-operator" only with --allow-private-addresses, else "public"
// (https:443, FQDN/public literal, every DNS answer public). Each call
// re-resolves + re-validates and pins the socket to the validated
// addresses; redirects are failed checks, bodies byte-capped (incl.
// decompressed), one deadline per call. dnsLookup/transport injectable
// for validate.test.mjs mock-DNS cases; an injected transport must
// connect only to `addresses` with TLS verified against the hostname.
function createGuardedCaller({ baseUrl, allowPrivateAddresses = false,
  dnsLookup = undefined, transport = undefined, timeoutMs = 15_000,
  maxBytes = MAX_RESPONSE_BYTES } = {}) {
  let baseOrigin = null;
  let baseHost = "";
  try {
    const u = new URL(baseUrl);
    baseOrigin = u.origin;
    baseHost = normalizeHost(u.hostname);
  } catch { /* unparseable: every call refuses below */ }
  const mode = isLoopbackHost(baseHost) ? "loopback"
    : allowPrivateAddresses ? "private-operator" : "public";

  function parseTarget(raw) {
    let url;
    try { url = new URL(raw); } catch { guardReject("invalid_url", "target is not a valid URL"); }
    if (url.username || url.password) guardReject("url_credentials_forbidden", "target must not embed credentials");
    if (url.hash) guardReject("url_fragment_forbidden", "target must not contain a fragment");
    if (!baseOrigin || url.origin !== baseOrigin) {
      guardReject("origin_mismatch", "target origin differs from the validated base origin; refusing");
    }
    const host = normalizeHost(url.hostname);
    if (mode === "public") {
      if (url.protocol !== "https:") guardReject("https_required", "non-loopback base must use https (or --allow-private-addresses for an operator-named staging target)");
      if (url.port && url.port !== "443") guardReject("port_forbidden", "non-loopback base must use port 443");
      if (isIP(host)) {
        if (!isPublicIp(host)) guardReject("non_public_address", `host ${host} is not a public address`);
      } else if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host) ||
          /^\d+$/.test(host.split(".").at(-1)) ||
          NON_PUBLIC_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
        guardReject("non_public_host", `host ${host} is not a fully-qualified public DNS name`);
      }
    } else if (mode === "loopback" && !isLoopbackHost(host)) {
      guardReject("non_loopback_host", `host ${host} is not a loopback host`);
    }
    url.hostname = isIP(host) === 6 ? `[${host}]` : host;
    return { url, host };
  }

  async function resolveValidated(host) {
    if (isIP(host)) return [{ address: host, family: isIP(host) }];
    const lookup = dnsLookup ?? ((h) => dnsLookupDefault(h, { all: true, verbatim: true }));
    let records;
    let timer;
    try {
      records = await Promise.race([
        Promise.resolve().then(() => lookup(host)),
        new Promise((_, rej) => {
          timer = setTimeout(() => rej(new SsrfGuardError(
            "dns_resolution_failed", `DNS lookup for ${host} timed out`)), timeoutMs);
          timer.unref?.();
        }),
      ]);
    } catch (err) {
      if (err instanceof SsrfGuardError) throw err;
      guardReject("dns_resolution_failed", `host ${host} did not resolve (${err?.code ?? err?.message ?? err})`);
    } finally { clearTimeout(timer); }
    const seen = new Set();
    const addresses = [];
    for (const entry of Array.isArray(records) ? records : [records]) {
      const address = typeof entry === "string" ? entry : String(entry?.address ?? "");
      if (!isIP(address) || address.includes("%")) {
        guardReject("dns_resolution_failed", `DNS for ${host} returned a non-IP record`);
      }
      if (!seen.has(address)) { seen.add(address); addresses.push({ address, family: isIP(address) }); }
    }
    if (!addresses.length) guardReject("dns_no_records", `no A/AAAA records resolved for ${host}`);
    if (addresses.length > 32) guardReject("dns_too_many_records", `too many A/AAAA records for ${host}`);
    // One bad answer poisons the set: mixed answers are a rebinding
    // attempt, not a partially usable endpoint.
    if (mode === "public") {
      const bad = addresses.find((a) => !isPublicIp(a.address));
      if (bad) guardReject("non_public_address",
        `host ${host} resolves to non-public address ${bad.address}; refusing to connect (SSRF guard)`);
    } else if (mode === "loopback") {
      const bad = addresses.find((a) => !isLoopbackIp(a.address));
      if (bad) guardReject("non_loopback_address",
        `host ${host} resolves to non-loopback address ${bad.address}; refusing to connect`);
    }
    return addresses;
  }

  function defaultTransport(url, { method, headers, body, addresses, timeoutMs: budgetMs }) {
    const host = normalizeHost(url.hostname);
    const request = url.protocol === "https:" ? httpsRequest : httpRequest;
    return new Promise((resolvePromise, rejectPromise) => {
      let settled = false;
      const settle = (fn, v) => { if (!settled) { settled = true; clearTimeout(deadline); fn(v); } };
      const req = request(url, {
        method,
        agent: false, // no pooling: a reused socket would skip re-validation
        // Pin to the validated addresses; Host + SNI/cert stay the hostname.
        lookup: (hostname, options, callback) => {
          if (typeof options === "function") { callback = options; options = {}; }
          if (normalizeHost(hostname) !== host) {
            callback(new Error(`lookup for unexpected host ${hostname}`));
            return;
          }
          const pool = options?.family ? addresses.filter((a) => a.family === options.family) : addresses;
          if (!pool.length) {
            callback(Object.assign(new Error(`no validated address for ${host}`), { code: "ENOTFOUND" }));
            return;
          }
          if (options?.all) callback(null, pool.map((a) => ({ ...a })));
          else callback(null, pool[0].address, pool[0].family);
        },
        ...(url.protocol === "https:" && !isIP(host)
          ? { servername: host, rejectUnauthorized: true, minVersion: "TLSv1.2" } : {}),
        headers: { ...headers, connection: "close" },
      }, (res) => {
        const chunks = [];
        let total = 0;
        const wireCap = maxBytes * 4 + 64 * 1024;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > wireCap) {
            req.destroy(new SsrfGuardError("response_too_large", `response exceeded ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => settle(resolvePromise,
          { status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on("error", (err) => settle(rejectPromise, err));
      });
      const deadline = setTimeout(() => {
        req.destroy(new SsrfGuardError("fetch_timeout", `call timed out after ${budgetMs}ms`));
      }, budgetMs);
      deadline.unref?.();
      req.on("error", (err) => settle(rejectPromise, err));
      req.end(body);
    });
  }

  async function decompress(body, encoding) {
    const enc = String(encoding ?? "identity").trim().toLowerCase();
    if (enc === "identity" || enc === "") return body;
    const fn = enc === "gzip" || enc === "x-gzip" ? gunzip
      : enc === "deflate" ? inflate
      : enc === "br" ? brotliDecompress : null;
    if (!fn) guardReject("invalid_content_encoding", `content-encoding ${JSON.stringify(enc)} is not accepted`);
    return new Promise((resolvePromise, rejectPromise) => {
      fn(body, { maxOutputLength: maxBytes + 1 }, (err, out) => {
        if (err) rejectPromise(new SsrfGuardError(
          err.code === "ERR_BUFFER_TOO_LARGE" ? "response_too_large" : "invalid_content_encoding",
          err.code === "ERR_BUFFER_TOO_LARGE"
            ? `response exceeded ${maxBytes} bytes` : `response body is not valid ${enc}`));
        else resolvePromise(out);
      });
    });
  }

  async function call(method, path, body, extraHeaders = {}) {
    try {
      const { url, host } = parseTarget(String(baseUrl).replace(/\/$/, "") + path);
      // One overall deadline across DNS + transport.
      const startedAt = Date.now();
      const addresses = await resolveValidated(host);
      const remainingMs = timeoutMs - (Date.now() - startedAt);
      if (remainingMs <= 0) guardReject("fetch_timeout", `call timed out after ${timeoutMs}ms`);
      const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8");
      const response = await (transport ?? defaultTransport)(url, {
        method, addresses, timeoutMs: remainingMs, maxBytes, body: payload,
        headers: {
          "content-type": "application/json",
          "user-agent": "merchant-agent-protocol-validator/0.1",
          "accept-encoding": "gzip, deflate, br",
          ...extraHeaders,
          ...(payload ? { "content-length": String(payload.length) } : {}),
        },
      });
      const status = response?.status;
      if (typeof status !== "number") guardReject("fetch_failed", "transport returned no status");
      if (status >= 300 && status < 400) {
        // Redirects are never followed: a 3xx hop to another origin
        // (internal service, other tenant) would be SSRF by proxy.
        return { status, ok: false, json: null, error: "redirect_refused" };
      }
      const headers = {};
      for (const [k, v] of Object.entries(response.headers ?? {})) {
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
      }
      let resBody = response.body ?? Buffer.alloc(0);
      if (typeof resBody === "string") resBody = Buffer.from(resBody, "utf8");
      else if (resBody instanceof Uint8Array) resBody = Buffer.from(resBody);
      else guardReject("fetch_failed", "transport returned a body that is not string|Buffer");
      resBody = await decompress(resBody, headers["content-encoding"]);
      if (resBody.length > maxBytes) guardReject("response_too_large", `response exceeded ${maxBytes} bytes`);
      let json = null;
      try { json = parseJsonStrict(resBody.toString("utf8")); } catch { /* non-JSON body, or duplicate keys: no document to verify */ }
      return { status, ok: status >= 200 && status < 300, json };
    } catch (err) {
      return { status: 0, ok: false, json: null,
        error: err?.code ?? "fetch_failed", detail: cleanDetail(err?.message ?? err) };
    }
  }
  return { call, mode };
}
const guardedCaller = createGuardedCaller({ baseUrl: base, allowPrivateAddresses });
const call = guardedCaller.call;
// Schema-shaped error object, unwrapped: {code:"merchant-agent-protocol.<category>.<code>", ...}
const isError = (r) =>
  r.json && ERROR_CATEGORIES.has(r.json.category) &&
  typeof r.json.code === "string" && r.json.code.startsWith(`merchant-agent-protocol.${r.json.category}.`) &&
  typeof r.json.message === "string" && typeof r.json.retryable === "boolean" &&
  // Retryable only where a retry can change the outcome; a consent or
  // validation error claiming retryable:true invites approval loops.
  (r.json.retryable !== true ||
    ["transient", "capacity", "policy"].includes(r.json.category)) &&
  (r.json.http_status === undefined || r.json.http_status === r.status) &&
  typeof r.json.occurred_at === "string";

// --- cycle-18 abuse tiers (pure; exported for cycle20 tests) ---------------
// Effective policy: a capability abuse_policy overrides the discovery
// declaration for that capability (TRUST-AND-IDENTITY §6.1). A tier claim
// is only valid when the fields that tier needs are declared with sane
// values. Unknown fields are must-ignored (a newer minor may add tier
// fields; a typo'd required field still fails the required-field checks
// below), and the sanitized policy in the report drops them.
function assessAbusePolicy(discovery, capability) {
  const fromCapability = capability?.abuse_policy !== undefined;
  const raw = fromCapability ? capability.abuse_policy : discovery?.policies?.abuse_policy;
  const source = raw === undefined ? null : fromCapability ? "capability" : "discovery";
  const issues = [];
  const posInt = (v) => Number.isSafeInteger(v) && v >= 1 && v <= 1_000_000;
  if (raw === undefined) issues.push("abuse_policy absent (discovery policies and capability)");
  else if (!raw || typeof raw !== "object" || Array.isArray(raw)) issues.push("abuse_policy is not an object");
  else {
    const mode = raw.signed_quote_requests;
    if (!["optional", "required", "unsupported"].includes(mode)) {
      issues.push("signed_quote_requests must be optional|required|unsupported");
    }
    for (const f of ["unsigned_live_holds_per_ip", "signed_live_holds_per_agent",
        "unsigned_hold_ttl_seconds", "signed_hold_ttl_seconds", "holds_concurrent_per_user"]) {
      if (raw[f] !== undefined && !posInt(raw[f])) issues.push(`${f} must be a positive integer`);
    }
    if (raw.unsigned_global_hold_percent !== undefined &&
        !(Number.isSafeInteger(raw.unsigned_global_hold_percent) &&
          raw.unsigned_global_hold_percent >= 1 && raw.unsigned_global_hold_percent <= 100)) {
      issues.push("unsigned_global_hold_percent must be an integer 1..100");
    }
    if (raw.contention_adaptive !== undefined && typeof raw.contention_adaptive !== "boolean") {
      issues.push("contention_adaptive must be boolean");
    }
    if (raw.proof_of_intent !== undefined &&
        !["none", "approval", "payment-hold", "deposit"].includes(raw.proof_of_intent)) {
      issues.push("proof_of_intent must be none|approval|payment-hold|deposit");
    }
    // Fields each claimed tier needs: a signed tier without a per-agent
    // cap/TTL, or an unsigned tier without a per-IP cap/TTL/sub-budget,
    // is a declaration with nothing to honour.
    if (mode === "optional" || mode === "required") {
      if (!posInt(raw.signed_live_holds_per_agent)) issues.push("signed tier needs signed_live_holds_per_agent");
      if (!posInt(raw.signed_hold_ttl_seconds)) issues.push("signed tier needs signed_hold_ttl_seconds");
    }
    if (mode === "optional" || mode === "unsupported") {
      if (!posInt(raw.unsigned_live_holds_per_ip)) issues.push("unsigned tier needs unsigned_live_holds_per_ip");
      if (!posInt(raw.unsigned_hold_ttl_seconds)) issues.push("unsigned tier needs unsigned_hold_ttl_seconds");
    }
    if (mode === "optional" && raw.unsigned_global_hold_percent === undefined) {
      issues.push("optional signed tier needs unsigned_global_hold_percent (unsigned sub-budget)");
    }
    if (posInt(raw.unsigned_hold_ttl_seconds) && posInt(raw.signed_hold_ttl_seconds) &&
        raw.unsigned_hold_ttl_seconds > raw.signed_hold_ttl_seconds) {
      issues.push("unsigned_hold_ttl_seconds exceeds signed_hold_ttl_seconds (unsigned tier must not out-hold signed)");
    }
  }
  const policy = raw && typeof raw === "object" && !Array.isArray(raw) ? {
    signed_quote_requests: ["optional", "required", "unsupported"].includes(raw.signed_quote_requests)
      ? raw.signed_quote_requests : null,
    unsigned_live_holds_per_ip: posInt(raw.unsigned_live_holds_per_ip) ? raw.unsigned_live_holds_per_ip : null,
    signed_live_holds_per_agent: posInt(raw.signed_live_holds_per_agent) ? raw.signed_live_holds_per_agent : null,
    unsigned_hold_ttl_seconds: posInt(raw.unsigned_hold_ttl_seconds) ? raw.unsigned_hold_ttl_seconds : null,
    signed_hold_ttl_seconds: posInt(raw.signed_hold_ttl_seconds) ? raw.signed_hold_ttl_seconds : null,
    unsigned_global_hold_percent: Number.isSafeInteger(raw.unsigned_global_hold_percent) &&
      raw.unsigned_global_hold_percent >= 1 && raw.unsigned_global_hold_percent <= 100
      ? raw.unsigned_global_hold_percent : null,
    contention_adaptive: typeof raw.contention_adaptive === "boolean" ? raw.contention_adaptive : null,
  } : null;
  return { declared: raw !== undefined, valid: issues.length === 0, source, policy, issues };
}
// Quote hold TTL actually granted, seconds; null when unmeasurable.
// issued_at (signed body) is exact; otherwise expiry minus request start
// overstates TTL by latency, so callers add slack in that case.
function quoteHoldTtlSeconds(quote, requestStartedAtMs) {
  const expiry = Math.min(
    ...[quote?.expires_at, quote?.hold_expires_at]
      .map((v) => Date.parse(v)).filter(Number.isFinite));
  if (!Number.isFinite(expiry)) return null;
  const issued = Date.parse(quote?.issued_at);
  const start = Number.isFinite(issued) ? issued : requestStartedAtMs;
  return { seconds: (expiry - start) / 1000, exact: Number.isFinite(issued) };
}

async function main() {
  // ---- L1: discoverable ----------------------------------------------------
  const disc = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const d = disc.json ?? {};
  check("L1", "discovery document served at /.well-known/merchant-agent-protocol.json (merchant_agent_protocol_version 0.1)",
    disc.ok && d.merchant_agent_protocol_version === "0.1",
    disc.error ? `${disc.error}: ${disc.detail ?? ""}` : "");
  check("L1", "protocol_versions declared", Array.isArray(d.protocol_versions) && d.protocol_versions.length > 0, (d.protocol_versions ?? []).join(","));
  const signingKeys = d.signing_keys ?? [];
  const activeKey = signingKeys.find(
    (k) => k.status === "active" && k.key_id &&
      (k.use === undefined || k.use === "discovery") &&
      ["Ed25519", "ES256", "RS256"].includes(k.algorithm) && k.public_key) ?? {};
  check("L1", "business identity with top-level signing_keys incl. an active key (Ed25519/ES256/RS256; key_id/algorithm/public_key/status)",
    Boolean(d.business?.legal_name && d.business?.domain && activeKey.key_id));
  check("L1", "endpoints declared (capabilities + actions, https URLs)",
    ["capabilities", "actions"].every((k) => typeof d.endpoints?.[k] === "string" && d.endpoints[k].startsWith("https://")));
  check("L1", "policies + human fallback declared", Boolean(d.policies?.data_use_url && d.human_fallback?.url));
  check("L1", "graceful gaps declared (unsupported actions with alternatives + feedback)",
    Array.isArray(d.graceful_gaps?.unsupported) && d.graceful_gaps.unsupported.every((u) => u.action && u.alternative) &&
    Boolean(d.graceful_gaps.feedback_endpoint || d.graceful_gaps.feedback_email));
  check("L1", "scopes_supported with change/reversibility/personal-data hints",
    Array.isArray(d.scopes_supported) && d.scopes_supported.length > 0 &&
    d.scopes_supported.every((x) => x.id && x.change && x.reversibility && x.personal_data));
  check("L1", "conversation policy: AI disclosure + human handoff",
    d.conversation_policy?.ai_disclosure_required === true && d.conversation_policy?.human_handoff_available === true);
  const discoverySignatureValid = verifyBusinessDoc(signingKeys, d, "discovery");
  check("L1", "discovery signature verifies against the published, active key matching signature.key_id",
    discoverySignatureValid,
    d.signature?.key_id ?? "");
  // Test-mode gate: decided from the signed discovery document before any
  // mutating probe. Refusal and override are both loudly logged (stderr,
  // so --json stdout stays machine-readable) and recorded in the report.
  const gate = probeGate({ baseUrl: base, discovery: d, discoverySignatureValid, allowProductionProbes });
  // Identity binding: the registry requires business.domain == submitted
  // domain, but a standalone validator run does not -- and a hosted
  // gateway legitimately serves brand discovery from the gateway host,
  // so this is a loud warning + report field, not a failed check. A
  // report whose business_domain differs from the host must never be
  // read as evidence about business_domain.
  const businessDomain = typeof d.business?.domain === "string" ? d.business.domain.toLowerCase() : null;
  const domainMatchesHost = businessDomain !== null && gate.host !== "" && businessDomain === gate.host;
  if (gate.host && !isLoopbackHost(gate.host) && !domainMatchesHost) {
    console.error(`*** VALIDATOR WARNING: discovery business.domain (${businessDomain ?? "missing"}) ` +
      `does not match the validated host (${gate.host}); this report is evidence about ${gate.host} only. ***`);
  }
  if (!gate.allowed) {
    console.error(`\n*** VALIDATOR TEST-MODE GATE: ${gate.reason} ***\n` +
      `*** Read-only checks (discovery/capabilities) still run; quote/approve/execute/cancel/dispute are SKIPPED ` +
      `(a quote may hold capacity/inventory — R4). ***\n`);
  } else if (gate.override && !isLoopbackHost(gate.host) && gate.environment !== "test") {
    console.error(`\n*** WARNING: --allow-production-probes=${gate.override} — running MUTATING quote/approve/execute/cancel/dispute ` +
      `probes against ${gate.host} (environment: ${gate.environment ?? "undeclared"}). ` +
      `This creates and cancels a real transaction. ***\n`);
  }
  if (guardedCaller.mode === "private-operator") {
    console.error(`\n*** WARNING: --allow-private-addresses — SSRF guard relaxed for operator-named target ${gate.host} ` +
      `(private/LAN addresses, http, and non-443 ports allowed; pinning/caps/redirect-refusal still apply). ` +
      `Never use this for submitter-chosen domains. ***\n`);
  }
  // Endpoint URLs are canonical https; map their pathnames onto the base URL.
  const pathOf = (u) => { try { return new URL(u).pathname.replace(/\/$/, ""); } catch { return ""; } };
  const capabilitiesPath = pathOf(d.endpoints?.capabilities);
  const actionsPath = pathOf(d.endpoints?.actions);

  // ---- L2: quotable ---------------------------------------------------------
  const capsRes = capabilitiesPath ? await call("GET", capabilitiesPath) : { json: null };
  const capabilities = capsRes.json?.capabilities ?? [];
  check("L2", "capabilities listed", capabilities.length > 0, `${capabilities.length} capability(ies)`);
  const cap = capabilities.find((c) => c.action_type === "reserve") ?? capabilities[0] ?? {};
  check("L2", "capability is typed (capability_id, title, business, input/output JSON Schemas)",
    Boolean(/^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/.test(cap.capability_id ?? "") && cap.title && cap.business?.domain && cap.input_schema?.type && cap.output_schema?.type),
    cap.capability_id ?? "");
  check("L2", "capability declares pricing, commitment, approval, data_required, idempotency",
    Boolean(cap.pricing?.model && typeof cap.commitment?.binding_quote === "boolean" && cap.approval_requirement && Array.isArray(cap.data_required) && cap.idempotency?.required));

  // example_input may live under any reverse-domain extension (the
  // inspector accepts any); requiring the reference namespace made a
  // partner's own namespace fail with haircut parameters and then crash
  // below on quote.payment (pilot simulation, Loop 14).
  const exampleInput = Object.values(cap.extensions ?? {})
    .find((ext) => ext && typeof ext === "object" && !Array.isArray(ext) &&
      ext.example_input && typeof ext.example_input === "object" && !Array.isArray(ext.example_input))
    ?.example_input ?? { service_id: "haircut", party_size: 1 };
  const parameters = { ...exampleInput };
  if ("starts_at" in parameters) parameters.starts_at = new Date(Date.now() + (7 + Math.random() * 60) * 86400_000).toISOString();
  // Agent key up front: the main quote is signed when a signed tier is
  // declared (SDKs sign by default, TRUST §6.5), so a signed_quote_requests
  // :"required" business is quotable by the validator at all. The same
  // key/approver signs approval/cancel/dispute below.
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const agentPublicKey = publicKey.export({ format: "jwk" }).x;
  const approver = { type: "user", pseudonymous_id: `validator_${randomUUID().slice(0, 8)}`, platform: "conformance-validator" };
  const abuse = assessAbusePolicy(d, cap);
  const abuseMode = abuse.valid ? abuse.policy.signed_quote_requests : null;
  const signedQuoteFields = (params) => {
    const nonce = `qr-${randomUUID()}`;
    const requested_at = new Date().toISOString();
    const audience = businessDomain ?? gate.host;
    const signed = signDoc({ capability_id: cap.capability_id, parameters: params,
      nonce, requested_at, audience }, "validator-1", privateKey);
    return { agent_signing_key: { key_id: "validator-1", algorithm: "Ed25519",
        public_key: agentPublicKey, status: "active" },
      quote_request: { nonce, requested_at, audience, signature: signed.signature } };
  };
  // Quote probes are mutating (R4): a quote may hold capacity/inventory
  // until expiry, so they run only under the same test-mode gate as
  // approve/execute/cancel/dispute. Refused => SKIPPED, level capped
  // below L2; capabilities (GET) above remain the read-only L2 evidence.
  let quoteRes = { ok: false, json: null };
  let quote = {};
  let quoteRequestedAtMs = null;
  if (!gate.allowed) {
    skip("L2", "quote issued for example parameters", gate.reason);
    skip("L2", "quote carries parameters, exact price, line_items, terms, future expiry", gate.reason);
    skip("L2", "commitment_hash = {sha-256, SHA-256 of canonical quote minus signature/commitment_hash}", gate.reason);
    skip("L2", "quote signature verifies against a published, active key", gate.reason);
  } else {
    quoteRequestedAtMs = Date.now();
    quoteRes = actionsPath ? await call("POST", `${actionsPath}/quote`, {
      capability_id: cap.capability_id, parameters,
      ...(abuseMode === "optional" || abuseMode === "required" ? signedQuoteFields(parameters) : {}),
    }) : { json: null };
    quote = quoteRes.json ?? {};
    check("L2", "quote issued for example parameters", quoteRes.ok && UUID.test(quote.quote_id ?? ""), quote.quote_id ?? JSON.stringify(quote).slice(0, 120));
    check("L2", "quote carries parameters, exact price, line_items, terms, future expiry",
      Boolean(quote.parameters && Number.isSafeInteger(quote.price?.amount_minor) &&
        quote.price.amount_minor >= 0 && typeof quote.price.currency === "string" &&
        Array.isArray(quote.line_items) && quote.line_items.length > 0 &&
        quote.line_items.every((li) => li && typeof li === "object" &&
          Number.isSafeInteger(li.amount?.amount_minor) &&
          li.amount.amount_minor >= 0 &&
          li.amount.currency === quote.price.currency) &&
        quote.line_items.reduce((sum, li) => sum + li.amount.amount_minor, 0) ===
          quote.price.amount_minor &&
        quote.capability_id === cap.capability_id &&
        quote.business?.domain === d.business?.domain &&
        quote.status === "quoted" &&
        Number.isSafeInteger(quote.payment?.amount_cap?.amount_minor) &&
        quote.payment.amount_cap.amount_minor >= quote.price.amount_minor &&
        quote.payment.amount_cap.currency === quote.price.currency &&
        quote.terms?.summary && quote.terms?.cancellation_policy &&
        Date.parse(quote.issued_at) <= Date.now() &&
        Date.parse(quote.expires_at) > Date.now()),
      quote.price ? `${quote.price.amount_minor} ${quote.price.currency}, expires ${quote.expires_at}` : "");
    check("L2", "commitment_hash = {sha-256, SHA-256 of canonical quote minus signature/commitment_hash}",
      hashesEqual(quote.commitment_hash, commitmentHash(quote)));
    check("L2", "quote signature verifies against a published, active key", verifyBusinessDoc(signingKeys, quote, "quote"));
  }

  // Approval bound to the exact commitment hash (agent-signed, schema-shaped).
  const receiptAction = (action, receiptId, key, extra = {}) => signDoc({
    receipt_id: receiptId, idempotency_key: key, action,
    requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    ...extra,
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey, status: "active" },
      },
    },
  }, "validator-1", privateKey);
  const readHeaders = (action, receiptId) => {
    const nonce = `nonce-${randomUUID()}`;
    const requested_at = new Date().toISOString();
    const signed = signDoc({ action, receipt_id: receiptId,
      requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      nonce, requested_at }, "validator-1", privateKey);
    return {
      "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
      "merchant-agent-protocol-read-platform": approver.platform,
      "merchant-agent-protocol-read-nonce": nonce,
      "merchant-agent-protocol-read-requested-at": requested_at,
      "merchant-agent-protocol-read-key-id": "validator-1",
      "merchant-agent-protocol-read-signature": signed.signature.value,
    };
  };
  const requiredDataFields = [...new Set((quote.data_required ?? [])
    .filter((d) => d?.required && typeof d.field === "string" && d.field).map((d) => d.field))];
  if (!requiredDataFields.length) requiredDataFields.push("user.pseudonymous_id");
  const makeApproval = (hash) => signDoc({
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: cap.capability_id,
    business: quote.business,
    commitment_hash: hash,
    approver,
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    // Consent to exactly the fields the quote declares required (a
    // cleaning visit needs service.address; hardcoding pseudonymous_id
    // made every such vertical unapprovable by the validator).
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: requiredDataFields, purpose: "conformance check" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
        ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet",
      provider: "conformance-validator",
      // Sandbox-prefix token (spec/CORE-PROFILE.md): test-mode endpoints
      // must accept it, production-mode endpoints must refuse it. The
      // previous tok_validator_test_only matched neither rule.
      token_reference: "tok_test_validator_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: hash,
      status: "authorized",
    },
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey, status: "active" },
      },
    },
  }, "validator-1", privateKey);
  // A failed quote must report failed checks, not crash the validator
  // and mask the root cause (pilot simulation, Loop 14).
  const quotable = Boolean(actionsPath && quoteRes.ok && quote.payment?.amount_cap && quote.commitment_hash);
  // Mutating probes (approve/execute/cancel/dispute) and every check that
  // depends on the transaction they create run only when the test-mode
  // gate allows; otherwise each is reported SKIPPED with the gate reason.
  let approval = {};
  let receipt = {};
  if (!gate.allowed) {
    skip("L2", "approval with wrong commitment hash is rejected (consent error)", gate.reason);
    skip("L2", "approval bound to commitment hash accepted (schema-shaped, signature intact)", gate.reason);
  } else {
    const badApproval = quotable
      ? await call("POST", `${actionsPath}/approve`, makeApproval({ algorithm: "sha-256", value: "0".repeat(64) }))
      : { ok: false, json: null };
    check("L2", "approval with wrong commitment hash is rejected (consent error)",
      quotable && !badApproval.ok && badApproval.json?.category === "consent",
      badApproval.json?.code ?? (quotable ? "" : "no quotable quote"));
    const approvalRes = quotable ? await call("POST", `${actionsPath}/approve`, makeApproval(quote.commitment_hash)) : { ok: false, json: null };
    approval = approvalRes.json ?? {};
    check("L2", "approval bound to commitment hash accepted (schema-shaped, signature intact)",
      approvalRes.ok && UUID.test(approval.approval_id ?? "") && hashesEqual(approval.commitment_hash, quote.commitment_hash) && verifyDoc(approval, { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey }),
      approval.approval_id ?? "");
  }

  // ---- L3: transactable -------------------------------------------------------
  if (!gate.allowed) {
    skip("L3", "execute succeeds with approval + payment authorization", gate.reason);
    skip("L3", "receipt signature verifies (archival key policy)", gate.reason);
    skip("L3", "receipt amount_charged, commitment_hash, dispute window match the quote", gate.reason);
    skip("L3", "idempotent execute replay returns same receipt", gate.reason);
    skip("L3", "receipt retrievable by id and signature verifies", gate.reason);
  } else {
    const executeBody = {
      quote_id: quote.quote_id,
      approval_id: approval.approval_id,
      idempotency_key: `validator_${randomUUID()}`,
    };
    // Cycle 21: sign the execute owner proof (required under
    // authenticated reads; ignored by businesses that do not require it).
    const executeHeaders = () => {
      const nonce = `nonce-${randomUUID()}`;
      const requested_at = new Date().toISOString();
      const signed = signDoc({ action: "execute", quote_id: executeBody.quote_id,
        approval_id: executeBody.approval_id, idempotency_key: executeBody.idempotency_key,
        requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
        nonce, requested_at }, "validator-1", privateKey);
      return {
        "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
        "merchant-agent-protocol-read-platform": approver.platform,
        "merchant-agent-protocol-read-nonce": nonce,
        "merchant-agent-protocol-read-requested-at": requested_at,
        "merchant-agent-protocol-read-key-id": "validator-1",
        "merchant-agent-protocol-read-signature": signed.signature.value,
      };
    };
    const execRes = actionsPath ? await call("POST", `${actionsPath}/execute`, executeBody, executeHeaders()) : { json: null };
    receipt = execRes.json ?? {};
    check("L3", "execute succeeds with approval + payment authorization",
      execRes.ok && UUID.test(receipt.receipt_id ?? "") && receipt.status === "completed",
      receipt.references?.confirmation_code ?? "");
    check("L3", "receipt signature verifies (archival key policy)", verifyBusinessDoc(signingKeys, receipt, "receipt", true));
    check("L3", "receipt amount_charged, commitment_hash, dispute window match the quote",
      receipt.amount_charged?.amount_minor === quote.price?.amount_minor &&
      receipt.amount_charged?.currency === quote.price?.currency &&
      // Cycle 23: the receipt must name this quote/approval/capability/
      // business/idempotency key, not merely carry a matching hash.
      receipt.quote_id === quote.quote_id &&
      receipt.approval_id === approval.approval_id &&
      receipt.capability_id === cap.capability_id &&
      receipt.business?.domain === d.business?.domain &&
      receipt.idempotency_key === executeBody.idempotency_key &&
      hashesEqual(receipt.commitment_hash, quote.commitment_hash) &&
      Boolean(receipt.dispute?.window_ends_at && receipt.dispute?.route_url));
    const replay = actionsPath ? await call("POST", `${actionsPath}/execute`, executeBody, executeHeaders()) : { json: null };
    check("L3", "idempotent execute replay returns same receipt",
      replay.ok && replay.json?.receipt_id === receipt.receipt_id);
    const fetched = actionsPath && receipt.receipt_id
      ? await call("GET", `${actionsPath}/receipts/${receipt.receipt_id}`, undefined, readHeaders("receipt.read", receipt.receipt_id)) : { json: null };
    check("L3", "receipt retrievable by id and signature verifies",
      fetched.ok && fetched.json?.receipt_id === receipt.receipt_id &&
      verifyBusinessDoc(signingKeys, fetched.json ?? {}, "receipt", true));
  }
  // Error-taxonomy probe is a quote POST (nonexistent capability). It
  // should not hold anything, but it is still a quote request against
  // the endpoint, so under R4 it is gated with the other quote probes
  // rather than assumed harmless.
  if (!gate.allowed) {
    skip("L3", "errors use the standard taxonomy (merchant-agent-protocol.<category>.<code>, unwrapped)", gate.reason);
  } else {
    const badCap = actionsPath ? await call("POST", `${actionsPath}/quote`, { capability_id: "does.not_exist", parameters: {} }) : { json: null };
    check("L3", "errors use the standard taxonomy (merchant-agent-protocol.<category>.<code>, unwrapped)",
      !badCap.ok && isError(badCap), badCap.json?.code ?? "");
  }
  if (!gate.allowed) {
    skip("L3", "execute without idempotency key is rejected", gate.reason);
  } else {
    const noKey = actionsPath ? await call("POST", `${actionsPath}/execute`, { quote_id: quote.quote_id, approval_id: approval.approval_id }) : { json: null };
    check("L3", "execute without idempotency key is rejected", !noKey.ok && isError(noKey), noKey.json?.code ?? "");
  }

  // ---- L4 abuse tiers (cycle 18; cap L3 if absent/invalid/unsupported) -----
  // Declaration is read-only evidence (discovery/capabilities already
  // fetched) and always runs. Tier probes are quote probes under the
  // test-mode gate: one forged signed request (must reject, no hold) and
  // at most one extra unsigned quote (optional) or unsigned attempt that
  // must reject (required). Never a flood to the declared caps.
  check("L4", "abuse_policy declared with valid signed/unsigned hold tiers (absent/invalid caps level at L3)",
    abuse.valid,
    abuse.valid ? `${abuse.source}: signed_quote_requests=${abuseMode}`
      : abuse.issues.join("; "));
  const abuseProbeState = !abuse.valid || abuseMode === "unsupported"
    ? "not_applicable_absent_invalid_or_unsupported"
    : gate.allowed ? "ran" : "refused";
  if (abuseProbeState === "refused") {
    skip("L4", "signed quote request honoured within declared signed hold TTL; forged signed request rejected, never downgraded", gate.reason);
    skip("L4", "unsigned hold tier honoured within declared unsigned TTL (or unsigned rejected when signed required)", gate.reason);
  } else if (abuseProbeState !== "ran") {
    const why = abuse.valid
      ? "signed_quote_requests declared unsupported: no signed tier to honour (caps level at L3)"
      : `no valid abuse_policy: ${abuse.issues.join("; ")} (caps level at L3)`;
    check("L4", "signed quote request honoured within declared signed hold TTL; forged signed request rejected, never downgraded", false, why);
    check("L4", "unsigned hold tier honoured within declared unsigned TTL (or unsigned rejected when signed required)", false, why);
  } else {
    const signedTtl = quoteHoldTtlSeconds(quote, quoteRequestedAtMs ?? Date.now());
    const signedTtlOk = signedTtl !== null && signedTtl.seconds > 0 &&
      signedTtl.seconds <= abuse.policy.signed_hold_ttl_seconds + (signedTtl.exact ? 2 : 15);
    // Forged claimed-signed tier: valid shape, tampered signature value.
    // Must reject with the registered code, never silently downgrade to
    // the unsigned tier and issue a hold.
    let forged = { ok: false, json: null, status: 0 };
    if (actionsPath) {
      const fields = signedQuoteFields(parameters);
      const v = fields.quote_request.signature.value;
      fields.quote_request.signature = { ...fields.quote_request.signature,
        value: (v[0] === "A" ? "B" : "A") + v.slice(1) };
      forged = await call("POST", `${actionsPath}/quote`,
        { capability_id: cap.capability_id, parameters, ...fields });
    }
    check("L4", "signed quote request honoured within declared signed hold TTL; forged signed request rejected, never downgraded",
      quoteRes.ok && UUID.test(quote.quote_id ?? "") && signedTtlOk &&
      forged.status === 403 &&
      forged.json?.code === "merchant-agent-protocol.validation.invalid_quote_request_signature",
      `signed quote ${quoteRes.ok ? "issued" : "failed"}, ttl=${signedTtl ? Math.round(signedTtl.seconds) : "?"}s<=${abuse.policy.signed_hold_ttl_seconds}s, forged=${forged.status} ${forged.json?.code ?? ""}`);
    // Unsigned tier: vary starts_at so the probe does not collide with
    // the main quote's slot hold. Optional => issued within unsigned TTL;
    // required => rejected with a taxonomy error, no hold issued.
    const unsignedParams = { ...parameters };
    if ("starts_at" in unsignedParams) {
      const t = Date.parse(unsignedParams.starts_at);
      unsignedParams.starts_at = new Date((Number.isFinite(t) ? t : Date.now()) + 37 * 86400_000).toISOString();
    }
    const unsignedStartedAtMs = Date.now();
    const unsignedRes = actionsPath
      ? await call("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters: unsignedParams })
      : { ok: false, json: null, status: 0 };
    if (abuseMode === "required") {
      check("L4", "unsigned hold tier honoured within declared unsigned TTL (or unsigned rejected when signed required)",
        !unsignedRes.ok && isError(unsignedRes),
        `unsigned=${unsignedRes.status} ${unsignedRes.json?.code ?? ""}`);
    } else {
      const unsignedTtl = quoteHoldTtlSeconds(unsignedRes.json ?? {}, unsignedStartedAtMs);
      check("L4", "unsigned hold tier honoured within declared unsigned TTL (or unsigned rejected when signed required)",
        unsignedRes.ok && UUID.test(unsignedRes.json?.quote_id ?? "") &&
        verifyBusinessDoc(signingKeys, unsignedRes.json ?? {}, "quote") &&
        unsignedTtl !== null && unsignedTtl.seconds > 0 &&
        unsignedTtl.seconds <= abuse.policy.unsigned_hold_ttl_seconds + (unsignedTtl.exact ? 2 : 15),
        `unsigned=${unsignedRes.status}, ttl=${unsignedTtl ? Math.round(unsignedTtl.seconds) : "?"}s<=${abuse.policy.unsigned_hold_ttl_seconds}s`);
    }
  }

  // ---- L4: full lifecycle -------------------------------------------------------
  if (!gate.allowed) {
    skip("L4", "status follow-up by receipt id with signed lifecycle events", gate.reason);
    skip("L4", "event replay returns signed sequenced envelopes with gap/dedup reporting", gate.reason);
    skip("L4", "dispute returns evidence bundle (discovery hash + signed quote/approval/receipt)", gate.reason);
    skip("L4", "cancel issues signed cancellation receipt", gate.reason);
    skip("L4", "cancel is idempotent", gate.reason);
    skip("L4", "status reflects cancellation", gate.reason);
  } else {
    const status = actionsPath && receipt.receipt_id
      ? await call("GET", `${actionsPath}/status/${receipt.receipt_id}`, undefined, readHeaders("status.read", receipt.receipt_id)) : { json: null };
    const events = status.json?.lifecycle_events ?? [];
    const statusChainIssue = eventChainIssue(events, receipt.receipt_id, d.business?.domain);
    check("L4", "status follow-up by receipt id with signed lifecycle events",
      status.ok && typeof status.json?.status === "string" && events.length > 0 &&
      !statusChainIssue &&
      events.every((e) => verifyBusinessDoc(signingKeys, e, "event", true)),
      `${status.json?.status ?? ""}, ${events.length} events${statusChainIssue ? `, chain: ${statusChainIssue}` : ""}`);
    // Event replay (section 8): subject-scoped, after_sequence exclusive. Servers
    // with MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN set require bearer + events.read; the validator
    // runs against the default (receipt-capability) mode.
    const eventsPath = actionsPath ? actionsPath.replace(/\/actions$/, "/events") : null;
    const eventReplay = eventsPath && receipt.receipt_id
      ? await call("GET", `${eventsPath}?subject=receipt:${receipt.receipt_id}&limit=500`, undefined, readHeaders("events.read", receipt.receipt_id)) : { json: null };
    const replayEvents = eventReplay.json?.events ?? [];
    check("L4", "event replay returns signed sequenced envelopes with gap/dedup reporting",
      eventReplay.ok && replayEvents.length === events.length &&
      !eventChainIssue(replayEvents, receipt.receipt_id, d.business?.domain) &&
      replayEvents.every((e, i) => e.event_id === events[i].event_id &&
        e.sequence === events[i].sequence && verifyBusinessDoc(signingKeys, e, "event", true)) &&
      eventReplay.json?.gap?.detected === false &&
      eventReplay.json?.dedup?.key === "event_id" &&
      typeof eventReplay.json?.retention?.event_retention_days === "number",
      `${replayEvents.length} events replayed`);
    const dispute = actionsPath && receipt.receipt_id
      ? await call("POST", `${actionsPath}/dispute`,
          receiptAction("dispute", receipt.receipt_id, `validator_dispute_${randomUUID()}`,
            { reason: "charged_incorrectly", description: "conformance check" }))
      : { json: null };
    const evidence = dispute.json?.evidence ?? {};
    check("L4", "dispute returns evidence bundle (discovery hash + signed quote/approval/receipt)",
      dispute.ok && dispute.json?.status === "opened" && Boolean(evidence.discovery?.document_hash) &&
      hashesEqual(evidence.quote?.commitment_hash, quote.commitment_hash) && verifyBusinessDoc(signingKeys, evidence.quote ?? {}, "quote", true) &&
      evidence.quote?.quote_id === quote.quote_id &&
      hashesEqual(evidence.approval?.commitment_hash, quote.commitment_hash) &&
      // Cycle 23: evidence approval must be the validator's own signed
      // approval for this quote, not any hash-matching document.
      evidence.approval?.approval_id === approval.approval_id &&
      evidence.approval?.quote_id === quote.quote_id &&
      verifyDoc(evidence.approval ?? {}, { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey }) &&
      evidence.receipt?.receipt_id === receipt.receipt_id && verifyBusinessDoc(signingKeys, evidence.receipt ?? {}, "receipt", true));
    const cancelBody = receiptAction("cancel", receipt.receipt_id, `validator_cancel_${randomUUID()}`);
    const cancel = actionsPath ? await call("POST", `${actionsPath}/cancel`, cancelBody) : { json: null };
    check("L4", "cancel issues signed cancellation receipt",
      cancel.ok && cancel.json?.status === "cancelled" &&
      // Cycle 23: bound to the receipt being cancelled (either the
      // cancellation names it in outcome.details, or it is that
      // receipt transitioned to cancelled).
      (cancel.json?.outcome?.details?.cancels_receipt_id === receipt.receipt_id ||
        cancel.json?.receipt_id === receipt.receipt_id) &&
      verifyBusinessDoc(signingKeys, cancel.json ?? {}, "receipt", true));
    const cancelReplay = actionsPath ? await call("POST", `${actionsPath}/cancel`, cancelBody) : { json: null };
    check("L4", "cancel is idempotent", cancelReplay.ok && cancelReplay.json?.receipt_id === cancel.json?.receipt_id);
    const statusAfter = actionsPath && receipt.receipt_id
      ? await call("GET", `${actionsPath}/status/${receipt.receipt_id}`, undefined, readHeaders("status.read", receipt.receipt_id)) : { json: null };
    check("L4", "status reflects cancellation", statusAfter.json?.status === "cancelled");
  }

  // ---- report ------------------------------------------------------------------
  const levels = ["L1", "L2", "L3", "L4"];
  let achieved = "none";
  for (const level of levels) {
    if (results.filter((r) => r.level === level).every((r) => r.pass)) achieved = level;
    else break;
  }
  const passed = results.filter((r) => r.pass).length;
  const skipped = results.filter((r) => r.skipped).length;
  if (asJson) {
    console.log(JSON.stringify({
      base, achieved, required: requireLevel, passed, total: results.length, skipped,
      // Test-mode gate outcome, for registries/badges: what environment
      // the signed discovery declared, whether mutating probes ran, and
      // whether that was by operator override naming this host.
      environment: gate.environment,
      business_domain: businessDomain,
      domain_matches_host: domainMatchesHost,
      mutating_probes: gate.allowed ? "ran" : "refused",
      // Quote probes are part of the mutating set since R4 (a quote may
      // hold capacity); named separately so badge consumers can see
      // quotability was/was not exercised.
      quote_probes: gate.allowed ? "ran" : "refused",
      // SSRF guard mode for this run: "public" (https:443, public DNS,
      // pinned), "loopback", or "private-operator" (explicit
      // --allow-private-addresses; a registry must not badge such a run
      // as public-endpoint evidence).
      ssrf_guard: guardedCaller.mode,
      // Discovery binding for badges: semantic hash of the discovery
      // document this run validated (canonical minus signature and
      // updated_at, which servers regenerate per fetch — an exact-byte
      // hash would mismatch between the registry's fetch and this one)
      // + its declared protocol versions, so a registry badge cannot be
      // replayed against a different identity/endpoints/policies/keys/
      // environment/version than the one exercised. Null if unhashable.
      discovery_hash: (() => { try {
        const { signature, updated_at, ...semantic } = d;
        return { algorithm: "sha-256", value: sha256Hex(semantic) };
      } catch { return null; } })(),
      merchant_agent_protocol_version: typeof d.merchant_agent_protocol_version === "string" &&
        d.merchant_agent_protocol_version.length <= 32 ? d.merchant_agent_protocol_version : null,
      protocol_versions: Array.isArray(d.protocol_versions)
        ? d.protocol_versions.filter((v) => typeof v === "string" && v.length <= 32).slice(0, 16) : [],
      // Abuse-tier declaration + probe outcome (cycle 18/20): a badge
      // consumer can see whether L4 was capped at L3 for absent tiers
      // and whether tier probes actually ran (test-mode gate).
      abuse_policy: {
        declared: abuse.declared, valid: abuse.valid, source: abuse.source,
        ...(abuse.policy ?? {}),
        probes: abuseProbeState,
        level_cap_if_unhonoured: "L3",
      },
      mutating_probes_reason: gate.reason,
      production_probe_override: gate.override,
      results,
    }, null, 2));
  } else {
    console.log(`Merchant Agent Protocol conformance \u2014 ${base}`);
    console.log(`environment: ${gate.environment ?? "undeclared (treated as not test)"}; mutating probes (incl. quote): ${gate.allowed ? "ran" : "REFUSED"}; ssrf guard: ${guardedCaller.mode} \u2014 ${gate.reason}\n`);
    for (const level of levels) {
      console.log(`${level}`);
      for (const r of results.filter((x) => x.level === level)) {
        console.log(`  ${r.skipped ? "SKIP" : r.pass ? "PASS" : "FAIL"}  ${r.name}${r.detail ? `  (${r.detail})` : ""}`);
      }
    }
    console.log(`\n${passed}/${results.length} checks passed${skipped ? `, ${skipped} skipped (test-mode gate)` : ""} \u2014 level achieved: ${achieved} (required: ${requireLevel})`);
  }
  const rank = (l) => levels.indexOf(l);
  process.exit(rank(achieved) >= rank(requireLevel) && achieved !== "none" ? 0 : 1);
}

if (isMain) {
  main().catch((err) => {
    console.error(`validator error: ${err.message} (is the business server running at ${base}?)`);
    process.exit(1);
  });
}

// Exported for conformance/canonical-vectors.mjs so a validator-only
// canonicalization drift fails CI (KNOWN-ISSUES #15). Still independent:
// this code is checked against the vectors, not shared with servers.
export { canonical as validatorCanonical, parseJsonStrict as validatorParseJsonStrict };
// Exported for conformance/validate.test.mjs (test-mode gate matrix).
export { probeGate as validatorProbeGate, parseArgs as validatorParseArgs, isLoopbackHost as validatorIsLoopbackHost };
export { createGuardedCaller as validatorGuardedCaller, isPublicIp as validatorIsPublicIp };
export { assessAbusePolicy as validatorAssessAbusePolicy };
export { eventChainIssue as validatorEventChainIssue };
