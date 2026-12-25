// Northwind Studio — appointments reference business for Merchant Agent Protocol.
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// Implements the appointments profile (profiles/appointments/README.md):
// all eight capabilities, layered on the core quote -> approve -> execute
// -> receipt lifecycle (spec/CORE.md section 7). Patterns (canonical JSON,
// Ed25519 signing, hash-bound approvals, idempotent execute, signed
// lifecycle events + replay, ownership proofs for cancel/dispute) follow
// examples/independent-seller/server.mjs, trimmed to what this profile
// needs: no grants, no event subscriptions/webhooks, in-memory state.
//
//   Humans:  GET  /                                  studio page
//   Agents:  GET  /.well-known/merchant-agent-protocol.json   signed discovery (L1)
//            GET  /merchant-agent-protocol/capabilities                  8 typed capabilities
//            GET  /merchant-agent-protocol/openapi.json                  OpenAPI 3.1 wire API
//            POST /merchant-agent-protocol/actions/search                list_services,
//                                                      search_availability
//            POST /merchant-agent-protocol/actions/quote                 reserve, reschedule,
//                                                      cancel, request_quote
//                                                      (signed binding quote)
//            POST /merchant-agent-protocol/actions/invoke                status, request_handoff
//            POST /merchant-agent-protocol/actions/approve               hash-bound approval
//            POST /merchant-agent-protocol/actions/execute               idempotent execution
//            GET  /merchant-agent-protocol/actions/receipts/:id          signed receipt
//                                                      (authenticated read, cycle 20)
//            GET  /merchant-agent-protocol/actions/status/:receiptId     status + signed events
//                                                      (authenticated read, cycle 20)
//            POST /merchant-agent-protocol/actions/cancel                core cancel (signed
//                                                      ownership proof)
//            POST /merchant-agent-protocol/actions/dispute               evidence bundle
//            GET  /merchant-agent-protocol/events?subject=receipt:<id>   event replay
//            POST /merchant-agent-protocol/capabilities/<id>             OpenAPI capability ops
//
// Money rules (profile section 4): the quote price is the full price.
// Default payment_plan is "deposit": the deposit is captured on execute
// and credited against the price, the balance is due at the appointment.
// payment_plan "full" captures the whole price on execute instead (the
// conformance validator's example_input uses it, like the seller example).
// Late-cancel and no-show fees are exact amounts fixed in the signed
// quote; they are alternatives to attending, never stacked on top of the
// price: payment.amount_cap is the worst case that can ever be captured
// under the quote, and nothing above it may be captured.
//
// Slot inventory: a quote holds its provider slot until it expires
// (default 300s, profile SHOULD; hard cap 900s). A held or booked slot
// cannot be quoted to anyone else (merchant-agent-protocol.capacity.slot_unavailable).
// Reschedule holds the new slot and releases the original only when the
// reschedule executes, so a failed/abandoned reschedule leaves the
// original booking intact.
//
// State is in-memory (restart loses bookings). Signing key: ephemeral by
// default; set MERCHANT_AGENT_PROTOCOL_KEY_FILE or MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM (+ MERCHANT_AGENT_PROTOCOL_KEY_ID) for a
// persistent key (docs/KEY-CUSTODY.md). Serve behind HTTPS in production.
import { createServer } from "node:http";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, timingSafeEqual } from "node:crypto";
import { dirname, resolve } from "node:path";
import { isIP } from "node:net";
// Same shared OpenAPI builder the seller example uses, generated from this
// server's actual capabilities() so x-merchant-agent-protocol capability_hash values match
// signed discovery. Copying this directory standalone means copying
// tools/compile_manifest.mjs too and adjusting the import path.
import { buildOpenApi } from "../../tools/compile_manifest.mjs";
// Shared abuse brakes (cycle 20): IPv6 /64 rate-limit buckets +
// resource-weighted quote holds. Copying standalone means copying
// identity/rate-limit.mjs too and adjusting the import path.
import { quoteHoldWeight, rateLimitBucketKey } from "../../identity/rate-limit.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../../identity/strict-json.mjs";
// Shared strict verifier (identity/verify.mjs, CANONICALIZATION §2.1):
// Ed25519/ES256/RS256 for business, agent, and principal keys alike.
// Copying this directory standalone means copying that file too.
import { SIGNING_ALGORITHMS, verifyDocument, verifyWithSigningKey } from "../../identity/verify.mjs";

const PORT = Number(process.env.PORT ?? 8793);
// Discovery environment declaration (schemas/discovery.schema.json,
// KNOWN-ISSUES #7): validators/registries run mutating probes only
// against environment:"test" (or loopback / explicit operator
// override). This is a prototype with simulated payments, so the
// default is "test" -- but a deployment running with
// NODE_ENV=production defaults to "production" (fail-safe: a real
// deployment must opt into test probes explicitly with
// MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=test, never inherit them by forgetting to configure).
// An invalid value fails startup rather than silently declaring either.
const MERCHANT_AGENT_PROTOCOL_ENVIRONMENT = (() => {
  const raw = process.env.MERCHANT_AGENT_PROTOCOL_ENVIRONMENT;
  if (raw === undefined || raw === "") {
    return ["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) ? "production" : "test";
  }
  if (raw !== "test" && raw !== "production") {
    throw new Error(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT must be "test" or "production", got ${JSON.stringify(raw)}`);
  }
  return raw;
})();

// Cycle-17 secure defaults (security review R3/R6/R8/R10): bind loopback
// unless HOST is explicitly set (HOST=0.0.0.0 opts into network exposure),
// refuse non-sandbox payment tokens in test, and REFUSE production
// outright: this example has in-memory state and no signer-authority
// resolution, so declaring environment:"production"
// would be a posture it cannot honour. Use reference/seller/gateway (which
// require persistent state/key + authenticated reads + signer authority in
// production) or add those mechanisms here first.
const IS_PRODUCTION = MERCHANT_AGENT_PROTOCOL_ENVIRONMENT === "production";
const HOST = process.env.HOST?.trim() || "127.0.0.1";
const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
const SANDBOX_TOKEN_RE = /^tok_(test|sandbox)_[A-Za-z0-9_-]+$/;
if (IS_PRODUCTION) {
  throw new Error(
    "MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production is refused by the appointments example: " +
    "it has in-memory state (no MERCHANT_AGENT_PROTOCOL_STATE_FILE persistence) and no " +
    "signer-authority resolution. Run it as environment=test, or use " +
    "reference/typescript, examples/independent-seller, or gateway for production posture.");
}

const PROTOCOL_VERSION = "0.1";
const DOMAIN = "northwind-studio.example.com";
const LEGAL_NAME = "Northwind Studio LLC (example)";
const ORIGIN = `https://${DOMAIN}`; // canonical URLs in signed docs (schemas require https)
const TIMEZONE = "America/Los_Angeles";
// Quote hold TTL: profile SHOULD 300s, MUST NOT exceed 900s.
// MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS is a test hook (test.mjs spawns a short-TTL instance
// to exercise hold expiry); values above the profile cap are clamped.
const QUOTE_TTL_MS = Math.min(900_000,
  Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS ?? 300_000) || 300_000));
const MAX_BODY_BYTES = 256 * 1024;
const MIN_LEAD_MS = 15 * 60_000; // declared minimum booking lead time
const FREE_CANCEL_MS = 2 * 3600_000; // free cancel/reschedule until 2h before start
const NO_SHOW_GRACE_MINUTES = 15;
const EVENT_RETENTION_DAYS = 30;
const MAX_LIVE_QUOTES_PER_IP = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP ?? 64) || 64);
// Cycle-18: global live-hold cap (was per-IP only, so distributed IPs could
// hold the whole slot calendar) + bounded retained-quote state (was
// unbounded maps swept in O(n) per quote: quadratic flood DoS).
const MAX_LIVE_QUOTES = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES ?? 512) || 512);
const MAX_RETAINED_QUOTES = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_STATE_MAX_QUOTES ?? 10_000) || 10_000);
const QUOTE_RETENTION_MS = Math.max(0, Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_RETENTION_MS ?? 3600_000) || 0);

// ---------------------------------------------------------------- catalog
// One source of truth for the human page and the agent capabilities.
// deposit_minor is captured on execute under the deposit plan and credited
// against price_minor; the late-cancel/no-show fee is 50% of the quoted
// price, fixed to an exact amount in each signed quote.
const services = [
  { service_id: "haircut", name: "Haircut", duration_minutes: 45, price_minor: 4500,
    deposit_minor: 2000, price_model: "fixed", bookable_online: true,
    provider_ids: ["provider_ada", "provider_mia"], location_id: "studio_downtown",
    party_size_max: 4, intake_fields: [] },
  { service_id: "consultation", name: "Consultation", duration_minutes: 60, price_minor: 9000,
    deposit_minor: 3000, price_model: "fixed", bookable_online: true,
    provider_ids: ["provider_ben"], location_id: "studio_downtown",
    party_size_max: 4, intake_fields: ["topic"] },
  { service_id: "deep_tissue_massage", name: "Deep Tissue Massage", duration_minutes: 60,
    price_minor: 11000, deposit_minor: 4000, price_model: "fixed", bookable_online: true,
    provider_ids: ["provider_mia", "provider_ben"], location_id: "studio_downtown",
    party_size_max: 2, intake_fields: ["pressure_preference"] },
  // Not bookable online: routed via appointment.request_quote (pending
  // human review) or appointment.request_handoff — the graceful-gaps rule.
  { service_id: "custom_styling", name: "Custom Event Styling", duration_minutes: 120,
    price_minor: 15000, deposit_minor: 6000, price_model: "quoted", bookable_online: false,
    provider_ids: ["provider_ada"], location_id: "studio_downtown",
    party_size_max: 4, intake_fields: ["event_type", "party_notes"] },
];
const byService = new Map(services.map((s) => [s.service_id, s]));
const providers = {
  provider_ada: { provider_id: "provider_ada", name: "Ada" },
  provider_ben: { provider_id: "provider_ben", name: "Ben" },
  provider_mia: { provider_id: "provider_mia", name: "Mia" },
};
const CATALOG_VERSION = "2026-12-20.1";
const CATALOG_UPDATED_AT = "2026-12-20T00:00:00Z";

// ------------------------------------------------------- protocol helpers
// Canonical JSON + signing per spec/CANONICALIZATION.md (JCS subset:
// sorted keys recursively, no whitespace, integers only in signed objects).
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
const sha256Hash = (value) => ({
  algorithm: "sha-256",
  value: createHash("sha256").update(canonical(value), "utf8").digest("hex"),
});
function commitmentHash(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return sha256Hash(rest);
}
// Closed hash objects (cycle 18): exactly {algorithm, value}; extras
// are unknown critical terms, never ignored.
const hashesEqual = (a, b) => {
  const closed = (h) => h && typeof h === "object" && !Array.isArray(h) &&
    Object.keys(h).length === 2 && "algorithm" in h && "value" in h;
  return Boolean(closed(a) && closed(b) && a.algorithm === "sha-256" &&
    b.algorithm === "sha-256" && typeof a.value === "string" && a.value === b.value);
};
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const money = (amount_minor) => ({ amount_minor, currency: "USD" });
const usd = (minor) => `$${(minor / 100).toFixed(2)}`;
const businessRef = { domain: DOMAIN, legal_name: LEGAL_NAME };
const problem = (status, category, code, message) => ({ status, category, code, message });

/** Reject non-canonical numbers / lone surrogates in request bodies. */
function canonicalSafeIssue(value, path = "body") {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) ? null
      : problem(400, "validation", "non_canonical_number",
        `${path} is not a safe integer; signed/hashed objects carry integers only.`);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          return problem(400, "validation", "non_canonical_string", `${path} contains a lone surrogate.`);
        }
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return problem(400, "validation", "non_canonical_string", `${path} contains a lone surrogate.`);
      }
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const issue = canonicalSafeIssue(value[i], `${path}[${i}]`);
      if (issue) return issue;
    }
    return null;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      const issue = canonicalSafeIssue(k, path) ?? canonicalSafeIssue(v, `${path}.${k}`);
      if (issue) return issue;
    }
  }
  return null;
}

// --- signing keys (docs/KEY-CUSTODY.md), seller pattern ------------------
// MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM overrides MERCHANT_AGENT_PROTOCOL_KEY_FILE; a named-but-absent key file
// is generated once (0600); neither => ephemeral dev key.
function keyFromPrivate(keyId, privateKey, meta = {}) {
  const publicKey = createPublicKey(privateKey);
  return { key_id: keyId, privateKey, public_key: publicKey.export({ format: "jwk" }).x,
    status: meta.status ?? "active", valid_from: meta.valid_from, valid_until: meta.valid_until,
    revoked_at: meta.revoked_at, revocation_reason: meta.revocation_reason, use: meta.use };
}
function parsePrivateKey(material, label) {
  const text = String(material).replace(/\\n/g, "\n").trim();
  try {
    return text.includes("BEGIN") ? createPrivateKey(text)
      : createPrivateKey({ key: Buffer.from(text, "base64"), format: "der", type: "pkcs8" });
  } catch { throw new Error(`${label}: private key material is not a valid Ed25519 PKCS8 PEM/DER key`); }
}
function loadKeySet() {
  const keyId = process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID ?? "northwind-2026-1";
  if (process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM) {
    const keys = [keyFromPrivate(keyId, parsePrivateKey(process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM, "appointments"),
      { valid_from: new Date().toISOString() })];
    return { keys, active: keys[0] };
  }
  const file = process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE;
  if (file) {
    if (!existsSync(file)) {
      const { privateKey } = generateKeyPairSync("ed25519");
      const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
      mkdirSync(dirname(resolve(file)), { recursive: true, mode: 0o700 });
      const tmp = `${file}.tmp-${process.pid}`;
      writeFileSync(tmp, JSON.stringify({ version: 1, keys: keys.map((k) => ({
        key_id: k.key_id, algorithm: "Ed25519", status: k.status, public_key: k.public_key,
        private_key_pem: k.privateKey.export({ format: "pem", type: "pkcs8" }),
        valid_from: k.valid_from,
      })) }, null, 2) + "\n", { mode: 0o600 });
      renameSync(tmp, file); chmodSync(file, 0o600);
      console.error(`[appointments] generated persistent signing key ${keyId} at ${file} (0600) — back it up, never commit it`);
      return { keys, active: keys[0] };
    }
    const mode = statSync(file).mode & 0o777;
    if (mode & 0o077) console.error(`[appointments] WARNING: key file ${file} mode ${mode.toString(8)} is group/world accessible; chmod 600`);
    const entries = JSON.parse(readFileSync(file, "utf8")).keys;
    if (!Array.isArray(entries) || !entries.length) throw new Error("appointments: key file has no keys[]");
    const keys = entries.map((e) => {
      if (e.private_key_pem) {
        const k = keyFromPrivate(e.key_id, parsePrivateKey(e.private_key_pem, "appointments"), e);
        if (e.public_key && e.public_key !== k.public_key) throw new Error(`appointments: public_key mismatch for ${e.key_id}`);
        return k;
      }
      return { key_id: e.key_id, privateKey: null, public_key: e.public_key, status: e.status ?? "retired",
        valid_from: e.valid_from, valid_until: e.valid_until,
        revoked_at: e.revoked_at, revocation_reason: e.revocation_reason, use: e.use };
    });
    for (const k of keys) {
      if (k.use !== undefined && !["discovery", "quote", "receipt", "event", "grant"].includes(k.use)) {
        throw new Error(`appointments: key ${k.key_id} has unknown use ${JSON.stringify(k.use)}`);
      }
    }
    const actives = keys.filter((k) => k.status === "active");
    if (actives.length !== 1 || !actives[0].privateKey) {
      throw new Error("appointments: exactly one active key with private material required");
    }
    // Single-signer server (cycle 23): refuse a purpose-restricted
    // active key rather than publishing it widened to all uses.
    if (actives[0].use !== undefined) {
      throw new Error(`appointments: active key ${actives[0].key_id} is restricted to use:${actives[0].use} but this server signs every document class with its single active key; remove use (all purposes) or deploy split signers`);
    }
    return { keys, active: actives[0] };
  }
  const { privateKey } = generateKeyPairSync("ed25519");
  console.error("[appointments] WARNING: ephemeral signing key (set MERCHANT_AGENT_PROTOCOL_KEY_FILE/MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM for persistence; see docs/KEY-CUSTODY.md)");
  const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
  return { keys, active: keys[0] };
}
const keySet = loadKeySet();
const key = keySet.active;
const publicSigningKeys = () => keySet.keys.map((k) => ({
  key_id: k.key_id, algorithm: "Ed25519", public_key: k.public_key, ...(k.use ? { use: k.use } : {}), status: k.status,
  ...(k.valid_from ? { valid_from: k.valid_from } : {}),
  ...(k.valid_until ? { valid_until: k.valid_until } : {}),
  ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}),
  ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
}));
function signDoc(doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: key.key_id, value, signed_at: new Date().toISOString() } };
}
// Verify through the shared strict verifier (identity/verify.mjs,
// CANONICALIZATION §2.1). `key` is a presented agent/principal key entry
// ({key_id, algorithm, public_key, status?}): signature key_id AND
// algorithm must equal the entry's, a presented status must be
// "active", and Ed25519/ES256/RS256 all verify under strict encodings
// (DER-form ES256 / PSS-as-RS256 refused). A bare public_key string is
// a legacy form whose algorithm the caller names (default Ed25519,
// never signature.algorithm alone).
function verifyDoc(doc, key, algorithm = "Ed25519") {
  if (key !== null && typeof key === "object") return verifyWithSigningKey(doc, key);
  const sig = doc?.signature;
  if (!sig || typeof sig !== "object" || typeof sig.key_id !== "string" || !sig.key_id) return false;
  return verifyDocument(doc, [{ key_id: sig.key_id, algorithm, public_key: key, status: "active" }]);
}

// ------------------------------------------------------------------- time
// All instants are stored as epoch ms; quote/receipt timestamps for the
// appointment itself are rendered in the business timezone with explicit
// offset (profile section 3), so "10:00" is unambiguous across DST.
const dtf = new Intl.DateTimeFormat("en-US", {
  timeZone: TIMEZONE, year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
function localParts(ms) {
  const parts = {};
  for (const p of dtf.formatToParts(new Date(ms))) {
    if (p.type !== "literal") parts[p.type] = Number(p.value);
  }
  return parts; // {year, month, day, hour, minute, second} in TIMEZONE
}
function tzOffsetMs(ms) {
  const p = localParts(ms);
  const asUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  return asUtc - Math.floor(ms / 1000) * 1000;
}
const pad = (n) => String(n).padStart(2, "0");
function formatInTz(ms) {
  const p = localParts(ms);
  const offset = tzOffsetMs(ms);
  const signChar = offset < 0 ? "-" : "+";
  const abs = Math.abs(offset);
  const frac = ms % 1000 ? `.${String(ms % 1000).padStart(3, "0")}` : "";
  return `${p.year}-${pad(p.month)}-${pad(p.day)}T${pad(p.hour)}:${pad(p.minute)}:${pad(p.second)}${frac}` +
    `${signChar}${pad(Math.floor(abs / 3600_000))}:${pad(Math.floor((abs % 3600_000) / 60_000))}`;
}
/** Epoch ms for a wall-clock time in TIMEZONE (iterates over DST offset). */
function localToMs(year, month, day, hour, minute) {
  let guess = Date.UTC(year, month - 1, day, hour, minute);
  for (let i = 0; i < 3; i++) guess = Date.UTC(year, month - 1, day, hour, minute) - tzOffsetMs(guess);
  return guess;
}
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
function parseDateTime(value) {
  if (typeof value !== "string" || !RFC3339_RE.test(value)) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

// ------------------------------------------------------------------ state
const quotes = new Map(); // quote_id -> {doc, meta, executed, expiredEventEmitted, ownerIp}
const quoteIdempotency = new Map(); // scoped quote key (cycle 20) -> {payload_hash, quote_id}
const approvals = new Map(); // approval_id -> approval as presented by the PA
const approvalNonces = new Set();
const approvalByQuote = new Map(); // quote_id -> approval_id (one approval per quote)
const consumedApprovals = new Set();
const paymentAuthorizationIds = new Set(); // one authorization = one commitment
const receipts = new Map(); // receipt_id -> {doc, booking_reference, kind}
const bookings = new Map(); // booking_reference -> booking record
const idempotency = new Map(); // scoped execute key (cycle 20) -> {payload_hash, receipt_id}
const eventsByBooking = new Map(); // booking_reference -> signed events (hash-chained)
const eventsByQuote = new Map(); // quote_id -> quote-subject events (quote.expired)
const receiptRequestNonces = new Map(); // nonceKey -> {action, receipt_id}
const disputes = new Map(); // Cycle 22: receipt_id -> {idempotency_key, bundle}
const quoteRequestIds = new WeakMap(); // signed quote doc -> quote_request_id (request_quote)
let eventSequence = 0;

function buildEvents(specs, booking) {
  const prior = eventsByBooking.get(booking.booking_reference) ?? [];
  let previous = prior[prior.length - 1];
  return specs.map((spec, index) => {
    const unsigned = {
      protocol_version: PROTOCOL_VERSION,
      event_id: randomUUID(),
      event_type: spec.eventType,
      occurred_at: new Date().toISOString(),
      sequence: eventSequence + index,
      actor: { type: "business", id: DOMAIN },
      subject: {
        quote_id: spec.quoteId ?? booking.quote_id,
        receipt_id: booking.original_receipt_id,
        capability_id: spec.capabilityId ?? "appointment.reserve",
        business: businessRef,
      },
      previous_event_hash: previous ? previous.event_hash : null,
      payload: spec.payload,
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(unsigned);
    previous = event;
    return event;
  });
}
function commitEvents(booking, events) {
  const prior = eventsByBooking.get(booking.booking_reference) ?? [];
  prior.push(...events);
  eventsByBooking.set(booking.booking_reference, prior);
  eventSequence += events.length;
}
/** Emit quote.expired exactly once for lapsed, unexecuted quotes, and
 *  evict lapsed unexecuted quotes past the retention grace (cycle-18:
 *  retained state is bounded; executed quotes/receipts are never evicted
 *  here, and the retained-quote cap in issueQuote refuses new work at
 *  capacity instead). */
function sweepExpiredQuotes(now = Date.now()) {
  for (const [quoteId, record] of quotes) {
    if (!record.executed && Date.parse(record.doc.expires_at) + QUOTE_RETENTION_MS <= now) {
      quotes.delete(quoteId);
      eventsByQuote.delete(quoteId);
      for (const [key, entry] of quoteIdempotency) {
        if (entry.quote_id === quoteId) quoteIdempotency.delete(key);
      }
    }
  }
  for (const record of quotes.values()) {
    if (record.executed || record.expiredEventEmitted) continue;
    if (Date.parse(record.doc.expires_at) > now) continue;
    record.expiredEventEmitted = true;
    const unsigned = {
      protocol_version: PROTOCOL_VERSION,
      event_id: randomUUID(),
      event_type: "quote.expired",
      occurred_at: new Date(now).toISOString(),
      sequence: eventSequence,
      actor: { type: "business", id: DOMAIN },
      subject: { quote_id: record.doc.quote_id, capability_id: record.doc.capability_id, business: businessRef },
      previous_event_hash: null,
      payload: { quote_id: record.doc.quote_id, expires_at: record.doc.expires_at },
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(unsigned);
    const prior = eventsByQuote.get(record.doc.quote_id) ?? [];
    prior.push(event);
    eventsByQuote.set(record.doc.quote_id, prior);
    eventSequence += 1;
  }
}

// ------------------------------------------------------------- slot logic
const overlaps = (aStart, aEnd, bStart, bEnd) => aStart < bEnd && bStart < aEnd;
/**
 * Is [startMs, endMs) free for providerId? Booked appointments and live
 * quote holds both occupy the slot. excludeBookingRef lets a reschedule
 * quote overlap the booking it is moving (the swap frees the original);
 * excludeQuoteId ignores the caller's own hold.
 */
function slotFree(providerId, startMs, endMs, { excludeBookingRef = null, excludeQuoteId = null } = {}) {
  const now = Date.now();
  for (const booking of bookings.values()) {
    if (booking.status !== "confirmed" || booking.provider_id !== providerId) continue;
    if (booking.booking_reference === excludeBookingRef) continue;
    if (overlaps(startMs, endMs, booking.starts_ms, booking.ends_ms)) return false;
  }
  for (const record of quotes.values()) {
    if (record.executed || !record.meta.slot) continue;
    if (record.doc.quote_id === excludeQuoteId) continue;
    if (Date.parse(record.doc.expires_at) <= now) continue; // hold lapsed
    const slot = record.meta.slot;
    if (slot.provider_id !== providerId) continue;
    if (overlaps(startMs, endMs, slot.starts_ms, slot.ends_ms)) return false;
  }
  return true;
}
const slotIdFor = (serviceId, providerId, startsMs) => `slot_${serviceId}_${providerId}_${startsMs}`;

// --------------------------------------------------------------- plumbing
const SUPPORTED_EXTENSIONS = ["io.github.jingyao1991.merchant-agent-protocol.reference", "io.github.jingyao1991.merchant-agent-protocol.appointments"];
function negotiateExtensions(req, res) {
  res.setHeader("merchant-agent-protocol-protocol-version", PROTOCOL_VERSION);
  // Cycle 18 (KNOWN-ISSUES #11): the request version header is read,
  // never silently downgraded. A present unsupported value refuses
  // before any route/state handling; absent means 0.1 in Draft 0.1.
  const versionHeader = req.headers["merchant-agent-protocol-protocol-version"];
  if (versionHeader !== undefined && String(versionHeader).trim() !== PROTOCOL_VERSION) {
    fail(res, 400, "validation", "unsupported_version",
      `Unsupported Merchant-Agent-Protocol-Protocol-Version; this business speaks ${PROTOCOL_VERSION}.`);
    return false;
  }
  const raw = req.headers["merchant-agent-protocol-extensions"];
  if (!raw) return true;
  const accepted = [];
  for (const part of String(raw).split(",")) {
    const [id, ...params] = part.trim().split(";").map((x) => x.trim());
    if (!id) continue;
    // Extension version params are checked (cycle 18): a known id at
    // an unsupported ;v= is treated as unknown — refused when
    // ;required, ignored (not accepted) otherwise.
    const versionParam = params.find((x) => x.startsWith("v="));
    if (SUPPORTED_EXTENSIONS.includes(id) &&
        (versionParam === undefined || versionParam === "v=1")) {
      accepted.push(id); continue;
    }
    if (params.includes("required")) {
      fail(res, 400, "validation", "unsupported_extension",
        `Required extension ${id} is not supported. Supported: ${SUPPORTED_EXTENSIONS.join(", ")}`);
      return false;
    }
  }
  if (accepted.length) res.setHeader("merchant-agent-protocol-extensions-accepted", accepted.join(", "));
  return true;
}
const NO_STORE_HEADERS = { "cache-control": "no-store", "referrer-policy": "no-referrer" };
function send(res, status, body, contentType = "application/json", headers = {}) {
  res.writeHead(status, { "content-type": contentType,
    "cache-control": "no-store", "referrer-policy": "no-referrer", ...headers });
  res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
}
/** Schema-shaped error (schemas/error.schema.json), sent unwrapped. */
function fail(res, status, category, code, message, fieldErrors, details) {
  send(res, status, {
    code: `merchant-agent-protocol.${category}.${code}`,
    category,
    message,
    retryable: category === "transient" || category === "capacity",
    http_status: status,
    ...(fieldErrors ? { field_errors: fieldErrors } : {}),
    ...(details ? { details } : {}),
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  });
}
const failProblem = (res, p) => fail(res, p.status, p.category, p.code, p.message);

// --- Cycle-17 R7: inbound rate limiting (declared limits, now enforced) --
// This example declared rate_limits it never enforced. Same bucket shape
// as reference/seller/gateway: per-IP by route class (read/quote/write)
// in the router, plus signed-write buckets after approval signature
// verification -- per-(IP+agent-key) pair, per-agent-key, and per-IP
// across all verified keys, so rotating free keypairs from one address
// cannot multiply the signed-write allowance (Sybil). Bucket maps are
// bounded and fail closed at capacity. X-Forwarded-For is honoured only
// with MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY=1.
function envInt(name, fallback, min = 0) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}
const rateConfig = (name, limit, burst) => ({
  limit: Math.max(1, envInt(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${name}_PER_MINUTE`, limit, 1)),
  burst: Math.max(1, envInt(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${name}_BURST`, burst, 1)),
});
const RATE_LIMITS = {
  read: rateConfig("READ", 600, 120),
  quote: rateConfig("QUOTE", 120, 30),
  write: rateConfig("WRITE", 600, 120),
  agent: rateConfig("AGENT", 120, 30),
  agent_ip: rateConfig("AGENT_IP", 120, 30),
  signed_ip: rateConfig("SIGNED_IP", 240, 60),
};
const RATE_MAX_BUCKETS = Math.max(16, envInt("MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_MAX_BUCKETS", 10_000, 16));
const RATE_TRUST_PROXY = process.env.MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY === "1";
function createTokenBucketLimiter(cfg) {
  const capacity = cfg.burst;
  const refillPerMs = cfg.limit / 60_000;
  const buckets = new Map();
  const refill = (b) => {
    const now = Date.now();
    b.tokens = Math.min(capacity, b.tokens + Math.max(0, now - b.updatedAt) * refillPerMs);
    b.updatedAt = now;
    return b;
  };
  return {
    acquire(key) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= RATE_MAX_BUCKETS) {
          for (const [k, v] of buckets) if (refill(v).tokens >= capacity) buckets.delete(k);
        }
        if (buckets.size >= RATE_MAX_BUCKETS) {
          return { allowed: false, reason: "capacity", retryAfterMs: 1000 };
        }
        b = { tokens: capacity, updatedAt: Date.now() };
        buckets.set(key, b);
      }
      refill(b);
      if (b.tokens < 1) {
        return { allowed: false, reason: "rate",
          retryAfterMs: Math.max(1, Math.ceil((1 - b.tokens) / refillPerMs)) };
      }
      b.tokens -= 1;
      return { allowed: true };
    },
  };
}
const inboundLimiters = {
  read: createTokenBucketLimiter(RATE_LIMITS.read),
  quote: createTokenBucketLimiter(RATE_LIMITS.quote),
  write: createTokenBucketLimiter(RATE_LIMITS.write),
};
const agentLimiter = createTokenBucketLimiter(RATE_LIMITS.agent);
const agentIpLimiter = createTokenBucketLimiter(RATE_LIMITS.agent_ip);
const signedIpLimiter = createTokenBucketLimiter(RATE_LIMITS.signed_ip);
// Bucket key for every per-IP brake (cycle 20): IPv4 exact, IPv6 /64
// prefix -- rotating host addresses inside one /64 (privacy addresses
// included) must not mint fresh buckets. Never the raw peer address:
// trusted-proxy/SSRF decisions keep exact addresses elsewhere.
function clientIpBucket(req) {
  if (RATE_TRUST_PROXY) {
    const first = String(req.headers["x-forwarded-for"] ?? "").split(",").at(-1).trim();
    if (isIP(first)) return rateLimitBucketKey(first);
  }
  return rateLimitBucketKey(req.socket.remoteAddress ?? "unknown");
}
function rateLimited(res, denial, scope, cfg) {
  const retryAfterSeconds = Math.max(1, Math.ceil(denial.retryAfterMs / 1000));
  send(res, 429, {
    code: "merchant-agent-protocol.policy.rate_limited",
    category: "policy",
    message: `Rate limit exceeded (${scope}: ${cfg.limit}/minute, burst ${cfg.burst}); retry after ${retryAfterSeconds}s.`,
    retryable: true,
    retry_after_seconds: retryAfterSeconds,
    http_status: 429,
    details: { limit_scope: scope, limit_per_minute: cfg.limit, burst: cfg.burst, reason: denial.reason },
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, "application/json", { "retry-after": String(retryAfterSeconds) });
}
function consumeToken(limiter, key) {
  const grant = limiter.acquire(key);
  return grant.allowed ? null : grant;
}
function inboundRateLimited(req, res, pathname) {
  if (pathname === "/health") return false;
  const cls = req.method === "POST" &&
      (pathname.endsWith("/merchant-agent-protocol/actions/quote") ||
       pathname.startsWith("/merchant-agent-protocol/capabilities/")) ? "quote"
    : req.method === "GET" || req.method === "HEAD" ? "read" : "write";
  const denial = consumeToken(inboundLimiters[cls], clientIpBucket(req));
  if (!denial) return false;
  rateLimited(res, denial, `${cls}_per_ip`, RATE_LIMITS[cls]);
  return true;
}
function agentRateLimited(req, res, agentPublicKey) {
  const keyHash = createHash("sha256").update(agentPublicKey).digest("hex");
  const ip = clientIpBucket(req);
  const byPair = consumeToken(agentIpLimiter, `${ip}|${keyHash}`);
  if (byPair) { rateLimited(res, byPair, "signed_write_per_ip_agent", RATE_LIMITS.agent_ip); return true; }
  const byAgent = consumeToken(agentLimiter, keyHash);
  if (byAgent) { rateLimited(res, byAgent, "signed_write_per_agent", RATE_LIMITS.agent); return true; }
  const byIp = consumeToken(signedIpLimiter, ip);
  if (byIp) { rateLimited(res, byIp, "signed_write_per_ip", RATE_LIMITS.signed_ip); return true; }
  return false;
}
// --- Cycle-18 abuse tiers (KNOWN-ISSUES #14) -------------------------------
// A quote is a hold on scarce inventory/slots, and quote requests were
// unsigned: the only brakes were per-IP buckets/caps, so a distributed
// flooder (many IPs, each under its cap) could exhaust the global hold
// budget / slot calendar and deny legitimate agents, at zero identity
// cost. Now two declared tiers (discovery policies.abuse_policy):
//   unsigned  - still accepted (discovery/first contact stays open), but
//               a smaller per-IP live-hold cap, a shorter hold TTL, and
//               a global sub-budget (default 80% of live holds) so an
//               unsigned flood can never consume the whole budget;
//   signed    - proof-of-possession quote request: agent_signing_key +
//               quote_request {nonce, requested_at, audience, signature}
//               over canonical {capability_id, parameters, nonce,
//               requested_at, audience}. Full TTL, per-agent live-hold
//               cap, access to the reserved global headroom. A claimed
//               signed tier that does not verify is REJECTED, never
//               silently downgraded (downgrade would mask replay/bugs).
//               Nonces are single-use per agent key (bounded map, recorded
//               only after the signature verifies, so unsigned junk
//               cannot fill it); audience binds the request to this
//               business, so a captured request cannot be replayed at
//               another business to burn that agent's hold budget.
// Contention adaptation: when live holds and distinct source IPs both
// pass declared thresholds (flood posture, not one busy agent), the
// unsigned per-IP cap and TTL halve (floors apply); signed terms are
// unchanged. Legitimate agents sign (SDKs do by default) and are
// unaffected; Sybil keys are still bounded per-IP across all keys and
// by the unsigned sub-budget until they actually transact.
// Cycle-20 (KNOWN-ISSUES #14): hold budgets are resource-weighted
// units (identity/rate-limit.mjs quoteHoldWeight: quantity / slot
// duration x party / catalog price), not quote counts, and per-IP
// brakes bucket IPv6 by /64. Caps below are weighted units; a light
// hold weighs 1, so light traffic is unchanged. The signed per-agent
// default rises 16 -> 64 units so one legitimately heavy signed hold
// (e.g. quantity 20) is not permanently over budget.
const MAX_LIVE_UNSIGNED_QUOTES_PER_IP = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP", 8, 1));
const MAX_LIVE_SIGNED_QUOTES_PER_AGENT = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT", 64, 1));
const UNSIGNED_QUOTE_TTL_MS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_UNSIGNED_QUOTE_TTL_MS", 300_000, 1));
const UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT = Math.min(100, Math.max(1,
  envInt("MERCHANT_AGENT_PROTOCOL_UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT", 80, 1)));
const QUOTE_CONTENTION_LIVE_HOLDS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_LIVE_HOLDS", 64, 1));
const QUOTE_CONTENTION_SOURCE_IPS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_SOURCE_IPS", 16, 1));
const QUOTE_REQUEST_MAX_SKEW_MS = 5 * 60_000;
const quoteOwnerAgent = new Map(); // quote_id -> sha256(agent public_key), signed tier only
const quoteRequestNonces = new Map(); // `${agentKeyHash}|${nonce}` -> expiry ms
const abusePolicyDeclaration = () => ({
  signed_quote_requests: "optional",
  unsigned_live_holds_per_ip: Math.min(MAX_LIVE_QUOTES_PER_IP, MAX_LIVE_UNSIGNED_QUOTES_PER_IP),
  signed_live_holds_per_agent: MAX_LIVE_SIGNED_QUOTES_PER_AGENT,
  unsigned_hold_ttl_seconds: Math.round(Math.min(QUOTE_TTL_MS, UNSIGNED_QUOTE_TTL_MS) / 1000),
  signed_hold_ttl_seconds: Math.round(QUOTE_TTL_MS / 1000),
  unsigned_global_hold_percent: UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT,
  contention_adaptive: true,
  hold_weighting: "resource",
});
/** Resolve the abuse tier of a quote request. Returns {tier, agentKeyHash}
 *  or {error:{status,category,code,message}}. Unsigned = neither field
 *  present; a partial/invalid signed claim is an error, not a downgrade. */
function quoteRequestTier(body, capabilityId, parameters, audience) {
  const hasKey = body.agent_signing_key !== undefined;
  const hasRequest = body.quote_request !== undefined;
  if (!hasKey && !hasRequest) return { tier: "unsigned", agentKeyHash: null };
  const invalid = (message) => ({ error: { status: 403, category: "validation",
    code: "invalid_quote_request_signature", message } });
  const key = body.agent_signing_key;
  const request = body.quote_request;
  const closedKeys = (obj, allowed) => isPlainObject(obj) &&
    Object.keys(obj).every((k) => allowed.includes(k));
  if (!hasKey || !hasRequest || !isPlainObject(key) || !isPlainObject(request) ||
      !closedKeys(key, ["key_id", "algorithm", "public_key", "status"]) ||
      !closedKeys(request, ["nonce", "requested_at", "audience", "signature"]) ||
      !closedKeys(request.signature, ["algorithm", "key_id", "value", "signed_at"]) ||
      typeof key.key_id !== "string" || !key.key_id ||
      !SIGNING_ALGORITHMS.includes(key.algorithm) ||
      typeof key.public_key !== "string" || !key.public_key ||
      (key.status !== undefined && key.status !== "active") ||
      typeof request.nonce !== "string" || !/^[!-~]{16,128}$/.test(request.nonce) ||
      typeof request.requested_at !== "string" ||
      request.audience !== audience ||
      !isPlainObject(request.signature) ||
      request.signature.key_id !== key.key_id ||
      request.signature.algorithm !== key.algorithm ||
      typeof request.signature.value !== "string") {
    return invalid("Signed quote request requires agent_signing_key {key_id, algorithm, public_key} and quote_request {nonce, requested_at, audience, signature} naming this business as audience; unsigned requests omit both fields.");
  }
  const requestedMs = Date.parse(request.requested_at);
  if (!Number.isFinite(requestedMs) || Math.abs(Date.now() - requestedMs) > QUOTE_REQUEST_MAX_SKEW_MS) {
    return invalid("quote_request.requested_at must be within 5 minutes of server time.");
  }
  const signedObject = { capability_id: capabilityId, parameters,
    nonce: request.nonce, requested_at: request.requested_at,
    audience: request.audience, signature: request.signature };
  if (!verifyDoc(signedObject, key.public_key, key.algorithm)) {
    return invalid("quote_request signature does not verify against agent_signing_key over {capability_id, parameters, nonce, requested_at, audience}.");
  }
  const agentKeyHash = createHash("sha256").update(key.public_key).digest("hex");
  const nonceKey = `${audience}|${agentKeyHash}|${request.nonce}`;
  const now = Date.now();
  for (const [k, expiry] of quoteRequestNonces) {
    if (expiry <= now) quoteRequestNonces.delete(k);
  }
  if (quoteRequestNonces.has(nonceKey)) {
    return { error: { status: 409, category: "consent", code: "nonce_replay",
      message: "quote_request nonce was already used by this agent key; signed quote requests are single-use." } };
  }
  if (quoteRequestNonces.size >= RATE_MAX_BUCKETS) {
    return { error: { status: 429, category: "capacity", code: "state_capacity_exceeded",
      message: "Signed quote-request nonce state is at capacity; retry later or send an unsigned request." } };
  }
  quoteRequestNonces.set(nonceKey, requestedMs + QUOTE_REQUEST_MAX_SKEW_MS);
  return { tier: "signed", agentKeyHash };
}
/** Hold admission under the abuse tiers. Counts are live (unexpired,
 *  unexecuted) holds; quotes with no recorded owner (replayed state)
 *  count as unsigned. Returns {denial:{resource,limit}|null, ttlMs,
 *  contention}. */
function abuseHoldTerms({ tier, weight = 1, liveQuotes, liveUnsignedQuotes, liveQuotesForIp,
    liveUnsignedForIp, liveForAgent, distinctSourceIps, globalCap }) {
  // Cycle-20: every count below is weighted units (quoteHoldWeight),
  // not quotes, and admission is live + weight <= cap -- so the signed
  // reserve and the unsigned sub-budget are resource budgets, and one
  // heavy hold cannot spend them at the light-hold price.
  const w = Math.max(1, Math.floor(weight) || 1);
  const contention = liveQuotes >= QUOTE_CONTENTION_LIVE_HOLDS &&
    distinctSourceIps >= QUOTE_CONTENTION_SOURCE_IPS;
  if (tier === "unsigned") {
    let perIpCap = Math.min(MAX_LIVE_QUOTES_PER_IP, MAX_LIVE_UNSIGNED_QUOTES_PER_IP);
    if (contention) perIpCap = Math.max(1, Math.floor(perIpCap / 2));
    if (liveUnsignedForIp + w > perIpCap) {
      return { denial: { resource: "live_unsigned_quotes_per_ip", limit: perIpCap }, ttlMs: 0, contention, weight: w };
    }
    const unsignedGlobalCap = Math.max(1, Math.floor(globalCap * UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT / 100));
    if (liveUnsignedQuotes + w > unsignedGlobalCap) {
      return { denial: { resource: "live_unsigned_quotes", limit: unsignedGlobalCap }, ttlMs: 0, contention, weight: w };
    }
    let ttlMs = Math.min(QUOTE_TTL_MS, UNSIGNED_QUOTE_TTL_MS);
    if (contention) ttlMs = Math.max(1, Math.floor(ttlMs / 2));
    if (liveQuotes + w > globalCap) {
      return { denial: { resource: "live_quotes", limit: globalCap }, ttlMs: 0, contention, weight: w };
    }
    return { denial: null, ttlMs, contention, weight: w };
  }
  if (liveForAgent + w > MAX_LIVE_SIGNED_QUOTES_PER_AGENT) {
    return { denial: { resource: "live_signed_quotes_per_agent", limit: MAX_LIVE_SIGNED_QUOTES_PER_AGENT }, ttlMs: 0, contention, weight: w };
  }
  if (liveQuotesForIp + w > MAX_LIVE_QUOTES_PER_IP) {
    return { denial: { resource: "live_quotes_per_ip", limit: MAX_LIVE_QUOTES_PER_IP }, ttlMs: 0, contention, weight: w };
  }
  if (liveQuotes + w > globalCap) {
    return { denial: { resource: "live_quotes", limit: globalCap }, ttlMs: 0, contention, weight: w };
  }
  return { denial: null, ttlMs: QUOTE_TTL_MS, contention, weight: w };
}

class RequestError extends Error {
  constructor(status, category, code, message) {
    super(message);
    this.status = status; this.category = category; this.code = code;
  }
}
async function readJson(req) {
  // CSRF guard: a browser Origin, when present, must be same-host.
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let sameHost = false;
    try {
      const parsed = new URL(origin);
      sameHost = (parsed.protocol === "http:" || parsed.protocol === "https:") &&
        !!req.headers.host && parsed.host.toLowerCase() === String(req.headers.host).toLowerCase();
    } catch { sameHost = false; }
    if (!sameHost) throw new RequestError(403, "policy", "cross_origin_request",
      "Origin header does not match Host; cross-origin requests are refused.");
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) throw new RequestError(413, "validation", "body_too_large",
      `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    chunks.push(chunk);
  }
  if (total === 0) return {};
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") throw new RequestError(415, "validation",
    "unsupported_content_type", "Request body must be application/json.");
  let parsed;
  try {
    // Duplicate keys at any depth reject before canonicalization
    // (KNOWN-ISSUES #9); malformed JSON keeps invalid_json.
    parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8"));
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) throw new RequestError(400, "validation", "duplicate_keys",
      `Request body contains duplicate JSON object key ${JSON.stringify(err.key)}; duplicate keys are rejected.`);
    throw new RequestError(400, "validation", "invalid_json", "Request body is not valid JSON.");
  }
  if (!isPlainObject(parsed)) throw new RequestError(400, "validation", "invalid_json",
    "Request body must be a JSON object.");
  return parsed;
}
function protocolVersionIssue(body) {
  if (body.protocol_version !== undefined && body.protocol_version !== PROTOCOL_VERSION) {
    return problem(400, "validation", "unsupported_version",
      `protocol_version ${String(body.protocol_version)} is not supported; this business speaks ${PROTOCOL_VERSION}.`);
  }
  return null;
}
/** Strict parameter shape: only declared fields (data minimization). */
function parametersIssue(params, allowed) {
  if (!isPlainObject(params)) return problem(400, "validation", "invalid_parameters", "parameters must be an object.");
  const canonicalIssue = canonicalSafeIssue(params, "parameters");
  if (canonicalIssue) return canonicalIssue;
  for (const field of Object.keys(params)) {
    if (!allowed.includes(field)) {
      return problem(400, "validation", "unknown_parameter",
        `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  return null;
}

// -------------------------------------------------------------- discovery
const CAPABILITY_SEMANTIC_FIELDS = [
  "capability_id", "version", "action_type", "business", "input_schema",
  "output_schema", "pricing", "commitment", "approval_requirement",
  "data_required", "idempotency", "scopes", "vertical_profiles",
  "error_codes", "deprecated", "deprecation_date",
];
function capabilityHash(capability) {
  const projection = Object.fromEntries(
    CAPABILITY_SEMANTIC_FIELDS.filter((k) => capability[k] !== undefined)
      .map((k) => [k, capability[k]]));
  return sha256Hash(projection);
}
function capabilityBinding(capabilityId) {
  const cap = capabilities().capabilities.find((c) => c.capability_id === capabilityId);
  return { capability_version: String(cap?.version ?? "0.1.0"),
    capability_hash: cap?.capability_hash ?? capabilityHash(cap ?? {}) };
}

const DATA_PSEUDONYMOUS = {
  field: "user.pseudonymous_id", purpose: "Identify the booking without raw user identity",
  required: true, retention_days: 90,
};
const DATA_EMAIL_OPTIONAL = {
  field: "contact.email", purpose: "Optional appointment reminders and change notices",
  required: false, retention_days: 90,
};
const HOLD_SECONDS = Math.round(QUOTE_TTL_MS / 1000);
const CANCEL_POLICY_TEXT =
  "Free cancellation or reschedule until 2 hours before start with a full refund of amounts " +
  "captured. After that, a late-cancel/no-show fee of 50% of the quoted price applies, fixed " +
  "to an exact amount in the signed quote.";
const REFUND_POLICY = "Refunds go to the original payment method within 5 business days; " +
  "cancellation inside the free-cancel window auto-approves a full refund of amounts captured.";

const moneySchema = {
  type: "object", additionalProperties: false,
  properties: { amount_minor: { type: "integer", minimum: 0 }, currency: { type: "string", pattern: "^[A-Z]{3}$" } },
  required: ["amount_minor", "currency"],
};
const scopeFor = (id, change, reversibility, personal_data) => [{ id, change, reversibility, personal_data }];
function capabilityBase(id, actionType, title, description, scopes) {
  return {
    capability_id: id, version: "0.1.0", action_type: actionType, title, description,
    business: businessRef, vertical_profiles: ["appointments"], scopes,
    rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
    sla: { response_time_ms_p95: 2000, availability_percent: 99 },
  };
}
function capabilityDefinitions() {
  const bookableIds = services.filter((s) => s.bookable_online).map((s) => s.service_id);
  const allIds = services.map((s) => s.service_id);
  return [
    {
      // Listed first: the transactable capability the conformance
      // validator quotes (it picks the first reserve capability and uses
      // example_input; starts_at is replaced with a future instant).
      ...capabilityBase("appointment.reserve", "reserve", "Reserve an appointment",
        "Reserve an appointment slot. The signed quote is binding until expiry, holds the slot, " +
        "and states the exact deposit, balance, late-cancel and no-show fees, and amount_cap worst case.",
        scopeFor("appointments.create", "write", "reversible_with_fee", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["service_id", "starts_at"],
        properties: {
          service_id: { type: "string", enum: bookableIds },
          starts_at: { type: "string", format: "date-time" },
          slot_id: { type: "string" },
          provider_id: { type: "string", enum: Object.keys(providers) },
          location_id: { type: "string", enum: ["studio_downtown"] },
          party_size: { type: "integer", minimum: 1, maximum: 4 },
          payment_plan: { type: "string", enum: ["deposit", "full"],
            description: "deposit (default): deposit captured on execute, balance at the appointment. full: whole price captured on execute. Either way amount_cap is the full price." },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false,
        required: ["booking_reference", "service_id", "starts_at"],
        properties: {
          booking_reference: { type: "string" }, service_id: { type: "string" },
          starts_at: { type: "string", format: "date-time" },
          ends_at: { type: "string", format: "date-time" }, timezone: { type: "string" },
        },
      },
      pricing: { model: "quoted", currency: "USD",
        notes: "Exact price, deposit, and fees are fixed in the signed quote; deposit is credited against the price." },
      commitment: { binding_quote: true, hold_duration_seconds: HOLD_SECONDS, cancellation_policy: CANCEL_POLICY_TEXT },
      approval_requirement: "user_approval",
      data_required: [DATA_PSEUDONYMOUS, DATA_EMAIL_OPTIONAL],
      idempotency: { required: true, key_ttl_seconds: 86400 },
      error_codes: ["merchant-agent-protocol.validation.unknown_service", "merchant-agent-protocol.validation.invalid_starts_at",
        "merchant-agent-protocol.capacity.slot_unavailable", "merchant-agent-protocol.consent.commitment_hash_mismatch",
        "merchant-agent-protocol.payment.payment_authorization_invalid"],
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": {
        example_input: { service_id: "haircut", starts_at: "2026-12-22T10:00:00-08:00", party_size: 1, payment_plan: "full" },
      } },
    },
    {
      ...capabilityBase("appointment.list_services", "search", "List services",
        "Public service catalog: ids, durations, indicative prices, intake requirements. " +
        "Indicative prices never bind; only a signed quote does. No user data required.",
        scopeFor("appointments.read", "read", "fully_reversible", "none")),
      input_schema: {
        type: "object", additionalProperties: false,
        properties: { location_id: { type: "string" }, provider_id: { type: "string" }, category: { type: "string" } },
      },
      output_schema: {
        type: "object", additionalProperties: false, required: ["services", "updated_at"],
        properties: {
          services: { type: "array", items: { type: "object" } },
          catalog_version: { type: "string" }, updated_at: { type: "string", format: "date-time" },
        },
      },
      pricing: { model: "free", notes: "Catalog is public and never charged." },
      commitment: { binding_quote: false, hold_duration_seconds: null,
        cancellation_policy: "Not applicable: catalog creates no booking or hold." },
      approval_requirement: "none",
      data_required: [],
      idempotency: { required: false },
      error_codes: ["merchant-agent-protocol.validation.unknown_parameter"],
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { example_input: {} } },
    },
    {
      ...capabilityBase("appointment.search_availability", "search", "Search appointment availability",
        "Bookable slots for a service in a time window. Indicative only: search holds nothing " +
        "and binds no price; only a signed reserve quote does. No user data required.",
        scopeFor("appointments.read", "read", "fully_reversible", "none")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["service_id", "window_start", "window_end"],
        properties: {
          service_id: { type: "string", enum: allIds },
          window_start: { type: "string", format: "date-time" },
          window_end: { type: "string", format: "date-time" },
          party_size: { type: "integer", minimum: 1, maximum: 4 },
          provider_id: { type: "string", enum: Object.keys(providers) },
          location_id: { type: "string", enum: ["studio_downtown"] },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false, required: ["slots", "searched_at"],
        properties: {
          slots: { type: "array", items: {
            type: "object", additionalProperties: false,
            required: ["slot_id", "service_id", "starts_at", "ends_at", "timezone"],
            properties: {
              slot_id: { type: "string" }, service_id: { type: "string" },
              provider_id: { type: "string" }, location_id: { type: "string" },
              starts_at: { type: "string", format: "date-time" },
              ends_at: { type: "string", format: "date-time" },
              timezone: { type: "string" }, party_size_max: { type: "integer", minimum: 1 },
              indicative_price: moneySchema,
            },
          } },
          searched_at: { type: "string", format: "date-time" },
        },
      },
      pricing: { model: "free", notes: "Availability search is never charged and creates no commitment." },
      commitment: { binding_quote: false, hold_duration_seconds: null,
        cancellation_policy: "Not applicable: search creates no booking or hold." },
      approval_requirement: "none",
      data_required: [],
      idempotency: { required: false },
      error_codes: ["merchant-agent-protocol.validation.unknown_service", "merchant-agent-protocol.validation.invalid_window"],
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": {
        example_input: { service_id: "haircut", window_start: "2026-12-22T00:00:00-08:00",
          window_end: "2026-12-22T23:59:59-08:00", party_size: 1 },
      } },
    },
    {
      ...capabilityBase("appointment.reschedule", "modify", "Reschedule an appointment",
        "Move a booking to a new slot via a new Quote -> Approve -> Execute cycle. The new slot " +
        "is held by the quote; the original is released only after execution, so a failed or " +
        "abandoned reschedule leaves the original booking intact. Same booking_reference. " +
        "The quote request must be signed by the booking owner's agent key (cycle 20): " +
        "receipt_id alone discloses nothing.",
        scopeFor("appointments.modify", "write", "reversible_with_fee", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["receipt_id", "new_starts_at"],
        properties: {
          receipt_id: { type: "string", format: "uuid" },
          booking_reference: { type: "string" },
          new_starts_at: { type: "string", format: "date-time" },
          new_slot_id: { type: "string" },
          provider_id: { type: "string", enum: Object.keys(providers) },
          location_id: { type: "string", enum: ["studio_downtown"] },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false,
        required: ["booking_reference", "previous_starts_at", "starts_at", "price_delta"],
        properties: {
          booking_reference: { type: "string" },
          previous_starts_at: { type: "string", format: "date-time" },
          starts_at: { type: "string", format: "date-time" },
          ends_at: { type: "string", format: "date-time" },
          price_delta: moneySchema,
        },
      },
      pricing: { model: "quoted", currency: "USD",
        notes: "Quote states the exact price delta (may be zero) and any late reschedule fee before approval." },
      commitment: { binding_quote: true, hold_duration_seconds: HOLD_SECONDS,
        cancellation_policy: "Rescheduling inside the free-cancel window is free; later reschedules " +
          "carry the late-cancel fee declared in the original quote, restated exactly in the reschedule quote." },
      approval_requirement: "user_approval",
      data_required: [DATA_PSEUDONYMOUS],
      idempotency: { required: true, key_ttl_seconds: 86400 },
      error_codes: ["merchant-agent-protocol.validation.unknown_receipt", "merchant-agent-protocol.policy.receipt_not_owned",
        "merchant-agent-protocol.consent.receipt_ownership_required",
        "merchant-agent-protocol.capacity.slot_unavailable", "merchant-agent-protocol.consent.commitment_hash_mismatch"],
    },
    {
      ...capabilityBase("appointment.cancel", "cancel", "Cancel an appointment",
        "Cancel via Quote -> Approve -> Execute so the exact refund and exact fee are approved " +
        "before anything is captured or refunded. The fee never exceeds what the original " +
        "booking quote declared. Cancelling an already-cancelled booking returns the original " +
        "cancellation receipt. The quote request must be signed by the booking owner's agent " +
        "key (cycle 20): receipt_id alone discloses nothing.",
        scopeFor("appointments.cancel", "destructive", "time_limited", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["receipt_id"],
        properties: {
          receipt_id: { type: "string", format: "uuid" },
          booking_reference: { type: "string" },
          reason_code: { type: "string", enum: ["user_request", "schedule_change", "illness", "other"] },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false,
        required: ["booking_reference", "status", "refund", "fee_charged"],
        properties: {
          booking_reference: { type: "string" }, status: { type: "string" },
          refund: moneySchema, fee_charged: moneySchema,
        },
      },
      pricing: { model: "quoted", currency: "USD",
        notes: "No charge beyond the fee declared in the original quote; exact refund/fee fixed in the cancellation quote." },
      commitment: { binding_quote: true, hold_duration_seconds: null, cancellation_policy: CANCEL_POLICY_TEXT },
      approval_requirement: "user_approval",
      data_required: [DATA_PSEUDONYMOUS],
      idempotency: { required: true, key_ttl_seconds: 86400 },
      error_codes: ["merchant-agent-protocol.validation.unknown_receipt", "merchant-agent-protocol.policy.receipt_not_owned",
        "merchant-agent-protocol.consent.receipt_ownership_required",
        "merchant-agent-protocol.consent.commitment_hash_mismatch"],
    },
    {
      ...capabilityBase("appointment.status", "support", "Appointment status",
        "Current booking status, service, start/end, timezone, and signed lifecycle events. " +
        "Authenticated: the requester must prove ownership of the booking (signed ownership " +
        "request, same approver/agent key as the booking approval).",
        scopeFor("appointments.read", "read", "fully_reversible", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["receipt_id"],
        properties: {
          receipt_id: { type: "string", format: "uuid" },
          booking_reference: { type: "string" },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false, required: ["booking_reference", "status", "starts_at"],
        properties: {
          booking_reference: { type: "string" }, status: { type: "string" },
          service_id: { type: "string" },
          starts_at: { type: "string", format: "date-time" },
          ends_at: { type: "string", format: "date-time" }, timezone: { type: "string" },
        },
      },
      pricing: { model: "free", notes: "Status queries are never charged." },
      commitment: { binding_quote: false, hold_duration_seconds: null,
        cancellation_policy: "Not applicable: status is read-only." },
      approval_requirement: "none",
      data_required: [DATA_PSEUDONYMOUS],
      idempotency: { required: false },
      error_codes: ["merchant-agent-protocol.validation.unknown_receipt", "merchant-agent-protocol.policy.receipt_not_owned"],
    },
    {
      ...capabilityBase("appointment.request_quote", "quote", "Request a quote",
        "For custom/intake services, or a preferred window: returns quote_issued (a normal " +
        "binding Merchant Agent Protocol quote; nothing is booked or charged until its exact commitment_hash is " +
        "approved), pending_review with respond_by, or refused with alternatives.",
        scopeFor("appointments.create", "write", "reversible_with_fee", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["service_id"],
        properties: {
          service_id: { type: "string", enum: allIds },
          description: { type: "string" },
          preferred_window_start: { type: "string", format: "date-time" },
          preferred_window_end: { type: "string", format: "date-time" },
          location_id: { type: "string", enum: ["studio_downtown"] },
          provider_id: { type: "string", enum: Object.keys(providers) },
          party_size: { type: "integer", minimum: 1, maximum: 4 },
          payment_plan: { type: "string", enum: ["deposit", "full"] },
          intake: { type: "object", description: "Declared intake fields only, per list_services." },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false, required: ["quote_request_id", "status"],
        properties: {
          quote_request_id: { type: "string" }, status: { type: "string" },
          quote_id: { type: "string", format: "uuid" },
          quote: { type: "object" },
          respond_by: { type: "string", format: "date-time" },
          refusal_reason: { type: "string" },
          alternatives: { type: "array", items: { type: "string" } },
        },
      },
      pricing: { model: "quoted", currency: "USD",
        notes: "Exact price, deposit, and fees are fixed in the signed quote; deposit is credited against the price." },
      commitment: { binding_quote: true, hold_duration_seconds: HOLD_SECONDS, cancellation_policy: CANCEL_POLICY_TEXT },
      approval_requirement: "user_approval",
      data_required: [DATA_PSEUDONYMOUS, DATA_EMAIL_OPTIONAL],
      idempotency: { required: true, key_ttl_seconds: 86400 },
      error_codes: ["merchant-agent-protocol.validation.unknown_service", "merchant-agent-protocol.validation.unknown_intake_field",
        "merchant-agent-protocol.capacity.slot_unavailable"],
    },
    {
      ...capabilityBase("appointment.request_handoff", "support", "Request a human handoff",
        "Hand the conversation to a human. Returns a ticket, the disclosed participant kind, " +
        "and a realistic callback window. Handoff never expands consent: commitments still go " +
        "through Quote -> Approve -> Execute.",
        scopeFor("messages.send", "write", "irreversible", "pseudonymous")),
      input_schema: {
        type: "object", additionalProperties: false, required: ["reason_code"],
        properties: {
          reason_code: { type: "string", enum: ["user_request", "complex_booking", "complaint", "accessibility", "other"] },
          receipt_id: { type: "string", format: "uuid" },
          booking_reference: { type: "string" },
          preferred_contact: { type: "string", enum: ["email", "phone"] },
          summary: { type: "string" },
          pseudonymous_id: { type: "string" },
        },
      },
      output_schema: {
        type: "object", additionalProperties: false, required: ["ticket_id", "status", "participant"],
        properties: {
          ticket_id: { type: "string" }, status: { type: "string" },
          callback_window: { type: "object" }, participant: { type: "object" },
        },
      },
      pricing: { model: "free", notes: "Handoff is never charged." },
      commitment: { binding_quote: false, hold_duration_seconds: null,
        cancellation_policy: "Not applicable: handoff creates no booking." },
      approval_requirement: "none",
      data_required: [DATA_PSEUDONYMOUS, DATA_EMAIL_OPTIONAL,
        { field: "contact.phone", purpose: "Optional callback contact", required: false, retention_days: 90 }],
      idempotency: { required: false },
      error_codes: ["merchant-agent-protocol.validation.invalid_reason_code", "merchant-agent-protocol.validation.unknown_receipt"],
    },
  ];
}
function capabilities() {
  return { capabilities: capabilityDefinitions().map((c) => ({ ...c, capability_hash: capabilityHash(c) })) };
}
function openApiDoc() {
  const caps = capabilities().capabilities;
  return buildOpenApi(null, caps, {
    base: ORIGIN,
    ep: { openapi: `${ORIGIN}/merchant-agent-protocol/openapi.json` },
    displayName: "Northwind Studio",
    capHashes: new Map(caps.map((c) => [c.capability_id, c.capability_hash])),
  });
}

function discoveryDoc() {
  return signDoc({
    merchant_agent_protocol_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    environment: MERCHANT_AGENT_PROTOCOL_ENVIRONMENT,
    business: {
      legal_name: LEGAL_NAME,
      display_name: "Northwind Studio",
      domain: DOMAIN,
      service_areas: ["US-CA"],
    },
    signing_keys: publicSigningKeys(),
    endpoints: {
      capabilities: `${ORIGIN}/merchant-agent-protocol/capabilities`,
      actions: `${ORIGIN}/merchant-agent-protocol/actions`,
      conversation: `${ORIGIN}/merchant-agent-protocol/actions/invoke`,
      events: `${ORIGIN}/merchant-agent-protocol/events`,
      openapi: `${ORIGIN}/merchant-agent-protocol/openapi.json`,
    },
    capabilities: capabilities().capabilities.map((c) => ({
      capability_id: c.capability_id, version: c.version, capability_hash: c.capability_hash,
    })),
    supported_action_types: ["search", "quote", "reserve", "modify", "cancel", "support"],
    vertical_profiles: ["appointments"],
    conformance_level: "L4",
    policies: {
      data_use_url: `${ORIGIN}/privacy`,
      agent_conduct_url: `${ORIGIN}/agent-policy`,
      terms_url: `${ORIGIN}/terms`,
      retention_days: 90,
      event_retention_days: EVENT_RETENTION_DAYS,
      rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
      authenticated_reads: true,
      abuse_policy: abusePolicyDeclaration(),
    },
    verification_claims: [{ claim: "domain_control", issuer: DOMAIN }],
    human_fallback: { url: `${ORIGIN}/support`, support_email: `hello@${DOMAIN}` },
    scopes_supported: [
      { id: "appointments.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "appointments.create", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" },
      { id: "appointments.modify", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" },
      { id: "appointments.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
      { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
      { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "receipts.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "payments.authorize", change: "write", reversibility: "time_limited", personal_data: "pseudonymous" },
    ],
    extensions_supported: [
      { id: "io.github.jingyao1991.merchant-agent-protocol.reference", version: "1", required: false },
      { id: "io.github.jingyao1991.merchant-agent-protocol.appointments", version: "0.1", required: false },
    ],
    graceful_gaps: {
      unsupported: [
        { action: "recurring_appointments", reason: "Each occurrence is its own booking in profile v0.1",
          alternative: "appointment.request_handoff" },
        { action: "waitlist", reason: "No waitlist in profile v0.1",
          alternative: "appointment.search_availability" },
        { action: "custom_styling_online_booking", reason: "Custom event styling needs human review",
          alternative: "appointment.request_quote" },
        { action: "event_subscriptions", reason: "This reference server does not push webhooks",
          alternative: "Poll appointment.status or GET /merchant-agent-protocol/events?subject=receipt:<id>" },
        { action: "scoped_grants", reason: "Per-deal approval only in this reference server",
          alternative: "Approve each quote's exact commitment_hash" },
      ],
      feedback_endpoint: `${ORIGIN}/merchant-agent-protocol/feedback`,
      human_hours: "Tue-Sat 9:00-17:00 PT",
    },
    conversation_policy: {
      ai_disclosure_required: true, human_handoff_available: true,
      participant: { kind: "ai_agent", role: "business_agent", display_name: "Studio assistant",
        disclosure: "AI assistant for Northwind Studio" },
    },
    updated_at: new Date().toISOString(),
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.appointments": {
        profile_version: "0.1",
        timezone: TIMEZONE,
        catalog_version: CATALOG_VERSION,
      },
    },
  });
}

// ------------------------------------------------- list_services / search
function publicService(s) {
  return {
    service_id: s.service_id,
    name: s.name,
    duration_minutes: s.duration_minutes,
    indicative_price: money(s.price_minor),
    price_model: s.price_model,
    deposit: money(s.deposit_minor),
    locations: [s.location_id],
    providers: s.provider_ids,
    party_size_max: s.party_size_max,
    intake_fields: s.intake_fields,
    bookable_online: s.bookable_online,
    ...(s.bookable_online ? {} : { alternative_capabilities: ["appointment.request_quote", "appointment.request_handoff"] }),
  };
}
function handleListServices(res, params) {
  const issue = parametersIssue(params, ["location_id", "provider_id", "category"]);
  if (issue) return failProblem(res, issue);
  let list = services;
  if (params.location_id !== undefined) list = list.filter((s) => s.location_id === params.location_id);
  if (params.provider_id !== undefined) list = list.filter((s) => s.provider_ids.includes(params.provider_id));
  send(res, 200, {
    capability_id: "appointment.list_services",
    services: list.map(publicService),
    catalog_version: CATALOG_VERSION,
    updated_at: CATALOG_UPDATED_AT,
    timezone: TIMEZONE,
  });
}

function handleSearchAvailability(res, params) {
  const issue = parametersIssue(params,
    ["service_id", "window_start", "window_end", "party_size", "provider_id", "location_id"]);
  if (issue) return failProblem(res, issue);
  const service = byService.get(String(params.service_id ?? ""));
  if (!service) return fail(res, 400, "validation", "unknown_service",
    `Unknown service_id: ${String(params.service_id)}`, [{ field: "parameters.service_id", issue: "unknown service" }]);
  const windowStart = parseDateTime(params.window_start);
  const windowEnd = parseDateTime(params.window_end);
  if (windowStart === null || windowEnd === null || windowEnd <= windowStart) {
    return fail(res, 400, "validation", "invalid_window",
      "window_start/window_end must be RFC 3339 date-times with offset, end after start.",
      [{ field: "parameters.window_start", issue: "invalid window" }]);
  }
  if (windowEnd - windowStart > 62 * 86400_000) {
    return fail(res, 400, "validation", "invalid_window", "Search window must not exceed 62 days.");
  }
  const partySize = params.party_size ?? 1;
  if (!Number.isInteger(partySize) || partySize < 1 || partySize > 4) {
    return fail(res, 400, "validation", "invalid_party_size", "party_size must be an integer 1-4.");
  }
  if (params.provider_id !== undefined && !service.provider_ids.includes(params.provider_id)) {
    return fail(res, 400, "validation", "unknown_provider",
      `Provider ${String(params.provider_id)} does not offer ${service.service_id}.`);
  }
  if (params.location_id !== undefined && params.location_id !== service.location_id) {
    return fail(res, 400, "validation", "unknown_location", `Unknown location_id: ${String(params.location_id)}`);
  }
  sweepExpiredQuotes();
  const slots = [];
  if (service.bookable_online && partySize <= service.party_size_max) {
    const durationMs = service.duration_minutes * 60_000;
    const providerIds = params.provider_id ? [params.provider_id] : service.provider_ids;
    const firstDay = localParts(windowStart);
    for (let dayOffset = 0; dayOffset <= 62 && slots.length < 100; dayOffset++) {
      const day = new Date(Date.UTC(firstDay.year, firstDay.month - 1, firstDay.day + dayOffset));
      const [y, m, d] = [day.getUTCFullYear(), day.getUTCMonth() + 1, day.getUTCDate()];
      if (localToMs(y, m, d, 17, 0) < windowStart) continue;
      if (localToMs(y, m, d, 9, 0) >= windowEnd) break;
      // Studio hours 09:00-17:00 local, starts on the half hour.
      for (let startMinute = 9 * 60; startMinute + service.duration_minutes <= 17 * 60; startMinute += 30) {
        const startsMs = localToMs(y, m, d, Math.floor(startMinute / 60), startMinute % 60);
        const endsMs = startsMs + durationMs;
        if (startsMs < windowStart || startsMs >= windowEnd) continue;
        if (startsMs < Date.now() + MIN_LEAD_MS) continue;
        for (const providerId of providerIds) {
          if (!slotFree(providerId, startsMs, endsMs)) continue;
          slots.push({
            slot_id: slotIdFor(service.service_id, providerId, startsMs),
            service_id: service.service_id,
            provider_id: providerId,
            location_id: service.location_id,
            starts_at: formatInTz(startsMs),
            ends_at: formatInTz(endsMs),
            timezone: TIMEZONE,
            party_size_max: service.party_size_max,
            indicative_price: money(service.price_minor * partySize),
          });
          if (slots.length >= 100) break;
        }
        if (slots.length >= 100) break;
      }
    }
    slots.sort((a, b) => Date.parse(a.starts_at) - Date.parse(b.starts_at));
  }
  send(res, 200, {
    capability_id: "appointment.search_availability",
    service_id: service.service_id,
    bookable_online: service.bookable_online,
    ...(service.bookable_online ? {} : { alternative_capabilities: ["appointment.request_quote", "appointment.request_handoff"] }),
    slots,
    searched_at: new Date().toISOString(),
    note: "Indicative only: availability and price bind nothing and hold nothing. Only a signed quote binds.",
  });
}

function handleSearchBody(res, body) {
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return failProblem(res, versionIssue);
  const params = body.parameters ?? {};
  if (body.capability_id === "appointment.list_services") return handleListServices(res, params);
  if (body.capability_id === "appointment.search_availability") return handleSearchAvailability(res, params);
  return fail(res, 400, "validation", "unknown_capability",
    `Unknown capability for search: ${String(body.capability_id)} (expected appointment.list_services or appointment.search_availability)`);
}

// ------------------------------------------------------------------ quote
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[!-~]{8,128}$/; // printable ASCII, no spaces

function appointmentsExtension({ service, providerId, startsMs, partySize, paymentPlan, priceMinor }) {
  const endsMs = startsMs + service.duration_minutes * 60_000;
  const deadlineMs = startsMs - FREE_CANCEL_MS;
  const depositMinor = paymentPlan === "full" ? priceMinor : service.deposit_minor * partySize;
  const feeMinor = Math.round(priceMinor / 2);
  return {
    profile_version: "0.1",
    service: {
      service_id: service.service_id, name: service.name,
      duration_minutes: service.duration_minutes,
      provider_id: providerId, location_id: service.location_id,
      timezone: TIMEZONE,
      starts_at: formatInTz(startsMs), ends_at: formatInTz(endsMs),
    },
    payment_plan: paymentPlan,
    deposit: {
      amount: money(depositMinor), due: "on_execute", credited_against_price: true,
      refundable_until: formatInTz(deadlineMs),
    },
    balance_due: { amount: money(priceMinor - depositMinor), due: "on_fulfillment" },
    late_cancel: { deadline: formatInTz(deadlineMs), fee: money(feeMinor) },
    no_show: { grace_minutes: NO_SHOW_GRACE_MINUTES, fee: money(feeMinor), evidence_required: true },
    check_in: { earliest_minutes_before_start: 15, latest_minutes_after_start: NO_SHOW_GRACE_MINUTES },
    // Worst case: attending, late-cancel, and no-show are alternatives
    // within amount_cap, never stacked beyond it.
    worst_case: {
      amount_cap: money(priceMinor),
      attend_total: money(priceMinor),
      late_cancel_total_kept: money(feeMinor),
      no_show_total_kept: money(feeMinor),
    },
  };
}

function issueQuote(res, req, { capabilityId, parameters, priceMinor, lineItems, terms,
  payment, dataRequired, extension, meta }) {
  sweepExpiredQuotes();
  // clientIpBucket, not the raw socket: behind a trusted proxy the socket is the
  // proxy, so raw-socket ownership aggregated every client's holds into
  // one per-IP cap (and disagreed with the rate-limit bucket key).
  const ip = clientIpBucket(req);
  const tier = req.quoteTier ?? { tier: "unsigned", agentKeyHash: null };
  // Weighted units, not quote counts (cycle 20): party size x slot
  // duration / price, computed server-side from meta + catalog.
  const holdService = byService.get(meta?.service_id);
  const holdWeight = quoteHoldWeight({
    units: meta?.party_size ?? 1,
    durationMinutes: holdService?.duration_minutes ??
      (meta?.slot ? (meta.slot.ends_ms - meta.slot.starts_ms) / 60_000 : undefined),
    amountMinor: priceMinor });
  let liveQuotes = 0, liveUnsignedQuotes = 0, liveQuotesForIp = 0, liveUnsignedForIp = 0, liveForAgent = 0;
  const sourceIps = new Set();
  for (const record of quotes.values()) {
    if (record.executed || Date.parse(record.doc.expires_at) <= Date.now()) continue;
    const w = record.weight ?? 1;
    liveQuotes += w;
    if (record.ownerIp) sourceIps.add(record.ownerIp);
    if (!record.ownerAgentHash) liveUnsignedQuotes += w;
    if (record.ownerIp === ip) {
      liveQuotesForIp += w;
      if (!record.ownerAgentHash) liveUnsignedForIp += w;
    }
    if (tier.agentKeyHash && record.ownerAgentHash === tier.agentKeyHash) liveForAgent += w;
  }
  const holdTerms = abuseHoldTerms({ tier: tier.tier, weight: holdWeight, liveQuotes, liveUnsignedQuotes,
    liveQuotesForIp, liveUnsignedForIp, liveForAgent,
    distinctSourceIps: sourceIps.size, globalCap: MAX_LIVE_QUOTES });
  if (holdTerms.denial) {
    return fail(res, 429, "capacity", "state_capacity_exceeded",
      `Too many live quote holds (${holdTerms.denial.resource}, limit ${holdTerms.denial.limit}); let holds lapse or execute them.` +
      (tier.tier === "unsigned"
        ? " Unsigned quote requests have a smaller hold budget; sign the quote request (agent_signing_key + quote_request, see discovery policies.abuse_policy) for the signed tier."
        : ""),
      undefined,
      { resource: holdTerms.denial.resource, limit: holdTerms.denial.limit,
        tier: tier.tier, contention: holdTerms.contention, hold_weight: holdTerms.weight });
  }
  if (quotes.size >= MAX_RETAINED_QUOTES) {
    return fail(res, 429, "capacity", "state_capacity_exceeded",
      `Retained quote state is at capacity (limit ${MAX_RETAINED_QUOTES}); retry later.`,
      undefined, { resource: "quotes", limit: MAX_RETAINED_QUOTES });
  }
  const now = Date.now();
  const expiresAt = new Date(now + holdTerms.ttlMs).toISOString();
  const quote = {
    protocol_version: PROTOCOL_VERSION,
    quote_id: randomUUID(),
    capability_id: capabilityId,
    ...capabilityBinding(capabilityId),
    business: businessRef,
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: expiresAt,
    parameters,
    price: money(priceMinor),
    line_items: lineItems,
    taxes_included: true,
    terms,
    ...(meta.slot ? { hold: { hold_id: `hold_${randomUUID()}`, expires_at: expiresAt } } : {}),
    data_required: dataRequired,
    payment,
    approval_requirement: "user_approval",
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.appointments": extension },
  };
  quote.commitment_hash = commitmentHash(quote);
  const signed = signDoc(quote);
  quotes.set(signed.quote_id, { doc: signed, meta, executed: false, expiredEventEmitted: false, ownerIp: ip, ownerAgentHash: tier.agentKeyHash, weight: holdWeight });
  return signed;
}

/** Shared reserve/request_quote slot validation. Returns {error} or slot facts. */
function validateSlotRequest(params, service, startsMs, { excludeBookingRef = null } = {}) {
  if (startsMs === null) {
    return { error: problem(400, "validation", "invalid_starts_at",
      "starts_at must be an RFC 3339 date-time with explicit offset.") };
  }
  if (startsMs < Date.now() + MIN_LEAD_MS) {
    return { error: problem(400, "validation", "invalid_starts_at",
      `starts_at must be at least ${MIN_LEAD_MS / 60_000} minutes in the future (declared minimum lead time).`) };
  }
  const endsMs = startsMs + service.duration_minutes * 60_000;
  const providerIds = params.provider_id ? [params.provider_id] : service.provider_ids;
  if (params.provider_id && !service.provider_ids.includes(params.provider_id)) {
    return { error: problem(400, "validation", "unknown_provider",
      `Provider ${String(params.provider_id)} does not offer ${service.service_id}.`) };
  }
  if (params.location_id !== undefined && params.location_id !== service.location_id) {
    return { error: problem(400, "validation", "unknown_location",
      `Unknown location_id: ${String(params.location_id)}`) };
  }
  sweepExpiredQuotes();
  const providerId = providerIds.find((id) =>
    slotFree(id, startsMs, endsMs, { excludeBookingRef }));
  if (!providerId) {
    return { error: problem(409, "capacity", "slot_unavailable",
      "That slot is booked or held by another quote; search availability for alternatives. " +
      "No different time, provider, or service has been substituted.") };
  }
  return { providerId, endsMs };
}

function bookingQuoteTerms(service, startsMs, partySize, paymentPlan, priceMinor) {
  const ext = appointmentsExtension({ service, providerId: "provider_ada", startsMs, partySize, paymentPlan, priceMinor });
  const depositMinor = ext.deposit.amount.amount_minor;
  const balanceMinor = ext.balance_due.amount.amount_minor;
  const feeMinor = ext.late_cancel.fee.amount_minor;
  const deadline = ext.late_cancel.deadline;
  return {
    summary:
      `${service.name} for ${partySize} on ${formatInTz(startsMs)} ${TIMEZONE} ` +
      `(${service.duration_minutes} minutes); ${usd(priceMinor)} total, taxes included. ` +
      (paymentPlan === "full"
        ? `${usd(priceMinor)} captured in full on booking.`
        : `${usd(depositMinor)} deposit due on booking and credited against the price; ` +
          `${usd(balanceMinor)} balance due at the appointment.`),
    cancellation_policy:
      `Free cancellation or reschedule until ${deadline} with a full refund of amounts captured. ` +
      `After that, late cancellation or no-show (not checked in within ${NO_SHOW_GRACE_MINUTES} minutes ` +
      `of start) incurs a ${usd(feeMinor)} fee (50% of the quoted price); any amount captured above ` +
      `the fee is refunded, and any shortfall up to the fee may be captured. ` +
      `Total captured under this quote never exceeds ${usd(priceMinor)} (payment.amount_cap).`,
    cancellation_deadline: deadline,
    refund_policy: REFUND_POLICY,
    terms_url: `${ORIGIN}/terms`,
  };
}

function issueBookingQuote(res, req, { capabilityId, service, params, startsMs, providerId, endsMs }) {
  const partySize = params.party_size ?? 1;
  const paymentPlan = params.payment_plan ?? "deposit";
  const priceMinor = service.price_minor * partySize;
  const extension = appointmentsExtension({ service, providerId, startsMs, partySize, paymentPlan, priceMinor });
  const parameters = {
    service_id: service.service_id,
    starts_at: formatInTz(startsMs),
    ...(params.slot_id ? { slot_id: params.slot_id } : {}),
    provider_id: providerId,
    location_id: service.location_id,
    party_size: partySize,
    payment_plan: paymentPlan,
    ...(params.description ? { description: params.description } : {}),
    ...(params.intake ? { intake: params.intake } : {}),
  };
  return issueQuote(res, req, {
    capabilityId,
    parameters,
    priceMinor,
    lineItems: [{
      description: `${service.name} (${service.duration_minutes} minutes)`,
      quantity: partySize,
      unit_amount: money(service.price_minor),
      amount: money(priceMinor),
    }],
    terms: bookingQuoteTerms(service, startsMs, partySize, paymentPlan, priceMinor),
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(priceMinor), // worst case: the whole deal, never more
      timing: paymentPlan === "full" ? "on_execute" : "deposit_then_balance",
      amount_due_on_execute: extension.deposit.amount,
      balance_due_on_fulfillment: extension.balance_due.amount,
    },
    dataRequired: [DATA_PSEUDONYMOUS, DATA_EMAIL_OPTIONAL],
    extension,
    meta: {
      kind: "booking",
      slot: { provider_id: providerId, starts_ms: startsMs, ends_ms: endsMs },
      service_id: service.service_id, provider_id: providerId,
      location_id: service.location_id, starts_ms: startsMs, ends_ms: endsMs,
      party_size: partySize, payment_plan: paymentPlan, price_minor: priceMinor,
      deposit_minor: extension.deposit.amount.amount_minor,
      fee_minor: extension.late_cancel.fee.amount_minor,
    },
  });
}

function quoteReserve(res, req, params) {
  const issue = parametersIssue(params,
    ["service_id", "starts_at", "slot_id", "provider_id", "location_id", "party_size", "payment_plan"]);
  if (issue) return failProblem(res, issue);
  const service = byService.get(String(params.service_id ?? ""));
  if (!service) return fail(res, 400, "validation", "unknown_service",
    `Unknown service_id: ${String(params.service_id)}`, [{ field: "parameters.service_id", issue: "unknown service" }]);
  if (!service.bookable_online) {
    return fail(res, 400, "validation", "not_bookable_online",
      `${service.name} is not bookable online; use appointment.request_quote or appointment.request_handoff.`,
      [{ field: "parameters.service_id", issue: "not bookable online" }],
      { alternative_capabilities: ["appointment.request_quote", "appointment.request_handoff"] });
  }
  const partySize = params.party_size ?? 1;
  if (!Number.isInteger(partySize) || partySize < 1 || partySize > service.party_size_max) {
    return fail(res, 400, "validation", "invalid_party_size",
      `party_size must be an integer 1-${service.party_size_max} for ${service.service_id}.`);
  }
  if (params.payment_plan !== undefined && !["deposit", "full"].includes(params.payment_plan)) {
    return fail(res, 400, "validation", "invalid_payment_plan", "payment_plan must be deposit or full.");
  }
  const startsMs = parseDateTime(params.starts_at);
  if (params.slot_id !== undefined && startsMs !== null) {
    const expected = service.provider_ids.map((id) => slotIdFor(service.service_id, id, startsMs));
    if (!expected.includes(params.slot_id) ||
        (params.provider_id && params.slot_id !== slotIdFor(service.service_id, params.provider_id, startsMs))) {
      return fail(res, 400, "validation", "slot_mismatch",
        "slot_id does not match service_id/provider_id/starts_at; re-search availability.",
        [{ field: "parameters.slot_id", issue: "slot_id mismatch" }]);
    }
  }
  const slot = validateSlotRequest(params, service, startsMs);
  if (slot.error) {
    const field = slot.error.code === "slot_unavailable" ? "parameters.starts_at" : "parameters.starts_at";
    return fail(res, slot.error.status, slot.error.category, slot.error.code, slot.error.message,
      [{ field, issue: slot.error.message }]);
  }
  const signed = issueBookingQuote(res, req, {
    capabilityId: "appointment.reserve", service, params, startsMs,
    providerId: slot.providerId, endsMs: slot.endsMs,
  });
  if (signed) send(res, 200, signed);
  return signed;
}

function findBookingByReceipt(receiptId, bookingReference) {
  const receipt = receipts.get(String(receiptId ?? ""));
  if (!receipt) return null;
  const booking = bookings.get(receipt.booking_reference);
  if (!booking) return null;
  if (bookingReference !== undefined && bookingReference !== booking.booking_reference) return null;
  return { receipt, booking };
}

/** Exact refund/fee for cancelling `booking` at `nowMs`, per its original quote. */
function cancellationTerms(booking, nowMs = Date.now()) {
  const insideFreeWindow = nowMs <= booking.starts_ms - FREE_CANCEL_MS;
  const feeMinor = insideFreeWindow ? 0 : booking.fee_minor;
  const refundMinor = Math.max(0, booking.captured_minor - booking.refunded_minor - feeMinor);
  const additionalCaptureMinor = Math.max(0, feeMinor - (booking.captured_minor - booking.refunded_minor));
  return { insideFreeWindow, feeMinor, refundMinor, additionalCaptureMinor };
}

function quoteReschedule(res, req, params) {
  const issue = parametersIssue(params,
    ["receipt_id", "booking_reference", "new_starts_at", "new_slot_id", "provider_id", "location_id"]);
  if (issue) return failProblem(res, issue);
  const found = findBookingByReceipt(params.receipt_id, params.booking_reference);
  if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const { booking } = found;
  if (booking.status !== "confirmed") {
    return fail(res, 409, "policy", "booking_not_active",
      `Booking ${booking.booking_reference} is ${booking.status} and cannot be rescheduled.`);
  }
  const service = byService.get(booking.service_id);
  const startsMs = parseDateTime(params.new_starts_at);
  const slotParams = { provider_id: params.provider_id ?? booking.provider_id, location_id: params.location_id };
  if (params.new_slot_id !== undefined && startsMs !== null &&
      params.new_slot_id !== slotIdFor(service.service_id, slotParams.provider_id, startsMs)) {
    return fail(res, 400, "validation", "slot_mismatch",
      "new_slot_id does not match service/provider/new_starts_at; re-search availability.",
      [{ field: "parameters.new_slot_id", issue: "slot_id mismatch" }]);
  }
  const slot = validateSlotRequest(slotParams, service, startsMs,
    { excludeBookingRef: booking.booking_reference });
  if (slot.error) return failProblem(res, slot.error);
  // Late reschedule carries the fee declared in the original quote.
  const insideFreeWindow = Date.now() <= booking.starts_ms - FREE_CANCEL_MS;
  const feeMinor = insideFreeWindow ? 0 : booking.fee_minor;
  const extension = appointmentsExtension({
    service, providerId: slot.providerId, startsMs,
    partySize: booking.party_size, paymentPlan: booking.payment_plan, priceMinor: booking.price_minor,
  });
  extension.reschedule = {
    booking_reference: booking.booking_reference,
    previous_starts_at: formatInTz(booking.starts_ms),
    price_delta: money(0),
    fee: money(feeMinor),
    deposit_already_captured: money(booking.captured_minor - booking.refunded_minor),
    balance_due: money(booking.price_minor - booking.captured_minor + booking.refunded_minor),
  };
  const signed = issueQuote(res, req, {
    capabilityId: "appointment.reschedule",
    parameters: {
      receipt_id: params.receipt_id,
      booking_reference: booking.booking_reference,
      new_starts_at: formatInTz(startsMs),
      ...(params.new_slot_id ? { new_slot_id: params.new_slot_id } : {}),
      provider_id: slot.providerId,
      location_id: service.location_id,
    },
    priceMinor: feeMinor,
    lineItems: [{
      description: feeMinor === 0
        ? `Reschedule ${service.name} to ${formatInTz(startsMs)} ${TIMEZONE} (free, inside the free-cancel window)`
        : `Late reschedule fee for ${service.name} (declared in the original booking quote)`,
      quantity: 1, unit_amount: money(feeMinor), amount: money(feeMinor),
    }],
    terms: {
      summary:
        `Move booking ${booking.booking_reference} (${service.name}) from ${formatInTz(booking.starts_ms)} ` +
        `to ${formatInTz(startsMs)} ${TIMEZONE}. Price delta ${usd(0)}; ` +
        (feeMinor === 0 ? "no reschedule fee." : `late reschedule fee ${usd(feeMinor)} captured on execute.`) +
        ` The original slot is released only after this reschedule executes; abandoning this quote ` +
        `leaves the original booking fully intact.`,
      cancellation_policy:
        `Free cancellation or reschedule until ${formatInTz(startsMs - FREE_CANCEL_MS)}; after that the ` +
        `${usd(booking.fee_minor)} late-cancel/no-show fee declared in the original quote applies. ` +
        `Additional capture under this reschedule quote never exceeds ${usd(feeMinor)}.`,
      cancellation_deadline: formatInTz(startsMs - FREE_CANCEL_MS),
      refund_policy: REFUND_POLICY,
      terms_url: `${ORIGIN}/terms`,
    },
    payment: {
      required: feeMinor > 0,
      methods: feeMinor > 0 ? ["card_wallet", "card"] : ["none"],
      amount_cap: money(feeMinor),
      timing: "on_execute",
    },
    dataRequired: [DATA_PSEUDONYMOUS],
    extension,
    meta: {
      kind: "reschedule", booking_reference: booking.booking_reference,
      slot: { provider_id: slot.providerId, starts_ms: startsMs, ends_ms: slot.endsMs },
      provider_id: slot.providerId, starts_ms: startsMs, ends_ms: slot.endsMs,
      previous_starts_ms: booking.starts_ms, fee_minor: feeMinor,
      // Cycle 22 snapshot: execute refuses if the booking moved/was
      // captured/refunded since this quote (stale-quote state change).
      snapshot: { starts_ms: booking.starts_ms, captured_minor: booking.captured_minor,
        refunded_minor: booking.refunded_minor, current_receipt_id: booking.current_receipt_id },
    },
  });
  if (signed) send(res, 200, signed);
  return signed;
}

function quoteCancel(res, req, params) {
  const issue = parametersIssue(params, ["receipt_id", "booking_reference", "reason_code"]);
  if (issue) return failProblem(res, issue);
  if (params.reason_code !== undefined &&
      !["user_request", "schedule_change", "illness", "other"].includes(params.reason_code)) {
    return fail(res, 400, "validation", "invalid_reason_code",
      "reason_code must be user_request, schedule_change, illness, or other.");
  }
  const found = findBookingByReceipt(params.receipt_id, params.booking_reference);
  if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const { booking } = found;
  if (booking.status === "cancelled" && booking.cancellation_receipt_id) {
    // Idempotent: cancelling an already-cancelled booking returns the
    // original cancellation receipt, never a second refund.
    return send(res, 200, receipts.get(booking.cancellation_receipt_id).doc);
  }
  if (booking.status !== "confirmed") {
    return fail(res, 409, "policy", "booking_not_active",
      `Booking ${booking.booking_reference} is ${booking.status} and cannot be cancelled.`);
  }
  const service = byService.get(booking.service_id);
  const { insideFreeWindow, feeMinor, refundMinor, additionalCaptureMinor } = cancellationTerms(booking);
  const extension = appointmentsExtension({
    service, providerId: booking.provider_id, startsMs: booking.starts_ms,
    partySize: booking.party_size, paymentPlan: booking.payment_plan, priceMinor: booking.price_minor,
  });
  extension.cancellation = {
    booking_reference: booking.booking_reference,
    inside_free_cancel_window: insideFreeWindow,
    refund: money(refundMinor),
    fee: money(feeMinor),
    additional_capture: money(additionalCaptureMinor),
    refund_timing: "original payment method within 5 business days",
    auto_approved: insideFreeWindow,
  };
  const signed = issueQuote(res, req, {
    capabilityId: "appointment.cancel",
    parameters: {
      receipt_id: params.receipt_id,
      booking_reference: booking.booking_reference,
      ...(params.reason_code ? { reason_code: params.reason_code } : {}),
    },
    priceMinor: feeMinor,
    lineItems: [{
      description: feeMinor === 0
        ? `Cancel booking ${booking.booking_reference} inside the free-cancel window (no fee)`
        : `Late-cancel fee for booking ${booking.booking_reference} (declared in the original booking quote)`,
      quantity: 1, unit_amount: money(feeMinor), amount: money(feeMinor),
    }],
    terms: {
      summary:
        `Cancel booking ${booking.booking_reference} (${service.name}, ${formatInTz(booking.starts_ms)} ${TIMEZONE}). ` +
        (insideFreeWindow
          ? `Inside the free-cancel window: fee ${usd(0)}, refund ${usd(refundMinor)} auto-approved in full ` +
            `to the original payment method within 5 business days.`
          : `After the free-cancel deadline: fee ${usd(feeMinor)} kept/captured, refund ${usd(refundMinor)} ` +
            `to the original payment method within 5 business days.`) +
        ` The fee never exceeds the ${usd(booking.fee_minor)} declared in the original booking quote.`,
      cancellation_policy: CANCEL_POLICY_TEXT,
      cancellation_deadline: formatInTz(booking.starts_ms - FREE_CANCEL_MS),
      refund_policy: REFUND_POLICY,
      terms_url: `${ORIGIN}/terms`,
    },
    payment: {
      required: additionalCaptureMinor > 0,
      methods: additionalCaptureMinor > 0 ? ["card_wallet", "card"] : ["none"],
      amount_cap: money(feeMinor),
      timing: "on_execute",
    },
    dataRequired: [DATA_PSEUDONYMOUS],
    extension,
    meta: {
      kind: "cancel", booking_reference: booking.booking_reference, slot: null,
      fee_minor: feeMinor, refund_minor: refundMinor, additional_capture_minor: additionalCaptureMinor,
      snapshot: { starts_ms: booking.starts_ms, captured_minor: booking.captured_minor,
        refunded_minor: booking.refunded_minor, current_receipt_id: booking.current_receipt_id },
    },
  });
  if (signed) send(res, 200, signed);
  return signed;
}

function quoteRequestQuote(res, req, params) {
  const issue = parametersIssue(params,
    ["service_id", "description", "preferred_window_start", "preferred_window_end",
     "location_id", "provider_id", "party_size", "payment_plan", "intake"]);
  if (issue) return failProblem(res, issue);
  const service = byService.get(String(params.service_id ?? ""));
  if (!service) return fail(res, 400, "validation", "unknown_service",
    `Unknown service_id: ${String(params.service_id)}`, [{ field: "parameters.service_id", issue: "unknown service" }]);
  const partySize = params.party_size ?? 1;
  if (!Number.isInteger(partySize) || partySize < 1 || partySize > 4) {
    return fail(res, 400, "validation", "invalid_party_size", "party_size must be an integer 1-4.");
  }
  if (params.payment_plan !== undefined && !["deposit", "full"].includes(params.payment_plan)) {
    return fail(res, 400, "validation", "invalid_payment_plan", "payment_plan must be deposit or full.");
  }
  if (params.description !== undefined &&
      (typeof params.description !== "string" || params.description.length > 2000)) {
    return fail(res, 400, "validation", "invalid_description", "description must be a string of at most 2000 characters.");
  }
  if (params.intake !== undefined) {
    if (!isPlainObject(params.intake)) {
      return fail(res, 400, "validation", "invalid_intake", "intake must be an object of declared fields.");
    }
    for (const field of Object.keys(params.intake)) {
      if (!service.intake_fields.includes(field)) {
        return fail(res, 400, "validation", "unknown_intake_field",
          `Intake field ${field} is not declared for ${service.service_id} (declared: ${service.intake_fields.join(", ") || "none"}).`);
      }
      const value = params.intake[field];
      if (!(typeof value === "string" && value.length <= 500) && !Number.isSafeInteger(value) &&
          typeof value !== "boolean") {
        return fail(res, 400, "validation", "invalid_intake",
          `intake.${field} must be a short string, integer, or boolean.`);
      }
    }
  }
  const quoteRequestId = `qr_${randomUUID()}`;
  if (partySize > service.party_size_max) {
    return send(res, 200, {
      capability_id: "appointment.request_quote", quote_request_id: quoteRequestId,
      status: "refused",
      refusal_reason: `${service.name} takes at most ${service.party_size_max} per booking; ${partySize} requested.`,
      alternatives: ["appointment.search_availability", "appointment.request_handoff"],
    });
  }
  const windowStart = params.preferred_window_start !== undefined
    ? parseDateTime(params.preferred_window_start) : null;
  const windowEnd = params.preferred_window_end !== undefined
    ? parseDateTime(params.preferred_window_end) : null;
  if ((params.preferred_window_start !== undefined && windowStart === null) ||
      (params.preferred_window_end !== undefined && windowEnd === null) ||
      (windowStart !== null && windowEnd !== null && windowEnd <= windowStart)) {
    return fail(res, 400, "validation", "invalid_window",
      "preferred_window_start/end must be RFC 3339 date-times with offset, end after start.");
  }
  if (!service.bookable_online || windowStart === null) {
    // Custom/intake work (or no window to quote against): a human reviews
    // and the signed quote arrives later. Nothing is booked or charged.
    return send(res, 202, {
      capability_id: "appointment.request_quote", quote_request_id: quoteRequestId,
      status: "pending_review",
      respond_by: new Date(Date.now() + 24 * 3600_000).toISOString(),
      note: service.bookable_online
        ? "No preferred window supplied; the studio will propose times. Nothing is booked or charged."
        : `${service.name} is quoted after human review. Nothing is booked or charged until you approve a signed quote.`,
    });
  }
  // Bookable service + window: issue a binding quote for the earliest
  // free slot in the window (half-hour starts, studio hours), held as usual.
  sweepExpiredQuotes();
  const durationMs = service.duration_minutes * 60_000;
  const searchEnd = windowEnd ?? windowStart + 7 * 86400_000;
  let chosen = null;
  for (let t = Math.max(windowStart, Date.now() + MIN_LEAD_MS); t < searchEnd && !chosen; t += 30 * 60_000) {
    const local = localParts(t);
    const minuteOfDay = local.hour * 60 + local.minute;
    if (minuteOfDay < 9 * 60 || minuteOfDay + service.duration_minutes > 17 * 60) continue;
    const providerIds = params.provider_id ? [params.provider_id] : service.provider_ids;
    const providerId = providerIds.find((id) => service.provider_ids.includes(id) &&
      slotFree(id, t, t + durationMs));
    if (providerId) chosen = { startsMs: t, providerId, endsMs: t + durationMs };
  }
  if (!chosen) {
    return send(res, 200, {
      capability_id: "appointment.request_quote", quote_request_id: quoteRequestId,
      status: "refused",
      refusal_reason: "No free slot for that service in the preferred window.",
      alternatives: ["appointment.search_availability", "appointment.request_handoff"],
    });
  }
  const signed = issueBookingQuote(res, req, {
    capabilityId: "appointment.request_quote", service, params,
    startsMs: chosen.startsMs, providerId: chosen.providerId, endsMs: chosen.endsMs,
  });
  if (signed) {
    quoteRequestIds.set(signed, quoteRequestId);
    send(res, 200, {
      capability_id: "appointment.request_quote", quote_request_id: quoteRequestId,
      status: "quote_issued", quote_id: signed.quote_id, quote: signed,
      note: "Nothing is booked or charged until the user approves this quote's exact commitment_hash.",
    });
  }
  return signed;
}


/** Cycle 20: cancel/reschedule quotes act on an existing booking, so
 * quoting one must prove booking ownership BEFORE any disclosure
 * (booking_reference, times, refund/fee, already-cancelled receipt).
 * Proof = signed quote request from the booking owner's agent key
 * (the same key that signed the booking approval). Unsigned requests
 * and unknown/not-owned receipts are masked identically. */
function bookingQuoteOwnershipIssue(tier, params) {
  if (typeof params.receipt_id !== "string" || !params.receipt_id) return null;
  if (tier.tier !== "signed" || !tier.agentKeyHash) {
    return problem(403, "consent", "receipt_ownership_required",
      "appointment.cancel/reschedule quotes require a signed quote request " +
      "(agent_signing_key + quote_request) from the booking owner's agent key; " +
      "receipt_id alone is not a capability.");
  }
  const found = findBookingByReceipt(params.receipt_id, params.booking_reference);
  const ownerHash = createHash("sha256")
    .update(String(found?.booking.owner.agent_public_key ?? "\0none")).digest();
  const presentedHash = Buffer.from(tier.agentKeyHash, "hex");
  if (!found || presentedHash.length !== ownerHash.length ||
      !timingSafeEqual(presentedHash, ownerHash)) {
    return problem(403, "policy", "receipt_not_owned",
      "Signed quote request does not match the booking owner agent key, or the receipt is unknown.");
  }
  return null;
}

/** Cycle 20: execute idempotency keys are scoped per agent+capability
 * (stored as a hash, never the raw client key), and quote idempotency
 * keys per signed agent (or unsigned source bucket) + capability. A
 * low-entropy key is neither a global reuse oracle nor a disclosure
 * channel for another agent's quote/receipt. */
function scopedIdempotencyKey(approval, capabilityId, key) {
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  const approver = isPlainObject(approval?.approver) ? approval.approver : {};
  return "idem1:" + sha256Hash({
    v: 1,
    agent_public_key: typeof agentKey?.public_key === "string" ? agentKey.public_key : null,
    approver_type: typeof approver.type === "string" ? approver.type : null,
    approver_id: typeof approver.pseudonymous_id === "string" ? approver.pseudonymous_id : null,
    approver_platform: typeof approver.platform === "string" ? approver.platform : null,
    capability_id: String(capabilityId ?? ""),
    key: String(key ?? ""),
  }).value;
}
function scopedQuoteIdempotencyKey(req, tier, capabilityId, key) {
  return "qidem1:" + sha256Hash({
    v: 1,
    agent_key_hash: tier.agentKeyHash ?? null,
    source_bucket: tier.agentKeyHash ? null : clientIpBucket(req),
    capability_id: String(capabilityId ?? ""),
    key: String(key ?? ""),
  }).value;
}

/** Cycle 20: authenticated receipt/status/event reads. appointment.status
 * always required ownership proof; the GET receipt/status routes and
 * receipt-subject event replay were a receipt-UUID bypass around it.
 * Now all of them require the signed read headers of
 * TRUST-AND-IDENTITY section 4.5 (action receipt.read / status.read /
 * events.read), checked before existence disclosure: missing proof is
 * 401 and invalid proof 403 for existent and nonexistent ids alike. */
const receiptReadNonces = new Map();
function authenticatedReadIssue(req, booking, receiptId, action) {
  const required = problem(401, "consent", "authenticated_read_required",
    "This business requires authenticated receipt/status reads: sign the read request " +
    "with the booking approval agent key (Merchant-Agent-Protocol-Read-* headers).");
  const invalid = problem(403, "consent", "authenticated_read_invalid",
    "Signed read request does not match the booking owner's approver/agent key, or is stale/replayed.");
  const requesterId = req.headers["merchant-agent-protocol-read-requester"];
  const platform = req.headers["merchant-agent-protocol-read-platform"];
  const nonce = req.headers["merchant-agent-protocol-read-nonce"];
  const requestedAt = req.headers["merchant-agent-protocol-read-requested-at"];
  const signatureValue = req.headers["merchant-agent-protocol-read-signature"];
  const keyId = req.headers["merchant-agent-protocol-read-key-id"];
  if (!requesterId || !platform || !nonce || !requestedAt || !signatureValue || !keyId) {
    return required;
  }
  const owner = booking?.owner;
  if (!owner || requesterId !== owner.pseudonymous_id || platform !== owner.platform ||
      (owner.agent_key_id !== undefined && keyId !== owner.agent_key_id) ||
      typeof nonce !== "string" || nonce.length < 16 || nonce.length > 256 ||
      Math.abs(Date.now() - Date.parse(String(requestedAt))) > 5 * 60_000) {
    return invalid;
  }
  const doc = {
    action, receipt_id: String(receiptId),
    requester: { type: "user", pseudonymous_id: requesterId, platform },
    nonce, requested_at: requestedAt,
    signature: { algorithm: owner.agent_algorithm, key_id: keyId,
      value: signatureValue, signed_at: requestedAt },
  };
  if (!verifyDoc(doc, { key_id: owner.agent_key_id ?? keyId,
    algorithm: owner.agent_algorithm, public_key: owner.agent_public_key, status: "active" })) {
    return invalid;
  }
  const nonceKey = [requesterId, platform, owner.agent_public_key, nonce].join("|");
  if (receiptReadNonces.has(nonceKey)) return invalid;
  receiptReadNonces.set(nonceKey, Date.now());
  return null;
}

/** Cycle 21 (KNOWN-ISSUES #13): signed owner proof for quote-subject
 *  event replay and for execute (fresh + idempotent replay) whenever
 *  authenticated reads are required. Quote/approval UUID possession
 *  alone no longer authorizes either: the caller signs
 *  {action, ...subject fields, requester, nonce, requested_at} with the
 *  approval's agent key (requester = approver), sent in the same
 *  Merchant-Agent-Protocol-Read-* headers as authenticated reads. A quote
 *  nobody approved yet is bound to its signed quote request instead:
 *  the caller additionally presents Merchant-Agent-Protocol-Read-Public-Key
 *  / -Read-Algorithm and sha256(public_key) must equal the stored
 *  signed-quote owner hash (key possession is the binding; the
 *  requester identity is self-asserted in that branch). An unsigned
 *  quote with no approval has no owner and cannot be replayed by UUID
 *  in this posture (the events token still authorizes). Missing proof
 *  is 401 and invalid/wrong/unknown-subject proof is the same 403, so
 *  existence is masked exactly as for receipt reads. Nonces are
 *  single-use, except an execute exact-retry (same nonce + same
 *  quote/approval/idempotency-key fingerprint) may repeat so a
 *  network retry of the identical signed request still resolves the
 *  unknown outcome idempotently instead of failing on nonce replay. */
function signedOwnerProofIssue(req, opts) {
  const required = problem(401, "consent", "authenticated_read_required",
    "This business requires authenticated reads: sign the request with the approval agent key (Merchant-Agent-Protocol-Read-* headers); quote/approval ids alone are not a capability.");
  const invalid = problem(403, "consent", "authenticated_read_invalid",
    "Signed request does not match the quote/approval owner's approver/agent key, or is stale/replayed.");
  const requesterId = req.headers["merchant-agent-protocol-read-requester"];
  const platform = req.headers["merchant-agent-protocol-read-platform"];
  const nonce = req.headers["merchant-agent-protocol-read-nonce"];
  const requestedAt = req.headers["merchant-agent-protocol-read-requested-at"];
  const signatureValue = req.headers["merchant-agent-protocol-read-signature"];
  const keyId = req.headers["merchant-agent-protocol-read-key-id"];
  if (!requesterId || !platform || !nonce || !requestedAt || !signatureValue || !keyId) {
    return required;
  }
  if (typeof nonce !== "string" || nonce.length < 16 || nonce.length > 256 ||
      Math.abs(Date.now() - Date.parse(String(requestedAt))) > 5 * 60_000) {
    return invalid;
  }
  const approval = opts.approval;
  const approver = isPlainObject(approval?.approver) ? approval.approver : undefined;
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  let verifiedPublicKey = null;
  if (approver && agentKey && requesterId === approver.pseudonymous_id &&
      platform === approver.platform && keyId === agentKey.key_id) {
    const doc = { action: opts.action, ...opts.fields,
      requester: { type: approver.type, pseudonymous_id: requesterId, platform },
      nonce, requested_at: requestedAt,
      signature: { algorithm: agentKey.algorithm, key_id: keyId,
        value: signatureValue, signed_at: requestedAt } };
    if (verifyDoc(doc, agentKey)) verifiedPublicKey = agentKey.public_key;
  }
  if (!verifiedPublicKey && opts.ownerKeyHash) {
    const publicKey = req.headers["merchant-agent-protocol-read-public-key"];
    const algorithm = req.headers["merchant-agent-protocol-read-algorithm"];
    if (typeof publicKey === "string" && publicKey &&
        SIGNING_ALGORITHMS.includes(algorithm) &&
        createHash("sha256").update(publicKey).digest("hex") === opts.ownerKeyHash) {
      const doc = { action: opts.action, ...opts.fields,
        requester: { type: "user", pseudonymous_id: requesterId, platform },
        nonce, requested_at: requestedAt,
        signature: { algorithm, key_id: keyId, value: signatureValue, signed_at: requestedAt } };
      if (verifyDoc(doc, { key_id: keyId, algorithm, public_key: publicKey, status: "active" })) {
        verifiedPublicKey = publicKey;
      }
    }
  }
  if (!verifiedPublicKey) return invalid;
  const nonceKey = [requesterId, platform, verifiedPublicKey, nonce].join("|");
  const seen = receiptReadNonces.get(nonceKey);
  if (seen !== undefined) {
    const seenFingerprint = isPlainObject(seen) ? seen.fingerprint : null;
    if (!opts.reuseFingerprint || seenFingerprint !== opts.reuseFingerprint) return invalid;
    return null; // execute exact-retry: identical signed request, idempotent
  }
  if (receiptReadNonces.size >= 10000) {
    const cutoff = Date.now() - 10 * 60_000;
    for (const [k, v] of receiptReadNonces) {
      const at = isPlainObject(v) ? v.at : v;
      if (typeof at !== "number" || at < cutoff) receiptReadNonces.delete(k);
    }
  }
  receiptReadNonces.set(nonceKey,
    opts.reuseFingerprint ? { at: Date.now(), fingerprint: opts.reuseFingerprint } : Date.now());
  return null;
}

function handleQuoteBody(req, res, body) {
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return failProblem(res, versionIssue);
  const params = body.parameters ?? {};
  // Cycle 20: resolve the signed/unsigned tier and, for booking-bound
  // capabilities, ownership proof BEFORE idempotency replay — a replay
  // must never disclose a cancel/reschedule quote (or the already-
  // cancelled receipt) to a caller who has not proved ownership.
  const tier = quoteRequestTier(body, body.capability_id, params, DOMAIN);
  if (tier.error) return fail(res, tier.error.status, tier.error.category, tier.error.code, tier.error.message);
  req.quoteTier = tier;
  if (["appointment.cancel", "appointment.reschedule"].includes(body.capability_id)) {
    const ownershipIssue = bookingQuoteOwnershipIssue(tier, params);
    if (ownershipIssue) return failProblem(res, ownershipIssue);
  }
  // Optional quote-level idempotency: same scoped key + same payload
  // returns the same live quote (and its single hold) instead of
  // double-holding. Scoped per agent+capability (cycle 20).
  let idemKey = null;
  let payloadHash = null;
  if (body.idempotency_key !== undefined) {
    if (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key)) {
      return fail(res, 400, "validation", "invalid_idempotency_key",
        "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
    }
    idemKey = scopedQuoteIdempotencyKey(req, tier, body.capability_id, body.idempotency_key);
    payloadHash = sha256Hash({ capability_id: body.capability_id, parameters: params }).value;
    const prior = quoteIdempotency.get(idemKey);
    if (prior) {
      if (prior.payload_hash !== payloadHash) {
        return fail(res, 409, "validation", "idempotency_key_reuse",
          "idempotency_key was already used with a different payload.");
      }
      const priorRecord = quotes.get(prior.quote_id);
      if (priorRecord && !priorRecord.executed && Date.parse(priorRecord.doc.expires_at) > Date.now()) {
        if (body.capability_id === "appointment.request_quote") {
          return send(res, 200, {
            capability_id: "appointment.request_quote", quote_request_id: prior.quote_request_id,
            status: "quote_issued", quote_id: priorRecord.doc.quote_id, quote: priorRecord.doc,
          });
        }
        return send(res, 200, priorRecord.doc);
      }
    }
  }
  let signed = null;
  if (body.capability_id === "appointment.reserve") signed = quoteReserve(res, req, params);
  else if (body.capability_id === "appointment.reschedule") signed = quoteReschedule(res, req, params);
  else if (body.capability_id === "appointment.cancel") signed = quoteCancel(res, req, params);
  else if (body.capability_id === "appointment.request_quote") signed = quoteRequestQuote(res, req, params);
  else {
    return fail(res, 400, "validation", "unknown_capability",
      `Unknown capability: ${String(body.capability_id)}`);
  }
  if (idemKey && signed?.quote_id) {
    quoteIdempotency.set(idemKey, { payload_hash: payloadHash, quote_id: signed.quote_id,
      quote_request_id: quoteRequestIds.get(signed) });
  }
}

// ---------------------------------------------------------------- approve
const APPROVAL_METHODS = new Set(["explicit_confirmation", "biometric", "passkey", "delegated_mandate"]);
const PAYMENT_METHODS = new Set(["card_wallet", "card", "bank", "invoice", "escrow"]);
const PAYMENT_PURPOSES = new Set(["full_payment", "deposit", "hold", "no_show_fee", "subscription"]);
const APPROVAL_FIELDS = new Set([
  "approval_id", "quote_id", "capability_id", "business", "commitment_hash", "approver",
  "approved_at", "expires_at", "single_use", "nonce", "scope",
  "approval_method", "payment_authorization", "signature", "extensions", "protocol_version",
  "grant_id", "signer", "mandate",
]);
const PAYMENT_FIELDS = new Set([
  "authorization_id", "quote_id", "business", "payer", "purpose", "valid_until",
  "mandate_ref", "method", "provider", "token_reference", "amount_cap",
  "commitment_hash", "status", "grant_id",
]);
const EXTENSION_KEY_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const isMoney = (v) => isPlainObject(v) && Object.keys(v).length === 2 &&
  Number.isSafeInteger(v.amount_minor) && v.amount_minor >= 0 &&
  typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);
const moneyEqual = (a, b) => isMoney(a) && isMoney(b) &&
  a.amount_minor === b.amount_minor && a.currency === b.currency;
const unknownCritical = (where, field) => problem(400, "validation", "unknown_critical_field",
  `Unknown critical field: ${where}.${field}; consent/payment/identity-bearing unknowns are refused, not ignored.`);
function closedKeysIssue(value, allowed, where) {
  if (!isPlainObject(value)) return null;
  for (const field of Object.keys(value)) {
    if (!allowed.includes(field)) return unknownCritical(where, field);
  }
  return null;
}
function extensionsIssue(extensions) {
  if (extensions === undefined) return null;
  if (!isPlainObject(extensions)) return unknownCritical("extensions", "(value)");
  for (const field of Object.keys(extensions)) {
    if (!EXTENSION_KEY_RE.test(field)) return unknownCritical("extensions", field);
  }
  const reference = extensions["io.github.jingyao1991.merchant-agent-protocol.reference"];
  if (reference !== undefined) {
    if (!isPlainObject(reference)) return unknownCritical("extensions.io.github.jingyao1991.merchant-agent-protocol.reference", "(value)");
    const issue = closedKeysIssue(reference, ["agent_signing_key"], "extensions.io.github.jingyao1991.merchant-agent-protocol.reference");
    if (issue) return issue;
    if (reference.agent_signing_key !== undefined) {
      if (!isPlainObject(reference.agent_signing_key)) return unknownCritical("agent_signing_key", "(value)");
      return closedKeysIssue(reference.agent_signing_key,
        ["key_id", "algorithm", "public_key", "status"], "agent_signing_key");
    }
  }
  return null;
}
function agentKeyOf(doc) {
  const ext = isPlainObject(doc?.extensions)
    ? doc.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] : undefined;
  return isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
}
function businessRefIssue(value, expectedDomain, where, mismatch) {
  const issue = closedKeysIssue(value, ["domain", "legal_name"], where);
  if (issue) return issue;
  if (!isPlainObject(value) || value.domain !== expectedDomain ||
      (value.legal_name !== undefined && typeof value.legal_name !== "string")) return mismatch;
  return null;
}

/**
 * Validate an approval against its quote (approval schema + consent
 * rules). Nothing is recorded on failure, so a rejected approval never
 * burns the quote, its nonce, or its payment authorization.
 */
function validateApproval(body, quote, meta) {
  // Cycle 18: version first, so a 0.2 peer learns unsupported_version
  // (the negotiation signal), not unknown_critical_field for its new
  // fields. Signature object is closed: it is excluded from the signed
  // canonical form, so extras would be unsigned mutable terms.
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return versionIssue;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) return unknownCritical("approval", field);
  }
  const signatureIssue = closedKeysIssue(body.signature,
    ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (signatureIssue) return signatureIssue;
  // Closed hash/money (cycle 18): extras are unknown critical terms,
  // not hash/cap mismatches.
  const hashIssue = closedKeysIssue(body.commitment_hash,
    ["algorithm", "value"], "commitment_hash") ||
    closedKeysIssue(body.scope?.max_amount, ["amount_minor", "currency"], "scope.max_amount") ||
    closedKeysIssue(body.payment_authorization?.amount_cap,
      ["amount_minor", "currency"], "payment_authorization.amount_cap") ||
    closedKeysIssue(body.payment_authorization?.commitment_hash,
      ["algorithm", "value"], "payment_authorization.commitment_hash");
  if (hashIssue) return hashIssue;
  const extIssue = extensionsIssue(body.extensions);
  if (extIssue) return extIssue;
  // Appointments profile: grant/mandate/delegate approvals are known
  // core fields this profile does not support — say so with the consent
  // code, not unknown_critical_field (cycle 18 verdict matrix).
  if (body.grant_id !== undefined || body.mandate !== undefined ||
      body.approval_method === "delegated_mandate" ||
      body.approver?.type === "delegate" ||
      body.payment_authorization?.grant_id !== undefined ||
      body.payment_authorization?.mandate_ref !== undefined) {
    return problem(403, "consent", "delegated_approval_not_supported",
      "Grant/mandate/delegate approval is not supported by the appointments profile; explicit user approval required.");
  }
  const canonicalIssue = canonicalSafeIssue(body);
  if (canonicalIssue) return canonicalIssue;
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (approvals.has(body.approval_id) ||
      (typeof body.nonce === "string" && approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  const priorApproval = approvals.get(approvalByQuote.get(quote.quote_id));
  if (priorApproval && Date.parse(priorApproval.expires_at) > Date.now()) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch",
      "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) return problem(400, "validation", "invalid_approver", "approver is required.");
  const approverIssue = closedKeysIssue(approver, ["type", "pseudonymous_id", "platform"], "approver");
  if (approverIssue) return approverIssue;
  if (!["user", "delegate"].includes(approver.type) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver",
      "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  // Reschedule/cancel quotes act on an existing booking: only its owner
  // (the original approver, same agent key) may approve them.
  if (meta.booking_reference) {
    const booking = bookings.get(meta.booking_reference);
    const agentKey = agentKeyOf(body);
    if (!booking || approver.pseudonymous_id !== booking.owner.pseudonymous_id ||
        approver.platform !== booking.owner.platform ||
        agentKey?.algorithm !== booking.owner.agent_algorithm ||
        agentKey?.public_key !== booking.owner.agent_public_key) {
      return problem(403, "policy", "receipt_not_owned",
        "This quote acts on a booking owned by a different approver/agent key.");
    }
  }
  const businessIssue = businessRefIssue(body.business, quote.business?.domain, "business",
    problem(403, "consent", "business_mismatch", "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return businessIssue;
  if (body.single_use !== true || typeof body.nonce !== "string" ||
      body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval",
      "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(body.approved_at ?? "");
  const expiresAt = Date.parse(body.expires_at ?? "");
  if (Number.isNaN(approvedAt) || approvedAt > now + 5 * 60_000 ||
      approvedAt < Date.parse(quote.issued_at) - 5 * 60_000) {
    return problem(400, "consent", "invalid_approval_time",
      "approved_at must be a valid date-time within clock-skew tolerance of the quote and not in the future.");
  }
  if (Number.isNaN(expiresAt) || expiresAt <= now) {
    return problem(410, "consent", "approval_expired", "Approval has expired.");
  }
  if (expiresAt > Date.parse(quote.expires_at)) {
    return problem(400, "consent", "approval_outlives_quote", "Approval expires_at must not exceed the quote expiry.");
  }
  if (!APPROVAL_METHODS.has(body.approval_method)) {
    return problem(400, "validation", "invalid_approval_method", "approval_method is not recognized.");
  }
  const scope = body.scope;
  const scopeIssue = closedKeysIssue(scope, ["max_amount", "data_fields_consented", "purpose"], "scope");
  if (scopeIssue) return scopeIssue;
  // Cap equality: exactly one worst-case number. scope.max_amount and the
  // payment authorization cap must each equal quote.payment.amount_cap.
  const cap = quote.payment?.amount_cap;
  if (!isMoney(cap) || cap.currency !== quote.price.currency || cap.amount_minor < quote.price.amount_minor) {
    return problem(403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  if (!isPlainObject(scope) || !moneyEqual(scope.max_amount, cap)) {
    return problem(403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const allowedFields = new Set((quote.data_required ?? []).map((d) => String(d.field)));
  const consented = scope.data_fields_consented;
  if (!Array.isArray(consented) || consented.some((f) => typeof f !== "string") ||
      new Set(consented).size !== consented.length) {
    return problem(400, "validation", "invalid_scope", "scope.data_fields_consented must be an array of unique field names.");
  }
  for (const field of consented) {
    if (!allowedFields.has(field)) {
      return problem(403, "policy", "data_overcollection", `Data field ${field} is not in the quote's data_required.`);
    }
  }
  for (const d of quote.data_required ?? []) {
    if (d.required === true && !consented.includes(String(d.field))) {
      return problem(403, "consent", "required_data_not_consented",
        `Required data field ${d.field} was not consented to.`);
    }
  }
  const paymentRequired = quote.payment?.required === true;
  const payment = body.payment_authorization;
  if (paymentRequired && !isPlainObject(payment)) {
    return problem(402, "payment", "payment_authorization_invalid",
      "Quote requires a payment authorization bound to the commitment hash.");
  }
  if (isPlainObject(payment)) {
    for (const field of Object.keys(payment)) {
      if (!PAYMENT_FIELDS.has(field)) return unknownCritical("payment_authorization", field);
    }
    const token = payment.token_reference;
    if (typeof token !== "string" || !token || token.length > 256 ||
        /^[0-9][0-9 -]{11,}[0-9]$/.test(token)) {
      return problem(403, "policy", "data_overcollection",
        "token_reference must be an opaque provider token, never a card/account number.");
    }
    // Cycle-17 R3: test environment (the only one this example serves;
    // production refuses startup above) accepts only sandbox tokens.
    if (!SANDBOX_TOKEN_RE.test(token)) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Test environment accepts only sandbox payment tokens matching ^tok_(test|sandbox)_[A-Za-z0-9_-]+$; arbitrary tokens are refused.");
    }
    if (!PAYMENT_METHODS.has(payment.method) ||
        (paymentRequired && !(quote.payment.methods ?? []).includes(payment.method)) ||
        payment.status !== "authorized" ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash)) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Payment authorization must claim authorized status and be bound to the commitment hash.");
    }
    if (paymentAuthorizationIds.has(payment.authorization_id)) {
      return problem(402, "payment", "authorization_reused",
        "One payment authorization funds one commitment; this authorization_id was already recorded.");
    }
    if (!moneyEqual(payment.amount_cap, cap)) {
      return problem(402, "payment", "cap_mismatch",
        "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
    }
    const expectedPurpose = quote.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    const validUntil = Date.parse(payment.valid_until ?? "");
    if (!PAYMENT_PURPOSES.has(payment.purpose) || payment.purpose !== expectedPurpose ||
        Number.isNaN(validUntil) || validUntil <= now ||
        validUntil > expiresAt || validUntil > Date.parse(quote.expires_at)) {
      return problem(402, "payment", "payment_authorization_invalid",
        `payment_authorization.purpose must be ${expectedPurpose} for this quote and valid_until must be ` +
        "in the future, no later than the approval and quote expiries.");
    }
    if (payment.quote_id !== undefined && payment.quote_id !== quote.quote_id) {
      return problem(402, "payment", "payment_authorization_invalid",
        "payment_authorization.quote_id must equal the quote_id when present.");
    }
    if (payment.business !== undefined) {
      const issue = businessRefIssue(payment.business, quote.business?.domain,
        "payment_authorization.business",
        problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.business.domain must equal the quote business domain when present."));
      if (issue) return issue;
    }
    if (payment.payer !== undefined) {
      const payerIssue = closedKeysIssue(payment.payer, ["pseudonymous_id", "platform"], "payment_authorization.payer");
      if (payerIssue) return payerIssue;
      if (!isPlainObject(payment.payer) ||
          payment.payer.pseudonymous_id !== approver.pseudonymous_id ||
          (payment.payer.platform !== undefined && payment.payer.platform !== approver.platform)) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.payer must match the approver when present.");
      }
    }
  }
  return null;
}

async function handleApprove(req, res) {
  const body = await readJson(req);
  const record = quotes.get(String(body.quote_id));
  if (!record) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  const quote = record.doc;
  if (Date.parse(quote.expires_at) < Date.now()) {
    sweepExpiredQuotes();
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  if (body.capability_id !== quote.capability_id) {
    return fail(res, 400, "validation", "unknown_capability",
      `capability_id must equal the quote's capability (${quote.capability_id}).`);
  }
  const issue = validateApproval(body, quote, record.meta);
  if (issue) return failProblem(res, issue);
  const agentKey = agentKeyOf(body) ?? {};
  if (!SIGNING_ALGORITHMS.includes(agentKey.algorithm) || typeof agentKey.public_key !== "string" ||
      body.signature?.algorithm !== agentKey.algorithm ||
      body.signature?.key_id !== agentKey.key_id || !verifyDoc(body, agentKey)) {
    return fail(res, 403, "consent", "invalid_approval_signature",
      "Approval signature does not verify against the agent signing key.");
  }
  if (agentRateLimited(req, res, String(agentKey.public_key))) return;
  approvals.set(String(body.approval_id), body);
  approvalNonces.add(String(body.nonce));
  approvalByQuote.set(quote.quote_id, String(body.approval_id));
  if (isPlainObject(body.payment_authorization)) {
    paymentAuthorizationIds.add(body.payment_authorization.authorization_id);
  }
  send(res, 200, body); // recorded approval returned as-is; signature is the approver's
}

// ---------------------------------------------------------------- execute
function receiptDoc({ quote, approval, idempotencyKey, capabilityId, status, outcome,
  amountChargedMinor, lineItems, bookingReference }) {
  const executedAt = new Date();
  const payment = approval?.payment_authorization;
  return signDoc({
    protocol_version: PROTOCOL_VERSION,
    receipt_id: randomUUID(),
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    ...(typeof payment?.authorization_id === "string" && payment.authorization_id
      ? { payment_authorization_id: payment.authorization_id } : {}),
    capability_id: capabilityId,
    business: businessRef,
    commitment_hash: quote.commitment_hash,
    status,
    executed_at: executedAt.toISOString(),
    idempotency_key: idempotencyKey,
    outcome,
    amount_charged: money(amountChargedMinor),
    ...(lineItems ? { line_items: lineItems } : {}),
    references: {
      business_reference: bookingReference,
      payment_reference: String(payment?.authorization_id ?? ""),
      confirmation_code: bookingReference,
    },
    terms_snapshot: {
      cancellation_policy: quote.terms.cancellation_policy,
      refund_policy: quote.terms.refund_policy ?? REFUND_POLICY,
      terms_url: `${ORIGIN}/terms`,
    },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${ORIGIN}/merchant-agent-protocol/actions/dispute`,
    },
    support: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.appointments": {
        profile_version: "0.1",
        booking_reference: bookingReference,
      },
    },
  });
}

function executeBooking(res, record, approval, idempotencyKey) {
  const { doc: quote, meta } = record;
  const service = byService.get(meta.service_id);
  // The quote held the slot; converting the hold cannot double-book.
  if (!slotFree(meta.provider_id, meta.starts_ms, meta.ends_ms, { excludeQuoteId: quote.quote_id })) {
    return fail(res, 409, "capacity", "slot_unavailable",
      "The held slot is no longer available; no charge was captured.");
  }
  const capturedMinor = meta.payment_plan === "full" ? meta.price_minor : meta.deposit_minor;
  const bookingReference = `NW-${randomUUID().slice(0, 8).toUpperCase()}`;
  const booking = {
    booking_reference: bookingReference,
    status: "confirmed",
    service_id: meta.service_id,
    provider_id: meta.provider_id,
    location_id: meta.location_id,
    starts_ms: meta.starts_ms,
    ends_ms: meta.ends_ms,
    party_size: meta.party_size,
    payment_plan: meta.payment_plan,
    price_minor: meta.price_minor,
    deposit_minor: meta.deposit_minor,
    fee_minor: meta.fee_minor,
    captured_minor: capturedMinor,
    refunded_minor: 0,
    fee_charged_minor: 0,
    owner: {
      pseudonymous_id: approval.approver.pseudonymous_id,
      platform: approval.approver.platform,
      agent_public_key: agentKeyOf(approval)?.public_key,
      agent_key_id: agentKeyOf(approval)?.key_id,
      agent_algorithm: agentKeyOf(approval)?.algorithm,
    },
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    original_receipt_id: null,
    current_receipt_id: null,
    cancellation_receipt_id: null,
  };
  const receipt = receiptDoc({
    quote, approval, idempotencyKey,
    capabilityId: quote.capability_id, status: "completed",
    outcome: {
      summary:
        `Booking ${bookingReference} confirmed: ${service.name} for ${meta.party_size} on ` +
        `${formatInTz(meta.starts_ms)} ${TIMEZONE} with ${providers[meta.provider_id].name}. ` +
        (meta.payment_plan === "full"
          ? `${usd(capturedMinor)} captured in full.`
          : `${usd(capturedMinor)} deposit captured; ${usd(meta.price_minor - capturedMinor)} balance due at the appointment.`),
      details: {
        booking_reference: bookingReference,
        service_id: meta.service_id,
        provider_id: meta.provider_id,
        location_id: meta.location_id,
        starts_at: formatInTz(meta.starts_ms),
        ends_at: formatInTz(meta.ends_ms),
        timezone: TIMEZONE,
        party_size: meta.party_size,
        status: "confirmed",
        total_price: money(meta.price_minor),
        amount_charged_now: money(capturedMinor),
        deposit_captured: money(meta.payment_plan === "full" ? 0 : capturedMinor),
        balance_due_on_fulfillment: money(meta.price_minor - capturedMinor),
        amount_cap: quote.payment.amount_cap,
        cancellation_deadline: formatInTz(meta.starts_ms - FREE_CANCEL_MS),
        late_cancel_fee: money(meta.fee_minor),
        no_show_fee: money(meta.fee_minor),
      },
    },
    amountChargedMinor: capturedMinor,
    lineItems: quote.line_items,
    bookingReference,
  });
  booking.original_receipt_id = receipt.receipt_id;
  booking.current_receipt_id = receipt.receipt_id;
  const events = buildEvents([
    { eventType: "quote.issued", capabilityId: quote.capability_id,
      payload: { price: quote.price, booking_reference: bookingReference, expires_at: quote.expires_at } },
    { eventType: "approval.recorded", capabilityId: quote.capability_id,
      payload: { approval_id: approval.approval_id, booking_reference: bookingReference } },
    { eventType: "execution.completed", capabilityId: quote.capability_id,
      payload: { booking_reference: bookingReference, starts_at: formatInTz(meta.starts_ms), status: "confirmed" } },
    { eventType: "payment.captured", capabilityId: quote.capability_id,
      payload: { amount: money(capturedMinor), booking_reference: bookingReference,
        payment_ref: String(approval.payment_authorization?.authorization_id ?? "") } },
    { eventType: "receipt.issued", capabilityId: quote.capability_id,
      payload: { receipt_id: receipt.receipt_id, booking_reference: bookingReference, status: "completed" } },
  ], booking);
  bookings.set(bookingReference, booking);
  receipts.set(receipt.receipt_id, { doc: receipt, booking_reference: bookingReference, kind: "booking" });
  commitEvents(booking, events);
  return receipt;
}

function executeReschedule(res, record, approval, idempotencyKey) {
  const { doc: quote, meta } = record;
  const booking = bookings.get(meta.booking_reference);
  if (!booking || booking.status !== "confirmed") {
    return fail(res, 409, "policy", "booking_not_active",
      "The booking is no longer active; the reschedule was not executed and nothing was captured.");
  }
  // Atomic swap: verify the new slot is still ours (held by this quote)
  // before touching the original booking.
  if (!slotFree(meta.provider_id, meta.starts_ms, meta.ends_ms,
      { excludeBookingRef: booking.booking_reference, excludeQuoteId: quote.quote_id })) {
    return fail(res, 409, "capacity", "slot_unavailable",
      "The new slot is no longer available; the original booking is unchanged.");
  }
  if (meta.snapshot && (booking.starts_ms !== meta.snapshot.starts_ms ||
      booking.captured_minor !== meta.snapshot.captured_minor ||
      booking.refunded_minor !== meta.snapshot.refunded_minor ||
      booking.current_receipt_id !== meta.snapshot.current_receipt_id)) {
    return fail(res, 409, "policy", "booking_changed",
      "The booking changed after this reschedule quote was issued; request a fresh quote. Nothing was captured.");
  }
  const previousStartsMs = booking.starts_ms;
  const feeMinor = meta.fee_minor;
  const receipt = receiptDoc({
    quote, approval, idempotencyKey,
    capabilityId: "appointment.reschedule", status: "completed",
    outcome: {
      summary:
        `Booking ${booking.booking_reference} rescheduled from ${formatInTz(previousStartsMs)} ` +
        `to ${formatInTz(meta.starts_ms)} ${TIMEZONE}. Price delta ${usd(0)}` +
        (feeMinor ? `; late reschedule fee ${usd(feeMinor)} captured.` : "; no fee."),
      details: {
        booking_reference: booking.booking_reference,
        service_id: booking.service_id,
        provider_id: meta.provider_id,
        location_id: booking.location_id,
        previous_starts_at: formatInTz(previousStartsMs),
        starts_at: formatInTz(meta.starts_ms),
        ends_at: formatInTz(meta.ends_ms),
        timezone: TIMEZONE,
        status: "confirmed",
        price_delta: money(0),
        fee_charged: money(feeMinor),
        supersedes_receipt_id: booking.current_receipt_id,
      },
    },
    amountChargedMinor: feeMinor,
    lineItems: quote.line_items,
    bookingReference: booking.booking_reference,
  });
  // Commit the swap only now: original slot released, new slot occupied.
  booking.starts_ms = meta.starts_ms;
  booking.ends_ms = meta.ends_ms;
  booking.provider_id = meta.provider_id;
  booking.captured_minor += feeMinor;
  booking.fee_charged_minor += feeMinor;
  booking.current_receipt_id = receipt.receipt_id;
  receipts.set(receipt.receipt_id, { doc: receipt, booking_reference: booking.booking_reference, kind: "reschedule" });
  const specs = [
    { eventType: "modification.completed", capabilityId: "appointment.reschedule", quoteId: quote.quote_id,
      payload: { booking_reference: booking.booking_reference,
        previous_starts_at: formatInTz(previousStartsMs), starts_at: formatInTz(meta.starts_ms),
        price_delta: money(0), fee_charged: money(feeMinor), receipt_id: receipt.receipt_id } },
  ];
  if (feeMinor > 0) {
    specs.push({ eventType: "payment.captured", capabilityId: "appointment.reschedule", quoteId: quote.quote_id,
      payload: { amount: money(feeMinor), booking_reference: booking.booking_reference,
        payment_ref: String(approval.payment_authorization?.authorization_id ?? "") } });
  }
  specs.push({ eventType: "receipt.issued", capabilityId: "appointment.reschedule", quoteId: quote.quote_id,
    payload: { receipt_id: receipt.receipt_id, booking_reference: booking.booking_reference, status: "completed" } });
  commitEvents(booking, buildEvents(specs, booking));
  return receipt;
}

/** Create the cancellation receipt + events and mark the booking cancelled. */
function performCancellation(booking, { quote, approval, idempotencyKey, cancelledBy, quotedTerms }) {
  // Cycle 22: a quote-first cancel honours the QUOTED fee/refund/
  // additional-capture (the commitment the user approved), never a
  // recomputation at execute time that could capture above the
  // cancel quote's amount_cap after the free-cancel deadline passes.
  const { feeMinor, refundMinor, additionalCaptureMinor } = quotedTerms ?? cancellationTerms(booking);
  const service = byService.get(booking.service_id);
  const receipt = receiptDoc({
    quote, approval, idempotencyKey,
    capabilityId: "appointment.cancel", status: "cancelled",
    outcome: {
      summary:
        `Booking ${booking.booking_reference} (${service.name}, ${formatInTz(booking.starts_ms)} ${TIMEZONE}) ` +
        `cancelled. Fee kept ${usd(feeMinor)}; refund ${usd(refundMinor)} to the original payment ` +
        `method within 5 business days` +
        (additionalCaptureMinor ? `; ${usd(additionalCaptureMinor)} additional capture up to the declared fee.` : "."),
      details: {
        booking_reference: booking.booking_reference,
        service_id: booking.service_id,
        starts_at: formatInTz(booking.starts_ms),
        ends_at: formatInTz(booking.ends_ms),
        timezone: TIMEZONE,
        status: "cancelled",
        cancels_receipt_id: booking.original_receipt_id,
        refund: money(refundMinor),
        fee_charged: money(feeMinor),
        additional_capture: money(additionalCaptureMinor),
      },
    },
    amountChargedMinor: additionalCaptureMinor,
    lineItems: quote.line_items,
    bookingReference: booking.booking_reference,
  });
  booking.status = "cancelled";
  booking.captured_minor += additionalCaptureMinor;
  booking.refunded_minor += refundMinor;
  booking.fee_charged_minor += feeMinor;
  booking.cancellation_receipt_id = receipt.receipt_id;
  booking.current_receipt_id = receipt.receipt_id;
  receipts.set(receipt.receipt_id, { doc: receipt, booking_reference: booking.booking_reference, kind: "cancellation" });
  const specs = [
    { eventType: "cancellation.completed", capabilityId: "appointment.cancel", quoteId: quote.quote_id,
      payload: { booking_reference: booking.booking_reference, cancelled_by: cancelledBy,
        cancellation_receipt_id: receipt.receipt_id, status: "cancelled",
        refund: money(refundMinor), fee_charged: money(feeMinor) } },
  ];
  if (refundMinor > 0) {
    specs.push({ eventType: "refund.issued", capabilityId: "appointment.cancel", quoteId: quote.quote_id,
      payload: { booking_reference: booking.booking_reference, amount: money(refundMinor),
        refund_ref: `refund_${receipt.receipt_id.slice(0, 8)}` } });
  }
  commitEvents(booking, buildEvents(specs, booking));
  return receipt;
}

function executeCancel(res, record, approval, idempotencyKey) {
  const booking = bookings.get(record.meta.booking_reference);
  if (!booking) return fail(res, 404, "validation", "unknown_receipt", "Booking not found.");
  if (booking.status === "cancelled" && booking.cancellation_receipt_id) {
    // Already cancelled (e.g. via core cancel): idempotent original receipt.
    return receipts.get(booking.cancellation_receipt_id).doc;
  }
  if (booking.status !== "confirmed") {
    return fail(res, 409, "policy", "booking_not_active", `Booking is ${booking.status}.`);
  }
  const meta = record.meta;
  if (meta.snapshot && (booking.starts_ms !== meta.snapshot.starts_ms ||
      booking.captured_minor !== meta.snapshot.captured_minor ||
      booking.refunded_minor !== meta.snapshot.refunded_minor ||
      booking.current_receipt_id !== meta.snapshot.current_receipt_id)) {
    return fail(res, 409, "policy", "booking_changed",
      "The booking changed after this cancel quote was issued; request a fresh quote. No refund or capture was made.");
  }
  return performCancellation(booking, {
    quote: record.doc, approval, idempotencyKey, cancelledBy: "user",
    quotedTerms: { feeMinor: meta.fee_minor, refundMinor: meta.refund_minor,
      additionalCaptureMinor: meta.additional_capture_minor },
  });
}

async function handleExecute(req, res) {
  const body = await readJson(req);
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return failProblem(res, versionIssue);
  for (const field of Object.keys(body)) {
    if (!["quote_id", "approval_id", "idempotency_key", "protocol_version"].includes(field)) {
      return fail(res, 400, "validation", "unknown_critical_field",
        `Unknown critical field: execute.${field}; execute unknowns are refused, not ignored.`);
    }
  }
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) {
    return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  }
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key",
      "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  // Cycle 21: execute (fresh and idempotent replay alike) requires the
  // signed owner proof, as authenticated reads always apply here;
  // quote+approval UUID possession neither triggers the commitment nor
  // discloses the replayed receipt. Before replay/existence disclosure.
  {
    const proofApproval = approvals.get(String(body.approval_id));
    const proofIssue = signedOwnerProofIssue(req, { action: "execute",
      fields: { quote_id: String(body.quote_id), approval_id: String(body.approval_id),
        idempotency_key: idempotencyKey },
      approval: proofApproval && proofApproval.quote_id === String(body.quote_id)
        ? proofApproval : undefined,
      reuseFingerprint: sha256Hash({ action: "execute", quote_id: String(body.quote_id),
        approval_id: String(body.approval_id), idempotency_key: idempotencyKey }).value });
    if (proofIssue) return failProblem(res, proofIssue);
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  // Cycle 20: scoped replay lookup only once quote+approval are known
  // and bound; guessed keys with unknown/mismatched ids reveal nothing.
  const replayRecord = quotes.get(String(body.quote_id));
  const replayApproval = approvals.get(String(body.approval_id));
  const scopedKey = replayRecord && replayApproval &&
      replayApproval.quote_id === replayRecord.doc.quote_id
    ? scopedIdempotencyKey(replayApproval, replayRecord.doc.capability_id, idempotencyKey) : null;
  const prior = scopedKey ? idempotency.get(scopedKey) : undefined;
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse",
        "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, receipts.get(prior.receipt_id).doc); // replay: same receipt, no double capture
  }
  const record = quotes.get(String(body.quote_id));
  if (!record) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  const quote = record.doc;
  if (record.executed || consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used",
      "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) {
    sweepExpiredQuotes();
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id ||
      !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch",
      "A valid approval bound to this quote's commitment hash is required.");
  }
  if (Date.parse(approval.expires_at) < Date.now()) {
    return fail(res, 410, "consent", "approval_expired", "Approval has expired.");
  }
  // Cap equality re-checked at execute; capture can never exceed the cap.
  const cap = quote.payment.amount_cap;
  if (!moneyEqual(approval.scope?.max_amount, cap) ||
      (isPlainObject(approval.payment_authorization) &&
        !moneyEqual(approval.payment_authorization.amount_cap, cap))) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Approval/payment caps must exactly equal the quote payment amount_cap.");
  }
  // Cycle 22: re-check the payment authorization at execute (status,
  // purpose, rail, hash, valid_until) — approval-time checks do not
  // cover an authorization that expires before execute.
  if (quote.payment?.required === true || isPlainObject(approval.payment_authorization)) {
    const payment = approval.payment_authorization;
    const expectedPurpose = quote.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    if (!isPlainObject(payment) || payment.status !== "authorized" ||
        payment.purpose !== expectedPurpose ||
        (quote.payment?.required === true &&
          !(quote.payment.methods ?? []).includes(payment.method)) ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
        !(Date.parse(payment.valid_until ?? "") > Date.now()) ||
        Date.parse(payment.valid_until ?? "") > Date.parse(approval.expires_at) ||
        Date.parse(payment.valid_until ?? "") > Date.parse(quote.expires_at)) {
      return fail(res, 402, "payment", "payment_authorization_invalid",
        "Payment authorization must claim authorized status, carry the quote-bound purpose/method/hash, and be unexpired at execute.");
    }
  }
  let receipt;
  if (record.meta.kind === "booking") receipt = executeBooking(res, record, approval, idempotencyKey);
  else if (record.meta.kind === "reschedule") receipt = executeReschedule(res, record, approval, idempotencyKey);
  else receipt = executeCancel(res, record, approval, idempotencyKey);
  if (!receipt) return; // handler already sent an error; quote stays unexecuted
  record.executed = true;
  consumedApprovals.add(String(approval.approval_id));
  idempotency.set(scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
    { payload_hash: payloadHash, receipt_id: receipt.receipt_id });
  send(res, 201, receipt);
}

// ------------------------------------------- ownership proofs (cancel etc.)
// Cancel/dispute/status require a signed ownership request from the
// booking approval's approver, signed by the approval's agent key.
// Nonces are single-use; the one exception is an idempotent cancel replay
// against an already-cancelled booking (same receipt only).
const RECEIPT_REQUEST_FIELDS = [
  "receipt_id", "idempotency_key", "action", "requester", "nonce",
  "requested_at", "reason", "description", "extensions", "signature", "protocol_version",
];
function receiptOwnershipIssue(body, booking, action, alreadyCancelled = false) {
  const required = problem(403, "consent", "receipt_ownership_required",
    "A signed receipt-ownership request (requester, nonce, requested_at, agent signing key, " +
    "signature) is required; receipt_id alone is not a capability.");
  const invalid = problem(403, "policy", "receipt_not_owned",
    "Signed receipt-ownership request does not match the booking owner/agent key, or is stale/replayed.");
  for (const field of Object.keys(body)) {
    if (!RECEIPT_REQUEST_FIELDS.includes(field)) return { issue: unknownCritical("receipt_request", field) };
  }
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return { issue: versionIssue };
  const extIssue = extensionsIssue(body.extensions);
  if (extIssue) return { issue: extIssue };
  const requesterIssue = closedKeysIssue(body.requester, ["type", "pseudonymous_id", "platform"], "requester");
  if (requesterIssue) return { issue: requesterIssue };
  const signatureIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (signatureIssue) return { issue: signatureIssue };
  const agentKey = agentKeyOf(body);
  if (body.action === undefined || !isPlainObject(body.requester) ||
      typeof body.nonce !== "string" || typeof body.requested_at !== "string" ||
      !isPlainObject(agentKey) || !isPlainObject(body.signature)) {
    return { issue: required };
  }
  const requester = body.requester;
  if (body.action !== action ||
      requester.pseudonymous_id !== booking.owner.pseudonymous_id ||
      requester.platform !== booking.owner.platform ||
      !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      agentKey.algorithm !== booking.owner.agent_algorithm ||
      agentKey.public_key !== booking.owner.agent_public_key ||
      (booking.owner.agent_key_id !== undefined && agentKey.key_id !== booking.owner.agent_key_id) ||
      body.signature.algorithm !== agentKey.algorithm ||
      body.signature.key_id !== agentKey.key_id ||
      typeof body.signature.value !== "string" ||
      body.nonce.length < 16 || body.nonce.length > 256 ||
      !verifyDoc(body, agentKey)) {
    return { issue: invalid };
  }
  const nonceKey = [requester.pseudonymous_id, requester.platform, agentKey.public_key, body.nonce].join("|");
  const seen = receiptRequestNonces.get(nonceKey);
  const replay = alreadyCancelled && seen?.action === action &&
    seen.receipt_id === String(body.receipt_id);
  if (seen && !replay) {
    return { issue: problem(409, "consent", "nonce_replay",
      "Receipt-request nonce was already used; signed requests are single-use.") };
  }
  const requestedAt = Date.parse(body.requested_at);
  if (!replay && (Number.isNaN(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000)) {
    return { issue: invalid };
  }
  return { issue: null, nonceKey };
}
function recordNonce(ownership, action, receiptId) {
  if (ownership.nonceKey) {
    receiptRequestNonces.set(ownership.nonceKey, { action, receipt_id: String(receiptId) });
  }
}

// Core cancel endpoint (validator L4): signed ownership proof, exact
// refund/fee per the original quote, idempotent. The appointment.cancel
// capability above is the quote-first path to the same outcome.
async function handleCancel(req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key",
      "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const found = findBookingByReceipt(body.receipt_id);
  const booking = found?.booking;
  const existing = booking?.cancellation_receipt_id
    ? receipts.get(booking.cancellation_receipt_id).doc : null;
  // Cycle 20: ownership proof before existence disclosure (dummy owner).
  const ownership = receiptOwnershipIssue(body, booking ?? { owner: {
    pseudonymous_id: "\0none", platform: "\0none",
    agent_algorithm: "Ed25519", agent_public_key: "\0none" } }, "cancel", !!existing);
  if (ownership.issue) return failProblem(res, ownership.issue);
  if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  recordNonce(ownership, "cancel", body.receipt_id);
  if (existing) return send(res, 200, existing); // idempotent, no second refund
  if (booking.status !== "confirmed") {
    return fail(res, 409, "policy", "booking_not_active", `Booking is ${booking.status}.`);
  }
  const originalQuote = quotes.get(booking.quote_id).doc;
  const originalApproval = approvals.get(booking.approval_id);
  const receipt = performCancellation(booking, {
    quote: originalQuote, approval: originalApproval,
    idempotencyKey: String(body.idempotency_key ?? `cancel_${booking.original_receipt_id}`),
    cancelledBy: "user",
  });
  send(res, 201, receipt);
}

const DISPUTE_REASONS = new Set(["not_as_quoted", "not_fulfilled", "charged_incorrectly",
  "cancellation_refused", "data_misuse", "unauthorized", "other"]);
async function handleDispute(req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key",
      "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const found = findBookingByReceipt(body.receipt_id);
  const disputeKey = String(body.idempotency_key ?? `dispute_${String(body.receipt_id)}`);
  const existingDispute = found ? disputes.get(String(body.receipt_id)) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy owner).
  const ownership = receiptOwnershipIssue(body, found?.booking ?? { owner: {
    pseudonymous_id: "\0none", platform: "\0none",
    agent_algorithm: "Ed25519", agent_public_key: "\0none" } }, "dispute",
    !!existingDispute && existingDispute.idempotency_key === disputeKey);
  if (ownership.issue) return failProblem(res, ownership.issue);
  if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const { receipt: receiptRecord, booking } = found;
  const receipt = receiptRecord.doc;
  const quote = quotes.get(String(receipt.quote_id))?.doc;
  const approval = approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  recordNonce(ownership, "dispute", body.receipt_id);
  if (existingDispute) {
    if (existingDispute.idempotency_key === disputeKey) return send(res, 200, existingDispute.bundle);
    return fail(res, 409, "validation", "dispute_already_open",
      "A dispute is already open for this receipt; a second dispute (new idempotency_key) is refused.");
  }
  const discovery = discoveryDoc();
  // Claim net of refunds already issued for this booking.
  const claimAmount = money(Math.max(0, booking.captured_minor - booking.refunded_minor));
  const bundle = {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason: DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other",
    description: String(body.description ?? "Dispute opened."),
    receipt_id: receipt.receipt_id,
    claim_amount: claimAmount,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        merchant_agent_protocol_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${ORIGIN}/.well-known/merchant-agent-protocol.json`,
      },
      quote,
      approval,
      receipt,
      ...(isPlainObject(approval.payment_authorization)
        ? { payment_authorization: approval.payment_authorization } : {}),
      lifecycle_events: eventsByBooking.get(booking.booking_reference) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  };
  disputes.set(String(body.receipt_id), { idempotency_key: disputeKey, bundle });
  send(res, 201, bundle);
}

// ------------------------------------------------- status / handoff invoke
function bookingStatusView(booking, receiptId) {
  return {
    receipt_id: receiptId,
    booking_reference: booking.booking_reference,
    // Core status mirrors the receipt transaction state (completed /
    // cancelled); booking_status is the appointment state.
    status: booking.status === "cancelled" ? "cancelled" : "completed",
    booking_status: booking.status,
    service_id: booking.service_id,
    provider_id: booking.provider_id,
    location_id: booking.location_id,
    starts_at: formatInTz(booking.starts_ms),
    ends_at: formatInTz(booking.ends_ms),
    timezone: TIMEZONE,
    party_size: booking.party_size,
    total_price: money(booking.price_minor),
    captured: money(booking.captured_minor),
    refunded: money(booking.refunded_minor),
    fee_charged: money(booking.fee_charged_minor),
    balance_due: money(Math.max(0, booking.price_minor - booking.captured_minor + booking.refunded_minor)),
    current_receipt_id: booking.current_receipt_id,
    lifecycle_events: eventsByBooking.get(booking.booking_reference) ?? [],
    last_sequence: (eventsByBooking.get(booking.booking_reference) ?? []).at(-1)?.sequence ?? null,
  };
}

function handleInvokeBody(res, body) {
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return failProblem(res, versionIssue);
  const params = body.parameters ?? {};

  if (body.capability_id === "appointment.status") {
    const issue = parametersIssue(params, ["receipt_id", "booking_reference"]);
    if (issue) return failProblem(res, issue);
    const found = findBookingByReceipt(params.receipt_id, params.booking_reference);
    // Cycle-18: existence is checked through the ownership proof, so an
    // unauthenticated probe cannot distinguish existent from
    // nonexistent receipt_ids (dummy owner never matches).
    const bookingForProof = found?.booking ?? { owner: {
      pseudonymous_id: "\0none", platform: "\0none",
      agent_algorithm: "Ed25519", agent_public_key: "\0none" } };
    // Authenticated read: signed ownership proof at the top level of the
    // invoke body (action "status"), same approver/agent key as booking.
    const proof = {
      receipt_id: params.receipt_id, action: "status",
      requester: body.requester, nonce: body.nonce, requested_at: body.requested_at,
      extensions: body.extensions, signature: body.signature,
      ...(body.protocol_version ? { protocol_version: body.protocol_version } : {}),
    };
    const ownership = receiptOwnershipIssue(proof, bookingForProof, "status");
    if (ownership.issue) return failProblem(res, ownership.issue);
    recordNonce(ownership, "status", params.receipt_id);
    const view = bookingStatusView(found.booking, params.receipt_id);
    return send(res, 200, {
      capability_id: "appointment.status",
      ...view,
      status: found.booking.status, // profile status vocabulary: confirmed/cancelled/...
    });
  }

  if (body.capability_id === "appointment.request_handoff") {
    const issue = parametersIssue(params,
      ["reason_code", "receipt_id", "booking_reference", "preferred_contact", "summary", "pseudonymous_id"]);
    if (issue) return failProblem(res, issue);
    if (!["user_request", "complex_booking", "complaint", "accessibility", "other"].includes(params.reason_code)) {
      return fail(res, 400, "validation", "invalid_reason_code",
        "reason_code must be user_request, complex_booking, complaint, accessibility, or other.",
        [{ field: "parameters.reason_code", issue: "invalid reason_code" }]);
    }
    if (params.summary !== undefined &&
        (typeof params.summary !== "string" || params.summary.length > 2000)) {
      return fail(res, 400, "validation", "invalid_summary", "summary must be a string of at most 2000 characters.");
    }
    let booking = null;
    if (params.receipt_id !== undefined) {
      const found = findBookingByReceipt(params.receipt_id, params.booking_reference);
      // Cycle-18: unknown receipt and wrong pseudonymous_id are the same
      // 404, and booking_reference is only echoed back when the caller
      // named the owning pseudonymous_id (existence oracle, #13).
      if (!found || (params.pseudonymous_id !== undefined &&
          params.pseudonymous_id !== found.booking.owner.pseudonymous_id)) {
        return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
      }
      if (params.pseudonymous_id !== undefined) booking = found.booking;
    }
    const now = Date.now();
    return send(res, 201, {
      capability_id: "appointment.request_handoff",
      ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
      status: "pending_human",
      participant: { kind: "ai_agent", role: "business_agent", display_name: "Studio assistant",
        disclosure: "AI assistant for Northwind Studio" },
      handoff: { state: "requested", from_kind: "ai_agent", to_kind: "human",
        reason: params.reason_code, human_fallback_url: `${ORIGIN}/support` },
      message: "I'm an AI assistant for Northwind Studio and I've handed this to a human at the studio. " +
        "A human still cannot approve a commitment on your behalf: bookings, reschedules, and " +
        "cancellations return through Quote -> Approve -> Execute.",
      // Owner-operated studio: realistic callback window, next business day.
      callback_window: {
        starts_at: new Date(now + 24 * 3600_000).toISOString(),
        ends_at: new Date(now + 26 * 3600_000).toISOString(),
        timezone: TIMEZONE,
      },
      ...(booking ? { booking_reference: booking.booking_reference, receipt_id: params.receipt_id } : {}),
      human_fallback: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
    });
  }

  return fail(res, 400, "validation", "unknown_capability",
    `Unknown capability for invoke: ${String(body.capability_id)} ` +
    "(expected appointment.status or appointment.request_handoff; " +
    "list/search go to /merchant-agent-protocol/actions/search, committing capabilities to /merchant-agent-protocol/actions/quote)");
}

// ------------------------------------------------------------ event replay
// GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?subject=quote:<id>
// Cycle 20: receipt-subject replay requires the authenticated read
// proof (action "events.read") — receipt_id alone is not a capability,
// matching appointment.status. Cycle 21: quote-subject replay
// (quote.expired only) likewise requires the signed owner proof;
// the quote id alone is not a capability.
// Cross-subject replay fails closed. Retention 30 days, gap reporting.
function handleEventReplay(req, res, url) {
  sweepExpiredQuotes();
  const subjectParam = url.searchParams.get("subject");
  const m = subjectParam?.match(/^(receipt|quote):(.+)$/);
  if (!m) {
    return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id> or quote:<quote_id>; cross-subject replay is not offered.");
  }
  const [, kind, id] = m;
  let subjectEvents;
  if (kind === "receipt") {
    const found = findBookingByReceipt(id);
    const readIssue = authenticatedReadIssue(req, found?.booking, id, "events.read");
    if (readIssue) return failProblem(res, readIssue);
    if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
    subjectEvents = eventsByBooking.get(found.booking.booking_reference) ?? [];
  } else {
    const approvalId = approvalByQuote.get(id);
    const readIssue = signedOwnerProofIssue(req, { action: "events.read",
      fields: { quote_id: id },
      approval: approvalId ? approvals.get(approvalId) : undefined,
      ownerKeyHash: quotes.get(id)?.ownerAgentHash ?? undefined });
    if (readIssue) return failProblem(res, readIssue);
    if (!quotes.has(id) && !eventsByQuote.has(id)) {
      return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
    }
    subjectEvents = eventsByQuote.get(id) ?? [];
  }
  let afterSequence = -1;
  const afterParam = url.searchParams.get("after_sequence");
  if (afterParam !== null) {
    if (!/^-?\d+$/.test(afterParam)) {
      return fail(res, 400, "validation", "invalid_after_sequence", "after_sequence must be an integer (exclusive).");
    }
    afterSequence = Number(afterParam);
  }
  let limit = 100;
  const limitParam = url.searchParams.get("limit");
  if (limitParam !== null) {
    if (!/^\d+$/.test(limitParam) || Number(limitParam) < 1 || Number(limitParam) > 500) {
      return fail(res, 400, "validation", "invalid_limit", "limit must be an integer 1-500.");
    }
    limit = Number(limitParam);
  }
  const cutoffMs = Date.now() - EVENT_RETENTION_DAYS * 86400_000;
  const retained = subjectEvents.filter((e) => Date.parse(e.occurred_at) >= cutoffMs);
  const pruned = subjectEvents.filter((e) =>
    e.sequence > afterSequence && Date.parse(e.occurred_at) < cutoffMs);
  const matching = retained.filter((e) => e.sequence > afterSequence);
  const page = matching.slice(0, limit);
  const hasMore = matching.length > page.length;
  send(res, 200, {
    events: page,
    count: page.length,
    has_more: hasMore,
    next_cursor: hasMore
      ? Buffer.from(JSON.stringify({ v: 1, after: page[page.length - 1].sequence }), "utf8").toString("base64url")
      : null,
    query: { subject: `${kind}:${id}`, after_sequence: afterSequence, limit },
    retention: {
      event_retention_days: EVENT_RETENTION_DAYS,
      retained_from: new Date(cutoffMs).toISOString(),
      earliest_available_sequence: retained.length ? retained[0].sequence : null,
      latest_sequence: subjectEvents.length ? subjectEvents[subjectEvents.length - 1].sequence : null,
    },
    gap: pruned.length
      ? { detected: true, reason: "retention_window", scope: "subject_sequence",
          missing_from_sequence: pruned[0].sequence,
          missing_to_sequence: pruned[pruned.length - 1].sequence,
          pruned_event_count: pruned.length,
          recovery: "Poll appointment.status for authoritative state, then resume replay." }
      : { detected: false },
    dedup: {
      key: "event_id",
      guidance: "Replay returns byte-identical signed envelopes; deduplicate on event_id, " +
        "apply in sequence order per subject, treat sequence <= last_applied as already applied.",
    },
  });
}

// ------------------------------------------------------------------ routes
function homePage() {
  const rows = services.map((s) =>
    `<li><strong>${s.name}</strong> — ${s.duration_minutes} min, ${usd(s.price_minor)}` +
    `${s.bookable_online ? ` (${usd(s.deposit_minor)} deposit)` : " (quote on request)"}</li>`).join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Northwind Studio</title></head>
<body>
<h1>Northwind Studio</h1>
<p>Hair, consultation, and massage in downtown. Humans book at the studio;
personal agents book through the Merchant Agent Protocol — signed discovery at
<a href="/.well-known/merchant-agent-protocol.json">/.well-known/merchant-agent-protocol.json</a>,
same services, same slot inventory.</p>
<ul>
${rows}
</ul>
<p>Free cancellation until 2 hours before your appointment. Late-cancel/no-show
fee is 50% of the quoted price, fixed exactly in the signed quote your agent shows you.</p>
</body></html>`;
}
const simplePage = (title, text) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head>` +
  `<body><h1>${title}</h1><p>${text}</p></body></html>`;

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/status\/(.+)$/);
  void (async () => {
    try {
      if (inboundRateLimited(req, res, url.pathname)) return;
      if (!negotiateExtensions(req, res)) return;
      if (route === "GET /") return send(res, 200, homePage(), "text/html; charset=utf-8");
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "GET /privacy") return send(res, 200, simplePage("Privacy",
        "Booking data (pseudonymous id, optional contact email) is retained 90 days past the appointment. Search and catalog need no user data."), "text/html; charset=utf-8");
      if (route === "GET /terms") return send(res, 200, simplePage("Terms", CANCEL_POLICY_TEXT + " " + REFUND_POLICY), "text/html; charset=utf-8");
      if (route === "GET /agent-policy") return send(res, 200, simplePage("Agent policy",
        "Personal agents may discover, search, quote, and — with the user's approval of the exact commitment hash — book, reschedule, and cancel. Conversation never expands consent."), "text/html; charset=utf-8");
      if (route === "GET /support") return send(res, 200, simplePage("Support",
        `Email hello@${DOMAIN} or ask your agent for appointment.request_handoff. Studio hours Tue-Sat 9:00-17:00 PT.`), "text/html; charset=utf-8");
      if (route === "GET /.well-known/merchant-agent-protocol.json") return send(res, 200, discoveryDoc());
      if (route === "GET /merchant-agent-protocol/capabilities") return send(res, 200, capabilities());
      if (route === "GET /merchant-agent-protocol/openapi.json") return send(res, 200, openApiDoc());
      if (route === "GET /merchant-agent-protocol/events") return handleEventReplay(req, res, url);
      if (route === "POST /merchant-agent-protocol/feedback") {
        const body = await readJson(req);
        return send(res, 202, { status: "received", ticket_id: `feedback_${randomUUID().slice(0, 8)}`,
          message: typeof body.message === "string" ? "Thanks — feedback recorded." : "Feedback recorded." });
      }
      if (route === "POST /merchant-agent-protocol/actions/search") return handleSearchBody(res, await readJson(req));
      if (route === "POST /merchant-agent-protocol/actions/quote") return handleQuoteBody(req, res, await readJson(req));
      if (route === "POST /merchant-agent-protocol/actions/invoke") return handleInvokeBody(res, await readJson(req));
      // OpenAPI capability operations: POST /merchant-agent-protocol/capabilities/<id> {parameters}
      // dispatch to the same handlers (transactable caps return a signed
      // quote, never a silent commit).
      const capabilityMatch = url.pathname.match(/^\/merchant-agent-protocol\/capabilities\/(appointment\.[a-z_]+)$/);
      if (req.method === "POST" && capabilityMatch) {
        const capabilityId = capabilityMatch[1];
        const body = await readJson(req);
        const dispatch = { ...body, capability_id: capabilityId };
        if (["appointment.list_services", "appointment.search_availability"].includes(capabilityId)) {
          return handleSearchBody(res, dispatch);
        }
        if (["appointment.status", "appointment.request_handoff"].includes(capabilityId)) {
          return handleInvokeBody(res, dispatch);
        }
        return handleQuoteBody(req, res, dispatch);
      }
      // Declared graceful gaps (see discovery): the shared OpenAPI builder
      // lists core subscription/grant paths this reference server does
      // not implement; answer with the alternative, never a bare 404.
      if (url.pathname.startsWith("/merchant-agent-protocol/events/subscriptions") || url.pathname.startsWith("/merchant-agent-protocol/grants")) {
        return fail(res, 501, "policy", "unsupported_capability",
          "Event subscriptions and scoped grants are not implemented by this reference server. " +
          "Poll appointment.status / GET /merchant-agent-protocol/events?subject=receipt:<id>, and approve each quote per deal.");
      }
      if (route === "POST /merchant-agent-protocol/actions/approve") return await handleApprove(req, res);
      if (route === "POST /merchant-agent-protocol/actions/execute") return await handleExecute(req, res);
      if (route === "POST /merchant-agent-protocol/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /merchant-agent-protocol/actions/dispute") return await handleDispute(req, res);
      if (req.method === "GET" && receiptMatch) {
        const id = decodeURIComponent(receiptMatch[1]);
        const record = receipts.get(id);
        const readIssue = authenticatedReadIssue(req,
          findBookingByReceipt(id)?.booking, id, "receipt.read");
        if (readIssue) return failProblem(res, readIssue);
        if (!record) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
        return send(res, 200, record.doc, "application/json", NO_STORE_HEADERS);
      }
      if (req.method === "GET" && statusMatch) {
        const id = decodeURIComponent(statusMatch[1]);
        const found = findBookingByReceipt(id);
        const readIssue = authenticatedReadIssue(req, found?.booking, id, "status.read");
        if (readIssue) return failProblem(res, readIssue);
        if (!found) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
        return send(res, 200, bookingStatusView(found.booking, id), "application/json", NO_STORE_HEADERS);
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      console.error(`[internal_error] ${err instanceof Error ? err.message : err}`);
      return fail(res, 500, "business_fault", "internal_error",
        "Internal error; quote the correlation_id when reporting this.");
    }
  })();
});

server.listen(PORT, HOST, () => {
  console.log(`Northwind Studio (appointments example) listening on http://${displayHost}:${server.address().port}`);
  console.log(`Studio page (humans):  http://${displayHost}:${server.address().port}/`);
  console.log(`Discovery (agents):    http://${displayHost}:${server.address().port}/.well-known/merchant-agent-protocol.json`);
});
