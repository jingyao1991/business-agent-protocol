// Maren & Oak — an independent seller's website + Merchant Agent Protocol.
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// One process serves both audiences from the same catalog/inventory:
//   Humans:  GET  /                                  storefront (storefront.html)
//            GET  /api/products                      catalog JSON for the storefront
//   Agents:  GET  /.well-known/merchant-agent-protocol.json   signed Merchant Agent Protocol discovery (L1)
//            GET  /merchant-agent-protocol/capabilities                  typed capabilities     (L2)
//            GET  /merchant-agent-protocol/openapi.json                  OpenAPI 3.1 wire API (live)
//            POST /merchant-agent-protocol/actions/search                product.search
//            POST /merchant-agent-protocol/actions/quote                 signed binding quote   (L2)
//            POST /merchant-agent-protocol/actions/approve               hash-bound approval    (L2)
//            POST /merchant-agent-protocol/actions/execute               idempotent order       (L3)
//            GET  /merchant-agent-protocol/actions/receipts/:id          signed receipt         (L3)
//            GET  /merchant-agent-protocol/actions/status/:receiptId     order status + events  (L4)
//            POST /merchant-agent-protocol/actions/cancel                cancel + refund        (L4)
//            POST /merchant-agent-protocol/actions/dispute               evidence bundle        (L4)
//            POST /merchant-agent-protocol/actions/support               support ticket         (L4)
//            POST /merchant-agent-protocol/events/subscriptions          PA event subscription  (L4)
//            GET  /merchant-agent-protocol/events/subscriptions          list subscriptions     (L4)
//            POST /merchant-agent-protocol/events/subscriptions/:id/renew  renew (+re-challenge)
//            DELETE /merchant-agent-protocol/events/subscriptions/:id    delete subscription
//            GET  /merchant-agent-protocol/events                        event replay (§8)
//            POST /merchant-agent-protocol/grants                        scoped grant (signed)
//            GET  /merchant-agent-protocol/grants                        list grants (token)
//            GET  /merchant-agent-protocol/grants/:id/audit              grant audit trail (token)
//            POST /merchant-agent-protocol/grants/:id/revoke             revoke + cascade (token)
//            DELETE /merchant-agent-protocol/grants/:id                  revoke + cascade (token)
//
// Wire shapes follow the normative schemas in ../../schemas/.
//
// State is in-memory by default. Set MERCHANT_AGENT_PROTOCOL_STATE_FILE=/path/to/state.jsonl
// for durable persistence: an append-only JSONL store where every
// mutation (quote, approval, execution, cancellation) is written as one
// transaction line and fsynced BEFORE the success response, so a failed
// append is a 500 with no state change. On startup the log is replayed to
// rebuild quotes (incl. the executed flag), approvals/nonces, consumed
// approvals, receipts, orders, cancellations, idempotency keys, lifecycle
// events, event subscriptions/deliveries (pending deliveries resume),
// grants (incl. revocation cascades: stopped subscriptions, cancelled
// deliveries, invalidated approvals, voided payment authorizations,
// audit entries, and grant events), and catalog inventory (execution
// decrements / cancellation restocks applied exactly once). The signing key is persisted as PKCS8
// PEM in the first ("meta") record and reused across restarts; the file
// is created 0600 and must be protected like a private key. A torn or
// partial final line (crash mid-append) is truncated on startup before
// any new appends; a corrupt non-final line fails startup rather than
// silently dropping committed transactions. Single-process only: never
// run two servers against one state file.
// Compaction (cycle 5): when the log reaches MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES
// (default 16 MiB, 0 disables) or MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS tail records
// since the last snapshot (default 10000, 0 disables), the file is
// atomically rewritten as meta + one checksummed "snapshot" record
// capturing the full durable state (catalog inventory, every map/set,
// event sequence, and the meta key), via a 0600 tmp file in the same
// directory + fsync + rename + directory fsync; later records append as
// the tail. The check runs before an append (in-memory state then
// reflects exactly the records already in the log) and on startup after
// replay. A crash before the rename leaves the old log intact (stale
// tmp files are cleaned on startup); a torn/corrupt snapshot fails
// startup loudly — never truncated away like a torn append, since it
// may be the only copy of the state. Pre-compaction logs replay
// unchanged. The snapshot contains the signing key and subscription
// secrets: the file stays 0600, protect it like a secret.
//
// Signing keys otherwise persist via MERCHANT_AGENT_PROTOCOL_KEY_FILE / MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM
// (docs/KEY-CUSTODY.md); without state file or either of those, an
// ephemeral dev key is used. Explicit key custody (env/file) takes
// precedence over the state-file meta key for signing/discovery. Serve
// behind HTTPS on the seller's domain.
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import {
  chmodSync, closeSync, existsSync, fchmodSync, fsyncSync, fstatSync,
  ftruncateSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync,
  statSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
// Cycle-5 track A: serve the OpenAPI 3.1 wire API live at
// GET /merchant-agent-protocol/openapi.json, generated from this server's actual
// capabilities() so x-merchant-agent-protocol capability_hash values match signed discovery
// exactly. Shared import of the manifest compiler's buildOpenApi (not a
// duplicated builder): one source of truth, so the served document can
// never drift from the compiler-emitted binding or drop approval
// semantics. Zero-dependency; verified to load under Node's native TS
// type stripping. Trade-off: this server now depends on the repo layout
// (tools/compile_manifest.mjs) — copying this directory standalone means
// copying that file too and adjusting the import path.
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

const PORT = Number(process.env.PORT ?? 8791);
const PROTOCOL_VERSION = "0.1";
const DOMAIN = "marenandoak.example.com";
const LEGAL_NAME = "Maren & Oak Studio LLC (example)";
const ORIGIN = `https://${DOMAIN}`; // canonical URLs in signed docs (schemas require https)
// MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL instance to exercise quote expiry); default 15 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS ?? 15 * 60 * 1000) || 15 * 60 * 1000);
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

// Cycle-17 secure defaults (security review R3/R6/R8/R10): environment is
// posture, not just a discovery declaration. Production implies
// authenticated reads + signer authority (an explicit =0 refuses startup
// rather than silently weakening either), requires persistent state/key
// custody (checked immediately below), refuses sandbox payment tokens,
// and every environment binds loopback unless HOST is explicitly set
// (HOST=0.0.0.0 is the deliberate opt-in to network exposure; production
// still belongs behind a TLS reverse proxy on the business domain).
const IS_PRODUCTION = MERCHANT_AGENT_PROTOCOL_ENVIRONMENT === "production";
const HOST = process.env.HOST?.trim() || "127.0.0.1";
const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
function productionFlag(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return IS_PRODUCTION;
  if (raw === "1") return true;
  if (raw === "0") {
    if (IS_PRODUCTION) {
      throw new Error(`${name}=0 must not disable this protection when MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production`);
    }
    return false;
  }
  throw new Error(`${name} must be "1" or "0", got ${JSON.stringify(raw)}`);
}
const SANDBOX_TOKEN_RE = /^tok_(test|sandbox)_[A-Za-z0-9_-]+$/;
if (IS_PRODUCTION) {
  // Evaluate both flags now so an explicit =0 fails with its own message
  // instead of being masked by the missing-requirements error below.
  productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY");
  productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS");
  const missing = [];
  if (!process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE) missing.push(
    "MERCHANT_AGENT_PROTOCOL_STATE_FILE (persistent state; its meta record also persists the signing key unless explicit MERCHANT_AGENT_PROTOCOL_KEY_FILE/MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM custody supersedes it)");
  if (!process.env.MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE) missing.push(
    "MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE (signer authority is required in production; without a pinned platform directory every approval would fail closed)");
  if (!process.env.MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN) missing.push(
    "MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN (authenticated event replay; receipt_id alone must not be a bearer capability in production)");
  if (missing.length) {
    throw new Error(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production requires: ${missing.join("; ")}`);
  }
}

const MAX_BODY_BYTES = 256 * 1024;
// MERCHANT_AGENT_PROTOCOL_STATE_FILE enables the append-only JSONL persistence described in
// the header; unset (or empty) keeps the original in-memory behavior.
const STATE_FILE = process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE || null;
// Cycle-4 bounded state (see the rate-limit block below fail()): defined
// early because the state store appends the meta record during startup.
function envInt(name, fallback, min = 0) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}
const STATE_MAX_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES", 256 * 1024 * 1024); // 0 = unlimited (operator opt-out)
// Cycle-5 compaction triggers (see header): rewrite meta+snapshot when the
// log is at least this many bytes, or this many records sit in the tail
// after the last snapshot. 0 disables that trigger.
const STATE_COMPACT_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES", 16 * 1024 * 1024);
const STATE_COMPACT_RECORDS = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS", 10_000);
class StateCapacityError extends Error {
  constructor(resource, limit) {
    super(`state capacity reached for ${resource} (limit ${limit})`);
    this.resource = resource;
    this.limit = limit;
  }
}
const CANCELLATION_POLICY =
  "Free cancellation with a full refund until the order ships (usually within 3 business days). " +
  "After delivery, returns within 30 days; buyer pays return shipping unless the piece arrived damaged.";
const REFUND_POLICY = "Refunds go to the original payment method within 5 business days of cancellation or return receipt.";

// ---------------------------------------------------------------- catalog
// The single source of truth. The human storefront and the Merchant Agent Protocol
// read the same inventory, so a piece sold to a person disappears for
// agents (and vice versa) — no marketplace feed to keep in sync.
const catalog = [
  { sku: "speckled-mug", name: "Speckled Stoneware Mug", description: "Hand-thrown 12 oz mug, oatmeal glaze, dishwasher safe.", price_minor: 4200, inventory: 24, tags: ["mug", "coffee", "stoneware"] },
  { sku: "espresso-pair", name: "Espresso Cup Pair", description: "Two 3 oz cups with oak saucers.", price_minor: 5600, inventory: 14, tags: ["espresso", "cup", "oak"] },
  { sku: "dinner-plates-2", name: "Dinner Plates, Set of 2", description: "10.5 inch plates, matte charcoal rim.", price_minor: 8800, inventory: 12, tags: ["plate", "dinner", "set"] },
  { sku: "serving-bowl", name: "Large Serving Bowl", description: "3 qt bowl for salads and grain bowls.", price_minor: 7400, inventory: 9, tags: ["bowl", "serving"] },
  { sku: "studio-teapot", name: "Studio Teapot", description: "32 oz teapot with cane handle; small batch.", price_minor: 12800, inventory: 1, tags: ["teapot", "tea", "small-batch"] },
  { sku: "oak-trivet", name: "Oiled Oak Trivet", description: "White-oak trivet, food-safe oil finish.", price_minor: 3400, inventory: 31, tags: ["oak", "trivet", "kitchen"] },
  { sku: "bud-vase", name: "Bud Vase", description: "5 inch vase, ash glaze.", price_minor: 3800, inventory: 18, tags: ["vase", "flowers"] },
  { sku: "wood-fired-vase", name: "Wood-Fired Vase (one of one)", description: "Single wood-fired piece; when it's gone, it's gone.", price_minor: 21000, inventory: 0, tags: ["vase", "wood-fired", "one-of-one"] },
];
const bySku = new Map(catalog.map((p) => [p.sku, p]));

// Sales-tax rates in basis points by destination region (illustrative).
const TAX_BPS = { CA: 863, NY: 888, WA: 1025, OR: 0, TX: 825 };
const DEFAULT_TAX_BPS = 600;
const FREE_SHIPPING_THRESHOLD_MINOR = 15000;
const SHIPPING_MINOR = { standard: 900, expedited: 2400, local_pickup: 0 };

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

// ------------------------------------------------------------------ state
const quotes = new Map(); // quote_id -> signed quote (holds inventory until expiry)
const quoteOwnerAgent = new Map(); // quote_id -> sha256(agent public_key), signed tier only (cycle 21: persisted owner binding)
const approvals = new Map(); // approval_id -> approval as presented by the PA
const approvalNonces = new Set(); // replay protection (recorded approvals only)
const approvalByQuote = new Map(); // quote_id -> approval_id (one approval per quote)
const consumedApprovals = new Set(); // single-use: an approval executes at most once
const receipts = new Map(); // receipt_id -> signed receipt (orders + cancellations)
const orders = new Map(); // receipt_id -> {items, status, ...} fulfillment state
const cancellations = new Map(); // order receipt_id -> cancellation receipt
const disputes = new Map(); // Cycle 22: receipt_id -> {idempotency_key, bundle} (one open dispute per receipt)
const idempotency = new Map(); // key -> {payload_hash, receipt_id}
const eventsByReceipt = new Map();
const eventsByQuote = new Map(); // quote_id -> quote-subject events (quote.expired)
const eventsBySubscription = new Map(); // subscription_id -> subscription.cancelled events
let eventSequence = 0;
// PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4) + webhook
// deliveries (§5). Subscription snapshots hold the management-token HASH
// only (the token itself is returned once, at registration); the optional
// subscription_secret is stored because it must be sent on every delivery.
const eventSubscriptions = new Map(); // subscription_id -> subscription snapshot
const eventDeliveries = new Map(); // delivery_id -> delivery snapshot
const subscriptionNonces = new Set(); // registration replay protection (persisted with each sub)
const subscriptionNonceReservations = new Set(); // in-flight registrations (pre-persist)
// Scoped grants + revocation cascade. A grant snapshot holds the
// management-token HASH only (token returned once, at issuance), the
// agent key it is bound to, its nonce (replay is per grantor + agent
// key), the cascade summary once revoked, and its audit entries.
// Invalidated approvals / voided payment authorizations are derived
// state rebuilt from grant_revoked records on replay.
const grants = new Map(); // grant_id -> grant snapshot
const eventsByGrant = new Map(); // grant_id -> signed grant lifecycle events
const invalidatedApprovals = new Set(); // approval_id, invalidated by grant revocation
const voidedPaymentAuthorizations = new Set(); // authorization_id, voided by grant revocation
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
// Weight of an already-issued quote, recomputed from its stored items
// + catalog so replayed holds (no in-memory owner) still spend
// weighted units against the global/unsigned budgets.
function storedQuoteWeight(q) {
  const items = Array.isArray(q.parameters?.items) ? q.parameters.items : [];
  let units = 0, amountMinor = 0;
  for (const item of items) {
    const qty = Number.isInteger(item?.quantity) ? item.quantity : 0;
    units += qty;
    amountMinor += (bySku.get(item?.sku)?.price_minor ?? 0) * qty;
  }
  return quoteHoldWeight({ units: units || 1,
    amountMinor: amountMinor || q.price?.amount_minor });
}

// --- Cycle-3: signer authority, mandates, canonical-safe numbers, -------
// --- authenticated reads (docs/reviews/cycle-3.md) -----------------------
// Approval signer authority: an approval may carry a first-class `signer`
// object naming HOW the signing key is bound to a platform identity:
//   self_asserted   - key in the reference extension only (Draft 0.1 dev
//                     profile; proves possession, not platform identity)
//   platform_cimd   - client_id is an HTTPS URL (OAuth Client ID Metadata
//                     Document style) whose host is platform_domain; the
//                     key must resolve from that platform's published keys
//   web_bot_auth    - same binding, key published for HTTP Message
//                     Signatures (Web Bot Auth) by platform_domain
// Resolution in the reference profile is a pinned directory snapshot
// (MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: {platforms:[{platform_domain, client_id,
// keys:[{key_id, algorithm, public_key, status, valid_from, valid_until,
// revoked_at}]}]}), i.e. the verified result of fetching the CIMD /
// well-known key document, pinned by the operator. Live fetching is a
// production resolver concern (SSRF-guarded, cached, key-continuity
// pinned); an authority claim that cannot be resolved FAILS CLOSED.
// MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY=1 refuses self-asserted/missing signers.
const REQUIRE_SIGNER_AUTHORITY = productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY");
const REQUIRE_AUTHENTICATED_READS = productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS");
function loadTrustedPlatforms() {
  const file = process.env.MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE;
  const map = new Map();
  if (!file) return map;
  const parsed = JSON.parse(readFileSync(file, "utf8"));
  if (!isPlainObject(parsed) || !Array.isArray(parsed.platforms)) {
    throw new Error("MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: expected {platforms:[...]}");
  }
  for (const entry of parsed.platforms) {
    if (!isPlainObject(entry) || typeof entry.platform_domain !== "string" ||
        typeof entry.client_id !== "string" || !Array.isArray(entry.keys) ||
        map.has(entry.platform_domain)) {
      throw new Error("MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: malformed or duplicate platform entry");
    }
    map.set(entry.platform_domain, entry);
  }
  return map;
}
const TRUSTED_PLATFORMS = loadTrustedPlatforms();
const SIGNER_AUTHORITIES = new Set(["self_asserted", "platform_cimd", "web_bot_auth"]);
function agentKeyOf(doc) {
  const ext = isPlainObject(doc?.extensions)
    ? doc.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] : undefined;
  return isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
}
/** Reject non-canonical numbers / lone surrogates anywhere in a signed or
 *  hashed request body, with a validation taxonomy code instead of a
 *  misleading signature failure. Integral floats (4500.0) are integers
 *  under JSON number semantics and remain canonical (CANONICALIZATION §1). */
function canonicalSafeIssue(value, path = "body") {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) ? null
      : problem(400, "validation", "non_canonical_number",
        `${path} is not a safe integer; signed/hashed objects carry integers only (encode fractions as integer minor units or strings).`);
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
      const keyIssue = canonicalSafeIssue(k, path);
      if (keyIssue) return keyIssue;
      const issue = canonicalSafeIssue(v, `${path}.${k}`);
      if (issue) return issue;
    }
  }
  return null;
}
/** Validate body.signer against the presenter identity + signature key.
 *  presenterPlatform is approver.platform / grantor.platform. */
function signerAuthorityIssue(body, presenterPlatform, signedAtMs) {
  const signer = body.signer;
  if (signer === undefined) {
    return REQUIRE_SIGNER_AUTHORITY
      ? problem(403, "consent", "signer_authority_required",
        "This business requires platform-bound signer authority (signer.authority platform_cimd or web_bot_auth); self-asserted agent keys are not accepted.")
      : null;
  }
  const closed = closedKeysIssue(signer,
    ["authority", "platform_domain", "client_id", "key_id", "algorithm", "public_key"], "signer");
  if (closed) return closed;
  const agentKey = agentKeyOf(body);
  const signature = isPlainObject(body.signature) ? body.signature : undefined;
  if (!isPlainObject(signer) || !SIGNER_AUTHORITIES.has(String(signer.authority)) ||
      typeof signer.platform_domain !== "string" || !signer.platform_domain ||
      !SIGNING_ALGORITHMS.includes(signer.algorithm) ||
      signer.algorithm !== signature?.algorithm ||
      (agentKey !== undefined && signer.algorithm !== agentKey.algorithm) ||
      typeof signer.key_id !== "string" || !signer.key_id ||
      signer.key_id !== signature?.key_id ||
      (agentKey !== undefined && signer.key_id !== agentKey.key_id) ||
      (signer.public_key !== undefined &&
        (typeof signer.public_key !== "string" ||
          (agentKey !== undefined && signer.public_key !== agentKey.public_key)))) {
    return problem(403, "consent", "signer_authority_invalid",
      "signer must name a known authority and the exact key_id/algorithm/public_key that signed this document.");
  }
  if (signer.authority === "self_asserted") {
    return REQUIRE_SIGNER_AUTHORITY
      ? problem(403, "consent", "signer_authority_required",
        "Self-asserted signer authority is not accepted by this business; platform_cimd or web_bot_auth binding is required.")
      : null;
  }
  // Platform-bound authority: identity strings must agree with each other
  // before any key lookup, so a key from platform A can never present as B.
  let clientUrl = null;
  try { clientUrl = new URL(String(signer.client_id ?? "")); } catch { clientUrl = null; }
  if (!clientUrl || clientUrl.protocol !== "https:" ||
      clientUrl.hostname !== signer.platform_domain ||
      presenterPlatform !== signer.platform_domain) {
    return problem(403, "consent", "signer_authority_invalid",
      "Platform-bound signer requires client_id as an https URL on platform_domain, and the presenter platform must equal platform_domain.");
  }
  const platform = TRUSTED_PLATFORMS.get(signer.platform_domain);
  if (!platform || platform.client_id !== signer.client_id) {
    return problem(403, "consent", "signer_authority_unverifiable",
      "Signer authority cannot be resolved for this platform (no pinned CIMD/Web Bot Auth directory entry); unverifiable authority claims fail closed.");
  }
  const resolvedKeys = platform.keys.filter((k) => isPlainObject(k) && k.key_id === signer.key_id);
  const resolved = resolvedKeys.length === 1 ? resolvedKeys[0] : undefined; // duplicated key_id is ambiguous: fail closed
  const presentedPublicKey = signer.public_key ?? agentKey?.public_key;
  if (!resolved || resolved.algorithm !== signer.algorithm ||
      typeof resolved.public_key !== "string" ||
      presentedPublicKey !== resolved.public_key ||
      resolved.status !== "active" ||
      (resolved.valid_from !== undefined && signedAtMs < Date.parse(String(resolved.valid_from))) ||
      (resolved.valid_until !== undefined && signedAtMs > Date.parse(String(resolved.valid_until))) ||
      (resolved.revoked_at !== undefined && signedAtMs >= Date.parse(String(resolved.revoked_at)))) {
    return problem(403, "consent", "signer_authority_unverifiable",
      "Signing key does not resolve to an active, in-window platform key for this client_id.");
  }
  return null;
}
/** Mandate/delegation representation (APPROVAL-UX §§5-6): a mandate is a
 *  principal-signed, hash-bound scope object carried on the approval.
 *  approval_method delegated_mandate requires it; every scope dimension
 *  must cover the commitment or the approval is refused (no partial
 *  application). Sub-delegation is not representable in Draft 0.1. */
function mandateIssue(body, quote, approver, cap, consented) {
  const mandate = body.mandate;
  if (body.approval_method === "delegated_mandate" && mandate === undefined) {
    return problem(403, "consent", "mandate_required",
      "approval_method delegated_mandate requires a mandate object; an unrepresented mandate is not consent evidence.");
  }
  if (mandate === undefined) {
    return approver.type === "delegate"
      ? problem(403, "consent", "mandate_required",
        "A delegate approver requires a delegation mandate naming the principal.")
      : null;
  }
  if (body.approval_method !== "delegated_mandate") {
    return problem(403, "consent", "mandate_invalid",
      "A mandate object is only valid with approval_method delegated_mandate.");
  }
  const invalid = (msg) => problem(403, "consent", "mandate_invalid", msg);
  const exceeded = (msg) => problem(403, "consent", "mandate_scope_exceeded", msg);
  const closed = closedKeysIssue(mandate,
    ["mandate_id", "kind", "principal", "delegate", "scope", "valid_from",
     "valid_until", "sub_delegation_allowed", "principal_signing_key",
     "principal_signature", "mandate_hash"], "mandate");
  if (closed) return closed;
  if (!isPlainObject(mandate) || typeof mandate.mandate_id !== "string" || !mandate.mandate_id ||
      !["standing_mandate", "delegation"].includes(String(mandate.kind)) ||
      mandate.sub_delegation_allowed !== false) {
    return invalid("mandate requires mandate_id, kind standing_mandate|delegation, and sub_delegation_allowed:false (sub-delegation is not representable in Draft 0.1).");
  }
  for (const [where, party] of [["mandate.principal", mandate.principal], ["mandate.delegate", mandate.delegate]]) {
    if (party === undefined && where === "mandate.delegate") continue;
    const issue = closedKeysIssue(party,
      ["pseudonymous_id", "platform", "relationship"], where);
    if (issue) return issue;
    if (!isPlainObject(party) || typeof party.pseudonymous_id !== "string" || !party.pseudonymous_id ||
        typeof party.platform !== "string" || !party.platform) {
      return invalid(`${where} requires pseudonymous_id and platform.`);
    }
  }
  const principal = mandate.principal;
  if (mandate.kind === "standing_mandate") {
    if (mandate.delegate !== undefined || approver.type !== "user" ||
        principal.pseudonymous_id !== approver.pseudonymous_id ||
        principal.platform !== approver.platform) {
      return invalid("A standing mandate's principal must be the approver, with no delegate.");
    }
  } else {
    const delegate = mandate.delegate;
    if (approver.type !== "delegate" || !isPlainObject(delegate) ||
        delegate.pseudonymous_id !== approver.pseudonymous_id ||
        delegate.platform !== approver.platform ||
        principal.pseudonymous_id === approver.pseudonymous_id ||
        !["family", "employee", "assistant", "caregiver", "other"].includes(String(delegate.relationship))) {
      return invalid("A delegation mandate requires a delegate approver distinct from the principal, with a declared relationship.");
    }
  }
  const scopeClosed = closedKeysIssue(mandate.scope,
    ["capability_ids", "business_domains", "max_amount", "data_fields", "conditions"], "mandate.scope");
  if (scopeClosed) return scopeClosed;
  const scope = isPlainObject(mandate.scope) ? mandate.scope : {};
  const conditionsClosed = closedKeysIssue(scope.conditions,
    ["free_cancellation_required", "no_recurrence"], "mandate.scope.conditions");
  if (conditionsClosed) return conditionsClosed;
  if (!Array.isArray(scope.capability_ids) || !scope.capability_ids.length ||
      scope.capability_ids.some((c) => typeof c !== "string") ||
      !Array.isArray(scope.business_domains) || !scope.business_domains.length ||
      scope.business_domains.some((d) => typeof d !== "string") ||
      !Array.isArray(scope.data_fields) ||
      scope.data_fields.some((f) => typeof f !== "string") ||
      !isMoney(scope.max_amount)) {
    return invalid("mandate.scope requires non-empty capability_ids and business_domains, data_fields, and money max_amount.");
  }
  const validFrom = Date.parse(String(mandate.valid_from ?? ""));
  const validUntil = Date.parse(String(mandate.valid_until ?? ""));
  const approvedAt = Date.parse(String(body.approved_at ?? ""));
  const expiresAt = Date.parse(String(body.expires_at ?? ""));
  if (!Number.isFinite(validFrom) || !Number.isFinite(validUntil) ||
      validFrom > approvedAt || validUntil < expiresAt) {
    return exceeded("Mandate validity window does not cover this approval.");
  }
  if (!scope.capability_ids.includes(String(body.capability_id ?? quote.capability_id))) {
    return exceeded("Mandate scope does not cover this capability.");
  }
  const quoteDomain = isPlainObject(quote.business) ? quote.business.domain : undefined;
  if (!scope.business_domains.includes(String(quoteDomain))) {
    return exceeded("Mandate scope does not cover this business.");
  }
  if (scope.max_amount.currency !== cap.currency ||
      scope.max_amount.amount_minor < cap.amount_minor) {
    return exceeded("Mandate max_amount does not cover the quote amount cap.");
  }
  for (const field of consented) {
    if (!scope.data_fields.includes(field)) {
      return exceeded(`Mandate scope does not cover data field ${field}.`);
    }
  }
  const conditions = isPlainObject(scope.conditions) ? scope.conditions : {};
  if (conditions.free_cancellation_required === true) {
    const terms = isPlainObject(quote.terms) ? quote.terms : {};
    const deadline = Date.parse(String(terms.cancellation_deadline ?? ""));
    const policy = String(terms.cancellation_policy ?? "");
    if (!((Number.isFinite(deadline) && deadline > Date.now()) || /free cancellation/i.test(policy))) {
      return exceeded("Mandate requires free cancellation; the quote does not offer it verifiably.");
    }
  }
  if (conditions.no_recurrence === true &&
      (quote.recurrence !== undefined ||
        (isPlainObject(quote.parameters) && quote.parameters.recurrence !== undefined))) {
    return exceeded("Mandate forbids recurrence; the quote is recurring.");
  }
  // Principal signature + mandate hash over the same core bytes (mandate
  // minus mandate_hash and principal_signature): the principal signed
  // exactly this scope, and the hash identifies it in evidence.
  const keyClosed = closedKeysIssue(mandate.principal_signing_key,
    ["key_id", "algorithm", "public_key", "status"], "mandate.principal_signing_key");
  if (keyClosed) return keyClosed;
  const principalKey = isPlainObject(mandate.principal_signing_key)
    ? mandate.principal_signing_key : undefined;
  const principalSignature = isPlainObject(mandate.principal_signature)
    ? mandate.principal_signature : undefined;
  if (!principalKey || !SIGNING_ALGORITHMS.includes(principalKey.algorithm) ||
      typeof principalKey.key_id !== "string" || !principalKey.key_id ||
      typeof principalKey.public_key !== "string" || !principalKey.public_key ||
      !principalSignature || principalSignature.algorithm !== principalKey.algorithm ||
      principalSignature.key_id !== principalKey.key_id) {
    return invalid("Mandate requires a principal signing key and matching principal signature.");
  }
  if (mandate.kind === "standing_mandate") {
    const agentKey = agentKeyOf(body);
    if (!agentKey || principalKey.algorithm !== agentKey.algorithm || principalKey.public_key !== agentKey.public_key) {
      return invalid("A standing mandate must be principal-signed by the approving agent key.");
    }
  }
  const core = { ...mandate };
  delete core.mandate_hash;
  delete core.principal_signature;
  const expectedHash = sha256Hash(core);
  if (!hashesEqual(mandate.mandate_hash, expectedHash) ||
      !verifyDoc({ ...core, signature: principalSignature }, principalKey)) {
    return invalid("Mandate hash or principal signature does not verify over the mandate scope.");
  }
  return null;
}
/** Cycle 20: execute idempotency keys are scoped per agent+capability.
 * The stored key is a hash of (approver, agent public key, capability,
 * client key), never the raw client key: a low-entropy key ("order-1")
 * is neither a global oracle (409 reuse across agents) nor a receipt
 * disclosure channel. Replay is looked up only after the presented
 * quote+approval are known and bound to each other, so probing with a
 * guessed key and unknown/mismatched ids reveals nothing about prior
 * executions. The receipt still carries the raw client key (schema). */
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
/** Migrate a pre-cycle-20 persisted raw key to its scoped form. */
function storedIdempotencyKey(storedKey, receipt, approval) {
  return typeof storedKey === "string" && storedKey.startsWith("idem1:")
    ? storedKey
    : scopedIdempotencyKey(approval, receipt?.capability_id, storedKey);
}
/** Authenticated receipt/status reads (option): when
 *  MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS=1, receipt_id alone is not enough.
 *  The reader signs {action, receipt_id, requester, nonce, requested_at}
 *  with the approval's agent key and sends it in Merchant-Agent-Protocol-Read-* headers
 *  (Web Bot Auth style signed request, no body on GET). */
const receiptReadNonces = new Map();
function authenticatedReadIssue(req, receipt, action, approvalsMap) {
  if (!REQUIRE_AUTHENTICATED_READS) return null;
  const required = problem(401, "consent", "authenticated_read_required",
    "This business requires authenticated receipt/status reads: sign the read request with the approval agent key (Merchant-Agent-Protocol-Read-* headers).");
  const invalid = problem(403, "consent", "authenticated_read_invalid",
    "Signed read request does not match the receipt approval's approver/agent key, or is stale/replayed.");
  const requesterId = req.headers["merchant-agent-protocol-read-requester"];
  const platform = req.headers["merchant-agent-protocol-read-platform"];
  const nonce = req.headers["merchant-agent-protocol-read-nonce"];
  const requestedAt = req.headers["merchant-agent-protocol-read-requested-at"];
  const signatureValue = req.headers["merchant-agent-protocol-read-signature"];
  const keyId = req.headers["merchant-agent-protocol-read-key-id"];
  if (!requesterId || !platform || !nonce || !requestedAt || !signatureValue || !keyId) {
    return required;
  }
  const approval = receipt ? approvalsMap.get(String(receipt.approval_id)) : undefined;
  const approver = isPlainObject(approval?.approver) ? approval.approver : undefined;
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  if (!approval || !approver || !agentKey ||
      requesterId !== approver.pseudonymous_id || platform !== approver.platform ||
      keyId !== agentKey.key_id ||
      typeof nonce !== "string" || nonce.length < 16 || nonce.length > 256 ||
      Math.abs(Date.now() - Date.parse(String(requestedAt))) > 5 * 60_000) {
    return invalid;
  }
  const doc = {
    action, receipt_id: String(receipt.receipt_id),
    requester: { type: approver.type, pseudonymous_id: requesterId, platform },
    nonce, requested_at: requestedAt,
    signature: { algorithm: agentKey.algorithm, key_id: keyId, value: signatureValue, signed_at: requestedAt },
  };
  if (!verifyDoc(doc, agentKey)) return invalid;
  const nonceKey = [requesterId, platform, agentKey.public_key, nonce].join("|");
  if (receiptReadNonces.has(nonceKey)) return invalid;
  receiptReadNonces.set(nonceKey, Date.now());
  return null;
}

// ------------------------------------------------------------ persistence
// MERCHANT_AGENT_PROTOCOL_STATE_FILE append-only JSONL store (see header). One JSON object per
// line, each a whole mutation transaction, appended + fsynced before the
// success response; in-memory state is committed only after the append
// succeeds, so a failed append changes nothing. Record shapes (v: 1):
//   meta         {key_id, signing_key_pkcs8_pem, created_at}  (first line)
//   quote        {quote}
//   approval     {approval}
//   execution    {quote_id, approval_id, items, receipt, order,
//                 idempotency: {key, payload_hash, receipt_id}, events}
//   cancellation {order_receipt_id, items, cancellation, events}
//   event_subscription {subscription}  (snapshot upsert; incl. nonce +
//                 management-token hash, never the token itself; grant_id
//                 binds it to a grant, null/absent in pre-grant records)
//   event_delivery     {delivery}      (snapshot upsert; carries the signed
//                 event so retries/redrive are byte-identical; status may
//                 be "cancelled" after a grant revocation cascade)
//   grant_issued       {grant, audit, events}  (grant snapshot incl. nonce +
//                 management-token hash; audit = [grant.issued entry];
//                 events = [business.grant_issued])
//   snapshot           {version, state, checksum}  (cycle-5 compaction:
//                 full durable state incl. meta copy + inventory +
//                 event_sequence; SHA-256 checksum over state; written
//                 only by atomic rewrite as meta + snapshot, tail
//                 records after it replay on top)
//   quote_expired      {quote_id, event}  (quote.expired, exactly once;
//                 the event's presence is the emitted marker)
//   subscription_cancelled {subscription, event}  (delete tombstone +
//                 subscription.cancelled, atomically)
//   grant_revoked      {grant, subscriptions, deliveries,
//                 approval_invalidations, payment_authorization_voids,
//                 cascade, audit, events}  (ONE atomic cascade record:
//                 revoked grant snapshot, stopped-subscription and
//                 cancelled-delivery snapshots, invalidated approval ids,
//                 voided payment authorization ids, cascade summary, the
//                 new audit entries, and the signed
//                 business.grant_revoked / business.grant_cascade_completed
//                 events, plus subscription_events: one
//                 subscription.cancelled per stopped subscription)
// The execution/cancellation records carry their signed lifecycle events
// and inventory deltas (items) so replay rebuilds everything atomically.
let stateNeedsNewline = false; // valid final line lacked its trailing "\n"
let currentMetaRecord = null; // latest meta record in the log (compaction rewrites it first)
let stateTailRecords = 0; // non-meta records after the last snapshot
let stateReplayed = false; // compaction only once in-memory state reflects the log
let compactSuppressedUntilBytes = 0; // no-benefit/failure cooldown

function validateStateItems(items) {
  if (!Array.isArray(items) || items.length === 0) throw new Error("items must be a non-empty array");
  for (const item of items) {
    if (!isPlainObject(item) || typeof item.sku !== "string" || !bySku.has(item.sku) ||
        !Number.isSafeInteger(item.quantity) || item.quantity < 1) {
      throw new Error("items entries must be {sku (known), quantity (positive integer)}");
    }
  }
}
function validateStateEvents(events) {
  if (!Array.isArray(events)) throw new Error("events must be an array");
  for (const event of events) {
    if (!isPlainObject(event) || typeof event.event_id !== "string" ||
        typeof event.event_type !== "string" ||
        !Number.isSafeInteger(event.sequence) || event.sequence < 0) {
      throw new Error("events entries must carry event_id, event_type, sequence");
    }
  }
}
function validateStateGrant(grant) {
  const agentKey = isPlainObject(grant) ? (grant.agent_key ?? grant.agent_signing_key) : null;
  if (!isPlainObject(grant) || typeof grant.grant_id !== "string" || !grant.grant_id ||
      !["active", "revoked"].includes(grant.status) ||
      !isPlainObject(grant.grantor) ||
      typeof grant.grantor.pseudonymous_id !== "string" || !grant.grantor.pseudonymous_id ||
      typeof grant.grantor.platform !== "string" || !grant.grantor.platform ||
      !Array.isArray(grant.scopes) || grant.scopes.length === 0 ||
      grant.scopes.some((s) => typeof s !== "string" || !s) ||
      !Array.isArray(grant.capability_ids) ||
      grant.capability_ids.some((s) => typeof s !== "string" || !s) ||
      !Array.isArray(grant.data_fields) ||
      grant.data_fields.some((s) => typeof s !== "string" || !s) ||
      !(grant.spending_cap === null || (isPlainObject(grant.spending_cap) &&
        Number.isSafeInteger(grant.spending_cap.amount_minor) &&
        grant.spending_cap.amount_minor >= 0 &&
        typeof grant.spending_cap.currency === "string" &&
        /^[A-Z]{3}$/.test(grant.spending_cap.currency))) ||
      typeof grant.purpose !== "string" || !grant.purpose ||
      typeof grant.issued_at !== "string" || typeof grant.expires_at !== "string" ||
      !(grant.revoked_at === null || typeof grant.revoked_at === "string") ||
      !(grant.revocation_reason === null || typeof grant.revocation_reason === "string") ||
      !isPlainObject(agentKey) ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id ||
      typeof agentKey.public_key !== "string" || !agentKey.public_key ||
      typeof grant.nonce !== "string" || !grant.nonce ||
      typeof grant.management_token_hash !== "string" || !grant.management_token_hash ||
      !(grant.cascade === null || isPlainObject(grant.cascade)) ||
      !Array.isArray(grant.audit)) {
    throw new Error("grant record must carry a grant snapshot");
  }
  validateStateAudit(grant.audit, grant.grant_id);
  if (isPlainObject(grant.cascade)) validateStateCascade(grant.cascade);
}
function validateStateAudit(audit, grantId) {
  if (!Array.isArray(audit)) throw new Error("audit must be an array");
  for (const entry of audit) {
    if (!isPlainObject(entry) || typeof entry.audit_id !== "string" ||
        entry.grant_id !== grantId || typeof entry.action !== "string" ||
        !("actor" in entry) || typeof entry.occurred_at !== "string" ||
        !isPlainObject(entry.details)) {
      throw new Error("audit entries must carry audit_id, grant_id, action, actor, occurred_at, details");
    }
  }
}
function validateStateCascade(cascade) {
  // Cascade summary carries the affected IDs (not bare counts), matching
  // the reference/gateway and spec/GRANTS-AND-REVOCATION.md §5: the PA
  // verifies completeness without trusting a bare "done".
  const idList = (v) => Array.isArray(v) &&
    v.every((id) => typeof id === "string" && id);
  if (!isPlainObject(cascade) ||
      !idList(cascade.subscriptions_stopped) ||
      !idList(cascade.pending_deliveries_cancelled) ||
      !idList(cascade.approvals_invalidated) ||
      !idList(cascade.payment_authorizations_voided) ||
      !Array.isArray(cascade.events)) {
    throw new Error("cascade must carry affected ID lists and events");
  }
  validateStateEvents(cascade.events);
}

// --- Cycle-5 snapshot records ---------------------------------------------
// A snapshot captures the FULL durable state at a record boundary:
// catalog inventory, every map/set, eventSequence, and a copy of the
// meta (signing key) record. Replay replaces all state from it, then
// applies the tail records after it, so snapshot+tail equals full-log
// replay. Validation is strict (shape, duplicate keys, nonce supersets,
// event-sequence sanity, SHA-256 checksum over the state object): a
// corrupt snapshot fails startup loudly rather than serving partial
// state. Cross-references the TTL sweep may legitimately have pruned
// are NOT required. In-memory-only state (rate limiters, quote owner
// IPs, read nonces, delivery timers, nonce reservations) is excluded,
// exactly as it is excluded from the log.
const snapshotChecksum = (state) =>
  createHash("sha256").update(JSON.stringify(state), "utf8").digest("hex");

function buildSnapshotRecord() {
  const state = {
    meta: currentMetaRecord,
    inventory: Object.fromEntries(catalog.map((prod) => [prod.sku, prod.inventory])),
    event_sequence: eventSequence,
    quotes: [...quotes.entries()],
    approvals: [...approvals.entries()],
    approval_nonces: [...approvalNonces],
    approval_by_quote: [...approvalByQuote.entries()],
    consumed_approvals: [...consumedApprovals],
    receipts: [...receipts.entries()],
    orders: [...orders.entries()],
    cancellations: [...cancellations.entries()],
    idempotency: [...idempotency.entries()],
    events_by_receipt: [...eventsByReceipt.entries()],
    events_by_quote: [...eventsByQuote.entries()],
    quote_owner_agents: [...quoteOwnerAgent.entries()].filter(([quoteId]) => quotes.has(quoteId) || eventsByQuote.has(quoteId)),
    events_by_subscription: [...eventsBySubscription.entries()],
    subscriptions: [...eventSubscriptions.entries()],
    deliveries: [...eventDeliveries.entries()],
    subscription_nonces: [...subscriptionNonces],
    grants: [...grants.entries()],
    events_by_grant: [...eventsByGrant.entries()],
    invalidated_approvals: [...invalidatedApprovals],
    voided_payment_authorizations: [...voidedPaymentAuthorizations],
  };
  return {
    v: 1, type: "snapshot", version: 1, created_at: new Date().toISOString(),
    state, checksum: snapshotChecksum(state),
  };
}

function snapshotEntries(state, field) {
  const value = state[field];
  if (!Array.isArray(value)) throw new Error(`corrupt snapshot: "${field}" must be an array of [key, value] pairs`);
  const seen = new Set();
  for (const pair of value) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" ||
        !pair[0] || seen.has(pair[0])) {
      throw new Error(`corrupt snapshot: "${field}" has a malformed or duplicate key`);
    }
    seen.add(pair[0]);
  }
  return value;
}
function snapshotStrings(state, field) {
  const value = state[field];
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string" || !v) ||
      new Set(value).size !== value.length) {
    throw new Error(`corrupt snapshot: "${field}" must be an array of unique non-empty strings`);
  }
  return value;
}
function snapshotEventEntries(state, field, sequences, eventSeq) {
  for (const [key, events] of snapshotEntries(state, field)) {
    validateStateEvents(events);
    for (const event of events) {
      if (event.sequence >= eventSeq || sequences.has(event.sequence)) {
        throw new Error(`corrupt snapshot: event sequence ${event.sequence} is duplicate or outside event_sequence ${eventSeq}`);
      }
      sequences.add(event.sequence);
    }
    void key;
  }
}

function validateSnapshotRecord(record) {
  if (record.version !== 1 || !isPlainObject(record.state) ||
      typeof record.checksum !== "string" ||
      record.checksum !== snapshotChecksum(record.state)) {
    throw new Error("corrupt snapshot: version/checksum mismatch; refusing to start with partial state");
  }
  const state = record.state;
  if (!isPlainObject(state.meta) || state.meta.type !== "meta") {
    throw new Error("corrupt snapshot: state.meta must be the meta record");
  }
  validateStateRecord(state.meta);
  if (!isPlainObject(state.inventory)) {
    throw new Error("corrupt snapshot: inventory must be an object");
  }
  for (const prod of catalog) {
    // A sku added to the catalog after the snapshot was written keeps
    // its initial inventory (old-log replay behaves the same); a sku
    // present in the snapshot must carry a valid count.
    if (state.inventory[prod.sku] !== undefined &&
        (!Number.isSafeInteger(state.inventory[prod.sku]) || state.inventory[prod.sku] < 0)) {
      throw new Error(`corrupt snapshot: inventory for ${prod.sku} must be a non-negative integer`);
    }
  }
  for (const sku of Object.keys(state.inventory)) {
    if (!bySku.has(sku)) throw new Error(`corrupt snapshot: inventory for unknown sku ${sku}`);
  }
  if (!Number.isSafeInteger(state.event_sequence) || state.event_sequence < 0) {
    throw new Error("corrupt snapshot: event_sequence must be a non-negative integer");
  }
  for (const [quoteId, quote] of snapshotEntries(state, "quotes")) {
    validateStateRecord({ v: 1, type: "quote", quote });
    if (quote.quote_id !== quoteId) throw new Error("corrupt snapshot: quotes key mismatch");
  }
  const approvalNonceSet = new Set(snapshotStrings(state, "approval_nonces"));
  for (const [approvalId, approval] of snapshotEntries(state, "approvals")) {
    validateStateRecord({ v: 1, type: "approval", approval });
    if (approval.approval_id !== approvalId || !approvalNonceSet.has(approval.nonce)) {
      throw new Error("corrupt snapshot: approvals key mismatch or nonce not burned");
    }
  }
  for (const [, approvalId] of snapshotEntries(state, "approval_by_quote")) {
    if (typeof approvalId !== "string" || !approvalId) {
      throw new Error("corrupt snapshot: approval_by_quote values must be approval ids");
    }
  }
  snapshotStrings(state, "consumed_approvals");
  for (const [receiptId, receipt] of snapshotEntries(state, "receipts")) {
    if (!isPlainObject(receipt) || receipt.receipt_id !== receiptId) {
      throw new Error("corrupt snapshot: receipts key mismatch");
    }
  }
  for (const [, order] of snapshotEntries(state, "orders")) {
    if (!isPlainObject(order) || typeof order.status !== "string") {
      throw new Error("corrupt snapshot: orders entries must carry status + items");
    }
    validateStateItems(order.items);
  }
  for (const [, cancellation] of snapshotEntries(state, "cancellations")) {
    if (!isPlainObject(cancellation) || typeof cancellation.receipt_id !== "string") {
      throw new Error("corrupt snapshot: cancellations entries must carry receipt_id");
    }
  }
  for (const [, entry] of snapshotEntries(state, "idempotency")) {
    if (!isPlainObject(entry) || typeof entry.payload_hash !== "string" || !entry.payload_hash ||
        typeof entry.receipt_id !== "string" || !entry.receipt_id) {
      throw new Error("corrupt snapshot: idempotency entries must carry payload_hash + receipt_id");
    }
  }
  const sequences = new Set();
  snapshotEventEntries(state, "events_by_receipt", sequences, state.event_sequence);
  snapshotEventEntries(state, "events_by_grant", sequences, state.event_sequence);
  // Optional for snapshots written before quote/subscription subjects.
  if (state.events_by_quote !== undefined) {
    snapshotEventEntries(state, "events_by_quote", sequences, state.event_sequence);
  }
  if (state.events_by_subscription !== undefined) {
    snapshotEventEntries(state, "events_by_subscription", sequences, state.event_sequence);
  }
  // Optional for snapshots written before cycle 21 owner binding.
  if (state.quote_owner_agents !== undefined) {
    for (const [, hash] of snapshotEntries(state, "quote_owner_agents")) {
      if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
        throw new Error("corrupt snapshot: quote_owner_agents values must be sha256 hex");
      }
    }
  }
  const subNonceSet = new Set(snapshotStrings(state, "subscription_nonces"));
  for (const [subId, subscription] of snapshotEntries(state, "subscriptions")) {
    validateStateRecord({ v: 1, type: "event_subscription", subscription });
    if (subscription.subscription_id !== subId || !subNonceSet.has(subscription.nonce)) {
      throw new Error("corrupt snapshot: subscriptions key mismatch or nonce not burned");
    }
  }
  for (const [deliveryId, delivery] of snapshotEntries(state, "deliveries")) {
    validateStateRecord({ v: 1, type: "event_delivery", delivery });
    if (delivery.delivery_id !== deliveryId) {
      throw new Error("corrupt snapshot: deliveries key mismatch");
    }
  }
  for (const [grantId, grant] of snapshotEntries(state, "grants")) {
    validateStateGrant(grant);
    if (grant.grant_id !== grantId) throw new Error("corrupt snapshot: grants key mismatch");
  }
  snapshotStrings(state, "invalidated_approvals");
  snapshotStrings(state, "voided_payment_authorizations");
}

/** Replace all durable in-memory state from a validated snapshot. */
function applySnapshotRecord(record) {
  const state = record.state;
  for (const prod of catalog) {
    if (state.inventory[prod.sku] !== undefined) prod.inventory = state.inventory[prod.sku];
  }
  const fill = (map, field) => {
    map.clear();
    for (const [key, value] of state[field]) map.set(key, structuredClone(value));
  };
  const fillSet = (set, field) => {
    set.clear();
    for (const value of state[field]) set.add(value);
  };
  fill(quotes, "quotes");
  fill(approvals, "approvals");
  fillSet(approvalNonces, "approval_nonces");
  fill(approvalByQuote, "approval_by_quote");
  fillSet(consumedApprovals, "consumed_approvals");
  fill(receipts, "receipts");
  fill(orders, "orders");
  fill(cancellations, "cancellations");
  idempotency.clear();
  for (const [key, value] of state.idempotency) {
    const receipt = receipts.get(value.receipt_id);
    idempotency.set(
      storedIdempotencyKey(key, receipt, approvals.get(String(receipt?.approval_id))),
      structuredClone(value));
  }
  fill(eventsByReceipt, "events_by_receipt");
  if (state.events_by_quote !== undefined) fill(eventsByQuote, "events_by_quote");
  else eventsByQuote.clear();
  // Optional pre-cycle-21 snapshots have no owner binding.
  if (state.quote_owner_agents !== undefined) fill(quoteOwnerAgent, "quote_owner_agents");
  else quoteOwnerAgent.clear();
  if (state.events_by_subscription !== undefined) fill(eventsBySubscription, "events_by_subscription");
  else eventsBySubscription.clear();
  fill(eventSubscriptions, "subscriptions");
  for (const sub of eventSubscriptions.values()) sub.grant_id = sub.grant_id ?? null;
  fill(eventDeliveries, "deliveries");
  fillSet(subscriptionNonces, "subscription_nonces");
  fill(grants, "grants");
  fill(eventsByGrant, "events_by_grant");
  fillSet(invalidatedApprovals, "invalidated_approvals");
  fillSet(voidedPaymentAuthorizations, "voided_payment_authorizations");
  eventSequence = state.event_sequence;
}

function validateStateRecord(record) {
  if (!isPlainObject(record) || record.v !== 1 || typeof record.type !== "string") {
    throw new Error("not a v1 state record");
  }
  switch (record.type) {
    case "meta":
      if (typeof record.signing_key_pkcs8_pem !== "string" ||
          !record.signing_key_pkcs8_pem.includes("BEGIN PRIVATE KEY") ||
          (record.key_id !== undefined && typeof record.key_id !== "string")) {
        throw new Error("meta record must carry signing_key_pkcs8_pem (PKCS8 PEM)");
      }
      break;
    case "quote": {
      const q = record.quote;
      if (!isPlainObject(q) || typeof q.quote_id !== "string" || !isPlainObject(q.parameters)) {
        throw new Error("quote record must carry the signed quote");
      }
      validateStateItems(q.parameters.items);
      break;
    }
    case "approval": {
      const a = record.approval;
      if (!isPlainObject(a) || typeof a.approval_id !== "string" ||
          typeof a.quote_id !== "string" || typeof a.nonce !== "string") {
        throw new Error("approval record must carry approval_id, quote_id, nonce");
      }
      break;
    }
    case "execution":
      if (typeof record.quote_id !== "string" || typeof record.approval_id !== "string" ||
          !isPlainObject(record.receipt) || typeof record.receipt.receipt_id !== "string" ||
          !isPlainObject(record.order) || !isPlainObject(record.idempotency) ||
          typeof record.idempotency.key !== "string" ||
          typeof record.idempotency.payload_hash !== "string" ||
          record.idempotency.receipt_id !== record.receipt.receipt_id) {
        throw new Error("execution record is missing quote/approval/receipt/order/idempotency");
      }
      validateStateItems(record.items);
      validateStateItems(record.order.items);
      validateStateEvents(record.events);
      break;
    case "cancellation":
      if (typeof record.order_receipt_id !== "string" ||
          !isPlainObject(record.cancellation) ||
          typeof record.cancellation.receipt_id !== "string") {
        throw new Error("cancellation record is missing order_receipt_id/cancellation");
      }
      validateStateItems(record.items);
      validateStateEvents(record.events);
      break;
    case "quote_expired": {
      if (typeof record.quote_id !== "string" || !record.quote_id ||
          !isPlainObject(record.event) ||
          record.event.event_type !== "quote.expired" ||
          record.event.subject?.quote_id !== record.quote_id ||
          record.event.subject?.receipt_id !== undefined) {
        throw new Error("quote_expired record must carry quote_id + quote-subject event");
      }
      validateStateEvents([record.event]);
      break;
    }
    case "subscription_cancelled": {
      validateStateRecord({ v: 1, type: "event_subscription", subscription: record.subscription });
      if (record.subscription.status !== "deleted" ||
          !isPlainObject(record.event) ||
          record.event.event_type !== "subscription.cancelled" ||
          record.event.subject?.subscription_id !== record.subscription.subscription_id) {
        throw new Error("subscription_cancelled record must carry deleted subscription + its event");
      }
      validateStateEvents([record.event]);
      break;
    }
    case "event_subscription": {
      const s = record.subscription;
      if (!isPlainObject(s) || typeof s.subscription_id !== "string" ||
          !["pending", "active", "challenge_failed", "deleted"].includes(s.status) ||
          typeof s.endpoint !== "string" ||
          !Array.isArray(s.event_types) || s.event_types.some((t) => typeof t !== "string") ||
          !Array.isArray(s.scopes) || s.scopes.some((t) => typeof t !== "string") ||
          !(s.subject_filter === null || (isPlainObject(s.subject_filter) &&
            Array.isArray(s.subject_filter.receipt_ids) &&
            s.subject_filter.receipt_ids.every((t) => typeof t === "string"))) ||
          !isPlainObject(s.subscriber) ||
          typeof s.subscriber.pseudonymous_id !== "string" ||
          typeof s.subscriber.platform !== "string" ||
          typeof s.expires_at !== "string" || typeof s.created_at !== "string" ||
          !(s.activated_at === null || typeof s.activated_at === "string") ||
          typeof s.signing_kid !== "string" ||
          typeof s.management_token_hash !== "string" ||
          !(s.subscription_secret === null || typeof s.subscription_secret === "string") ||
          !isPlainObject(s.agent_signing_key) ||
          typeof s.agent_signing_key.public_key !== "string" ||
          typeof s.nonce !== "string" ||
          !(s.grant_id === undefined || s.grant_id === null ||
            (typeof s.grant_id === "string" && s.grant_id))) {
        throw new Error("event_subscription record must carry a subscription snapshot");
      }
      break;
    }
    case "event_delivery": {
      const d = record.delivery;
      if (!isPlainObject(d) || typeof d.delivery_id !== "string" ||
          typeof d.subscription_id !== "string" ||
          typeof d.event_id !== "string" || typeof d.event_type !== "string" ||
          typeof d.receipt_id !== "string" ||
          !["pending", "delivered", "dead_letter", "cancelled"].includes(d.status) ||
          !Number.isSafeInteger(d.attempts) || d.attempts < 0 ||
          !(d.next_attempt_at === null || typeof d.next_attempt_at === "string") ||
          !(d.last_error === null || typeof d.last_error === "string") ||
          !isPlainObject(d.event) || d.event.event_id !== d.event_id) {
        throw new Error("event_delivery record must carry a delivery snapshot");
      }
      break;
    }
    case "grant_issued":
      validateStateGrant(record.grant);
      if (record.grant.status !== "active") {
        throw new Error("grant_issued record must carry an active grant");
      }
      validateStateAudit(record.audit, record.grant.grant_id);
      validateStateEvents(record.events);
      break;
    case "grant_revoked": {
      validateStateGrant(record.grant);
      if (record.grant.status !== "revoked" || !isPlainObject(record.grant.cascade)) {
        throw new Error("grant_revoked record must carry a revoked grant with its cascade");
      }
      if (!Array.isArray(record.subscriptions) || !Array.isArray(record.deliveries) ||
          !Array.isArray(record.approval_invalidations) ||
          record.approval_invalidations.some((id) => typeof id !== "string" || !id) ||
          !Array.isArray(record.payment_authorization_voids) ||
          record.payment_authorization_voids.some((id) => typeof id !== "string" || !id)) {
        throw new Error("grant_revoked record must carry subscription/delivery snapshots and invalidation/void id lists");
      }
      for (const subscription of record.subscriptions) {
        validateStateRecord({ v: 1, type: "event_subscription", subscription });
        if (subscription.grant_id !== record.grant.grant_id || subscription.status !== "deleted") {
          throw new Error("grant_revoked subscription snapshots must be deleted and bound to the grant");
        }
      }
      for (const delivery of record.deliveries) {
        validateStateRecord({ v: 1, type: "event_delivery", delivery });
        if (delivery.status !== "cancelled") {
          throw new Error("grant_revoked delivery snapshots must be cancelled");
        }
      }
      validateStateCascade(record.cascade);
      validateStateAudit(record.audit, record.grant.grant_id);
      validateStateEvents(record.events);
      if (record.subscription_events !== undefined) {
        validateStateEvents(record.subscription_events);
        for (const event of record.subscription_events) {
          if (event.event_type !== "subscription.cancelled" ||
              typeof event.subject?.subscription_id !== "string") {
            throw new Error("grant_revoked subscription_events must be subscription.cancelled events");
          }
        }
      }
      break;
    }
    case "snapshot":
      validateSnapshotRecord(record);
      break;
    default:
      throw new Error(`unknown state record type ${record.type}`);
  }
}

function truncateStateFile(size) {
  const fd = openSync(STATE_FILE, "r+");
  try {
    ftruncateSync(fd, size);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Read + parse the state log at startup. A torn/partial final line (crash
 * mid-append) is truncated from the file here, before any new appends, so
 * it can never become a corrupt non-final line. A corrupt non-final line
 * fails startup: committed transactions must never be silently dropped.
 * A valid final line missing its trailing newline is accepted; the next
 * append supplies the newline first.
 */
function loadStateRecords() {
  mkdirSync(dirname(resolve(STATE_FILE)), { recursive: true });
  // Clean stale compaction tmp files from a crash before rename. The
  // original log is authoritative; a tmp is never read. Single-process
  // only: no other live server may be compacting this file.
  try {
    const dir = dirname(resolve(STATE_FILE));
    const prefix = `${basename(resolve(STATE_FILE))}.compact-`;
    for (const entry of readdirSync(dir)) {
      if (entry.startsWith(prefix) && entry.endsWith(".tmp")) {
        try {
          unlinkSync(join(dir, entry));
          console.error(`[seller] removed stale compaction tmp file ${entry} (crash before rename; log intact)`);
        } catch { /* best effort */ }
      }
    }
  } catch { /* directory listing is best effort */ }
  let content;
  try {
    content = readFileSync(STATE_FILE);
  } catch (err) {
    if (err?.code === "ENOENT") return []; // first creation: meta is written below
    throw err;
  }
  // Split on raw "\n" bytes, keeping offsets for torn-tail truncation.
  // (JSON.stringify escapes newlines inside strings, incl. the PEM, so a
  // raw newline byte is always a record separator.)
  const lines = [];
  let start = 0;
  for (let i = 0; i < content.length; i++) {
    if (content[i] === 0x0a) {
      lines.push({ start, end: i, hasNewline: true });
      start = i + 1;
    }
  }
  if (start < content.length) lines.push({ start, end: content.length, hasNewline: false });

  const records = [];
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    let parsedType = null;
    try {
      const text = content.toString("utf8", line.start, line.end);
      if (!text.trim()) throw new Error("blank record");
      const record = JSON.parse(text);
      parsedType = isPlainObject(record) ? record.type : null;
      validateStateRecord(record);
      if (idx === 0 && record.type !== "meta") throw new Error("first record is not meta");
      if (idx > 0 && record.type === "meta") throw new Error("duplicate meta record");
      if (record.type === "meta") {
        parsePrivateKey(record.signing_key_pkcs8_pem, "seller state file");
        currentMetaRecord = record;
      }
      if (record.type === "snapshot") {
        // The snapshot embeds a copy of the meta it was compacted with;
        // it must match the meta line preceding it, or the file is corrupt.
        const embedded = record.state.meta;
        if (!currentMetaRecord || embedded.key_id !== currentMetaRecord.key_id ||
            embedded.signing_key_pkcs8_pem !== currentMetaRecord.signing_key_pkcs8_pem) {
          throw new Error("corrupt snapshot: embedded meta does not match the preceding meta record");
        }
        stateTailRecords = 0;
      } else if (record.type !== "meta") {
        stateTailRecords++;
      }
      records.push(record);
    } catch (err) {
      // A snapshot only becomes visible via atomic rename of a fully
      // fsynced tmp file, so a torn/corrupt snapshot means corruption,
      // not a crash mid-append — and it may be the only copy of the
      // state. Never truncate it away like a torn append: fail loudly.
      const tailText = content.toString("utf8", line.start, line.end);
      if (parsedType === "snapshot" || /"type"\s*:\s*"snapshot"/.test(tailText)) {
        throw new Error(`MERCHANT_AGENT_PROTOCOL_STATE_FILE ${STATE_FILE}: corrupt snapshot record at line ${idx + 1}: ${err.message}; refusing to start with partial state (restore from backup)`);
      }
      if (idx === lines.length - 1) {
        truncateStateFile(line.start);
        console.error(`[seller] truncated torn final state record at line ${idx + 1} in ${STATE_FILE}`);
        return records;
      }
      throw new Error(`MERCHANT_AGENT_PROTOCOL_STATE_FILE ${STATE_FILE}: corrupt record at line ${idx + 1}: ${err.message}`);
    }
  }
  if (lines.length > 0 && !lines[lines.length - 1].hasNewline) stateNeedsNewline = true;
  return records;
}


/**
 * Cycle-5 compaction: atomically rewrite the log as meta + snapshot.
 * Runs only at a record boundary where in-memory state reflects exactly
 * the records already in the file (before an append, or after startup
 * replay), so snapshot+tail replay equals full replay. The rewrite goes
 * to a 0600 tmp file in the same directory, is fsynced, renamed over
 * the log, and the directory is fsynced; a crash before the rename
 * leaves the old log untouched (the stale tmp is cleaned on the next
 * startup). Only rewrites when the result is strictly smaller;
 * otherwise (or on failure) the log is left as-is and the next attempt
 * waits for meaningful growth, so a snapshot-sized log is not
 * re-serialized on every append. Compaction failure never fails the
 * mutation that triggered it: the append proceeds against the intact
 * log under the usual byte-cap rules.
 */
function maybeCompactState(when) {
  if (!STATE_FILE || !stateReplayed || !currentMetaRecord) return;
  if (STATE_COMPACT_BYTES <= 0 && STATE_COMPACT_RECORDS <= 0) return;
  let size;
  try {
    size = statSync(STATE_FILE).size;
  } catch {
    return;
  }
  const due = (STATE_COMPACT_BYTES > 0 && size >= STATE_COMPACT_BYTES) ||
    (STATE_COMPACT_RECORDS > 0 && stateTailRecords >= STATE_COMPACT_RECORDS);
  if (!due || size < compactSuppressedUntilBytes) return;
  try {
    // Rename would replace a symlink itself, not its target: never
    // compact through one (the state file must be a regular file).
    if (lstatSync(STATE_FILE).isSymbolicLink()) {
      console.error(`[seller] WARNING: state file ${STATE_FILE} is a symlink; compaction skipped (use a regular file)`);
      compactSuppressedUntilBytes = Number.MAX_SAFE_INTEGER;
      return;
    }
  } catch { return; }
  const suppress = () => {
    compactSuppressedUntilBytes = size + Math.max(64 * 1024, Math.floor(size / 4));
  };
  let content;
  try {
    content = Buffer.from(
      JSON.stringify(currentMetaRecord) + "\n" + JSON.stringify(buildSnapshotRecord()) + "\n",
      "utf8",
    );
  } catch (err) {
    console.error(`[seller] WARNING: state compaction (${when}) could not serialize snapshot: ${err.message}; log left unchanged`);
    suppress();
    return;
  }
  if (content.length >= size) {
    suppress(); // log is already snapshot-sized; nothing to gain
    return;
  }
  const tmp = `${resolve(STATE_FILE)}.compact-${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
  try {
    const tmpFd = openSync(tmp, "wx", 0o600);
    try {
      fchmodSync(tmpFd, 0o600);
      let written = 0;
      while (written < content.length) {
        const n = writeSync(tmpFd, content, written, content.length - written);
        if (n <= 0) throw new Error(`short write to compaction tmp file ${tmp}`);
        written += n;
      }
      fsyncSync(tmpFd);
    } finally {
      closeSync(tmpFd);
    }
    renameSync(tmp, STATE_FILE);
    try {
      const dirFd = openSync(dirname(resolve(STATE_FILE)), "r");
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* directory fsync unsupported on some filesystems */ }
    stateTailRecords = 0;
    stateNeedsNewline = false;
    compactSuppressedUntilBytes = 0;
    console.error(`[seller] compacted state file ${STATE_FILE} (${when}): ${size} -> ${content.length} bytes (meta + snapshot)`);
  } catch (err) {
    console.error(`[seller] WARNING: state compaction (${when}) failed: ${err.message}; original log left unchanged`);
    try { unlinkSync(tmp); } catch { /* stale tmp is cleaned on startup */ }
    suppress();
  }
}

/**
 * Append one transaction line and fsync before returning. Throws on any
 * failure (callers then answer 500 and commit nothing); a partial write is
 * rolled back to the pre-append size on a best-effort basis, and any torn
 * tail that survives is truncated by the next startup. The file is opened
 * per append so a state file made read-only after startup fails the
 * mutation instead of silently writing through a stale descriptor.
 */
function appendStateRecord(record, { initial = false } = {}) {
  if (!STATE_FILE) return; // in-memory mode: unchanged behavior
  // Compact BEFORE appending: in-memory state reflects exactly the
  // records already in the log, so the snapshot is a clean record
  // boundary and this record becomes the first tail record. This can
  // also bring an over-cap log back under MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES; if it
  // does not, the cap rules below apply unchanged (safety records
  // still append, new commitments still stop).
  maybeCompactState("pre-append");
  const line = Buffer.from((stateNeedsNewline ? "\n" : "") + JSON.stringify(record) + "\n", "utf8");
  const fd = openSync(STATE_FILE, "a", 0o600);
  try {
    const sizeBefore = fstatSync(fd).size;
    // Cycle-4 disk-fill bound (see reference): safety records tied to
    // existing commitments still append; new commitments stop at cap.
    const safetyRecord = record.type === "meta" ||
      record.type === "cancellation" || record.type === "grant_revoked" ||
      record.type === "quote_expired" || record.type === "subscription_cancelled" ||
      record.type === "event_delivery" ||
      (record.type === "event_subscription" && record.subscription?.status === "deleted");
    if (STATE_MAX_BYTES > 0 && !safetyRecord && sizeBefore + line.length > STATE_MAX_BYTES) {
      throw new StateCapacityError("state_file_bytes", STATE_MAX_BYTES);
    }
    try {
      // The log holds the signing key: keep it 0600. Mandatory when the
      // meta record is first written; best-effort tightening afterwards.
      if (initial) fchmodSync(fd, 0o600);
      else try { fchmodSync(fd, 0o600); } catch { /* keep appending */ }
      let written = 0;
      while (written < line.length) written += writeSync(fd, line, written, line.length - written);
      fsyncSync(fd);
    } catch (err) {
      try {
        ftruncateSync(fd, sizeBefore);
        fsyncSync(fd);
      } catch { /* torn tail is truncated on next startup */ }
      throw err;
    }
  } finally {
    try { closeSync(fd); } catch { /* already fsynced */ }
  }
  stateNeedsNewline = false;
  if (record.type === "meta") currentMetaRecord = record;
  else if (record.type === "snapshot") stateTailRecords = 0;
  else stateTailRecords++;
  if (initial) {
    // Make the file's creation itself durable (best effort: some
    // filesystems/platforms refuse directory fsync).
    try {
      const dirFd = openSync(dirname(resolve(STATE_FILE)), "r");
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* file contents are already fsynced */ }
  }
}

/** Persist a mutation; on failure answer 500 (nothing committed) and return false. */
function persistMutation(res, record) {
  try {
    appendStateRecord(record);
    return true;
  } catch (err) {
    if (err instanceof StateCapacityError) {
      stateCapacityExceeded(res, err.resource, err.limit);
      return false;
    }
    fail(res, 500, "business_fault", "persistence_failed",
      `Failed to persist transaction to MERCHANT_AGENT_PROTOCOL_STATE_FILE; no state was changed. (${err.message})`);
    return false;
  }
}

function noteReplayedEvents(receiptId, events) {
  const prior = eventsByReceipt.get(receiptId) ?? [];
  prior.push(...events);
  eventsByReceipt.set(receiptId, prior);
  for (const event of events) eventSequence = Math.max(eventSequence, event.sequence + 1);
}
function noteReplayedSubjectEvents(map, subjectId, events) {
  const prior = map.get(subjectId) ?? [];
  const seen = new Set(prior.map((event) => event.event_id));
  for (const event of events) {
    if (!seen.has(event.event_id)) prior.push(event);
    eventSequence = Math.max(eventSequence, event.sequence + 1);
  }
  map.set(subjectId, prior);
}
function noteReplayedGrantEvents(grantId, events) {
  const prior = eventsByGrant.get(grantId) ?? [];
  const seen = new Set(prior.map((event) => event.event_id));
  for (const event of events) {
    if (!seen.has(event.event_id)) prior.push(event);
    eventSequence = Math.max(eventSequence, event.sequence + 1);
  }
  eventsByGrant.set(grantId, prior);
}

/** Apply one replayed record. Duplicate execution/cancellation lines are
 *  applied exactly once (inventory moves a single time). */
function replayStateRecord(record) {
  switch (record.type) {
    case "meta":
      return;
    case "snapshot":
      applySnapshotRecord(record); // full-state replace; tail records apply after it
      return;
    case "quote":
      if (!quotes.has(record.quote.quote_id)) quotes.set(record.quote.quote_id, record.quote);
      if (typeof record.owner_agent_key_hash === "string" &&
          /^[0-9a-f]{64}$/.test(record.owner_agent_key_hash)) {
        quoteOwnerAgent.set(record.quote.quote_id, record.owner_agent_key_hash);
      }
      return;
    case "approval": {
      const approval = record.approval;
      if (!approvals.has(approval.approval_id)) {
        approvals.set(approval.approval_id, approval);
        approvalNonces.add(approval.nonce);
        approvalByQuote.set(approval.quote_id, approval.approval_id);
      }
      return;
    }
    case "execution": {
      const receiptId = record.receipt.receipt_id;
      if (receipts.has(receiptId)) {
        for (const event of record.events) eventSequence = Math.max(eventSequence, event.sequence + 1);
        return;
      }
      const quote = quotes.get(record.quote_id);
      if (!quote) throw new Error(`MERCHANT_AGENT_PROTOCOL_STATE_FILE ${STATE_FILE}: execution for unknown quote ${record.quote_id}`);
      for (const { sku, quantity } of record.items) {
        if (bySku.get(sku).inventory < quantity) {
          throw new Error(`MERCHANT_AGENT_PROTOCOL_STATE_FILE ${STATE_FILE}: execution would drive ${sku} inventory negative`);
        }
      }
      for (const { sku, quantity } of record.items) bySku.get(sku).inventory -= quantity;
      quote.executed = true;
      consumedApprovals.add(record.approval_id);
      receipts.set(receiptId, record.receipt);
      orders.set(receiptId, record.order);
      idempotency.set(storedIdempotencyKey(record.idempotency.key, record.receipt,
        approvals.get(String(record.approval_id))), {
        payload_hash: record.idempotency.payload_hash,
        receipt_id: receiptId,
      });
      noteReplayedEvents(receiptId, record.events);
      return;
    }
    case "cancellation": {
      if (cancellations.has(record.order_receipt_id)) {
        for (const event of record.events) eventSequence = Math.max(eventSequence, event.sequence + 1);
        return;
      }
      const order = orders.get(record.order_receipt_id);
      if (!order) throw new Error(`MERCHANT_AGENT_PROTOCOL_STATE_FILE ${STATE_FILE}: cancellation for unknown order ${record.order_receipt_id}`);
      for (const { sku, quantity } of record.items) bySku.get(sku).inventory += quantity; // restock
      order.status = "cancelled";
      cancellations.set(record.order_receipt_id, record.cancellation);
      receipts.set(record.cancellation.receipt_id, record.cancellation);
      noteReplayedEvents(record.order_receipt_id, record.events);
      return;
    }
    case "quote_expired":
      noteReplayedSubjectEvents(eventsByQuote, record.quote_id, [record.event]);
      return;
    case "subscription_cancelled": {
      const sub = record.subscription;
      sub.grant_id = sub.grant_id ?? null;
      eventSubscriptions.set(sub.subscription_id, sub);
      subscriptionNonces.add(sub.nonce);
      noteReplayedSubjectEvents(eventsBySubscription, sub.subscription_id, [record.event]);
      return;
    }
    case "event_subscription": {
      // Snapshot upsert: the last record for a subscription wins.
      // Pre-grant records have no grant_id; normalize to null (unbound).
      const sub = record.subscription;
      sub.grant_id = sub.grant_id ?? null;
      eventSubscriptions.set(sub.subscription_id, sub);
      subscriptionNonces.add(sub.nonce);
      return;
    }
    case "event_delivery": {
      const delivery = record.delivery;
      eventDeliveries.set(delivery.delivery_id, delivery);
      return;
    }
    case "grant_issued": {
      if (!grants.has(record.grant.grant_id)) grants.set(record.grant.grant_id, record.grant);
      noteReplayedGrantEvents(record.grant.grant_id, record.events);
      return;
    }
    case "grant_revoked": {
      // One atomic cascade record: apply every effect together. Snapshot
      // upserts and set additions make a duplicated record idempotent.
      grants.set(record.grant.grant_id, record.grant);
      for (const sub of record.subscriptions) {
        sub.grant_id = sub.grant_id ?? null;
        eventSubscriptions.set(sub.subscription_id, sub);
        subscriptionNonces.add(sub.nonce);
      }
      for (const delivery of record.deliveries) {
        eventDeliveries.set(delivery.delivery_id, delivery);
      }
      for (const approvalId of record.approval_invalidations) invalidatedApprovals.add(approvalId);
      for (const authorizationId of record.payment_authorization_voids) {
        voidedPaymentAuthorizations.add(authorizationId);
      }
      noteReplayedGrantEvents(record.grant.grant_id, record.events);
      for (const event of record.subscription_events ?? []) {
        noteReplayedSubjectEvents(eventsBySubscription, event.subject.subscription_id, [event]);
      }
      return;
    }
  }
}

const stateRecords = STATE_FILE ? loadStateRecords() : [];
const stateMeta = stateRecords[0]?.type === "meta" ? stateRecords[0] : null;

// Signing key: explicit custody (MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM / MERCHANT_AGENT_PROTOCOL_KEY_FILE) wins;
// otherwise a state file's meta key is reused across restarts, and on
// first creation the active key is persisted into the meta record.
const explicitKeyCustody = Boolean(process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM || process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE);
const defaultKeyId = process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID ?? "marenandoak-2026-1";
let keySet;
if (stateMeta && !explicitKeyCustody) {
  const restored = keyFromPrivate(
    stateMeta.key_id ?? defaultKeyId,
    parsePrivateKey(stateMeta.signing_key_pkcs8_pem, "seller state file"),
    { valid_from: stateMeta.created_at },
  );
  keySet = { keys: [restored], active: restored, source: "state-file" };
} else if (STATE_FILE && !stateMeta && !explicitKeyCustody) {
  const createdAt = new Date().toISOString();
  const { privateKey } = generateKeyPairSync("ed25519");
  const created = keyFromPrivate(defaultKeyId, privateKey, { valid_from: createdAt });
  keySet = { keys: [created], active: created, source: "state-file-generated" };
  appendStateRecord({
    v: 1, type: "meta", key_id: created.key_id,
    signing_key_pkcs8_pem: privateKey.export({ format: "pem", type: "pkcs8" }),
    created_at: createdAt,
  }, { initial: true });
  console.error(`[seller] generated signing key ${created.key_id} persisted in state file ${STATE_FILE} (0600) — back it up, never commit it`);
} else {
  keySet = loadKeySet({ file: process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE, privateKeyPem: process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM,
    keyId: defaultKeyId, label: "seller" });
  if (STATE_FILE && !stateMeta) {
    appendStateRecord({
      v: 1, type: "meta", key_id: keySet.active.key_id,
      signing_key_pkcs8_pem: keySet.active.privateKey.export({ format: "pem", type: "pkcs8" }),
      created_at: new Date().toISOString(),
    }, { initial: true });
  }
}
const key = keySet.active;
for (const record of stateRecords) replayStateRecord(record);
stateReplayed = true;
// Startup compaction: collapse an over-threshold log (e.g. one grown
// under a higher threshold, or full of superseded upserts) before
// serving. Snapshot state is the exact replayed state here — the TTL
// sweep runs later and its evictions fold into the next snapshot.
maybeCompactState("startup");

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
const money = (amount_minor) => ({ amount_minor, currency: "USD" });
const businessRef = { domain: DOMAIN, legal_name: LEGAL_NAME };

/** Units held by unexpired, unexecuted quotes for a sku. */
function heldUnits(sku, now = Date.now()) {
  let held = 0;
  for (const q of quotes.values()) {
    if (q.executed || Date.parse(q.expires_at) <= now) continue;
    for (const item of q.parameters.items) if (item.sku === sku) held += item.quantity;
  }
  return held;
}
const availableUnits = (product) => product.inventory - heldUnits(product.sku);

/**
 * Build (but do not commit) the signed lifecycle events for a mutation, so
 * they can ride inside its persistence transaction; commitEvents applies
 * them only after the append succeeds. Sequence numbers and the
 * previous_event_hash chain continue from the receipt's existing events.
 */
function buildEvents(specs, receiptId) {
  const prior = eventsByReceipt.get(receiptId) ?? [];
  let previous = prior[prior.length - 1];
  return specs.map((spec, index) => {
    const unsigned = {
      protocol_version: PROTOCOL_VERSION,
      protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
      event_type: spec.eventType,
      occurred_at: new Date().toISOString(),
      sequence: eventSequence + index,
      actor: { type: "business", id: DOMAIN },
      subject: { ...spec.subject, capability_id: "product.order", business: businessRef },
      previous_event_hash: previous ? previous.event_hash : null,
      payload: spec.payload,
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(unsigned);
    previous = event;
    return event;
  });
}
function commitEvents(receiptId, events) {
  const prior = eventsByReceipt.get(receiptId) ?? [];
  prior.push(...events);
  eventsByReceipt.set(receiptId, prior);
  eventSequence += events.length;
}

/**
 * Grant lifecycle events share the global sequence with receipt events,
 * but hash-chain per grant (previous_event_hash links only within the
 * grant's own subsequence) and carry subject {business, grant_id}.
 * Built uncommitted, like buildEvents, so they can ride inside the
 * grant_issued / grant_revoked persistence transaction.
 */
function buildGrantEvents(specs, grantId) {
  const prior = eventsByGrant.get(grantId) ?? [];
  let previous = prior[prior.length - 1];
  return specs.map((spec, index) => {
    const unsigned = {
      protocol_version: PROTOCOL_VERSION,
      event_id: spec.eventId ?? randomUUID(),
      event_type: spec.eventType,
      occurred_at: new Date().toISOString(),
      sequence: eventSequence + index,
      actor: { type: "business", id: DOMAIN },
      subject: { business: businessRef, grant_id: grantId },
      previous_event_hash: previous ? previous.event_hash : null,
      payload: spec.payload,
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(unsigned);
    previous = event;
    return event;
  });
}
function commitGrantEvents(grantId, events) {
  const prior = eventsByGrant.get(grantId) ?? [];
  prior.push(...events);
  eventsByGrant.set(grantId, prior);
  eventSequence += events.length;
}

/**
 * Quote/subscription-subject events (EVENTS §2-§3): same signed,
 * sequenced, hash-chained envelope as receipt/grant events, chained per
 * subject. Built uncommitted so they ride inside the persistence
 * transaction of the transition that caused them.
 */
function buildSubjectEvent(eventType, subject, payload, prior, sequence, occurredAt) {
  const previous = prior[prior.length - 1];
  const unsigned = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: occurredAt ?? new Date().toISOString(),
    sequence,
    actor: { type: "business", id: DOMAIN },
    subject: { ...subject, business: businessRef },
    previous_event_hash: previous ? previous.event_hash : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  return signDoc(unsigned);
}
function commitSubjectEvents(map, subjectId, events) {
  const prior = map.get(subjectId) ?? [];
  prior.push(...events);
  map.set(subjectId, prior);
  eventSequence += events.length;
}
function buildSubscriptionCancelledEvent(sub, cancelledBy, effectiveAt, sequence, extra = {}) {
  return buildSubjectEvent("subscription.cancelled",
    { subscription_id: sub.subscription_id },
    { subscription_id: sub.subscription_id, effective_at: effectiveAt,
      cancelled_by: cancelledBy, ...extra },
    eventsBySubscription.get(sub.subscription_id) ?? [], sequence, effectiveAt);
}

// --------------------------------------------------------------- plumbing


// --- Event replay (spec/EVENTS-AND-LIFECYCLE.md §8) -----------------------
// GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?subject=quote:<id> | subscription:<id> | business
// GET /merchant-agent-protocol/events?subject=grant:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?since=<RFC3339>&limit=100   (cross-subject catch-up,
//   includes grant lifecycle events alongside receipt events)
// Returns the same signed envelopes as status/webhook delivery, in global
// sequence order (sequences are global monotonic from 0 in this
// implementation; per-subject order is the subsequence, hash-chained via
// previous_event_hash). after_sequence is exclusive. Pagination is by
// opaque next_cursor bound to the query; pass it back as ?cursor=.
// Auth/scope (§6.4): event history is personal data. When MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN
// is set, replay requires `Authorization: Bearer <token>` plus an
// `events.read` scope in the Merchant-Agent-Protocol-Scopes header. Without a token configured,
// receipt-scoped replay treats the unguessable receipt_id as a capability
// (same model as status polling), but cross-subject `since` replay fails
// closed (401) — it would otherwise leak every customer's events.
// Grant-scoped replay (subject=grant:<id>) always requires either that
// grant's management token or the events-token auth above; a grant
// management token never authorizes cross-subject `since` replay.
// Retention: events older than the window (default 30 days,
// MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_DAYS; MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS overrides for tests)
// are not returned; the response flags the truncation as a gap so the PA
// falls back to status polling (§9) instead of assuming completeness.
const EVENT_RETENTION_DAYS = Math.max(0, Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_DAYS ?? 30) || 0);
const EVENT_RETENTION_MS = Math.max(0,
  Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS ?? EVENT_RETENTION_DAYS * 86400_000) || 0);
const EVENTS_TOKEN = process.env.MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN || null;
function replayAuthError(req, crossSubject) {
  const scopes = String(req.headers["merchant-agent-protocol-scopes"] ?? "").split(/[,\s]+/).filter(Boolean);
  if (EVENTS_TOKEN) {
    const presented = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
    const a = createHash("sha256").update(presented).digest();
    const b = createHash("sha256").update(EVENTS_TOKEN).digest();
    if (!presented || !timingSafeEqual(a, b)) {
      return [401, "consent", "event_replay_unauthorized",
        "Event replay requires Authorization: Bearer <token> (grant-bound in production)."];
    }
    if (!scopes.includes("events.read")) {
      return [403, "consent", "event_replay_scope_required",
        "Event replay requires the events.read scope (Merchant-Agent-Protocol-Scopes header)."];
    }
    return null;
  }
  if (crossSubject) {
    return [401, "consent", "event_replay_unauthorized",
      "Cross-subject event replay requires MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN + events.read scope; " +
      "subject-scoped replay (subject=receipt:<id>, or subject=grant:<id> with the " +
      "grant management token) is available without it."];
  }
  return null;
}
function handleEventReplay(req, res, url, allEvents, receiptExists) {
  const subjectParam = url.searchParams.get("subject");
  const receiptParam = url.searchParams.get("receipt_id");
  const sinceParam = url.searchParams.get("since");
  let subjectKind = null; // "receipt" | "grant" | "quote" | "subscription" | "business"
  let subjectId = null;
  if (subjectParam === "business") {
    subjectKind = "business";
    subjectId = "business";
  } else if (subjectParam) {
    const m = subjectParam.match(/^(receipt|grant|quote|subscription):(.+)$/);
    if (!m) return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id>, quote:<quote_id>, " +
      "subscription:<subscription_id>, grant:<grant_id>, or business.");
    subjectKind = m[1];
    subjectId = m[2];
  } else if (receiptParam) {
    subjectKind = "receipt";
    subjectId = receiptParam;
  }
  if (!subjectId && !sinceParam) {
    return fail(res, 400, "validation", "missing_replay_query",
      "Provide subject=receipt:<id>, subject=quote:<id>, subject=subscription:<id>, " +
      "subject=grant:<id>, or subject=business (optionally after_sequence) or since=<RFC3339>.");
  }
  if (subjectKind === "grant") {
    // The grant's own management token, or events-token auth. A wrong
    // token for an existing grant is invalid_management_token when no
    // events token is configured to fall back to.
    const grant = grants.get(subjectId);
    if (!(grant && grantManagementTokenMatches(grant, bearerToken(req)))) {
      if (EVENTS_TOKEN) {
        const authError = replayAuthError(req, false);
        if (authError) return fail(res, ...authError);
      } else {
        return fail(res, 403, "policy", "invalid_management_token",
          "Grant event replay requires the grant management token (Authorization: Bearer <token>).");
      }
    }
  } else if (subjectKind === "subscription") {
    // The ended subscription's own management token (tombstone retained),
    // or events-token auth. Same shape as grant-subject replay.
    const sub = eventSubscriptions.get(subjectId);
    if (!(sub && managementTokenMatches(sub, bearerToken(req)))) {
      if (EVENTS_TOKEN) {
        const authError = replayAuthError(req, false);
        if (authError) return fail(res, ...authError);
      } else {
        return fail(res, 403, "policy", "invalid_management_token",
          "Subscription event replay requires the subscription management token (Authorization: Bearer <token>).");
      }
    }
  } else if (subjectKind === "business") {
    // Business-subject events carry no personal data (key ids are in the
    // public discovery document); a configured events token still gates
    // replay when set, matching every other subject.
    if (EVENTS_TOKEN) {
      const authError = replayAuthError(req, false);
      if (authError) return fail(res, ...authError);
    }
  } else {
    const authError = replayAuthError(req, !subjectId);
    if (authError) return fail(res, ...authError);
  }
  // Cycle 20: authenticated reads must not be bypassable via event
  // replay. With no events token configured, receipt-subject replay
  // requires the same signed read proof as receipt/status reads
  // (action "events.read"), checked before existence disclosure.
  if (subjectKind === "receipt" && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const readIssue = authenticatedReadIssue(req, receipts.get(subjectId), "events.read", approvals);
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  // Cycle 21: quote-subject replay is not a quote-UUID capability under
  // authenticated reads either (signed owner proof, before existence).
  if (subjectKind === "quote" && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const approvalId = approvalByQuote.get(subjectId);
    const readIssue = signedOwnerProofIssue(req, { action: "events.read",
      fields: { quote_id: subjectId },
      approval: approvalId ? approvals.get(approvalId) : undefined,
      ownerKeyHash: quoteOwnerAgent.get(subjectId) });
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  if (subjectKind === "receipt" && !receiptExists(subjectId)) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
  if (subjectKind === "grant" && !grants.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_grant", "grant_id not found.");
  }
  if (subjectKind === "quote" && !quotes.has(subjectId) && !eventsByQuote.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  }
  if (subjectKind === "subscription" &&
      !eventSubscriptions.has(subjectId) && !eventsBySubscription.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  const subjectMatches = (event) => !subjectId ||
    (subjectKind === "receipt" ? event.subject?.receipt_id === subjectId
    : subjectKind === "grant" ? event.subject?.grant_id === subjectId
    : subjectKind === "quote"
      ? event.subject?.quote_id === subjectId && !event.subject?.receipt_id
    : subjectKind === "subscription"
      ? event.subject?.subscription_id === subjectId
    : !event.subject?.receipt_id && !event.subject?.grant_id &&
      !event.subject?.quote_id && !event.subject?.subscription_id);
  let sinceMs = null;
  if (sinceParam) {
    sinceMs = Date.parse(sinceParam);
    if (!Number.isFinite(sinceMs)) {
      return fail(res, 400, "validation", "invalid_since", "since must be an RFC3339 timestamp.");
    }
  }
  let afterSequence = -1;
  const afterParam = url.searchParams.get("after_sequence");
  if (afterParam !== null) {
    if (!/^-?\d+$/.test(afterParam)) {
      return fail(res, 400, "validation", "invalid_after_sequence",
        "after_sequence must be an integer (exclusive).");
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
  const fingerprint = subjectId ? `${subjectKind}:${subjectId}` : `since:${new Date(sinceMs).toISOString()}`;
  const cursorParam = url.searchParams.get("cursor");
  if (cursorParam) {
    let cursor;
    try { cursor = parseJsonStrict(Buffer.from(cursorParam, "base64url").toString("utf8")); }
    catch { cursor = null; }
    if (!cursor || cursor.v !== 1 || !Number.isSafeInteger(cursor.after)) {
      return fail(res, 400, "validation", "invalid_cursor", "cursor is not a valid replay cursor.");
    }
    if (cursor.f !== fingerprint) {
      return fail(res, 400, "validation", "cursor_query_mismatch",
        "cursor was issued for a different replay query; restart pagination without it.");
    }
    afterSequence = Math.max(afterSequence, cursor.after);
  }
  const sorted = [...allEvents].sort((x, y) => x.sequence - y.sequence);
  const cutoffMs = Date.now() - EVENT_RETENTION_MS;
  const retained = sorted.filter((e) => Date.parse(e.occurred_at) >= cutoffMs);
  const earliestAvailable = retained.length ? retained[0].sequence : null;
  const latestSequence = sorted.length ? sorted[sorted.length - 1].sequence : null;
  const matching = retained.filter((e) =>
    e.sequence > afterSequence &&
    subjectMatches(e) &&
    (sinceMs === null || Date.parse(e.occurred_at) >= sinceMs));
  const page = matching.slice(0, limit);
  const hasMore = matching.length > page.length;
  const nextCursor = hasMore
    ? Buffer.from(JSON.stringify({ v: 1, after: page[page.length - 1].sequence, f: fingerprint }), "utf8")
        .toString("base64url")
    : null;
  // Gap detection: anything the caller asked for that retention has already
  // dropped. Global-sequence gap (subject sequences are a sparse
  // subsequence); the per-subject hash chain is the precise check.
  let gap = { detected: false };
  const pruned = sorted.filter((e) =>
    e.sequence > afterSequence && Date.parse(e.occurred_at) < cutoffMs &&
    subjectMatches(e) &&
    (sinceMs === null || Date.parse(e.occurred_at) >= sinceMs));
  if (pruned.length) {
    gap = { detected: true, reason: "retention_window", scope: "global_sequence",
      missing_from_sequence: pruned[0].sequence,
      missing_to_sequence: pruned[pruned.length - 1].sequence,
      pruned_event_count: pruned.length,
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: subjectKind === "grant"
        ? "Read the grant audit trail (GET /merchant-agent-protocol/grants/:id/audit) for authoritative state, " +
          "then resume replay from earliest_available_sequence."
        : "Poll status (GET /merchant-agent-protocol/actions/status/:receiptId) for authoritative state, " +
          "then resume replay from earliest_available_sequence." };
  } else if (sinceMs !== null && sinceMs < cutoffMs) {
    gap = { detected: true, reason: "retention_window", scope: "time",
      requested_since: new Date(sinceMs).toISOString(),
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Events before retained_from are no longer replayable; poll status per receipt." };
  }
  const eventSubjectKey = (e) => e.subject?.receipt_id
    ? `receipt:${e.subject.receipt_id}`
    : e.subject?.subscription_id ? `subscription:${e.subject.subscription_id}`
    : e.subject?.grant_id ? `grant:${e.subject.grant_id}`
    : e.subject?.quote_id ? `quote:${e.subject.quote_id}` : "business";
  const chainLinked = page.every((e, i) => i === 0 ||
    (e.previous_event_hash?.value ?? null) === (page[i - 1].event_hash?.value ?? null) ||
    // Cross-subject pages interleave subjects; linkage is per subject.
    eventSubjectKey(e) !== eventSubjectKey(page[i - 1]));
  return send(res, 200, {
    events: page,
    count: page.length,
    has_more: hasMore,
    next_cursor: nextCursor,
    query: { subject: subjectId ? `${subjectKind}:${subjectId}` : null,
      since: sinceMs === null ? null : new Date(sinceMs).toISOString(),
      after_sequence: afterSequence, limit },
    retention: {
      event_retention_days: EVENT_RETENTION_DAYS,
      retained_from: new Date(cutoffMs).toISOString(),
      earliest_available_sequence: earliestAvailable,
      latest_sequence: latestSequence,
    },
    gap,
    hash_chain_linked_within_page: chainLinked,
    dedup: {
      key: "event_id",
      also: "(subject.receipt_id, sequence) or (subject.grant_id, sequence)",
      guidance: "Replay returns byte-identical signed envelopes; deduplicate on event_id " +
        "(second line: subject+sequence), apply in sequence order per subject, and treat " +
        "sequence <= last_applied as already applied. A detected gap means: poll status, " +
        "mark sequences up to the fetched state applied, then resume replay.",
    },
  });
}

// Extension negotiation (spec/MUST-IGNORE-AND-VERSIONING.md): unknown
// optional extensions ignored; unknown required extensions refused.
const SUPPORTED_EXTENSIONS = ["io.github.jingyao1991.merchant-agent-protocol.reference"];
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
function fail(res, status, category, code, message, fieldErrors, details, headers) {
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
  }, "application/json", headers);
}
/** Client error carrying taxonomy fields; thrown by readJson, mapped in the router. */
class RequestError extends Error {
  constructor(status, category, code, message) {
    super(message);
    this.status = status;
    this.category = category;
    this.code = code;
  }
}
// --- Cycle-4 track A: inbound rate limiting + bounded state -------------
// (docs/reviews/cycle-4-track-a.md). Discovery declared rate_limits that
// nothing enforced: quote-hold farming, approval/subscription spam, and
// unbounded in-memory maps + JSONL growth were all free. Now:
//   * per-IP token buckets by route class (read / quote / write), checked
//     in the router before any handler work;
//   * per-agent buckets for signed writes (approve / grant / subscription),
//     checked AFTER signature verification so an impersonator cannot burn
//     a victim agent's bucket with unsigned junk (unsigned spam is bounded
//     by the per-IP write bucket);
//   * per-endpoint + per-agent buckets on the subscription challenge, so
//     the challenge POST cannot be aimed at a third party at volume;
//   * live-quote caps (global + per-IP): a quote is a hold, farming holds
//     is refused with 429 instead of exhausting inventory/state;
//   * state caps + TTL eviction (sweepState, below): expired/terminal
//     records are evicted past their retention; live commitments and
//     receipts/idempotency records inside retention are NEVER evicted —
//     at cap, new work is refused 429 capacity.state_capacity_exceeded;
//   * a JSONL byte cap (MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES) so the append-only log cannot
//     fill the disk; safety records (cancel/revoke/delete) still append.
// All limits are env-tunable; defaults are the declared discovery values
// for quotes and generous-but-bounded elsewhere. Bucket maps are bounded
// too (keys are attacker-chosen): full/idle buckets evict, and a new key
// at bucket capacity fails closed with 429 rather than allocating.
// X-Forwarded-For is honoured only with MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY=1
// (behind exactly one proxy that overwrites or appends it — the
// LAST entry is the proxy-observed address; earlier entries are
// client-spoofable and never trusted); otherwise it is spoofable and the
// socket address is the bucket key.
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
  challenge: rateConfig("CHALLENGE", 30, 10),
};
const RATE_MAX_BUCKETS = Math.max(16, envInt("MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_MAX_BUCKETS", 10_000, 16));
const RATE_TRUST_PROXY = process.env.MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY === "1";
// Same semantics as gateway/outbound.mjs createEndpointRateLimiter
// (duplicated: this server is a single self-contained file).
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
  function prune() {
    let evicted = 0;
    for (const [k, v] of buckets) {
      if (v.inFlight === 0 && refill(v).tokens >= capacity) { buckets.delete(k); evicted++; }
    }
    return evicted;
  }
  return {
    prune,
    acquire(key) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= RATE_MAX_BUCKETS) prune();
        if (buckets.size >= RATE_MAX_BUCKETS) {
          return { allowed: false, reason: "capacity", retryAfterMs: 1000 };
        }
        b = { tokens: capacity, updatedAt: Date.now(), inFlight: 0 };
        buckets.set(key, b);
      }
      refill(b);
      if (b.tokens < 1) {
        return { allowed: false, reason: "rate",
          retryAfterMs: Math.max(1, Math.ceil((1 - b.tokens) / refillPerMs)) };
      }
      b.tokens -= 1;
      b.inFlight += 1;
      let released = false;
      return { allowed: true, release() {
        if (!released) { released = true; b.inFlight = Math.max(0, b.inFlight - 1); }
      } };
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
const challengeEndpointLimiter = createTokenBucketLimiter(RATE_LIMITS.challenge);
const challengeAgentLimiter = createTokenBucketLimiter(RATE_LIMITS.challenge);
const ALL_LIMITERS = [...Object.values(inboundLimiters), agentLimiter,
  agentIpLimiter, signedIpLimiter, challengeEndpointLimiter, challengeAgentLimiter];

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
/** 429 taxonomy error (TRUST-AND-IDENTITY §6.3): policy.rate_limited. */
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
/** 429 when a bounded state map / the JSONL log is at capacity. */
function stateCapacityExceeded(res, resource, limit, extraDetails) {
  send(res, 429, {
    code: "merchant-agent-protocol.capacity.state_capacity_exceeded",
    category: "capacity",
    message: `Server state capacity reached for ${resource} (limit ${limit}); ` +
      "live commitments and receipts inside retention are never evicted to make room. Retry later.",
    retryable: true,
    retry_after_seconds: 60,
    http_status: 429,
    details: { resource, limit, ...(extraDetails ?? {}) },
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, "application/json", { "retry-after": "60" });
}
/** Consume one token; returns the denial (response not yet sent) or null. */
function consumeToken(limiter, key) {
  const grant = limiter.acquire(key);
  if (!grant.allowed) return grant;
  grant.release(); // inbound limiting is rate-only, no concurrency hold
  return null;
}
/** Router gate: per-IP bucket by route class. True = denied, response sent. */
function inboundRateLimited(req, res, pathname) {
  if (pathname === "/health") return false; // liveness probes stay cheap
  const cls = req.method === "POST" && pathname.endsWith("/merchant-agent-protocol/actions/quote") ? "quote"
    : req.method === "GET" || req.method === "HEAD" ? "read" : "write";
  const denial = consumeToken(inboundLimiters[cls], clientIpBucket(req));
  if (!denial) return false;
  rateLimited(res, denial, `${cls}_per_ip`, RATE_LIMITS[cls]);
  return true;
}
/** Signed-write buckets (cycle-17 R7, anti-Sybil): call only after the
 *  signature verifies, so unsigned junk cannot burn a victim's buckets.
 *  Three buckets must all pass: per-(IP+agent-key) pair, per-agent-key
 *  (same key across IPs), and per-IP across ALL verified keys (rotating
 *  free keypairs from one address cannot multiply the allowance past
 *  the signed_ip cap, which sits well below the generic write bucket).
 *  Buckets are consumed in pair -> agent -> IP order; a later denial
 *  does not refund earlier tokens (same non-atomicity as challenge). */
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
/** Challenge buckets: per endpoint (origin+path) AND per agent. */
function challengeRateLimited(res, endpoint, agentPublicKey) {
  let endpointKey = endpoint;
  try { const u = new URL(endpoint); endpointKey = `${u.origin}${u.pathname}`; } catch { /* shape-checked earlier */ }
  const byEndpoint = consumeToken(challengeEndpointLimiter,
    createHash("sha256").update(endpointKey).digest("hex"));
  if (byEndpoint) { rateLimited(res, byEndpoint, "challenge_per_endpoint", RATE_LIMITS.challenge); return true; }
  const byAgent = consumeToken(challengeAgentLimiter,
    createHash("sha256").update(agentPublicKey).digest("hex"));
  if (byAgent) { rateLimited(res, byAgent, "challenge_per_agent", RATE_LIMITS.challenge); return true; }
  return false;
}
// Bounded state: caps refuse new work; retentions gate eviction. Receipt
// retention defaults to the spec's dispute-window-plus-a-year guidance
// (400 days); quote/approval retention is a short grace past expiry.
const STATE_CAPS = {
  quotes: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_QUOTES", 50_000, 1)),
  approvals: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_APPROVALS", 50_000, 1)),
  receipts: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_RECEIPTS", 100_000, 1)),
  subscriptions: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_SUBSCRIPTIONS", 10_000, 1)),
  deliveries: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_DELIVERIES", 100_000, 1)),
  grants: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_GRANTS", 10_000, 1)),
};
const MAX_LIVE_QUOTES = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES", 10_000, 1));
const MAX_LIVE_QUOTES_PER_IP = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP", 64, 1));
const QUOTE_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_RETENTION_MS", 3600_000);
const APPROVAL_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_APPROVAL_RETENTION_MS", 3600_000);
const RECEIPT_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_RECEIPT_RETENTION_MS", 400 * 86400_000);
const SUBSCRIPTION_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_SUBSCRIPTION_RETENTION_MS", 30 * 86400_000);
const GRANT_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_GRANT_RETENTION_MS", 400 * 86400_000);
const STATE_SWEEP_INTERVAL_MS = envInt("MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS", 60_000);
// Which source IP holds each live quote (in-memory only; replayed quotes
// have no owner and count against the global live cap only).
const quoteOwnerIp = new Map();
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

/**
 * Read a JSON object body with a hard size cap. Oversized, malformed, and
 * non-object bodies are taxonomy errors, never 500s or unbounded reads.
 */
async function readJson(req) {
  // CSRF guard: a browser Origin, when present, must be same-host
  // (http/https origin host === Host). Non-browser clients send no Origin.
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let sameHost = false;
    try {
      const parsedOrigin = new URL(origin);
      sameHost = (parsedOrigin.protocol === "http:" || parsedOrigin.protocol === "https:") &&
        !!req.headers.host &&
        parsedOrigin.host.toLowerCase() === String(req.headers.host).toLowerCase();
    } catch { sameHost = false; }
    if (!sameHost) {
      throw new RequestError(403, "policy", "cross_origin_request",
        "Origin header does not match Host; cross-origin requests are refused.");
    }
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new RequestError(413, "validation", "body_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    }
    chunks.push(chunk);
  }
  if (total === 0) return {};
  // CSRF guard: a non-empty body must be declared application/json, so a
  // cross-site form post (text/plain etc.) can never smuggle a JSON body.
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    throw new RequestError(415, "validation", "unsupported_content_type",
      "Request body must be application/json.");
  }
  let parsed;
  try {
    // Duplicate keys at any depth reject before canonicalization
    // (KNOWN-ISSUES #9); malformed JSON keeps invalid_json.
    parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8"));
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) {
      throw new RequestError(400, "validation", "duplicate_keys",
        `Request body contains duplicate JSON object key ${JSON.stringify(err.key)}; duplicate keys are rejected.`);
    }
    throw new RequestError(400, "validation", "invalid_json", "Request body is not valid JSON.");
  }
  if (!isPlainObject(parsed)) {
    throw new RequestError(400, "validation", "invalid_json", "Request body must be a JSON object.");
  }
  return parsed;
}

// --- PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4) ------------
// POST   /merchant-agent-protocol/events/subscriptions            register (signed) + challenge
// GET    /merchant-agent-protocol/events/subscriptions?subscriber_id=&platform=   list (token)
// POST   /merchant-agent-protocol/events/subscriptions/:id/renew  extend / re-challenge (token)
// DELETE /merchant-agent-protocol/events/subscriptions/:id        tombstone (token)
//
// Registration is signed by the PA's agent key exactly like an approval:
// extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key names
// the key and signature verifies over the canonical body minus signature,
// with signed requested_at within ±5 minutes (cycle 21; signature.signed_at
// advisory only) and a single-use nonce (persisted with
// the subscription, so replay is rejected across restarts too). Scopes are
// limited to events.read (+ receipts.read); event-type patterns to the
// quote/approval/execution/receipt/cancellation/order/business namespaces.
// A subscription only ever receives events about receipts whose approval
// approver (pseudonymous_id + platform) AND agent key match the subscriber
// — registration with a subject_filter proves that up front, and delivery
// re-checks it per event, so one customer can never subscribe to another's
// orders. The endpoint must prove ownership by echoing the challenge nonce
// before activation (§4.1); until then nothing is delivered. Management
// (list/renew/delete) uses a bearer token returned once at registration;
// only its SHA-256 hash is stored. Delivery (§5) is at-least-once with the
// signed lifecycle envelope as-is, persisted attempt state, retry backoff,
// 429/Retry-After as a floor, dead-lettering, and restart resume incl. a
// crash-recovery scan for post-activation events with no delivery record
// (never backfilling pre-activation events). Delivery never blocks or
// fails the execute/cancel response that produced the event.
const SUBSCRIPTION_DAY_MS = 86400_000;
const envMs = (name, fallback) => {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 ? Math.min(value, 300_000) : fallback;
};
const EVENT_CHALLENGE_TIMEOUT_MS = envMs("MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS", 5000);
const EVENT_DELIVERY_TIMEOUT_MS = envMs("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS", 10000);
const EVENT_DELIVERY_RETRY_DELAYS_MS = (() => {
  const fallback = [60000, 300000, 1800000, 7200000, 21600000, 86400000, 86400000, 86400000];
  const raw = process.env.MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS;
  if (raw === undefined || raw.trim() === "") return fallback;
  const delays = raw.split(",").map((part) => Number(part.trim()));
  return delays.every((d) => Number.isFinite(d) && d >= 0)
    ? delays.map((d) => Math.min(d, 7 * SUBSCRIPTION_DAY_MS))
    : fallback;
})();
const SUBSCRIPTION_SCOPES = new Set(["events.read", "receipts.read"]);
const SUBSCRIPTION_EVENT_NAMESPACES = new Set(
  ["quote", "approval", "execution", "receipt", "cancellation", "refund",
   "payment", "subscription", "order", "business"]);
const SUBSCRIPTION_FIELDS = new Set([
  "endpoint", "event_types", "subject_filter", "scopes", "subscriber",
  "expires_at", "subscription_secret", "nonce", "requested_at", "signature", "extensions",
  "grant_id", "protocol_version",
]);

// Cycle-4 SSRF policy (EVENTS §4.1, same as gateway/outbound.mjs and the
// reference server): https on port 443 to a public DNS name/IP only;
// loopback http only under explicit MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1
// (local development, refused under NODE_ENV=production); every DNS
// answer must be public; the connection is PINNED to the validated
// addresses. Previously validate-then-fetch re-resolved independently —
// a DNS-rebinding TOCTOU — and loopback was always allowed, making the
// challenge POST an SSRF primitive against the seller's own host.
const ALLOW_LOOPBACK_CALLBACKS = process.env.MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS === "1";
const OUTBOUND_DNS_MOCK = process.env.MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK === "1";
const OUTBOUND_DNS_MOCK_FILE = process.env.MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK_FILE || "";
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) && ALLOW_LOOPBACK_CALLBACKS) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS must not be enabled when NODE_ENV=production");
}
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) && OUTBOUND_DNS_MOCK) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK must not be enabled when NODE_ENV=production");
}
if (OUTBOUND_DNS_MOCK && !OUTBOUND_DNS_MOCK_FILE) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK_FILE is required when MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK=1");
}
function expandIpv6(ip) {
  let text = ip.toLowerCase().split("%")[0];
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    if (isIP(v4[1]) !== 4) return null;
    const [a, b, c, d] = v4[1].split(".").map(Number);
    text = text.slice(0, -v4[1].length) +
      ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parse = (s) => (s === "" ? [] : s.split(":").map((g) => parseInt(g, 16)));
  let groups;
  if (halves.length === 2) {
    const left = parse(halves[0]);
    const right = parse(halves[1]);
    if (left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    groups = parse(text);
  }
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}
function isPublicIp(ip) {
  const version = isIP(ip);
  if (version === 4) {
    const [a, b, c] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 192 && b === 88 && c === 99) return false;
    if (a === 192 && b === 168) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false;
    return true;
  }
  if (version === 6) {
    const groups = expandIpv6(ip);
    if (!groups) return false;
    if ((groups[0] & 0xe000) !== 0x2000) return false; // global unicast only
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return false;
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return false; // Teredo
    if (groups[0] === 0x2001 && (groups[1] & 0xfff0) === 0x0020) return false; // ORCHIDv2
    if (groups[0] === 0x2002) return false; // 6to4
    if (groups[0] === 0x3fff && (groups[1] & 0xf000) === 0) return false;
    if (groups[0] === 0x5f00) return false;
    return true;
  }
  return false;
}
class EndpointError extends Error {}
const NON_PUBLIC_SUFFIXES = [".localhost", ".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];
const isLoopbackHost = (host) =>
  host === "localhost" || host.endsWith(".localhost") || host === "::1" ||
  (isIP(host) === 4 && Number(host.split(".")[0]) === 127);
function checkSubscriptionEndpointShape(endpoint) {
  if (typeof endpoint !== "string" || !endpoint || endpoint.length > 2048 ||
      /[\s\u0000-\u001f\u007f]/.test(endpoint)) {
    throw new EndpointError("endpoint must be a URL string of at most 2048 characters");
  }
  let url;
  try { url = new URL(endpoint); } catch { throw new EndpointError("endpoint is not a valid URL"); }
  if (url.username || url.password) throw new EndpointError("endpoint must not carry credentials");
  if (url.hash) throw new EndpointError("endpoint must not carry a fragment");
  if (url.port === "0") throw new EndpointError("endpoint port must not be 0");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (!host) throw new EndpointError("endpoint must name a host");
  const loopback = isLoopbackHost(host);
  if (loopback && !ALLOW_LOOPBACK_CALLBACKS) {
    throw new EndpointError(
      "endpoint host is loopback; loopback callbacks require MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1 (local development only)");
  }
  if (url.protocol === "http:" && !loopback) {
    throw new EndpointError("endpoint must use https (http only for loopback in local development)");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new EndpointError("endpoint must use https");
  }
  if (loopback && url.protocol !== "http:") {
    throw new EndpointError("loopback endpoints are only accepted over http in local development");
  }
  if (!loopback && url.port && url.port !== "443") {
    throw new EndpointError("endpoint must use port 443");
  }
  if (isIP(host)) {
    if (!loopback && !isPublicIp(host)) {
      throw new EndpointError("endpoint IP is private or reserved");
    }
  } else if (!loopback) {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host) ||
        !host.includes(".") || NON_PUBLIC_SUFFIXES.some((s) => host.endsWith(s))) {
      throw new EndpointError("endpoint host is not a public DNS name");
    }
  }
  return { url, host, loopback };
}
async function resolveSubscriptionAddresses({ host, loopback }) {
  if (loopback) {
    return isIP(host) ? [{ address: host, family: isIP(host) }]
      : [{ address: "127.0.0.1", family: 4 }];
  }
  if (isIP(host)) return [{ address: host, family: isIP(host) }];
  let raw;
  try {
    if (OUTBOUND_DNS_MOCK) {
      const parsed = JSON.parse(readFileSync(resolve(OUTBOUND_DNS_MOCK_FILE), "utf8"));
      const answers = parsed?.[host];
      if (!Array.isArray(answers) || !answers.length) throw new Error("mock DNS: no records");
      raw = answers;
    } else {
      raw = await lookup(host, { all: true, verbatim: true });
    }
  } catch {
    throw new EndpointError("endpoint hostname does not resolve");
  }
  const addresses = raw
    .map((e) => (typeof e === "string" ? e : e.address))
    .filter((a) => isIP(String(a)))
    .map((a) => ({ address: String(a), family: isIP(String(a)) }));
  if (!addresses.length || addresses.length > 32 ||
      addresses.some((a) => !isPublicIp(a.address))) {
    throw new EndpointError("endpoint hostname resolves to a private or reserved address");
  }
  return addresses;
}
async function validateSubscriptionEndpoint(endpoint) {
  const shape = checkSubscriptionEndpointShape(endpoint);
  await resolveSubscriptionAddresses(shape);
  return shape.url;
}

// --- patterns, ownership, public view -------------------------------------
function classifyEventTypePattern(pattern) {
  // "ok" | "malformed" (400) | "scope" (403: well-formed, namespace not offered)
  if (pattern === "*") return "ok";
  if (pattern.endsWith(".*")) {
    const namespace = pattern.slice(0, -2);
    if (!/^[a-z][a-z0-9_]*$/.test(namespace)) return "malformed";
    return SUBSCRIPTION_EVENT_NAMESPACES.has(namespace) ? "ok" : "scope";
  }
  if (!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pattern)) return "malformed";
  return SUBSCRIPTION_EVENT_NAMESPACES.has(pattern.split(".")[0]) ? "ok" : "scope";
}
const eventTypeMatches = (patterns, eventType) => patterns.some((pattern) =>
  pattern === "*" ||
  (pattern.endsWith(".*") ? eventType.startsWith(pattern.slice(0, -1)) : pattern === eventType));

/** A receipt belongs to a subscriber only if its approval's approver AND
 *  agent signing key both match — the same binding delivery re-checks. */
function approvalOwnedBy(approval, subscriber, agentPublicKey) {
  if (!approval) return false;
  const approver = approval.approver ?? {};
  const agentKey = isPlainObject(approval.extensions)
    ? approval.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key
    : null;
  return approver.pseudonymous_id === subscriber.pseudonymous_id &&
    approver.platform === subscriber.platform &&
    agentKey?.public_key === agentPublicKey;
}
function receiptOwnedBy(receiptId, subscriber, agentPublicKey) {
  const receipt = receipts.get(receiptId);
  const approval = receipt ? approvals.get(receipt.approval_id) : null;
  return Boolean(receipt && approvalOwnedBy(approval, subscriber, agentPublicKey));
}
/** A quote's owner is its recorded approval's approver + agent key; a
 *  quote nobody approved has no owner and is delivered to nobody. */
function quoteOwnedBy(quoteId, subscriber, agentPublicKey) {
  const approval = approvals.get(approvalByQuote.get(quoteId));
  return approvalOwnedBy(approval, subscriber, agentPublicKey);
}
const subscriptionStatus = (sub, now = Date.now()) =>
  sub.status === "active" && Date.parse(sub.expires_at) <= now ? "expired" : sub.status;
function subscriptionPublicView(sub) {
  const deliveries = { pending: 0, delivered: 0, dead_letter: 0, cancelled: 0 };
  for (const delivery of eventDeliveries.values()) {
    if (delivery.subscription_id === sub.subscription_id) deliveries[delivery.status]++;
  }
  return {
    id: sub.subscription_id,
    subscription_id: sub.subscription_id,
    status: subscriptionStatus(sub),
    endpoint: sub.endpoint,
    event_types: [...sub.event_types],
    scopes: [...sub.scopes],
    subject_filter: sub.subject_filter ? { receipt_ids: [...sub.subject_filter.receipt_ids] } : null,
    grant_id: sub.grant_id ?? null,
    subscriber: { ...sub.subscriber },
    expires_at: sub.expires_at,
    created_at: sub.created_at,
    activated_at: sub.activated_at,
    signing_kid: sub.signing_kid,
    deliveries,
    delivery_counts: deliveries,
  };
}

// --- management-token auth (hash-only storage, timing-safe compare) -------
const managementTokenHash = (token) => createHash("sha256").update(token, "utf8").digest("hex");
function bearerToken(req) {
  const match = String(req.headers.authorization ?? "").match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}
function managementTokenMatches(sub, token) {
  // Cycle-18: always hash + timing-safe compare (dummy hash for a missing
  // record) so unknown-id and wrong-token are indistinguishable (#13).
  const presented = Buffer.from(managementTokenHash(token || ""), "hex");
  const stored = typeof sub?.management_token_hash === "string"
    ? Buffer.from(sub.management_token_hash, "hex") : Buffer.alloc(32);
  const matches = presented.length === stored.length && timingSafeEqual(presented, stored);
  return Boolean(sub && token && matches);
}
const invalidManagementToken = (res) => fail(res, 403, "policy", "invalid_management_token",
  "A valid subscription management token (Authorization: Bearer <token>) is required.");

// --- outbound POST (challenge + delivery share headers/shape) -------------
async function postSubscriptionEvent(sub, event, timeoutMs, readCapBytes = 0) {
  const headers = {
    "content-type": "application/json",
    "merchant-agent-protocol-event-id": event.event_id,
    "merchant-agent-protocol-event-type": event.event_type,
    "merchant-agent-protocol-signature": event.signature.value,
    "merchant-agent-protocol-subscription-id": sub.subscription_id,
    ...(sub.subscription_secret ? { "merchant-agent-protocol-subscription-secret": sub.subscription_secret } : {}),
  };
  // Resolve + classify + PIN in one step: no check-then-fetch window.
  const shape = checkSubscriptionEndpointShape(sub.endpoint);
  const addresses = await resolveSubscriptionAddresses(shape);
  const payload = Buffer.from(JSON.stringify(event), "utf8");
  const transport = shape.url.protocol === "https:" ? httpsRequest : httpRequest;
  const cap = readCapBytes > 0 ? readCapBytes : 64 * 1024;
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn(value);
    };
    const req = transport(shape.url, {
      method: "POST",
      agent: false, // no pooling: a reused socket would skip re-validation
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      ...(shape.url.protocol === "https:" && !isIP(shape.host)
        ? { servername: shape.host } : {}),
      headers: { ...headers, "content-length": String(payload.length), connection: "close" },
    }, (res) => {
      const chunks = [];
      let total = 0;
      let tooLarge = false;
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total > cap) { tooLarge = true; res.destroy(); }
        else chunks.push(chunk);
      });
      const done = () => settle(resolvePromise, {
        status: res.statusCode,
        headers: { get: (name) => res.headers[String(name).toLowerCase()] ?? null },
        text: tooLarge ? "" : Buffer.concat(chunks).toString("utf8"),
        tooLarge,
      });
      res.on("end", done);
      res.on("close", done);
      res.on("error", done);
    });
    const deadline = setTimeout(() => {
      req.destroy(new Error(`subscription callback timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    deadline.unref?.();
    req.on("error", (err) => settle(rejectPromise, err));
    req.end(payload);
  });
}
function parseRetryAfterMs(header) {
  if (!header) return null;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000;
  const when = Date.parse(header);
  return Number.isFinite(when) ? Math.max(0, when - Date.now()) : null;
}

/** §4.1 challenge: POST a signed business.subscription_challenge event; the
 *  endpoint activates the subscription only by echoing the nonce in a 2xx
 *  JSON body ({challenge_nonce} or {nonce}). Anything else — wrong/missing
 *  nonce, non-2xx, redirect, timeout, oversized body — fails closed. */
async function runSubscriptionChallenge(sub) {
  const challengeNonce = randomBytes(32).toString("base64url");
  const now = new Date();
  const unsigned = {
    event_id: randomUUID(),
    event_type: "business.subscription_challenge",
    occurred_at: now.toISOString(),
    sequence: 0,
    actor: { type: "business", id: DOMAIN },
    subject: { business: businessRef },
    previous_event_hash: null,
    payload: {
      subscription_id: sub.subscription_id,
      challenge_nonce: challengeNonce,
      endpoint: sub.endpoint,
      challenge_expires_at: new Date(now.getTime() + 5 * 60_000).toISOString(),
    },
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(unsigned);
  try {
    await validateSubscriptionEndpoint(sub.endpoint);
    const res = await postSubscriptionEvent(sub, event, EVENT_CHALLENGE_TIMEOUT_MS, 16 * 1024);
    if (res.status < 200 || res.status > 299 || res.tooLarge) return false;
    let body;
    try { body = parseJsonStrict(res.text); } catch { return false; } // duplicate keys fail the challenge closed, like non-JSON
    return isPlainObject(body) &&
      (body.challenge_nonce === challengeNonce || body.nonce === challengeNonce);
  } catch {
    return false;
  }
}

// --- delivery engine (§5) --------------------------------------------------
const deliveryTimers = new Map(); // delivery_id -> Timeout
const deliveryInFlight = new Set(); // delivery_id
const deliveryChains = new Map(); // subscription_id -> Promise (per-sub order)
function persistSubscriptionSnapshot(sub) {
  try {
    appendStateRecord({ v: 1, type: "event_subscription", subscription: sub });
  } catch (err) {
    console.error(`[seller] WARNING: failed to persist subscription ${sub.subscription_id}: ${err.message}`);
  }
}
function persistDeliverySnapshot(delivery) {
  try {
    appendStateRecord({ v: 1, type: "event_delivery", delivery });
  } catch (err) {
    console.error(`[seller] WARNING: failed to persist delivery ${delivery.delivery_id}: ${err.message}`);
  }
}
function scheduleDelivery(delivery, delayMs) {
  const existing = deliveryTimers.get(delivery.delivery_id);
  if (existing) clearTimeout(existing);
  deliveryTimers.delete(delivery.delivery_id);
  if (delivery.status !== "pending") return;
  const timer = setTimeout(() => {
    deliveryTimers.delete(delivery.delivery_id);
    void queueDeliveryAttempt(delivery.delivery_id);
  }, Math.max(0, Math.min(delayMs, 2147483647)));
  timer.unref?.();
  deliveryTimers.set(delivery.delivery_id, timer);
}
function queueDeliveryAttempt(deliveryId) {
  const delivery = eventDeliveries.get(deliveryId);
  if (!delivery) return Promise.resolve();
  const chain = (deliveryChains.get(delivery.subscription_id) ?? Promise.resolve())
    .then(() => attemptDelivery(deliveryId))
    .catch((err) => console.error(`[seller] WARNING: delivery ${deliveryId} attempt failed: ${err.message}`));
  deliveryChains.set(delivery.subscription_id, chain);
  return chain;
}
async function attemptDelivery(deliveryId) {
  const delivery = eventDeliveries.get(deliveryId);
  if (!delivery || delivery.status !== "pending" || deliveryInFlight.has(deliveryId)) return;
  const sub = eventSubscriptions.get(delivery.subscription_id);
  // Deleted: never deliver again. Expired / not active: pause without
  // consuming an attempt; a successful renew resumes pending deliveries.
  // A grant-bound subscription is deliverable only while its grant is
  // active and unexpired (revocation deletes the subscription and
  // cancels its pending deliveries in the cascade).
  if (!sub || sub.status === "deleted") return;
  if (sub.status !== "active" || Date.parse(sub.expires_at) <= Date.now()) return;
  if (!subscriptionGrantDeliverable(sub)) return;
  deliveryInFlight.add(deliveryId);
  let error = null;
  let retryAfterMs = null;
  try {
    await validateSubscriptionEndpoint(sub.endpoint);
    const res = await postSubscriptionEvent(sub, delivery.event, EVENT_DELIVERY_TIMEOUT_MS);
    if (res.status === 429) retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"));
    if (res.status < 200 || res.status > 299) error = `http_${res.status}`;
  } catch (err) {
    error = err instanceof EndpointError ? "invalid_endpoint"
      : (err?.name === "TimeoutError" || err?.name === "AbortError") ? "timeout"
      : String(err?.cause?.code ?? err?.code ?? err?.message ?? "delivery_failed").slice(0, 200);
  } finally {
    deliveryInFlight.delete(deliveryId);
  }
  // A grant revocation cascade (or subscription delete) may have landed
  // while this attempt was in flight, replacing the delivery snapshot
  // with a cancelled one. The cascade record is authoritative: never
  // overwrite it with this attempt's outcome.
  const currentDelivery = eventDeliveries.get(deliveryId);
  if (currentDelivery !== delivery || delivery.status !== "pending") return;
  const currentSub = eventSubscriptions.get(delivery.subscription_id);
  if (!currentSub || currentSub.status === "deleted" ||
      !subscriptionGrantDeliverable(currentSub)) return;
  delivery.attempts += 1;
  delivery.updated_at = new Date().toISOString();
  if (!error) {
    delivery.status = "delivered";
    delivery.next_attempt_at = null;
    delivery.last_error = null;
    persistDeliverySnapshot(delivery);
    return;
  }
  delivery.last_error = error;
  if (delivery.attempts > EVENT_DELIVERY_RETRY_DELAYS_MS.length) {
    delivery.status = "dead_letter";
    delivery.next_attempt_at = null;
    persistDeliverySnapshot(delivery);
    console.error(`[seller] event delivery ${delivery.delivery_id} (${delivery.event_type} -> ` +
      `${delivery.subscription_id}) dead-lettered after ${delivery.attempts} attempts: ${error}`);
    return;
  }
  let delayMs = EVENT_DELIVERY_RETRY_DELAYS_MS[delivery.attempts - 1];
  if (retryAfterMs !== null) delayMs = Math.max(delayMs, retryAfterMs); // Retry-After is a floor
  delivery.next_attempt_at = new Date(Date.now() + delayMs).toISOString();
  persistDeliverySnapshot(delivery);
  const current = eventSubscriptions.get(delivery.subscription_id);
  if (current?.status === "active" && Date.parse(current.expires_at) > Date.now() &&
      subscriptionGrantDeliverable(current)) {
    scheduleDelivery(delivery, delayMs);
  }
}
function subscriptionMatchesEvent(sub, event, receiptId) {
  if (!eventTypeMatches(sub.event_types, event.event_type)) return false;
  // No backfill: an event that occurred before this subscription
  // activated is never delivered to it (quote.expired is backdated to
  // the lapse instant, so a late sweep cannot spray it at newer subs).
  if (sub.activated_at && Date.parse(event.occurred_at) < Date.parse(sub.activated_at)) {
    return false;
  }
  const subject = event.subject ?? {};
  if (subject.receipt_id) {
    const id = receiptId ?? subject.receipt_id;
    return (!sub.subject_filter || sub.subject_filter.receipt_ids.includes(id)) &&
      receiptOwnedBy(id, sub.subscriber, sub.agent_signing_key.public_key);
  }
  // subject_filter names receipt ids only; non-receipt subjects never match it.
  if (sub.subject_filter) return false;
  if (subject.subscription_id) {
    // subscription.cancelled goes to the ended subscription's owner's
    // OTHER live subscriptions — never to the ended one itself.
    if (sub.subscription_id === subject.subscription_id) return false;
    const ended = eventSubscriptions.get(subject.subscription_id);
    return Boolean(ended &&
      ended.subscriber.pseudonymous_id === sub.subscriber.pseudonymous_id &&
      ended.subscriber.platform === sub.subscriber.platform &&
      ended.agent_signing_key.public_key === sub.agent_signing_key.public_key);
  }
  if (subject.quote_id) {
    return quoteOwnedBy(subject.quote_id, sub.subscriber, sub.agent_signing_key.public_key);
  }
  return false; // grant/business subjects are not delivered in this profile
}
function enqueueDelivery(sub, event, receiptId, { schedule = true } = {}) {
  for (const existing of eventDeliveries.values()) {
    if (existing.subscription_id === sub.subscription_id && existing.event_id === event.event_id) return null;
  }
  if (eventDeliveries.size >= STATE_CAPS.deliveries) {
    console.error(`[seller] delivery state at capacity (${STATE_CAPS.deliveries}); ` +
      `skipping delivery enqueue for subscription ${sub.subscription_id}`);
    return null;
  }
  const now = new Date().toISOString();
  const delivery = {
    delivery_id: `del_${randomUUID()}`,
    subscription_id: sub.subscription_id,
    event_id: event.event_id,
    event_type: event.event_type,
    receipt_id: receiptId ?? event.subject?.receipt_id ?? "",
    status: "pending",
    attempts: 0,
    next_attempt_at: now,
    last_error: null,
    event,
    created_at: now,
    updated_at: now,
  };
  eventDeliveries.set(delivery.delivery_id, delivery);
  persistDeliverySnapshot(delivery);
  if (schedule) scheduleDelivery(delivery, 0);
  return delivery;
}
/** After an execution/cancellation commit: enqueue for every active,
 *  unexpired, matching, owning subscription. Never throws into the caller. */
function enqueueEventDeliveries(events, receiptId) {
  try {
    const now = Date.now();
    for (const sub of eventSubscriptions.values()) {
      if (sub.status !== "active" || Date.parse(sub.expires_at) <= now) continue;
      if (!subscriptionGrantDeliverable(sub)) continue;
      for (const event of events) {
        if (subscriptionMatchesEvent(sub, event, receiptId)) enqueueDelivery(sub, event, receiptId);
      }
    }
  } catch (err) {
    console.error(`[seller] WARNING: failed to enqueue event deliveries: ${err.message}`);
  }
}
/**
 * quote.expired (EVENTS §3): a quote that lapses unexecuted emits exactly
 * once — by the expiry sweep or on first approve/execute touch after
 * expires_at, whichever comes first. The persisted quote_expired record
 * (and its in-memory eventsByQuote entry) is the emitted marker, so a
 * restart never re-emits and a quote that lapses while the server is
 * down is emitted once by the startup sweep. occurred_at is the lapse
 * instant, not the sweep instant. A failed append emits nothing and is
 * retried on the next sweep; it never fails the touching request.
 */
function emitQuoteExpired(quote) {
  if (!quote || quote.executed || eventsByQuote.has(quote.quote_id)) return false;
  if (!(Date.parse(quote.expires_at) <= Date.now())) return false;
  const event = buildSubjectEvent("quote.expired",
    { quote_id: quote.quote_id, capability_id: quote.capability_id },
    { quote_id: quote.quote_id, expired_at: quote.expires_at },
    [], eventSequence, quote.expires_at);
  try {
    appendStateRecord({ v: 1, type: "quote_expired", quote_id: quote.quote_id, event });
  } catch (err) {
    console.error(`[seller] WARNING: failed to persist quote.expired for ${quote.quote_id}: ${err.message}`);
    return false;
  }
  commitSubjectEvents(eventsByQuote, quote.quote_id, [event]);
  enqueueEventDeliveries([event], "");
  return true;
}
function emitExpiredQuotes(now = Date.now()) {
  for (const quote of quotes.values()) {
    if (!quote.executed && Date.parse(quote.expires_at) <= now) emitQuoteExpired(quote);
  }
}
function resumePendingDeliveries(subscriptionId = null) {
  const pending = [...eventDeliveries.values()]
    .filter((d) => d.status === "pending" &&
      (subscriptionId === null || d.subscription_id === subscriptionId) &&
      eventSubscriptions.get(d.subscription_id)?.status !== "deleted")
    .sort((a, b) => String(a.next_attempt_at).localeCompare(String(b.next_attempt_at)) ||
      (a.event.sequence ?? 0) - (b.event.sequence ?? 0));
  for (const delivery of pending) {
    const due = Date.parse(delivery.next_attempt_at ?? "") - Date.now();
    scheduleDelivery(delivery, Number.isFinite(due) ? Math.max(0, due) : 0);
  }
}
/** Startup: a subscription persisted as pending died mid-challenge and was
 *  never activated (fail closed); scan post-activation events with no
 *  delivery record (crash between event commit and enqueue) and enqueue
 *  them; resume every pending delivery from its persisted attempt state. */
function resumeEventSubscriptions() {
  for (const sub of eventSubscriptions.values()) {
    if (sub.status === "pending") {
      const failed = { ...sub, status: "challenge_failed" };
      eventSubscriptions.set(sub.subscription_id, failed);
      persistSubscriptionSnapshot(failed);
    }
  }
  const allEvents = [...eventsByReceipt.values(), ...eventsByQuote.values(),
    ...eventsBySubscription.values()].flat()
    .sort((a, b) => a.sequence - b.sequence);
  for (const sub of eventSubscriptions.values()) {
    if (sub.status !== "active" || !sub.activated_at) continue;
    if (!subscriptionGrantDeliverable(sub)) continue;
    for (const event of allEvents) {
      const receiptId = event.subject?.receipt_id ?? "";
      const afterActivation = Number.isSafeInteger(sub.activated_sequence)
        ? event.sequence >= sub.activated_sequence
        : Date.parse(event.occurred_at) > Date.parse(sub.activated_at);
      if (!afterActivation) continue; // never backfill pre-activation events
      if (Date.parse(event.occurred_at) >= Date.parse(sub.expires_at)) continue;
      if (subscriptionMatchesEvent(sub, event, receiptId)) {
        enqueueDelivery(sub, event, receiptId, { schedule: false });
      }
    }
  }
  resumePendingDeliveries();
}

// --- subscription handlers -------------------------------------------------
async function handleCreateSubscription(req, res) {
  const body = await readJson(req);
  const subscriptionVersionIssue = protocolVersionIssue(body);
  if (subscriptionVersionIssue) return fail(res, subscriptionVersionIssue.status, subscriptionVersionIssue.category, subscriptionVersionIssue.code, subscriptionVersionIssue.message);
  const subExtIssue = extensionsIssue(body.extensions);
  if (subExtIssue) return fail(res, subExtIssue.status, subExtIssue.category, subExtIssue.code, subExtIssue.message);
  const subSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (subSigIssue) return fail(res, subSigIssue.status, subSigIssue.category, subSigIssue.code, subSigIssue.message);
  for (const field of Object.keys(body)) {
    if (!SUBSCRIPTION_FIELDS.has(field)) {
      return fail(res, 400, "validation", "unknown_critical_field", `Unknown subscription field: ${field}`);
    }
  }
  const subscriber = body.subscriber;
  if (isPlainObject(subscriber)) {
    for (const field of Object.keys(subscriber)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return fail(res, 400, "validation", "unknown_critical_field", `Unknown subscriber field: ${field}`);
      }
    }
  }
  if (!isPlainObject(subscriber) ||
      typeof subscriber.pseudonymous_id !== "string" || !subscriber.pseudonymous_id ||
      subscriber.pseudonymous_id.length > 256 ||
      typeof subscriber.platform !== "string" || !subscriber.platform ||
      subscriber.platform.length > 256) {
    return fail(res, 400, "consent", "invalid_subscription_signature",
      "subscriber.pseudonymous_id and subscriber.platform are required.");
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return fail(res, 400, "consent", "invalid_subscription_signature",
      "nonce must be a replay-protection string of 16-256 chars.");
  }
  const agentKey = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key ?? {})
    : {};
  // Cycle 21: freshness from SIGNED body requested_at (required, ±5m);
  // signature.signed_at is unauthenticated advisory, never consulted.
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id ||
      typeof agentKey.public_key !== "string" || !agentKey.public_key ||
      body.signature?.algorithm !== agentKey.algorithm ||
      body.signature?.key_id !== agentKey.key_id ||
      typeof body.signature?.value !== "string" ||
      typeof body.signature?.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKey)) {
    return fail(res, 403, "consent", "invalid_subscription_signature",
      "Subscription signature does not verify against the agent signing key " +
      "(extensions[\"io.github.jingyao1991.merchant-agent-protocol.reference\"].agent_signing_key), " +
      "or signed requested_at is missing/outside the ±5 minute window (signature.signed_at is advisory only).");
  }
  if (subscriptionNonces.has(body.nonce) || subscriptionNonceReservations.has(body.nonce)) {
    return fail(res, 409, "consent", "subscription_replay",
      "Subscription nonce was already used; registrations are single-use.");
  }
  subscriptionNonceReservations.add(body.nonce);
  try {
    const now = Date.now();
    if (!Array.isArray(body.scopes) || body.scopes.some((s) => typeof s !== "string") ||
        !body.scopes.includes("events.read") ||
        body.scopes.some((s) => !SUBSCRIPTION_SCOPES.has(s))) {
      return fail(res, 403, "policy", "subscription_scope_exceeded",
        "scopes must include events.read and may include only events.read and receipts.read.");
    }
    // Optional grant binding: the grant must be active/unexpired, belong
    // to the subscriber, be bound to this agent key, and cover the
    // subscription scopes. Revoking the grant later stops this
    // subscription in the cascade.
    const grantIssue = validateSubscriptionGrant(
      body.grant_id ?? null, subscriber, agentKey.public_key, body.scopes);
    if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
    if (!Array.isArray(body.event_types) || body.event_types.length === 0 ||
        body.event_types.some((t) => typeof t !== "string" || !t) ||
        new Set(body.event_types).size !== body.event_types.length) {
      return fail(res, 400, "validation", "invalid_event_types",
        "event_types must be a non-empty array of unique event-type patterns.");
    }
    for (const pattern of body.event_types) {
      const classified = classifyEventTypePattern(pattern);
      if (classified === "malformed") {
        return fail(res, 400, "validation", "invalid_event_types",
          `event_types entry ${JSON.stringify(pattern)} must be "*", "<namespace>.*", or an exact dotted type.`);
      }
      if (classified === "scope") {
        return fail(res, 403, "policy", "subscription_scope_exceeded",
          `event_types namespace in ${JSON.stringify(pattern)} is not offered; allowed namespaces: ` +
          [...SUBSCRIPTION_EVENT_NAMESPACES].join(", ") + ".");
      }
    }
    let subjectFilter = null;
    if (body.subject_filter !== undefined) {
      if (!isPlainObject(body.subject_filter)) {
        return fail(res, 400, "validation", "invalid_subject_filter",
          "subject_filter must be an object {receipt_ids: [...]}.");
      }
      for (const field of Object.keys(body.subject_filter)) {
        if (field !== "receipt_ids") {
          return fail(res, 400, "validation", "unknown_critical_field", `Unknown subject_filter field: ${field}`);
        }
      }
      const receiptIds = body.subject_filter.receipt_ids;
      if (!Array.isArray(receiptIds) || receiptIds.length === 0 ||
          receiptIds.some((id) => typeof id !== "string" || !id)) {
        return fail(res, 400, "validation", "invalid_subject_filter",
          "subject_filter.receipt_ids must be a non-empty array of receipt ids.");
      }
      subjectFilter = { receipt_ids: [...new Set(receiptIds)] };
    }
    let expiresAtMs = now + 30 * SUBSCRIPTION_DAY_MS;
    if (body.expires_at !== undefined) {
      expiresAtMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now ||
          expiresAtMs > now + 90 * SUBSCRIPTION_DAY_MS) {
        return fail(res, 400, "validation", "invalid_expires_at",
          "expires_at must be in the future and at most 90 days out.");
      }
    }
    if (body.subscription_secret !== undefined &&
        (typeof body.subscription_secret !== "string" ||
         body.subscription_secret.length < 16 || body.subscription_secret.length > 256)) {
      return fail(res, 400, "validation", "invalid_subscription_secret",
        "subscription_secret must be a string of 16-256 chars.");
    }
    if (subjectFilter) {
      for (const receiptId of subjectFilter.receipt_ids) {
        if (!receiptOwnedBy(receiptId, subscriber, agentKey.public_key)) {
          // Same answer for unknown and someone else's receipt: no existence leak.
          return fail(res, 403, "policy", "subject_not_in_scope",
            "subject_filter receipts must belong to the subscriber (approver + agent key).");
        }
      }
    }
    try {
      await validateSubscriptionEndpoint(body.endpoint);
    } catch (err) {
      return fail(res, 400, "validation", "invalid_endpoint",
        `endpoint rejected: ${err.message}.`);
    }
    sweepState();
    if (eventSubscriptions.size >= STATE_CAPS.subscriptions) {
      return stateCapacityExceeded(res, "subscriptions", STATE_CAPS.subscriptions);
    }
    if (challengeRateLimited(res, body.endpoint, agentKey.public_key)) return;
    const managementToken = randomBytes(32).toString("base64url");
    const sub = {
      subscription_id: `sub_${randomUUID()}`,
      status: "pending",
      endpoint: body.endpoint,
      event_types: [...body.event_types],
      scopes: [...new Set(body.scopes)],
      subject_filter: subjectFilter,
      grant_id: body.grant_id ?? null,
      subscriber: { pseudonymous_id: subscriber.pseudonymous_id, platform: subscriber.platform },
      expires_at: new Date(expiresAtMs).toISOString(),
      created_at: new Date(now).toISOString(),
      activated_at: null,
      activated_sequence: null,
      signing_kid: key.key_id,
      management_token_hash: managementTokenHash(managementToken),
      subscription_secret: body.subscription_secret ?? null,
      agent_signing_key: {
        algorithm: agentKey.algorithm, key_id: agentKey.key_id, public_key: agentKey.public_key,
      },
      nonce: body.nonce,
    };
    // Persist BEFORE the challenge: the nonce is burned and the pending
    // subscription is durable even if the process dies mid-challenge
    // (startup then fails it closed as challenge_failed).
    if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: sub })) return;
    eventSubscriptions.set(sub.subscription_id, sub);
    subscriptionNonces.add(sub.nonce);
    if (await runSubscriptionChallenge(sub)) {
      // A grant revocation cascade may have deleted this pending
      // subscription while the challenge was in flight; never resurrect it.
      const latest = eventSubscriptions.get(sub.subscription_id);
      if (!latest || latest.status === "deleted" || !subscriptionGrantDeliverable(latest)) {
        const issue = latest?.grant_id
          ? validateSubscriptionGrant(latest.grant_id, latest.subscriber,
              latest.agent_signing_key.public_key, latest.scopes)
          : null;
        if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
        return fail(res, 422, "policy", "subscription_challenge_failed",
          "Subscription was deleted during the challenge; it was not activated.");
      }
      const active = {
        ...latest, status: "active",
        activated_at: new Date().toISOString(), activated_sequence: eventSequence,
      };
      if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: active })) {
        const current = eventSubscriptions.get(sub.subscription_id);
        if (current && current.status !== "deleted") {
          const failed = { ...current, status: "challenge_failed" };
          eventSubscriptions.set(sub.subscription_id, failed);
          persistSubscriptionSnapshot(failed);
        }
        return;
      }
      eventSubscriptions.set(sub.subscription_id, active);
      return send(res, 201, {
        subscription_id: active.subscription_id,
        status: "active",
        endpoint: active.endpoint,
        event_types: active.event_types,
        scopes: active.scopes,
        subject_filter: active.subject_filter,
        grant_id: active.grant_id ?? null,
        subscriber: active.subscriber,
        expires_at: active.expires_at,
        signing_kid: active.signing_kid,
        management_token: managementToken,
      });
    }
    const current = eventSubscriptions.get(sub.subscription_id);
    if (current && current.status !== "deleted") {
      const failed = { ...current, status: "challenge_failed" };
      eventSubscriptions.set(sub.subscription_id, failed);
      persistSubscriptionSnapshot(failed);
    }
    return fail(res, 422, "policy", "subscription_challenge_failed",
      "Endpoint did not echo the subscription challenge nonce; subscription was not activated.");
  } finally {
    subscriptionNonceReservations.delete(body.nonce);
  }
}

function handleListSubscriptions(req, res, url) {
  const subscriberId = url.searchParams.get("subscriber_id");
  const platform = url.searchParams.get("platform");
  if (!subscriberId || !platform) {
    return fail(res, 400, "validation", "invalid_subscriber",
      "subscriber_id and platform query parameters are required.");
  }
  const token = bearerToken(req);
  // Deleted subscriptions stay listed as tombstones (status "deleted"):
  // after a grant revocation cascade the PA must be able to see that its
  // subscriptions stopped, and a stopped subscription's management token
  // still authenticates the list (matching the reference implementation).
  const subs = [...eventSubscriptions.values()]
    .filter((sub) =>
      sub.subscriber.pseudonymous_id === subscriberId &&
      sub.subscriber.platform === platform)
    .sort((a, b) => a.created_at.localeCompare(b.created_at) ||
      a.subscription_id.localeCompare(b.subscription_id));
  if (!subs.some((sub) => managementTokenMatches(sub, token))) {
    return invalidManagementToken(res);
  }
  return send(res, 200, { subscriptions: subs.map(subscriptionPublicView) });
}

async function handleRenewSubscription(req, res, subscriptionId) {
  const sub = eventSubscriptions.get(subscriptionId);
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  if (sub.status === "deleted") {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  const body = await readJson(req);
  for (const field of Object.keys(body)) {
    if (field !== "expires_at") {
      return fail(res, 400, "validation", "unknown_field", `Unknown renew field: ${field}`);
    }
  }
  const now = Date.now();
  const currentExpiryMs = Date.parse(sub.expires_at);
  let expiresAtMs;
  if (body.expires_at === undefined) {
    expiresAtMs = Math.min(now + 90 * SUBSCRIPTION_DAY_MS,
      Math.max(now, currentExpiryMs) + 30 * SUBSCRIPTION_DAY_MS);
  } else {
    expiresAtMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now ||
        expiresAtMs > now + 90 * SUBSCRIPTION_DAY_MS ||
        (currentExpiryMs > now && expiresAtMs <= currentExpiryMs)) {
      return fail(res, 400, "validation", "invalid_expires_at",
        "expires_at must be in the future, at most 90 days out, and after the current expiry.");
    }
  }
  const expiresAt = new Date(expiresAtMs).toISOString();
  // Renewal re-checks the bound grant: an expired grant cannot be
  // renewed around (a revoked grant's subscription is already deleted
  // by the cascade and answered 404 above).
  const grantIssue = validateSubscriptionGrant(
    sub.grant_id ?? null, sub.subscriber, sub.agent_signing_key.public_key, sub.scopes);
  if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
  if (sub.status === "active" && currentExpiryMs > now) {
    const renewed = { ...sub, expires_at: expiresAt };
    if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: renewed })) return;
    eventSubscriptions.set(subscriptionId, renewed);
    resumePendingDeliveries(subscriptionId);
    return send(res, 200, subscriptionPublicView(renewed));
  }
  // Expired (or challenge_failed): the endpoint must prove ownership again
  // before any further delivery.
  if (challengeRateLimited(res, sub.endpoint, sub.agent_signing_key.public_key)) return;
  if (await runSubscriptionChallenge(sub)) {
    const latest = eventSubscriptions.get(subscriptionId);
    if (!latest || latest.status === "deleted") {
      return fail(res, 422, "policy", "subscription_challenge_failed",
        "Subscription was deleted during the renewal challenge.");
    }
    // The bound grant may have expired/been revoked during the challenge.
    const renewGrantIssue = validateSubscriptionGrant(
      latest.grant_id ?? null, latest.subscriber,
      latest.agent_signing_key.public_key, latest.scopes);
    if (renewGrantIssue) {
      return fail(res, renewGrantIssue.status, renewGrantIssue.category,
        renewGrantIssue.code, renewGrantIssue.message);
    }
    const renewed = {
      ...latest, status: "active", expires_at: expiresAt,
      activated_at: new Date().toISOString(), activated_sequence: eventSequence,
    };
    if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: renewed })) {
      const failed = { ...latest, status: "challenge_failed" };
      eventSubscriptions.set(subscriptionId, failed);
      persistSubscriptionSnapshot(failed);
      return;
    }
    eventSubscriptions.set(subscriptionId, renewed);
    resumePendingDeliveries(subscriptionId);
    return send(res, 200, subscriptionPublicView(renewed));
  }
  const latest = eventSubscriptions.get(subscriptionId);
  if (latest && latest.status !== "deleted") {
    const failed = { ...latest, status: "challenge_failed" };
    eventSubscriptions.set(subscriptionId, failed);
    persistSubscriptionSnapshot(failed);
  }
  return fail(res, 422, "policy", "subscription_challenge_failed",
    "Endpoint did not echo the subscription challenge nonce; subscription remains inactive.");
}

function handleDeleteSubscription(req, res, subscriptionId) {
  const sub = eventSubscriptions.get(subscriptionId);
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  if (sub.status === "deleted") {
    return send(res, 200, { subscription_id: subscriptionId, status: "deleted" });
  }
  const deleted = { ...sub, status: "deleted" };
  const effectiveAt = new Date().toISOString();
  const event = buildSubscriptionCancelledEvent(sub, "subscriber", effectiveAt, eventSequence);
  // Tombstone + subscription.cancelled in one atomic record.
  if (!persistMutation(res, {
    v: 1, type: "subscription_cancelled", subscription: deleted, event,
  })) return;
  eventSubscriptions.set(subscriptionId, deleted);
  commitSubjectEvents(eventsBySubscription, subscriptionId, [event]);
  for (const delivery of eventDeliveries.values()) {
    if (delivery.subscription_id !== subscriptionId) continue;
    const timer = deliveryTimers.get(delivery.delivery_id);
    if (timer) clearTimeout(timer);
    deliveryTimers.delete(delivery.delivery_id);
  }
  // Delivered to the owner's other live subscriptions, never the ended one.
  enqueueEventDeliveries([event], "");
  return send(res, 200, { subscription_id: subscriptionId, status: "deleted" });
}

// --- scoped grants + revocation cascade -----------------------------------
// POST   /merchant-agent-protocol/grants                  issue (signed like a subscription)
// GET    /merchant-agent-protocol/grants?grantor_id=&platform=   list (management token)
// GET    /merchant-agent-protocol/grants/:id/audit        audit trail (management token)
// POST   /merchant-agent-protocol/grants/:id/revoke       revoke + cascade (management token)
// DELETE /merchant-agent-protocol/grants/:id              revoke + cascade (management token)
//
// A grant is the user's standing, scoped consent for one agent key:
// scopes, optional capability restriction (empty = all capabilities),
// data fields that may be released, an optional spending cap, a purpose,
// and an expiry (default 30 days, max 90). Approvals, payment
// authorizations, and event subscriptions may bind to a grant
// (grant_id); binding is validated at approval/subscription time and
// re-checked at execute/renew/delivery time. Revoking a grant cascades
// atomically (one grant_revoked state record): bound subscriptions are
// deleted, their pending deliveries cancelled, pending bound approvals
// invalidated, and those approvals' payment authorizations voided, with
// audit entries and signed business.grant_* events. The management
// token is returned once at issuance; only its hash is stored.
const GRANT_SCOPES = new Set([
  "orders.read", "orders.create", "orders.cancel", "messages.send",
  "events.read", "receipts.read", "payments.authorize",
]);
const GRANT_FIELDS = new Set([
  "grantor", "business", "scopes", "capability_ids", "data_fields", "spending_cap",
  "purpose", "expires_at", "nonce", "requested_at", "signature", "extensions", "consent", "signer", "protocol_version",
]);
const grantAgentKey = (grant) => grant.agent_key ?? grant.agent_signing_key;
const grantStatus = (grant, now = Date.now()) =>
  grant.status === "revoked" ? "revoked"
    : Date.parse(grant.expires_at) <= now ? "expired" : "active";
function grantManagementTokenMatches(grant, token) {
  return managementTokenMatches(grant, token);
}
const grantInvalidManagementToken = (res) => fail(res, 403, "policy", "invalid_management_token",
  "A valid grant management token (Authorization: Bearer <token>) is required.");
const grantorActor = () => "grantor";
const businessActor = () => "business";
function grantAuditEntry(grantId, action, actor, details, occurredAt) {
  return {
    audit_id: `audit_${randomUUID()}`,
    grant_id: grantId,
    action,
    actor,
    occurred_at: occurredAt,
    details,
  };
}

/**
 * Spending usage against a grant's cap, derived from bound approvals at
 * the effective cap (approval payment cap ?? quote payment cap ?? price):
 * spent = caps of executed bound approvals; reserved = caps of pending
 * bound approvals (not invalidated, expired, or consumed).
 * excludeApprovalId drops one approval's own reservation (execute
 * re-checks the cap excluding the executing approval itself).
 */
function grantUsage(grant, excludeApprovalId = null, now = Date.now()) {
  let spent = 0;
  let reserved = 0;
  for (const approval of approvals.values()) {
    if ((approval.grant_id ?? null) !== grant.grant_id) continue;
    const quote = quotes.get(approval.quote_id);
    const effective = effectiveCap(approval, quote);
    if (!effective) continue;
    if (grant.spending_cap && effective.currency !== grant.spending_cap.currency) continue;
    if (consumedApprovals.has(approval.approval_id)) {
      spent += effective.amount_minor;
    } else if (approval.approval_id !== excludeApprovalId &&
        !invalidatedApprovals.has(approval.approval_id) &&
        Date.parse(approval.expires_at) > now) {
      reserved += effective.amount_minor;
    }
  }
  const cap = grant.spending_cap;
  return {
    spent_minor: spent,
    reserved_minor: reserved,
    remaining_minor: cap ? Math.max(0, cap.amount_minor - spent - reserved) : null,
    currency: cap ? cap.currency : null,
  };
}

/** Business-signed public grant document; signed fresh on every return. */
function grantPublicView(grant) {
  return signDoc({
    protocol_version: PROTOCOL_VERSION,
    grant_id: grant.grant_id,
    status: grantStatus(grant),
    grantor: { ...grant.grantor },
    business: businessRef,
    scopes: [...grant.scopes],
    capability_ids: [...grant.capability_ids],
    data_fields: [...grant.data_fields],
    spending_cap: grant.spending_cap ? { ...grant.spending_cap } : null,
    purpose: grant.purpose,
    issued_at: grant.issued_at,
    expires_at: grant.expires_at,
    revoked_at: grant.revoked_at,
    revocation_reason: grant.revocation_reason,
    agent_key_id: grantAgentKey(grant).key_id,
    ...(grant.consent ? { consent: grant.consent } : {}),
    ...(grant.signer ? { signer: grant.signer } : {}),
    usage: grantUsage(grant),
  });
}

function resolveGrant(grantId) {
  if (grantId === null || grantId === undefined) return { grant: null };
  if (typeof grantId !== "string" || !grantId || grantId.length > 256) {
    return { issue: problem(400, "validation", "invalid_grant_id",
      "grant_id must be a non-empty string.") };
  }
  const grant = grants.get(grantId);
  if (!grant) {
    return { issue: problem(404, "consent", "grant_not_found", "grant_id not found.") };
  }
  return { grant };
}
function grantActiveProblem(grant, now = Date.now()) {
  if (grant.status === "revoked") {
    return problem(403, "consent", "grant_revoked",
      "The bound grant has been revoked; its consent no longer applies.");
  }
  if (Date.parse(grant.expires_at) <= now) {
    return problem(410, "consent", "grant_expired",
      "The bound grant has expired; a new grant is required.");
  }
  return null;
}
function grantBindingProblem(grant, principal, agentPublicKey) {
  const active = grantActiveProblem(grant);
  if (active) return active;
  if (grant.grantor.pseudonymous_id !== principal.pseudonymous_id ||
      grant.grantor.platform !== principal.platform) {
    return problem(403, "consent", "grant_grantor_mismatch",
      "The bound grant belongs to a different grantor than the approver/subscriber.");
  }
  if (grantAgentKey(grant).public_key !== agentPublicKey) {
    return problem(403, "consent", "grant_agent_key_mismatch",
      "The bound grant is bound to a different agent signing key.");
  }
  return null;
}

/** Subscription grant binding (create + renew re-check). */
function validateSubscriptionGrant(grantId, subscriber, agentPublicKey, scopes) {
  const { grant, issue } = resolveGrant(grantId);
  if (issue) return issue;
  if (!grant) return null;
  const binding = grantBindingProblem(grant, subscriber, agentPublicKey);
  if (binding) return binding;
  const exceeded = scopes.filter((scope) => !grant.scopes.includes(scope));
  if (exceeded.length) {
    return problem(403, "policy", "grant_scope_exceeded",
      `Subscription scopes exceed the bound grant: ${exceeded.join(", ")}.`);
  }
  return null;
}

/** A grant-bound subscription is deliverable only while its grant is
 *  active and unexpired; unbound subscriptions are unaffected. */
function subscriptionGrantDeliverable(sub) {
  if (!sub.grant_id) return true;
  const grant = grants.get(sub.grant_id);
  return Boolean(grant) && grantStatus(grant) === "active";
}

/**
 * Approval/payment grant binding, checked at approve time and re-checked
 * at execute time (with the executing approval's own reservation
 * excluded from the spending-cap check).
 */
function validateApprovalGrant({
  grantId, paymentGrantId, hasPayment, approver, agentPublicKey,
  capabilityId, dataFieldsConsented, payment, quote, excludeApprovalId = null,
}) {
  const approvalGrantId = grantId ?? null;
  if (hasPayment && (paymentGrantId ?? null) !== approvalGrantId) {
    return problem(403, "consent", "grant_mismatch",
      "payment_authorization.grant_id must equal the approval grant_id when either is present.");
  }
  const { grant, issue } = resolveGrant(approvalGrantId);
  if (issue) return issue;
  if (!grant) return null;
  const binding = grantBindingProblem(grant, approver, agentPublicKey);
  if (binding) return binding;
  if (grant.capability_ids.length && !grant.capability_ids.includes(capabilityId)) {
    return problem(403, "policy", "grant_scope_exceeded",
      `Capability ${capabilityId} is not covered by the bound grant.`);
  }
  const capability = capabilities().capabilities.find((c) => c.capability_id === capabilityId);
  const requiredScopes = (capability?.scopes ?? []).map((scope) => scope.id);
  const missingScopes = requiredScopes.filter((scope) => !grant.scopes.includes(scope));
  if (missingScopes.length) {
    return problem(403, "policy", "grant_scope_exceeded",
      `Capability ${capabilityId} requires scopes the bound grant does not cover: ${missingScopes.join(", ")}.`);
  }
  const unconsentedFields = (dataFieldsConsented ?? [])
    .filter((field) => !grant.data_fields.includes(field));
  if (unconsentedFields.length) {
    return problem(403, "policy", "grant_scope_exceeded",
      `Data fields exceed the bound grant: ${unconsentedFields.join(", ")}.`);
  }
  if (hasPayment && !grant.scopes.includes("payments.authorize")) {
    return problem(403, "policy", "grant_scope_exceeded",
      "A payment authorization requires the payments.authorize scope in the bound grant.");
  }
  const cap = grant.spending_cap;
  if (cap) {
    // The effective cap (payment cap ?? quote cap ?? price) must fit the
    // remaining grant cap, in the grant cap's currency.
    const effective = isMoney(payment?.amount_cap)
      ? payment.amount_cap : (canonicalCap(quote) ?? quote.price);
    if (cap.currency !== effective.currency) {
      return problem(403, "consent", "grant_spending_cap_exceeded",
        `Grant spending cap currency ${cap.currency} does not match the effective cap currency ${effective.currency}.`);
    }
    const remaining = grantUsage(grant, excludeApprovalId).remaining_minor;
    if (effective.amount_minor > remaining) {
      return problem(403, "consent", "grant_spending_cap_exceeded",
        `Effective cap ${effective.amount_minor} exceeds the grant's remaining spending cap ${remaining} (${cap.currency} minor units).`);
    }
  } else if (hasPayment && grant.scopes.includes("payments.authorize")) {
    // Issuance requires a cap alongside payments.authorize; a capless
    // payments grant can only come from a crafted state file. Fail closed.
    return problem(403, "consent", "grant_spending_cap_exceeded",
      "The bound grant carries payments.authorize without a spending cap.");
  }
  return null;
}

async function handleCreateGrant(req, res) {
  const body = await readJson(req);
  const grantVersionFirst = protocolVersionIssue(body);
  if (grantVersionFirst) return fail(res, grantVersionFirst.status, grantVersionFirst.category, grantVersionFirst.code, grantVersionFirst.message);
  for (const field of Object.keys(body)) {
    if (!GRANT_FIELDS.has(field)) {
      return fail(res, 400, "validation", "unknown_critical_field", `Unknown grant field: ${field}`);
    }
  }
  const grantVersionIssue = protocolVersionIssue(body);
  if (grantVersionIssue) return fail(res, grantVersionIssue.status, grantVersionIssue.category, grantVersionIssue.code, grantVersionIssue.message);
  const grantExtIssue = extensionsIssue(body.extensions);
  if (grantExtIssue) return fail(res, grantExtIssue.status, grantExtIssue.category, grantExtIssue.code, grantExtIssue.message);
  const grantSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (grantSigIssue) return fail(res, grantSigIssue.status, grantSigIssue.category, grantSigIssue.code, grantSigIssue.message);
  const grantCanonicalIssue = canonicalSafeIssue(body);
  if (grantCanonicalIssue) return fail(res, grantCanonicalIssue.status, grantCanonicalIssue.category, grantCanonicalIssue.code, grantCanonicalIssue.message);
  const grantor = body.grantor;
  if (isPlainObject(grantor)) {
    for (const field of Object.keys(grantor)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return fail(res, 400, "validation", "unknown_critical_field", `Unknown grantor field: ${field}`);
      }
    }
  }
  if (!isPlainObject(grantor) ||
      typeof grantor.pseudonymous_id !== "string" || !grantor.pseudonymous_id ||
      grantor.pseudonymous_id.length > 512 ||
      typeof grantor.platform !== "string" || !grantor.platform ||
      grantor.platform.length > 512) {
    return fail(res, 400, "validation", "invalid_grantor",
      "grantor.pseudonymous_id and grantor.platform are required.");
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return fail(res, 400, "consent", "invalid_grant_signature",
      "nonce must be a replay-protection string of 16-256 chars.");
  }
  const agentKey = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key ?? {})
    : {};
  // Cycle 21: freshness from SIGNED body requested_at (required, ±5m);
  // signature.signed_at is unauthenticated advisory, never consulted.
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id ||
      typeof agentKey.public_key !== "string" || !agentKey.public_key ||
      body.signature?.algorithm !== agentKey.algorithm ||
      body.signature?.key_id !== agentKey.key_id ||
      typeof body.signature?.value !== "string" ||
      typeof body.signature?.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKey)) {
    return fail(res, 403, "consent", "invalid_grant_signature",
      "Grant signature does not verify against the agent signing key " +
      "(extensions[\"io.github.jingyao1991.merchant-agent-protocol.reference\"].agent_signing_key), " +
      "or signed requested_at is missing/outside the ±5 minute window (signature.signed_at is advisory only).");
  }
  // Nonce replay is scoped per grantor + agent key: the same nonce under
  // a different grantor or a different agent key is a different grant.
  for (const existing of grants.values()) {
    if (existing.nonce === body.nonce &&
        existing.grantor.pseudonymous_id === grantor.pseudonymous_id &&
        existing.grantor.platform === grantor.platform &&
        grantAgentKey(existing).public_key === agentKey.public_key) {
      return fail(res, 409, "consent", "grant_replay",
        "Grant nonce was already used for this grantor and agent key; grant requests are single-use.");
    }
  }
  if (agentRateLimited(req, res, agentKey.public_key)) return;
  sweepState();
  if (grants.size >= STATE_CAPS.grants) {
    return stateCapacityExceeded(res, "grants", STATE_CAPS.grants);
  }
  const now = Date.now();
  if (!Array.isArray(body.scopes) || body.scopes.length === 0 ||
      body.scopes.some((s) => typeof s !== "string" || !s) ||
      new Set(body.scopes).size !== body.scopes.length) {
    return fail(res, 400, "validation", "invalid_scopes",
      "scopes must be a non-empty array of unique scope ids.");
  }
  const unsupportedScopes = body.scopes.filter((scope) => !GRANT_SCOPES.has(scope));
  if (unsupportedScopes.length) {
    return fail(res, 403, "policy", "grant_scope_exceeded",
      `Scopes not supported by this business: ${unsupportedScopes.join(", ")}. ` +
      `Supported: ${[...GRANT_SCOPES].join(", ")}.`);
  }
  let capabilityIds = [];
  if (body.capability_ids !== undefined) {
    if (!Array.isArray(body.capability_ids) || body.capability_ids.length === 0 ||
        body.capability_ids.some((id) => typeof id !== "string" || !id) ||
        new Set(body.capability_ids).size !== body.capability_ids.length) {
      return fail(res, 400, "validation", "invalid_capability_ids",
        "capability_ids must be a non-empty array of unique capability ids when present.");
    }
    const knownCapabilityIds = new Set(capabilities().capabilities.map((c) => c.capability_id));
    const unknownCapabilityIds = body.capability_ids.filter((id) => !knownCapabilityIds.has(id));
    if (unknownCapabilityIds.length) {
      return fail(res, 400, "validation", "unknown_capability",
        `Unknown capability ids: ${unknownCapabilityIds.join(", ")}.`);
    }
    capabilityIds = [...body.capability_ids];
  }
  let dataFields = [];
  if (body.data_fields !== undefined) {
    const dottedName = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/;
    if (!Array.isArray(body.data_fields) ||
        body.data_fields.some((field) => typeof field !== "string" || !dottedName.test(field)) ||
        new Set(body.data_fields).size !== body.data_fields.length) {
      return fail(res, 400, "validation", "invalid_data_fields",
        "data_fields must be an array of unique dotted field names (e.g. shipping.address).");
    }
    dataFields = [...body.data_fields];
  }
  let spendingCap = null;
  if (body.spending_cap !== undefined && body.spending_cap !== null) {
    const cap = body.spending_cap;
    if (!isPlainObject(cap) ||
        Object.keys(cap).some((field) => !["amount_minor", "currency"].includes(field)) ||
        !Number.isSafeInteger(cap.amount_minor) || cap.amount_minor < 0 ||
        typeof cap.currency !== "string" || !/^[A-Z]{3}$/.test(cap.currency)) {
      return fail(res, 400, "validation", "invalid_spending_cap",
        "spending_cap must be null or money {amount_minor (integer >= 0), currency (ISO 4217)}.");
    }
    spendingCap = { amount_minor: cap.amount_minor, currency: cap.currency };
  }
  if (body.scopes.includes("payments.authorize") && spendingCap === null) {
    return fail(res, 400, "validation", "spending_cap_required",
      "spending_cap is required when the payments.authorize scope is granted.");
  }
  if (typeof body.purpose !== "string" || !body.purpose.trim() || body.purpose.length > 2000) {
    return fail(res, 400, "validation", "invalid_purpose",
      "purpose is required and must be a non-empty string of at most 2000 chars.");
  }
  let expiresAtMs = now + 30 * SUBSCRIPTION_DAY_MS;
  if (body.expires_at !== undefined) {
    expiresAtMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now ||
        expiresAtMs > now + 90 * SUBSCRIPTION_DAY_MS) {
      return fail(res, 400, "validation", "invalid_expires_at",
        "expires_at must be in the future and at most 90 days out.");
    }
  }
  // Consent proof (cycle 3): explicit user consent bound to exact terms
  // and this business; the agent signature alone is not consent evidence.
  const grantBusinessIssue = businessRefIssue(body.business, DOMAIN, "business",
    problem(403, "consent", "business_mismatch", "grant.business.domain must equal this business domain."));
  if (grantBusinessIssue) return fail(res, grantBusinessIssue.status, grantBusinessIssue.category, grantBusinessIssue.code, grantBusinessIssue.message);
  const consent = isPlainObject(body.consent) ? body.consent : undefined;
  const consentClosed = closedKeysIssue(body.consent, ["method", "consented_at", "terms_hash"], "consent");
  if (consentClosed) return fail(res, consentClosed.status, consentClosed.category, consentClosed.code, consentClosed.message);
  const consentedAt = Date.parse(String(consent?.consented_at ?? ""));
  const expectedTermsHash = sha256Hash({
    business: body.business,
    grantor: { pseudonymous_id: grantor.pseudonymous_id, platform: grantor.platform },
    scopes: [...body.scopes], capability_ids: capabilityIds, data_fields: dataFields,
    spending_cap: spendingCap, purpose: body.purpose,
    expires_at: new Date(expiresAtMs).toISOString(),
  });
  if (!consent || !["explicit_confirmation", "biometric", "passkey"].includes(String(consent.method)) ||
      !Number.isFinite(consentedAt) || Math.abs(now - consentedAt) > 5 * 60_000 ||
      !hashesEqual(consent.terms_hash, expectedTermsHash)) {
    return fail(res, 403, "consent", "grant_consent_invalid",
      "Grant issuance requires consent {method, consented_at within 5 minutes, terms_hash over the exact grant terms including business}.");
  }
  const grantSignerIssue = signerAuthorityIssue(body, grantor.platform, now);
  if (grantSignerIssue) return fail(res, grantSignerIssue.status, grantSignerIssue.category, grantSignerIssue.code, grantSignerIssue.message);
  const managementToken = randomBytes(32).toString("base64url");
  const issuedAt = new Date(now).toISOString();
  const expiresAt = new Date(expiresAtMs).toISOString();
  const storedAgentKey = {
    algorithm: agentKey.algorithm, key_id: agentKey.key_id, public_key: agentKey.public_key,
  };
  const grant = {
    grant_id: `grant_${randomUUID()}`,
    status: "active",
    grantor: { pseudonymous_id: grantor.pseudonymous_id, platform: grantor.platform },
    scopes: [...body.scopes],
    capability_ids: capabilityIds,
    data_fields: dataFields,
    spending_cap: spendingCap,
    purpose: body.purpose,
    issued_at: issuedAt,
    expires_at: expiresAt,
    revoked_at: null,
    revocation_reason: null,
    // agent_key is the grant's bound agent key; agent_signing_key mirrors
    // the subscription snapshot's field name for the same key.
    agent_key: storedAgentKey,
    agent_signing_key: storedAgentKey,
    consent: body.consent,
    ...(isPlainObject(body.signer) ? { signer: body.signer } : {}),
    nonce: body.nonce,
    management_token_hash: managementTokenHash(managementToken),
    cascade: null,
    audit: [],
  };
  const audit = [grantAuditEntry(grant.grant_id, "grant.issued",
    grantorActor(grant.grantor), {
      scopes: [...grant.scopes],
      capability_ids: [...grant.capability_ids],
      data_fields: [...grant.data_fields],
      spending_cap: grant.spending_cap,
      purpose: grant.purpose,
      expires_at: grant.expires_at,
      agent_key_id: storedAgentKey.key_id,
    }, issuedAt)];
  grant.audit = audit;
  const events = buildGrantEvents([{
    eventType: "business.grant_issued",
    payload: {
      grant_id: grant.grant_id,
      status: "active",
      grantor: grant.grantor,
      scopes: grant.scopes,
      capability_ids: grant.capability_ids,
      data_fields: grant.data_fields,
      spending_cap: grant.spending_cap,
      purpose: grant.purpose,
      issued_at: grant.issued_at,
      expires_at: grant.expires_at,
      agent_key_id: storedAgentKey.key_id,
    },
  }], grant.grant_id);
  if (!persistMutation(res, { v: 1, type: "grant_issued", grant, audit, events })) return;
  grants.set(grant.grant_id, grant);
  commitGrantEvents(grant.grant_id, events);
  return send(res, 201, { grant: grantPublicView(grant), management_token: managementToken });
}

function handleListGrants(req, res, url) {
  const grantorId = url.searchParams.get("grantor_id");
  const platform = url.searchParams.get("platform");
  if (!grantorId || !platform) {
    return fail(res, 400, "validation", "missing_grantor",
      "grantor_id and platform query parameters are required.");
  }
  const token = bearerToken(req);
  const owned = [...grants.values()]
    .filter((grant) => grant.grantor.pseudonymous_id === grantorId &&
      grant.grantor.platform === platform)
    .sort((a, b) => a.issued_at.localeCompare(b.issued_at) ||
      a.grant_id.localeCompare(b.grant_id));
  // The management token of ANY of the grantor's grants lists them all;
  // no match (including no such grantor) is the same 403, no existence leak.
  if (!owned.some((grant) => grantManagementTokenMatches(grant, token))) {
    return grantInvalidManagementToken(res);
  }
  return send(res, 200, { grants: owned.map(grantPublicView) });
}

function handleGrantAudit(req, res, grantId) {
  const grant = grants.get(grantId);
  if (!grantManagementTokenMatches(grant, bearerToken(req))) {
    return grantInvalidManagementToken(res);
  }
  return send(res, 200, { grant_id: grant.grant_id, audit: grant.audit });
}

async function handleRevokeGrant(req, res, grantId) {
  const body = await readJson(req);
  const grant = grants.get(grantId);
  if (!grantManagementTokenMatches(grant, bearerToken(req))) {
    return grantInvalidManagementToken(res);
  }
  for (const field of Object.keys(body)) {
    if (field !== "reason") {
      return fail(res, 400, "validation", "unknown_field", `Unknown revoke field: ${field}`);
    }
  }
  if (body.reason !== undefined && body.reason !== null &&
      (typeof body.reason !== "string" || body.reason.length > 512)) {
    return fail(res, 400, "validation", "invalid_reason",
      "reason must be a string of at most 512 characters when present.");
  }
  const reason = typeof body.reason === "string" && body.reason ? body.reason : null;
  if (grant.status === "revoked") {
    // Idempotent: the original cascade (and reason) stand, whatever a
    // repeat revoke asks for.
    return send(res, 200, {
      grant: grantPublicView(grant), cascade: grant.cascade, audit: grant.audit,
    });
  }
  const nowMs = Date.now();
  const revokedAt = new Date(nowMs).toISOString();
  // --- cascade effects, computed against current state, committed only
  // after the single atomic grant_revoked record persists.
  const boundSubscriptions = [...eventSubscriptions.values()]
    .filter((sub) => sub.grant_id === grantId)
    .sort((a, b) => a.created_at.localeCompare(b.created_at) ||
      a.subscription_id.localeCompare(b.subscription_id));
  const stoppedSubscriptions = boundSubscriptions
    .filter((sub) => sub.status !== "deleted")
    .map((sub) => ({ ...sub, status: "deleted" }));
  const boundSubscriptionIds = new Set(boundSubscriptions.map((sub) => sub.subscription_id));
  const cancelledDeliveries = [...eventDeliveries.values()]
    .filter((delivery) => boundSubscriptionIds.has(delivery.subscription_id) &&
      delivery.status === "pending")
    .sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)) ||
      a.delivery_id.localeCompare(b.delivery_id))
    .map((delivery) => ({
      ...delivery, status: "cancelled", next_attempt_at: null,
      last_error: "grant_revoked", updated_at: revokedAt,
    }));
  const boundApprovals = [...approvals.values()]
    .filter((approval) => (approval.grant_id ?? null) === grantId &&
      !consumedApprovals.has(approval.approval_id) &&
      !invalidatedApprovals.has(approval.approval_id) &&
      Date.parse(approval.expires_at) > nowMs)
    .sort((a, b) => String(a.approved_at).localeCompare(String(b.approved_at)) ||
      a.approval_id.localeCompare(b.approval_id));
  const executedAuthorizationIds = new Set(
    [...approvals.values()]
      .filter((approval) => consumedApprovals.has(approval.approval_id))
      .map((approval) => approval.payment_authorization?.authorization_id)
      .filter((id) => typeof id === "string" && id));
  const paymentVoids = []; // {authorization_id, approval}
  const seenAuthorizationIds = new Set();
  for (const approval of boundApprovals) {
    const authorizationId = approval.payment_authorization?.authorization_id;
    if (typeof authorizationId !== "string" || !authorizationId ||
        seenAuthorizationIds.has(authorizationId) ||
        executedAuthorizationIds.has(authorizationId) ||
        voidedPaymentAuthorizations.has(authorizationId)) continue;
    seenAuthorizationIds.add(authorizationId);
    paymentVoids.push({ authorization_id: authorizationId, approval });
  }
  const counts = {
    subscriptions_stopped: stoppedSubscriptions.length,
    pending_deliveries_cancelled: cancelledDeliveries.length,
    approvals_invalidated: boundApprovals.length,
    payment_authorizations_voided: paymentVoids.length,
  };
  const revokedEventId = randomUUID();
  const cascadeEventId = randomUUID();
  const events = buildGrantEvents([
    {
      eventId: revokedEventId,
      eventType: "business.grant_revoked",
      payload: {
        grant_id: grantId, status: "revoked", revoked_at: revokedAt,
        revocation_reason: reason, reason,
      },
    },
    {
      eventId: cascadeEventId,
      eventType: "business.grant_cascade_completed",
      payload: {
        grant_id: grantId, status: "revoked", revoked_at: revokedAt,
        revocation_reason: reason,
        cascade: { ...counts, event_ids: [revokedEventId, cascadeEventId] },
      },
    },
  ], grantId);
  // One subscription.cancelled per stopped subscription, sequenced after
  // the grant events, riding in the same atomic cascade record.
  const subscriptionEvents = stoppedSubscriptions.map((sub, i) =>
    buildSubscriptionCancelledEvent(sub, "grant_revocation", revokedAt,
      eventSequence + events.length + i, { grant_id: grantId }));
  const cascade = {
    subscriptions_stopped: stoppedSubscriptions.map((sub) => sub.subscription_id),
    pending_deliveries_cancelled: cancelledDeliveries.map((d) => d.delivery_id),
    approvals_invalidated: boundApprovals.map((a) => a.approval_id),
    payment_authorizations_voided: paymentVoids.map((entry) => entry.authorization_id),
    events,
  };
  const audit = [
    grantAuditEntry(grantId, "grant.revoked", grantorActor(grant.grantor),
      { reason, revocation_reason: reason }, revokedAt),
    ...stoppedSubscriptions.map((sub) => grantAuditEntry(
      grantId, "subscription.stopped", businessActor(), {
        subscription_id: sub.subscription_id,
        previous_status: boundSubscriptions
          .find((bound) => bound.subscription_id === sub.subscription_id).status,
        status: "deleted",
      }, revokedAt)),
    ...cancelledDeliveries.map((delivery) => grantAuditEntry(
      grantId, "delivery.cancelled", businessActor(), {
        delivery_id: delivery.delivery_id,
        subscription_id: delivery.subscription_id,
        event_id: delivery.event_id,
        event_type: delivery.event_type,
        receipt_id: delivery.receipt_id,
        previous_status: "pending",
        status: "cancelled",
        last_error: "grant_revoked",
      }, revokedAt)),
    ...boundApprovals.map((approval) => grantAuditEntry(
      grantId, "approval.invalidated", businessActor(), {
        approval_id: approval.approval_id,
        quote_id: approval.quote_id,
        payment_authorization_id: approval.payment_authorization?.authorization_id ?? null,
      }, revokedAt)),
    ...paymentVoids.map(({ authorization_id, approval }) => grantAuditEntry(
      grantId, "payment_authorization.voided", businessActor(), {
        authorization_id,
        approval_id: approval.approval_id,
        quote_id: approval.quote_id,
      }, revokedAt)),
    grantAuditEntry(grantId, "cascade.completed", businessActor(),
      { cascade: { ...counts, event_ids: [revokedEventId, cascadeEventId] } }, revokedAt),
  ];
  const revokedGrant = {
    ...grant, status: "revoked", revoked_at: revokedAt,
    revocation_reason: reason, cascade, audit: [...grant.audit, ...audit],
  };
  if (!persistMutation(res, {
    v: 1, type: "grant_revoked",
    grant: revokedGrant,
    subscriptions: stoppedSubscriptions,
    deliveries: cancelledDeliveries,
    approval_invalidations: boundApprovals.map((approval) => approval.approval_id),
    payment_authorization_voids: paymentVoids.map((entry) => entry.authorization_id),
    cascade, audit, events, subscription_events: subscriptionEvents,
  })) return;
  grants.set(grantId, revokedGrant);
  for (const sub of stoppedSubscriptions) eventSubscriptions.set(sub.subscription_id, sub);
  for (const delivery of cancelledDeliveries) {
    eventDeliveries.set(delivery.delivery_id, delivery);
    const timer = deliveryTimers.get(delivery.delivery_id);
    if (timer) clearTimeout(timer);
    deliveryTimers.delete(delivery.delivery_id);
  }
  for (const approval of boundApprovals) invalidatedApprovals.add(approval.approval_id);
  for (const entry of paymentVoids) voidedPaymentAuthorizations.add(entry.authorization_id);
  commitGrantEvents(grantId, events);
  for (const event of subscriptionEvents) {
    commitSubjectEvents(eventsBySubscription, event.subject.subscription_id, [event]);
  }
  enqueueEventDeliveries(subscriptionEvents, "");
  return send(res, 200, {
    grant: grantPublicView(revokedGrant), cascade, audit: revokedGrant.audit,
  });
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[!-~]{8,128}$/; // printable ASCII, no spaces
const APPROVAL_METHODS = new Set(["explicit_confirmation", "biometric", "passkey", "delegated_mandate"]);
const PAYMENT_METHODS = new Set(["card_wallet", "card", "bank", "invoice", "escrow"]);
const APPROVAL_FIELDS = new Set([
  "approval_id", "quote_id", "capability_id", "business", "commitment_hash", "approver",
  "approved_at", "expires_at", "single_use", "nonce", "scope",
  "approval_method", "payment_authorization", "signature", "extensions",
  "grant_id", "signer", "mandate", "protocol_version",
]);
const problem = (status, category, code, message) => ({ status, category, code, message });
const isMoney = (v) =>
  // Closed shape: exactly {amount_minor, currency}, safe-integer minor units.
  isPlainObject(v) && Object.keys(v).length === 2 &&
  Object.hasOwn(v, "amount_minor") && Object.hasOwn(v, "currency") &&
  Number.isSafeInteger(v.amount_minor) && v.amount_minor >= 0 &&
  typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);
// --- Cycle-2 closed-schema / cap-equality helpers -------------------------
// Unknown fields in consent/payment/identity-bearing objects are critical:
// refused as unknown_critical_field, never silently ignored (must-ignore
// safety exception). Extension keys must be reverse-domain names; the
// reference extension and its agent_signing_key are closed shapes.
const EXTENSION_KEY_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const PAYMENT_PURPOSES = new Set(["full_payment", "deposit", "hold", "no_show_fee", "subscription"]);
const PAYMENT_FIELDS = new Set([
  "authorization_id", "quote_id", "business", "payer", "purpose", "valid_until",
  "mandate_ref", "method", "provider", "token_reference", "amount_cap",
  "commitment_hash", "status", "grant_id",
]);
const unknownCritical = (where, field) =>
  problem(400, "validation", "unknown_critical_field",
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
    const issue = closedKeysIssue(reference, ["agent_signing_key"],
      "extensions.io.github.jingyao1991.merchant-agent-protocol.reference");
    if (issue) return issue;
    const agentKey = reference.agent_signing_key;
    if (agentKey !== undefined) {
      if (!isPlainObject(agentKey)) return unknownCritical("agent_signing_key", "(value)");
      return closedKeysIssue(agentKey, ["key_id", "algorithm", "public_key", "status"],
        "agent_signing_key");
    }
  }
  return null;
}
/** business_ref closed shape {domain, legal_name?} bound to the quote domain. */
function businessRefIssue(value, expectedDomain, where, mismatch) {
  const issue = closedKeysIssue(value, ["domain", "legal_name"], where);
  if (issue) return issue;
  if (!isPlainObject(value) || typeof value.domain !== "string" ||
      value.domain !== expectedDomain ||
      (value.legal_name !== undefined && typeof value.legal_name !== "string")) {
    return mismatch;
  }
  return null;
}
const moneyEqual = (a, b) =>
  isMoney(a) && isMoney(b) && a.amount_minor === b.amount_minor && a.currency === b.currency;
/** Canonical cap: quote.payment.amount_cap (price when the quote names none). */
function canonicalCap(quote) {
  const raw = quote.payment?.amount_cap;
  if (raw === undefined) return quote.price;
  return isMoney(raw) ? raw : null;
}
/** Effective cap for grant accounting: approval payment cap ?? quote cap ?? price. */
function effectiveCap(approval, quote) {
  if (isMoney(approval.payment_authorization?.amount_cap)) {
    return approval.payment_authorization.amount_cap;
  }
  if (!quote) return null;
  return canonicalCap(quote) ?? quote.price;
}

// Receipt-ID capability: cancel/dispute require a signed ownership request
// from the receipt approval's approver, signed by the approval's agent key.
// Nonces are single-use in memory; the one exception is an idempotent
// cancel replay against an already-cancelled receipt (same receipt only).
const receiptRequestNonces = new Map();
const RECEIPT_REQUEST_FIELDS = [
  "receipt_id", "idempotency_key", "action", "requester", "nonce",
  "requested_at", "reason", "description", "extensions", "signature", "protocol_version",
];
function receiptOwnershipIssue(body, receipt, action, alreadyCancelled = false) {
  const required = problem(403, "consent", "receipt_ownership_required",
    "A signed receipt-ownership request (requester, nonce, requested_at, agent signing key, signature) is required; receipt_id alone is not a capability.");
  const invalid = problem(403, "consent", "receipt_ownership_invalid",
    "Signed receipt-ownership request does not match the receipt approval's approver/agent key, or is stale/replayed.");
  for (const field of Object.keys(body)) {
    if (!RECEIPT_REQUEST_FIELDS.includes(field)) return { issue: unknownCritical("receipt_request", field) };
  }
  const receiptVersionIssue = protocolVersionIssue(body);
  if (receiptVersionIssue) return { issue: receiptVersionIssue };
  const extRaw = body.extensions;
  const refRaw = isPlainObject(extRaw)
    ? extRaw["io.github.jingyao1991.merchant-agent-protocol.reference"] : undefined;
  const agentRaw = isPlainObject(refRaw) ? refRaw.agent_signing_key : undefined;
  if ((extRaw !== undefined && !isPlainObject(extRaw)) ||
      (refRaw !== undefined && !isPlainObject(refRaw)) ||
      (agentRaw !== undefined && !isPlainObject(agentRaw))) {
    return { issue: invalid };
  }
  const extIssue = extensionsIssue(body.extensions);
  if (extIssue) return { issue: extIssue };
  const requesterIssue = closedKeysIssue(body.requester,
    ["type", "pseudonymous_id", "platform"], "requester");
  if (requesterIssue) return { issue: requesterIssue };
  const signatureIssue = closedKeysIssue(body.signature,
    ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (signatureIssue) return { issue: signatureIssue };
  const agentKey = isPlainObject(body.extensions)
    ? body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key
    : undefined;
  if (body.action === undefined || !isPlainObject(body.requester) ||
      typeof body.nonce !== "string" || typeof body.requested_at !== "string" ||
      !isPlainObject(agentKey) || !isPlainObject(body.signature)) {
    return { issue: required };
  }
  const approval = approvals.get(String(receipt.approval_id));
  const approver = approval?.approver;
  const approvalAgentKey =
    approval?.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key;
  const requester = body.requester;
  if (!approval || !isPlainObject(approver) || !isPlainObject(approvalAgentKey) ||
      body.action !== action ||
      requester.type !== approver.type ||
      requester.pseudonymous_id !== approver.pseudonymous_id ||
      requester.platform !== approver.platform ||
      !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.public_key !== "string" ||
      agentKey.algorithm !== approvalAgentKey.algorithm ||
      agentKey.public_key !== approvalAgentKey.public_key ||
      (approvalAgentKey.key_id !== undefined && agentKey.key_id !== approvalAgentKey.key_id) ||
      body.signature.algorithm !== agentKey.algorithm ||
      body.signature.key_id !== agentKey.key_id ||
      typeof body.signature.value !== "string" ||
      body.nonce.length < 16 || body.nonce.length > 256 ||
      !verifyDoc(body, agentKey)) {
    return { issue: invalid };
  }
  if ((body.reason !== undefined && typeof body.reason !== "string") ||
      (body.description !== undefined &&
        (typeof body.description !== "string" || body.description.length > 4000))) {
    return { issue: problem(400, "validation", "invalid_receipt_request",
      "reason/description must be strings (description max 4000 chars).") };
  }
  const nonceKey = [requester.pseudonymous_id, requester.platform,
    agentKey.public_key, body.nonce].join("|");
  const seen = receiptRequestNonces.get(nonceKey);
  // Cycle 22: exact signed replay is idempotent for cancel AND
  // dispute (same action + receipt, already resolved) — the SDK
  // resends the cached signed body byte-identically on retry.
  const replay = alreadyCancelled && seen?.action === action &&
    seen.receipt_id === String(receipt.receipt_id);
  if (seen && !replay) {
    return { issue: problem(409, "consent", "nonce_replay",
      "Receipt-request nonce was already used; signed requests are single-use.") };
  }
  const requestedAt = Date.parse(body.requested_at);
  // A verified idempotent cancel replay returns the existing cancellation
  // and has no new effect, so its original requested_at may be stale.
  if (!replay && (Number.isNaN(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000)) {
    return { issue: invalid };
  }
  return { issue: null, nonceKey, replay };
}


/**
 * Validate an approval against its quote (schemas/approval.schema.json +
 * consent rules). Returns the first problem found, or null. Recording
 * (nonce/id/quote binding) happens only after this passes, so a rejected
 * approval never burns the quote for the legitimate approver.
 */
function validateApproval(body, quote) {
  const price = quote.price;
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
  const canonicalIssue = canonicalSafeIssue(body);
  if (canonicalIssue) return canonicalIssue;
  // Silent-commitment closure: a none quote is non-committing and can
  // never be approved (or executed); it is not a shortcut around consent.
  if (quote.approval_requirement === "none") {
    return problem(403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (approvals.has(body.approval_id) || (typeof body.nonce === "string" && approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  const priorApproval = approvals.get(approvalByQuote.get(quote.quote_id));
  if (priorApproval && Date.parse(priorApproval.expires_at) > Date.now() &&
      !invalidatedApprovals.has(String(priorApproval.approval_id))) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) return problem(400, "validation", "invalid_approver", "approver is required.");
  for (const field of Object.keys(approver)) {
    if (!["type", "pseudonymous_id", "platform"].includes(field)) {
      return unknownCritical("approver", field);
    }
  }
  if (!["user", "delegate"].includes(approver.type) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  const businessIssue = businessRefIssue(body.business, quote.business?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return businessIssue;
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(body.approved_at ?? "");
  const expiresAt = Date.parse(body.expires_at ?? "");
  if (Number.isNaN(approvedAt) || approvedAt > now + 5 * 60_000 ||
      approvedAt < Date.parse(quote.issued_at) - 5 * 60_000) {
    return problem(400, "consent", "invalid_approval_time", "approved_at must be a valid date-time within clock-skew tolerance of the quote and not in the future.");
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
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(body.approval_method)) {
    return problem(403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  const scope = body.scope;
  const scopeIssue = closedKeysIssue(scope,
    ["max_amount", "data_fields_consented", "purpose"], "scope");
  if (scopeIssue) return scopeIssue;
  if (isPlainObject(scope) && scope.purpose !== undefined && typeof scope.purpose !== "string") {
    return problem(400, "validation", "invalid_scope", "scope.purpose must be a string.");
  }
  // Cap equality: canonical cap is quote.payment.amount_cap; it must be in
  // the price currency and cover the price, and scope.max_amount must
  // equal it exactly (amount and currency) — no broader consent than quoted.
  const cap = canonicalCap(quote);
  if (!cap || cap.currency !== price.currency || cap.amount_minor < price.amount_minor) {
    return problem(403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  const scopeCapIssue = isPlainObject(scope)
    ? closedKeysIssue(scope.max_amount, ["amount_minor", "currency"], "scope.max_amount")
    : null;
  if (scopeCapIssue) return scopeCapIssue;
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
      return problem(403, "consent", "required_data_not_consented", `Required data field ${d.field} was not consented to.`);
    }
  }
  const paymentRequired = quote.payment?.required === true;
  const payment = body.payment_authorization;
  if (paymentRequired && !isPlainObject(payment)) {
    return problem(402, "payment", "payment_authorization_invalid", "Quote requires a payment authorization bound to the commitment hash.");
  }
  if (isPlainObject(payment)) {
    for (const field of Object.keys(payment)) {
      if (!PAYMENT_FIELDS.has(field)) return unknownCritical("payment_authorization", field);
    }
    const token = payment.token_reference;
    if (typeof token !== "string" || !token || token.length > 256 || /^[0-9][0-9 -]{11,}[0-9]$/.test(token)) {
      return problem(403, "policy", "data_overcollection", "token_reference must be an opaque provider token, never a card/account number.");
    }
    // Cycle-17 R3: sandbox-token rules enforced by environment
    // (CORE-PROFILE): test accepts only tok_test_*/tok_sandbox_*,
    // production refuses them; arbitrary tokens are refused in test.
    const sandboxToken = SANDBOX_TOKEN_RE.test(token);
    if (IS_PRODUCTION && sandboxToken) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Sandbox payment tokens (tok_test_*/tok_sandbox_*) are refused in production environment.");
    }
    if (!IS_PRODUCTION && !sandboxToken) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Test environment accepts only sandbox payment tokens matching ^tok_(test|sandbox)_[A-Za-z0-9_-]+$; arbitrary tokens are refused.");
    }
    // status is a claim only: it must claim "authorized"; the business
    // records authoritative state (voided/captured) itself.
    // Cycle 22: purpose and rail are bound to THIS quote — a hold /
    // no_show_fee / subscription authorization, or a method the quote
    // never offered (invoice/escrow/bank), must not fund a capture.
    const expectedPurpose = quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    const offeredMethods = Array.isArray(quote.payment?.methods) ? quote.payment.methods : [];
    if (!PAYMENT_METHODS.has(payment.method) ||
        (paymentRequired && !offeredMethods.includes(payment.method)) ||
        payment.status !== "authorized" ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash)) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Payment authorization must claim authorized status and be bound to the commitment hash.");
    }
    const capKeysIssue = closedKeysIssue(payment.amount_cap,
      ["amount_minor", "currency"], "payment_authorization.amount_cap");
    if (capKeysIssue) return capKeysIssue;
    if (!moneyEqual(payment.amount_cap, cap)) {
      return problem(402, "payment", "cap_mismatch",
        "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
    }
    const validUntil = Date.parse(payment.valid_until ?? "");
    if (!PAYMENT_PURPOSES.has(payment.purpose) || payment.purpose !== expectedPurpose ||
        Number.isNaN(validUntil) || validUntil <= now ||
        validUntil > expiresAt || validUntil > Date.parse(quote.expires_at)) {
      return problem(402, "payment", "payment_authorization_invalid",
        `payment_authorization.purpose must be ${expectedPurpose} for this quote and valid_until must be in the future, no later than the approval and quote expiries.`);
    }
    if (payment.quote_id !== undefined && payment.quote_id !== quote.quote_id) {
      return problem(402, "payment", "payment_authorization_invalid",
        "payment_authorization.quote_id must equal the quote_id when present.");
    }
    if (payment.business !== undefined) {
      const issue = businessRefIssue(payment.business,
        quote.business?.domain,
        "payment_authorization.business",
        problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.business.domain must equal the quote business domain when present."));
      if (issue) return issue;
    }
    if (payment.payer !== undefined) {
      const payerIssue = closedKeysIssue(payment.payer,
        ["pseudonymous_id", "platform"], "payment_authorization.payer");
      if (payerIssue) return payerIssue;
      if (!isPlainObject(payment.payer) ||
          payment.payer.pseudonymous_id !== approver.pseudonymous_id ||
          (payment.payer.platform !== undefined &&
            payment.payer.platform !== approver.platform)) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.payer must match the approver when present.");
      }
    }
    if (payment.mandate_ref !== undefined) {
      const mandateIssue = closedKeysIssue(payment.mandate_ref,
        ["type", "mandate_id", "mandate_hash"], "payment_authorization.mandate_ref");
      if (mandateIssue) return mandateIssue;
      const mandate = payment.mandate_ref;
      const mandateHashIssue = isPlainObject(mandate)
        ? closedKeysIssue(mandate.mandate_hash, ["algorithm", "value"],
            "payment_authorization.mandate_ref.mandate_hash")
        : null;
      if (mandateHashIssue) return mandateHashIssue;
      const mandateHash = isPlainObject(mandate) && isPlainObject(mandate.mandate_hash)
        ? mandate.mandate_hash : undefined;
      if (!isPlainObject(mandate) ||
          typeof mandate.type !== "string" || !mandate.type ||
          typeof mandate.mandate_id !== "string" || !mandate.mandate_id ||
          mandateHash?.algorithm !== "sha-256" ||
          typeof mandateHash.value !== "string" || !/^[a-f0-9]{64}$/.test(mandateHash.value)) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.mandate_ref must be {type, mandate_id, mandate_hash:{algorithm:'sha-256',value}} with non-empty string type/mandate_id.");
      }
    }
  }
  const signerIssue = signerAuthorityIssue(body, approver.platform, approvedAt);
  if (signerIssue) return signerIssue;
  const mandateProblem = mandateIssue(body, quote, approver, cap, consented);
  if (mandateProblem) return mandateProblem;
  return null;
}

// -------------------------------------------------------------- discovery

// --- Cycle-4 versioning: signed instances + capability semantics hash -----
function protocolVersionIssue(body) {
  if (body.protocol_version !== undefined && body.protocol_version !== PROTOCOL_VERSION)
    return problem(400, "validation", "unsupported_version",
      `protocol_version ${String(body.protocol_version)} is not supported; this business speaks ${PROTOCOL_VERSION}.`);
  return null;
}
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
  return { capability_version: String(cap?.version ?? "1.0.0"),
    capability_hash: cap?.capability_hash ?? capabilityHash(cap ?? {}) };
}
function discoveryCapabilities() {
  return capabilities().capabilities.map((c) => ({
    capability_id: c.capability_id, version: c.version, capability_hash: c.capability_hash,
  }));
}

function discoveryDoc() {
  return signDoc({
    merchant_agent_protocol_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    environment: MERCHANT_AGENT_PROTOCOL_ENVIRONMENT,
    business: {
      legal_name: LEGAL_NAME,
      display_name: "Maren & Oak",
      domain: DOMAIN,
      service_areas: ["US"],
    },
    signing_keys: publicSigningKeys(keySet.keys, "discovery"),
    endpoints: {
      capabilities: `${ORIGIN}/merchant-agent-protocol/capabilities`,
      actions: `${ORIGIN}/merchant-agent-protocol/actions`,
      conversation: `${ORIGIN}/merchant-agent-protocol/actions/support`,
      events: `${ORIGIN}/merchant-agent-protocol/events`,
      webhooks: `${ORIGIN}/merchant-agent-protocol/events/subscriptions`,
      grants: `${ORIGIN}/merchant-agent-protocol/grants`,
      openapi: `${ORIGIN}/merchant-agent-protocol/openapi.json`,
    },
    capabilities: discoveryCapabilities(),
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: ["retail"],
    conformance_level: "L4",
    policies: {
      data_use_url: `${ORIGIN}/privacy`,
      agent_conduct_url: `${ORIGIN}/agent-policy`,
      terms_url: `${ORIGIN}/terms`,
      retention_days: 365,
      event_retention_days: EVENT_RETENTION_DAYS,
      authenticated_reads: REQUIRE_AUTHENTICATED_READS,
      signer_authority_required: REQUIRE_SIGNER_AUTHORITY,
      rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
        abuse_policy: abusePolicyDeclaration(),
    },
    verification_claims: [{ claim: "domain_control", issuer: DOMAIN }],
    human_fallback: { url: `${ORIGIN}/`, support_email: `hello@${DOMAIN}` },
    scopes_supported: [
      { id: "orders.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" },
      { id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
      { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
      { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "receipts.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "payments.authorize", change: "write", reversibility: "time_limited", personal_data: "pseudonymous" },
    ],
    extensions_supported: [{ id: "io.github.jingyao1991.merchant-agent-protocol.reference", version: "1", required: false }],
    graceful_gaps: {
      unsupported: [
        { action: "custom_commissions", reason: "Custom work needs a human conversation", alternative: `${ORIGIN}/support` },
        { action: "wholesale_orders", reason: "Wholesale is handled personally", alternative: `Email hello@${DOMAIN}` },
      ],
      feedback_endpoint: `${ORIGIN}/merchant-agent-protocol/feedback`,
      human_hours: "Mon-Fri 9:00-17:00 PT",
    },
    conversation_policy: {
      ai_disclosure_required: true, human_handoff_available: true,
      participant: { kind: "ai_agent", role: "business_agent", display_name: "Studio assistant", disclosure: "AI assistant for Maren & Oak" },
    },
    updated_at: new Date().toISOString(),
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.example": {
        storefront_url: `${ORIGIN}/`,
        note: "Independent seller example: humans shop the storefront, personal agents transact via Merchant Agent Protocol. Same catalog, same inventory.",
      },
    },
  });
}

const DATA_REQUIRED_ORDER = [
  { field: "user.pseudonymous_id", purpose: "Identify the order without raw user identity", required: true, retention_days: 365 },
  { field: "shipping.recipient_name", purpose: "Address the parcel; released by the personal agent only after approval", required: false, retention_days: 365 },
  { field: "shipping.address", purpose: "Deliver the order; released only after approval", required: false, retention_days: 365 },
  { field: "contact.email", purpose: "Shipping notifications, if the user consents", required: false, retention_days: 365 },
];

const SCOPES_BY_ACTION = {
  search: [{ id: "orders.read", change: "read", reversibility: "fully_reversible", personal_data: "none" }],
  order: [{ id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" }],
  cancel: [{ id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" }],
  support: [{ id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" }],
};
function capabilityBase(id, actionType, title, description) {
  return {
    capability_id: id,
    version: "1.0.0",
    action_type: actionType,
    title,
    description,
    business: businessRef,
    vertical_profiles: ["retail"],
    scopes: SCOPES_BY_ACTION[actionType] ?? [],
    rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
    sla: { response_time_ms_p95: 2000, availability_percent: 99 },
  };
}

function capabilityDefinitions() {
  return {
    capabilities: [
      {
        // Listed first: it is the transactable capability (the conformance
        // validator quotes the first non-reserve capability it finds).
        ...capabilityBase("product.order", "order", "Order handmade ceramics", "Binding quote with shipping and tax, inventory held until quote expiry, then hash-bound approval and idempotent execution."),
        input_schema: {
          type: "object",
          required: ["items"],
          properties: {
            items: {
              type: "array",
              minItems: 1,
              items: {
                type: "object",
                required: ["sku", "quantity"],
                properties: { sku: { type: "string" }, quantity: { type: "integer", minimum: 1, maximum: 20 } },
                additionalProperties: false,
              },
            },
            shipping_region: { type: "string", description: "US state code for tax/shipping, e.g. CA. Full address is released only after approval." },
            shipping_method: { type: "string", enum: ["standard", "expedited", "local_pickup"] },
            payment_plan: { type: "string", enum: ["full", "deposit"], description: "full: charged on execute. deposit: 30% on execute, balance on fulfillment, total capped by the quote." },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object",
          required: ["order_reference", "estimated_ship_date"],
          properties: { order_reference: { type: "string" }, estimated_ship_date: { type: "string", format: "date" } },
        },
        pricing: { model: "quoted", currency: "USD", notes: "Catalog price + shipping + tax, fixed exactly in the signed quote. Free standard shipping at $150+." },
        commitment: { binding_quote: true, hold_duration_seconds: Math.round(QUOTE_TTL_MS / 1000), cancellation_policy: CANCELLATION_POLICY },
        approval_requirement: "user_approval",
        data_required: DATA_REQUIRED_ORDER,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: [
          "merchant-agent-protocol.validation.unknown_capability",
          "merchant-agent-protocol.validation.unknown_sku",
          "merchant-agent-protocol.capacity.insufficient_inventory",
          "merchant-agent-protocol.consent.commitment_hash_mismatch",
          "merchant-agent-protocol.payment.payment_authorization_invalid",
        ],
        extensions: {
          "io.github.jingyao1991.merchant-agent-protocol.reference": {
            example_input: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
          },
        },
      },
      {
        ...capabilityBase("product.search", "search", "Search the catalog", "Search handmade ceramics by keyword, price, and live availability. No identity required."),
        input_schema: {
          type: "object",
          properties: {
            query: { type: "string" },
            max_price_minor: { type: "integer", minimum: 0 },
            in_stock_only: { type: "boolean" },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object",
          required: ["results"],
          properties: { results: { type: "array", items: { type: "object" } } },
        },
        pricing: { model: "free", currency: "USD" },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: "Search is informational; only a signed quote binds price and inventory." },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["merchant-agent-protocol.validation.unknown_capability"],
      },
      {
        ...capabilityBase("order.cancel", "cancel", "Cancel an order", "Cancel before shipment for a full refund; idempotent, restocks inventory."),
        input_schema: {
          type: "object",
          required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" }, idempotency_key: { type: "string" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: "USD" },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: CANCELLATION_POLICY },
        approval_requirement: "user_approval",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Match the order to its buyer", required: false, retention_days: 365 }],
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: ["merchant-agent-protocol.validation.unknown_receipt"],
      },
      {
        ...capabilityBase("order.status", "support", "Order status", "Fulfillment status and signed lifecycle events for an order receipt."),
        input_schema: {
          type: "object",
          required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: "USD" },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: CANCELLATION_POLICY },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["merchant-agent-protocol.validation.unknown_receipt"],
      },
      {
        ...capabilityBase("shop.support", "support", "Message the studio", "Support conversation with the seller's Merchant Agent Protocol; a human (Maren) can join. Conversation never expands consent — changes go through quote/approve/execute."),
        input_schema: {
          type: "object",
          required: ["message"],
          properties: {
            message: { type: "string", minLength: 1 },
            receipt_id: { type: "string", format: "uuid" },
            pseudonymous_id: { type: "string" },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object",
          required: ["ticket_id", "reply"],
          properties: { ticket_id: { type: "string" }, reply: { type: "string" } },
        },
        pricing: { model: "free", currency: "USD" },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: CANCELLATION_POLICY },
        approval_requirement: "none",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Thread the conversation without raw identity", required: false, retention_days: 365 }],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["merchant-agent-protocol.validation.invalid_message"],
      },
    ],
  };
}

function capabilities() {
  return { capabilities: capabilityDefinitions().capabilities
    .map((c) => ({ ...c, capability_hash: capabilityHash(c) })) };
}

/** Live OpenAPI document from actual capabilities(); base = public origin. */
function openApiDoc() {
  const caps = capabilities().capabilities;
  return buildOpenApi(null, caps, {
    base: ORIGIN,
    ep: { openapi: `${ORIGIN}/merchant-agent-protocol/openapi.json` },
    displayName: "Maren & Oak",
    capHashes: new Map(caps.map((c) => [c.capability_id, c.capability_hash])),
  });
}

// ----------------------------------------------------------------- search
function publicProduct(p) {
  const available = availableUnits(p);
  return {
    sku: p.sku,
    name: p.name,
    description: p.description,
    price: money(p.price_minor),
    inventory_available: available,
    in_stock: available > 0,
    tags: p.tags,
    url: `${ORIGIN}/products/${p.sku}`,
  };
}

async function handleSearch(req, res) {
  const body = await readJson(req);
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  if (body.capability_id && body.capability_id !== "product.search") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability for search: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? body ?? {};
  if (!isPlainObject(params)) return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  for (const field of Object.keys(params)) {
    if (!["query", "max_price_minor", "in_stock_only", "capability_id"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  if ((params.query !== undefined && typeof params.query !== "string") ||
      (params.max_price_minor !== undefined && (!Number.isInteger(params.max_price_minor) || params.max_price_minor < 0)) ||
      (params.in_stock_only !== undefined && typeof params.in_stock_only !== "boolean")) {
    return fail(res, 400, "validation", "invalid_parameters", "query must be a string, max_price_minor a non-negative integer, in_stock_only a boolean.");
  }
  const query = String(params.query ?? "").toLowerCase().trim();
  const results = catalog
    .map(publicProduct)
    .filter((p) => !query || `${p.name} ${p.description} ${p.tags.join(" ")} ${p.sku}`.toLowerCase().includes(query))
    .filter((p) => params.max_price_minor === undefined || p.price.amount_minor <= Number(params.max_price_minor))
    .filter((p) => !params.in_stock_only || p.in_stock);
  send(res, 200, { capability_id: "product.search", results, result_count: results.length });
}

// ------------------------------------------------------------------ quote
async function handleQuote(req, res) {
  const body = await readJson(req);
  const quoteVersionIssue = protocolVersionIssue(body);
  if (quoteVersionIssue) return fail(res, quoteVersionIssue.status, quoteVersionIssue.category, quoteVersionIssue.code, quoteVersionIssue.message);
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? {};
  const quoteCanonicalIssue = canonicalSafeIssue(params);
  if (quoteCanonicalIssue) return fail(res, quoteCanonicalIssue.status, quoteCanonicalIssue.category, quoteCanonicalIssue.code, quoteCanonicalIssue.message);
  if (!isPlainObject(params)) return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  for (const field of Object.keys(params)) {
    if (!["items", "shipping_region", "shipping_method", "payment_plan"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  if (params.shipping_region !== undefined &&
      (typeof params.shipping_region !== "string" || !/^[A-Za-z]{2}$/.test(params.shipping_region))) {
    return fail(res, 400, "validation", "invalid_shipping_region", "shipping_region must be a 2-letter region code.");
  }
  // Object.hasOwn: inherited names ("constructor", "toString", "__proto__")
  // are not shipping methods — a bare lookup would find them defined.
  if (params.shipping_method !== undefined &&
      !(typeof params.shipping_method === "string" && Object.hasOwn(SHIPPING_MINOR, params.shipping_method))) {
    return fail(res, 400, "validation", "invalid_shipping_method", "shipping_method must be standard, expedited, or local_pickup.");
  }
  if (params.payment_plan !== undefined && !["full", "deposit"].includes(params.payment_plan)) {
    return fail(res, 400, "validation", "invalid_payment_plan", "payment_plan must be full or deposit.");
  }
  const itemsIn = Array.isArray(params.items) ? params.items : [];
  if (itemsIn.length === 0) {
    return fail(res, 400, "validation", "missing_items", "parameters.items must contain at least one {sku, quantity}.", [
      { field: "parameters.items", issue: "at least one item required" },
    ]);
  }
  // Merge duplicate skus, validate against the catalog and live availability
  // (inventory minus units held by other unexpired quotes).
  const merged = new Map();
  for (const item of itemsIn) {
    if (!isPlainObject(item) || Object.keys(item).some((f) => !["sku", "quantity"].includes(f))) {
      return fail(res, 400, "validation", "invalid_item", "Each item must be exactly {sku, quantity}.");
    }
    const sku = typeof item.sku === "string" ? item.sku : "";
    const quantity = item.quantity;
    if (!bySku.has(sku)) {
      return fail(res, 400, "validation", "unknown_sku", `Unknown sku: ${sku}`, [{ field: "parameters.items", issue: `unknown sku ${sku}` }]);
    }
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", "quantity must be an integer 1-20.", [
        { field: "parameters.items", issue: "quantity must be an integer 1-20" },
      ]);
    }
    merged.set(sku, (merged.get(sku) ?? 0) + quantity);
  }
  const items = [...merged.entries()].map(([sku, quantity]) => ({ sku, quantity }));
  for (const { sku, quantity } of items) {
    if (quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", `Merged quantity for ${sku} exceeds the per-item maximum of 20.`, [
        { field: "parameters.items", issue: `merged quantity for ${sku} over maximum` },
      ]);
    }
  }
  const tier = quoteRequestTier(body, "product.order", params, DOMAIN);
  if (tier.error) return fail(res, tier.error.status, tier.error.category, tier.error.code, tier.error.message);
  for (const { sku, quantity } of items) {
    const available = availableUnits(bySku.get(sku));
    if (quantity > available) {
      return fail(
        res, 409, "capacity", "insufficient_inventory",
        available === 0
          ? `${bySku.get(sku).name} is sold out.`
          : `Only ${available} × ${bySku.get(sku).name} available; ${quantity} requested.`,
        [{ field: "parameters.items", issue: `insufficient inventory for ${sku}` }],
        { sku, requested: quantity, available },
      );
    }
  }
  // Cycle-4 quote-hold farming caps (live holds per IP + global + total).
  sweepState();
  const ip = clientIpBucket(req);
  // Weighted units, not quote counts (cycle 20).
  let liveQuotes = 0, liveUnsignedQuotes = 0, liveQuotesForIp = 0, liveUnsignedForIp = 0, liveForAgent = 0;
  const sourceIps = new Set();
  for (const q of quotes.values()) {
    if (q.executed || Date.parse(q.expires_at) <= Date.now()) continue;
    const w = storedQuoteWeight(q);
    liveQuotes += w;
    const ownerIp = quoteOwnerIp.get(q.quote_id);
    const ownerAgent = quoteOwnerAgent.get(q.quote_id);
    if (ownerIp) sourceIps.add(ownerIp);
    if (!ownerAgent) liveUnsignedQuotes += w;
    if (ownerIp === ip) {
      liveQuotesForIp += w;
      if (!ownerAgent) liveUnsignedForIp += w;
    }
    if (tier.agentKeyHash && ownerAgent === tier.agentKeyHash) liveForAgent += w;
  }
  const holdWeight = quoteHoldWeight({
    units: items.reduce((sum, i) => sum + i.quantity, 0),
    amountMinor: items.reduce((sum, i) => sum + bySku.get(i.sku).price_minor * i.quantity, 0) });
  const holdTerms = abuseHoldTerms({ tier: tier.tier, weight: holdWeight, liveQuotes, liveUnsignedQuotes,
    liveQuotesForIp, liveUnsignedForIp, liveForAgent,
    distinctSourceIps: sourceIps.size, globalCap: MAX_LIVE_QUOTES });
  if (holdTerms.denial) {
    return stateCapacityExceeded(res, holdTerms.denial.resource, holdTerms.denial.limit,
      { tier: tier.tier, contention: holdTerms.contention, hold_weight: holdTerms.weight,
        ...(tier.tier === "unsigned"
          ? { hint: "Unsigned quote requests have a smaller hold budget; sign the quote request (agent_signing_key + quote_request, see discovery policies.abuse_policy) for the signed tier." }
          : {}) });
  }
  if (quotes.size >= STATE_CAPS.quotes) {
    return stateCapacityExceeded(res, "quotes", STATE_CAPS.quotes);
  }
  const shippingRegion = String(params.shipping_region ?? "CA").toUpperCase();
  const shippingMethod = typeof params.shipping_method === "string" && Object.hasOwn(SHIPPING_MINOR, params.shipping_method)
    ? params.shipping_method : "standard";
  const paymentPlan = params.payment_plan === "deposit" ? "deposit" : "full";

  const lineItems = items.map(({ sku, quantity }) => {
    const p = bySku.get(sku);
    return { description: p.name, quantity, unit_amount: money(p.price_minor), amount: money(p.price_minor * quantity) };
  });
  const subtotal = lineItems.reduce((sum, li) => sum + li.amount.amount_minor, 0);
  const shipping =
    shippingMethod === "standard" && subtotal >= FREE_SHIPPING_THRESHOLD_MINOR ? 0 : SHIPPING_MINOR[shippingMethod];
  const taxBps = Object.hasOwn(TAX_BPS, shippingRegion) ? TAX_BPS[shippingRegion] : DEFAULT_TAX_BPS;
  const tax = Math.round((subtotal * taxBps) / 10000);
  lineItems.push({
    description: shipping === 0 && shippingMethod === "standard" ? "Shipping (standard, free over $150)" : `Shipping (${shippingMethod.replace("_", " ")})`,
    quantity: 1,
    unit_amount: money(shipping),
    amount: money(shipping),
  });
  lineItems.push({
    description: `Sales tax (${shippingRegion} ${(taxBps / 100).toFixed(2)}%)`,
    quantity: 1,
    unit_amount: money(tax),
    amount: money(tax),
  });
  const total = subtotal + shipping + tax;
  const depositDue = paymentPlan === "deposit" ? Math.round(total * 0.3) : total;

  const now = Date.now();
  const quote = {
    protocol_version: PROTOCOL_VERSION,
    quote_id: randomUUID(),
    capability_id: "product.order",
    ...capabilityBinding("product.order"),
    business: businessRef,
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + holdTerms.ttlMs).toISOString(),
    parameters: { items, shipping_region: shippingRegion, shipping_method: shippingMethod, payment_plan: paymentPlan },
    price: money(total),
    line_items: lineItems,
    taxes_included: false,
    terms: {
      summary:
        `${items.map((i) => `${i.quantity} × ${bySku.get(i.sku).name}`).join(", ")} — ` +
        `$${(total / 100).toFixed(2)} total including shipping and ${shippingRegion} tax. ` +
        (paymentPlan === "deposit"
          ? `$${(depositDue / 100).toFixed(2)} deposit (30%) charged on order, $${((total - depositDue) / 100).toFixed(2)} balance on fulfillment; never more than the total.`
          : "Charged in full on order.") +
        " Ships within 3 business days. Inventory is held until this quote expires.",
      cancellation_policy: CANCELLATION_POLICY,
      cancellation_deadline: new Date(now + 3 * 86400_000).toISOString(),
      refund_policy: REFUND_POLICY,
      terms_url: `${ORIGIN}/terms`,
    },
    hold: { hold_id: `hold_${randomUUID()}`, expires_at: new Date(now + holdTerms.ttlMs).toISOString() },
    data_required: DATA_REQUIRED_ORDER,
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(total), // the cap is the whole deal, even on the deposit plan
      timing: paymentPlan === "deposit" ? "deposit_then_balance" : "on_execute",
      // Core structured charge split (cycle 18): the extension copy
      // below is descriptive only; execute charges from core terms.
      amount_due_on_execute: money(depositDue),
      balance_due_on_fulfillment: money(total - depositDue),
    },
    approval_requirement: "user_approval",
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.example": {
        subtotal: money(subtotal),
        shipping: money(shipping),
        tax: money(tax),
        amount_due_on_execute: money(depositDue),
        balance_due_on_fulfillment: money(total - depositDue),
      },
    },
  };
  quote.commitment_hash = commitmentHash(quote);
  const signed = signDoc(quote);
  // Persist before committing: a failed append holds no inventory.
  if (!persistMutation(res, { v: 1, type: "quote", quote: signed,
    ...(tier.agentKeyHash ? { owner_agent_key_hash: tier.agentKeyHash } : {}) })) return;
  quotes.set(signed.quote_id, signed); // issuing the quote holds the inventory
  quoteOwnerIp.set(signed.quote_id, ip);
  if (tier.agentKeyHash) quoteOwnerAgent.set(signed.quote_id, tier.agentKeyHash);
  send(res, 200, signed);
}

// ---------------------------------------------------------------- approve
async function handleApprove(req, res) {
  const body = await readJson(req);
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (Date.parse(quote.expires_at) < Date.now()) {
    emitQuoteExpired(quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Schema + consent validation (hash binding, replay, expiry, scope,
  // data minimization, payment binding). Nothing is recorded on failure.
  const issue = validateApproval(body, quote);
  if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
  // Agent key carried in the reference-profile extension (production
  // deployments resolve platform keys from the platform's discovery doc).
  const agentKey = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key ?? {})
    : {};
  if (
    !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
    typeof agentKey.public_key !== "string" ||
    body.signature?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  // Grant binding (approval grant_id + payment_authorization.grant_id):
  // the grant must be active/unexpired, belong to the approver, be bound
  // to this agent key, and cover the capability, its required scopes,
  // the consented data fields, and the spending cap. Checked only after
  // the signature verifies, so grant state is never probed unsigned.
  const payment = isPlainObject(body.payment_authorization) ? body.payment_authorization : null;
  const grantIssue = validateApprovalGrant({
    grantId: body.grant_id ?? null,
    paymentGrantId: payment?.grant_id ?? null,
    hasPayment: payment !== null,
    approver: body.approver,
    agentPublicKey: agentKey.public_key,
    capabilityId: body.capability_id,
    dataFieldsConsented: body.scope?.data_fields_consented,
    payment,
    quote,
  });
  if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
  if (payment && voidedPaymentAuthorizations.has(payment.authorization_id)) {
    return fail(res, 402, "payment", "payment_authorization_voided",
      "This payment authorization was voided by a grant revocation and cannot be reused.");
  }
  if (agentRateLimited(req, res, agentKey.public_key)) return;
  sweepState();
  if (approvals.size >= STATE_CAPS.approvals) {
    return stateCapacityExceeded(res, "approvals", STATE_CAPS.approvals);
  }
  // Persist before committing: a failed append records no approval/nonce.
  if (!persistMutation(res, { v: 1, type: "approval", approval: body })) return;
  approvals.set(String(body.approval_id), body);
  approvalNonces.add(String(body.nonce));
  approvalByQuote.set(quote.quote_id, String(body.approval_id));
  send(res, 200, body); // recorded approval returned as-is; signature is the approver's
}

// ---------------------------------------------------------------- execute
async function handleExecute(req, res) {
  const body = await readJson(req);
  // Cycle 18: execute is commitment-class. Version first, then a
  // closed envelope — unknown price/timing fields (tip, partial
  // capture) are refused, never silently dropped, and a refused
  // execute consumes neither approval nor idempotency key.
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  for (const field of Object.keys(body)) {
    if (!["quote_id", "approval_id", "idempotency_key", "protocol_version"].includes(field)) {
      return fail(res, 400, "validation", "unknown_critical_field",
        `Unknown critical field: execute.${field}; execute unknowns are refused, not ignored.`);
    }
  }
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  // Cycle 21: under authenticated reads, execute (fresh and idempotent
  // replay alike) requires the signed owner proof; quote+approval UUID
  // possession must neither trigger the commitment nor disclose the
  // replayed receipt. Checked before replay/existence disclosure.
  if (REQUIRE_AUTHENTICATED_READS) {
    const proofApproval = approvals.get(String(body.approval_id));
    const proofIssue = signedOwnerProofIssue(req, { action: "execute",
      fields: { quote_id: String(body.quote_id), approval_id: String(body.approval_id),
        idempotency_key: idempotencyKey },
      approval: proofApproval && proofApproval.quote_id === String(body.quote_id)
        ? proofApproval : undefined,
      reuseFingerprint: sha256Hash({ action: "execute", quote_id: String(body.quote_id),
        approval_id: String(body.approval_id), idempotency_key: idempotencyKey }).value });
    if (proofIssue) return fail(res, proofIssue.status, proofIssue.category, proofIssue.code, proofIssue.message);
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const replayQuote = quotes.get(String(body.quote_id));
  const replayApproval = approvals.get(String(body.approval_id));
  const scopedKey = replayQuote && replayApproval && replayApproval.quote_id === replayQuote.quote_id
    ? scopedIdempotencyKey(replayApproval, replayQuote.capability_id, idempotencyKey) : null;
  const prior = scopedKey ? idempotency.get(scopedKey) : undefined;
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, receipts.get(prior.receipt_id)); // replay: same receipt, no double charge/decrement
  }
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  // An approval invalidated by a grant revocation can never execute; say
  // so plainly before consumed/expiry checks (idempotent replay of an
  // already-executed approval returned its receipt above). This matters
  // when a fresh approval later executed the same quote: the invalidated
  // approval's verdict is still approval_invalidated, not already_used.
  const earlyApproval = approvals.get(String(body.approval_id));
  if (earlyApproval && earlyApproval.quote_id === quote.quote_id &&
      invalidatedApprovals.has(String(earlyApproval.approval_id))) {
    return fail(res, 403, "consent", "approval_invalidated",
      "This approval was invalidated by a grant revocation; a fresh approval is required.");
  }
  // Single-use enforcement: executed quote / consumed approval can never
  // execute again, even after cancellation restocks the inventory.
  if (quote.executed || consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) {
    emitQuoteExpired(quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  // Idempotent replay of an executed order already returned its receipt
  // above; a pending approval invalidated by a grant revocation cascade
  // can never execute. (A fresh approval may supersede it on this quote.)
  if (invalidatedApprovals.has(String(approval.approval_id))) {
    return fail(res, 403, "consent", "approval_invalidated",
      "This approval was invalidated by a grant revocation; a fresh approval is required.");
  }
  if (Date.parse(approval.expires_at) < Date.now()) {
    return fail(res, 410, "consent", "approval_expired", "Approval has expired.");
  }
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(approval.approval_method)) {
    return fail(res, 403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  sweepState();
  if (receipts.size >= STATE_CAPS.receipts) {
    return stateCapacityExceeded(res, "receipts", STATE_CAPS.receipts);
  }
  // Re-check the bound grant at execute time: still active/unexpired,
  // still covering capability/scopes/data fields, and the quote still
  // fits the spending cap excluding this approval's own reservation.
  const approvalAgentKey = isPlainObject(approval.extensions)
    ? (approval.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key ?? {})
    : {};
  const approvalPayment = isPlainObject(approval.payment_authorization)
    ? approval.payment_authorization : null;
  const grantIssue = validateApprovalGrant({
    grantId: approval.grant_id ?? null,
    paymentGrantId: approvalPayment?.grant_id ?? null,
    hasPayment: approvalPayment !== null,
    approver: approval.approver,
    agentPublicKey: approvalAgentKey.public_key,
    capabilityId: approval.capability_id ?? quote.capability_id,
    dataFieldsConsented: approval.scope?.data_fields_consented,
    payment: approvalPayment,
    quote,
    excludeApprovalId: String(approval.approval_id),
  });
  if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
  if (approvalPayment && voidedPaymentAuthorizations.has(approvalPayment.authorization_id)) {
    return fail(res, 402, "payment", "payment_authorization_voided",
      "This payment authorization was voided by a grant revocation and cannot be executed.");
  }
  const payment = approval.payment_authorization ?? {};
  // Cap equality re-checked at execute (legacy/crafted approvals included):
  // canonical cap = quote payment amount_cap; scope and payment caps must
  // equal it exactly, and the approval must name this business.
  const cap = canonicalCap(quote);
  if (!cap || cap.currency !== quote.price.currency || cap.amount_minor < quote.price.amount_minor) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  const businessIssue = businessRefIssue(approval.business, quote.business?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return fail(res, businessIssue.status, businessIssue.category, businessIssue.code, businessIssue.message);
  if (!moneyEqual(approval.scope?.max_amount, cap)) {
    return fail(res, 403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const expectedPurpose = quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
  const offeredMethods = Array.isArray(quote.payment?.methods) ? quote.payment.methods : [];
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
      payment.status !== "authorized" ||
      !PAYMENT_PURPOSES.has(payment.purpose) || payment.purpose !== expectedPurpose ||
      (quote.payment?.required === true && !offeredMethods.includes(payment.method)) ||
      !(Date.parse(payment.valid_until ?? "") > Date.now()) ||
      Date.parse(payment.valid_until ?? "") > Date.parse(approval.expires_at) ||
      Date.parse(payment.valid_until ?? "") > Date.parse(quote.expires_at)) {
    return fail(res, 402, "payment", "payment_authorization_invalid",
      "Payment authorization must claim authorized status, be bound to the commitment hash, and carry a valid purpose/valid_until.");
  }
  if (!moneyEqual(payment.amount_cap, cap)) {
    return fail(res, 402, "payment", "cap_mismatch",
      "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const ext = quote.extensions["io.github.jingyao1991.merchant-agent-protocol.example"];
  // Charge from core structured terms (cycle 18); the extension copy
  // is descriptive. Legacy persisted quotes without the core field
  // fall back to the extension value they were issued with.
  const charged = quote.payment.amount_due_on_execute ?? ext.amount_due_on_execute;
  if (!isMoney(charged) || charged.currency !== cap.currency ||
      charged.amount_minor > cap.amount_minor) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Quote payment.amount_due_on_execute must be money within the amount_cap.");
  }
  const receiptId = randomUUID();
  const orderReference = `MO-${randomUUID().slice(0, 8).toUpperCase()}`;
  const executedAt = new Date();
  const estimatedShipDate = new Date(executedAt.getTime() + 3 * 86400_000).toISOString().slice(0, 10);
  const receipt = signDoc({
    protocol_version: PROTOCOL_VERSION,
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    ...(typeof payment.authorization_id === "string" && payment.authorization_id
      ? { payment_authorization_id: payment.authorization_id } : {}),
    capability_id: "product.order",
    business: businessRef,
    commitment_hash: quote.commitment_hash,
    status: "completed",
    executed_at: executedAt.toISOString(),
    idempotency_key: idempotencyKey,
    outcome: {
      summary: `Order ${orderReference} confirmed: ${quote.parameters.items.map((i) => `${i.quantity} × ${bySku.get(i.sku).name}`).join(", ")}. Ships by ${estimatedShipDate}.`,
      details: {
        order_reference: orderReference,
        items: quote.parameters.items,
        shipping_method: quote.parameters.shipping_method,
        shipping_region: quote.parameters.shipping_region,
        // Shipping address values are released by the PA after approval and
        // never appear in the signed quote; only whether they were provided.
        shipping_address_provided: Boolean(body.shipping_address),
        estimated_ship_date: estimatedShipDate,
        order_total: quote.price,
        amount_charged_now: charged,
        balance_due_on_fulfillment: ext.balance_due_on_fulfillment,
      },
    },
    amount_charged: charged,
    line_items: quote.line_items,
    references: {
      business_reference: orderReference,
      payment_reference: String(payment.authorization_id ?? ""),
      confirmation_code: orderReference,
    },
    terms_snapshot: { cancellation_policy: CANCELLATION_POLICY, refund_policy: REFUND_POLICY, terms_url: `${ORIGIN}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${ORIGIN}/merchant-agent-protocol/actions/dispute`,
    },
    support: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
  });
  const order = { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate };
  const events = buildEvents([
    { eventType: "quote.issued", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { price: quote.price } },
    { eventType: "approval.recorded", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { approval_id: approval.approval_id } },
    { eventType: "execution.completed", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { status: "processing", order_reference: orderReference } },
    { eventType: "payment.captured", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { amount: charged, payment_ref: String(payment.authorization_id ?? "") } },
    { eventType: "receipt.issued", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { receipt_id: receiptId, status: "completed" } },
  ], receiptId);
  // One transaction line carries the whole execution (inventory decrement,
  // consumed approval, receipt, order, idempotency, events). Persist
  // before committing any of it: a failed append is a 500 and the quote
  // stays unexecuted, so the client can retry the same execute safely.
  if (!persistMutation(res, {
    v: 1, type: "execution",
    quote_id: quote.quote_id,
    approval_id: String(approval.approval_id),
    items: quote.parameters.items,
    receipt, order, events,
    idempotency: { key: scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
      payload_hash: payloadHash, receipt_id: receiptId },
  })) return;
  // The quote held the inventory; converting the hold cannot oversell.
  for (const { sku, quantity } of quote.parameters.items) bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  consumedApprovals.add(String(approval.approval_id));
  receipts.set(receiptId, receipt);
  orders.set(receiptId, order);
  idempotency.set(scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
    { payload_hash: payloadHash, receipt_id: receiptId });
  commitEvents(receiptId, events);
  enqueueEventDeliveries(events, receiptId); // async; never blocks/fails execute
  send(res, 201, receipt);
}

// ----------------------------------------------------------------- cancel
async function handleCancel(req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = receipts.get(String(body.receipt_id));
  const existing = receipt ? cancellations.get(receipt.receipt_id) : undefined;
  // Cycle 20: ownership proof before existence disclosure — a dummy
  // receipt makes unknown and not-yours indistinguishable.
  const ownership = receiptOwnershipIssue(body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "cancel", !!existing);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt || !orders.has(String(body.receipt_id))) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
  if (existing) {
    if (ownership.nonceKey) {
      receiptRequestNonces.set(ownership.nonceKey,
        { action: "cancel", receipt_id: String(receipt.receipt_id) });
    }
    return send(res, 200, existing); // idempotent
  }
  const order = orders.get(receipt.receipt_id);
  const executedAt = new Date();
  const cancelApproval = approvals.get(String(receipt.approval_id));
  const cancelPaymentAuthId =
    typeof cancelApproval?.payment_authorization?.authorization_id === "string"
      ? cancelApproval.payment_authorization.authorization_id
      : (typeof receipt.payment_authorization_id === "string" ? receipt.payment_authorization_id : undefined);
  const cancellation = signDoc({
    protocol_version: PROTOCOL_VERSION,
    receipt_id: randomUUID(),
    quote_id: receipt.quote_id,
    approval_id: receipt.approval_id,
    ...(cancelPaymentAuthId ? { payment_authorization_id: cancelPaymentAuthId } : {}),
    capability_id: "product.order",
    business: businessRef,
    commitment_hash: receipt.commitment_hash,
    status: "cancelled",
    executed_at: executedAt.toISOString(),
    idempotency_key: String(body.idempotency_key ?? `cancel_${receipt.receipt_id}`),
    outcome: {
      summary: `Order ${receipt.references.business_reference} cancelled before shipment; $${(receipt.amount_charged.amount_minor / 100).toFixed(2)} refunded to the original payment method.`,
      details: { cancels_receipt_id: receipt.receipt_id, refund: receipt.amount_charged, restocked: order.items },
    },
    amount_charged: money(0),
    references: receipt.references,
    terms_snapshot: { cancellation_policy: CANCELLATION_POLICY, refund_policy: REFUND_POLICY, terms_url: `${ORIGIN}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${ORIGIN}/merchant-agent-protocol/actions/dispute`,
    },
    support: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
  });
  const events = buildEvents([
    { eventType: "cancellation.completed", subject: { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
      payload: { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled", refund: receipt.amount_charged } },
    { eventType: "refund.issued", subject: { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
      payload: { refund: receipt.amount_charged } },
  ], receipt.receipt_id);
  // One transaction line carries the whole cancellation (restock, order
  // status, cancellation receipt, events). Persist before committing: a
  // failed append is a 500 and the order stays uncancelled/unrestocked.
  if (!persistMutation(res, {
    v: 1, type: "cancellation",
    order_receipt_id: receipt.receipt_id,
    items: order.items,
    cancellation, events,
  })) return;
  for (const { sku, quantity } of order.items) bySku.get(sku).inventory += quantity; // restock
  order.status = "cancelled";
  cancellations.set(receipt.receipt_id, cancellation);
  receipts.set(cancellation.receipt_id, cancellation);
  if (ownership.nonceKey) {
    receiptRequestNonces.set(ownership.nonceKey,
      { action: "cancel", receipt_id: String(receipt.receipt_id) });
  }
  commitEvents(receipt.receipt_id, events);
  enqueueEventDeliveries(events, receipt.receipt_id); // subject: original receipt
  send(res, 201, cancellation);
}

// --------------------------------------------------------- dispute/support
const DISPUTE_REASONS = new Set(["not_as_quoted", "not_fulfilled", "charged_incorrectly", "cancellation_refused", "data_misuse", "unauthorized", "other"]);
async function handleDispute(req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = receipts.get(String(body.receipt_id));
  const disputeKey = String(body.idempotency_key ?? `dispute_${String(body.receipt_id)}`);
  const existingDispute = receipt ? disputes.get(String(receipt.receipt_id)) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy receipt).
  const ownership = receiptOwnershipIssue(body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "dispute",
    !!existingDispute && existingDispute.idempotency_key === disputeKey);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const quote = quotes.get(String(receipt.quote_id));
  const approval = approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  if (ownership.nonceKey) {
    receiptRequestNonces.set(ownership.nonceKey,
      { action: "dispute", receipt_id: String(receipt.receipt_id) });
  }
  if (existingDispute) {
    if (existingDispute.idempotency_key === disputeKey) return send(res, 200, existingDispute.bundle);
    return fail(res, 409, "validation", "dispute_already_open",
      "A dispute is already open for this receipt; a second dispute (new idempotency_key) is refused.");
  }
  const { executed: _held, ...quoteEvidence } = quote;
  const discovery = discoveryDoc();
  // Claim net of refund already issued (no re-claiming refunded money).
  const refundedMinor = cancellations.get(String(receipt.receipt_id))
    ?.outcome?.details?.refund?.amount_minor ?? 0;
  const claimAmount = { amount_minor: Math.max(0,
    receipt.amount_charged.amount_minor - refundedMinor),
    currency: receipt.amount_charged.currency };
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
      quote: quoteEvidence,
      approval,
      receipt,
      ...(isPlainObject(approval.payment_authorization)
        ? { payment_authorization: approval.payment_authorization } : {}),
      lifecycle_events: eventsByReceipt.get(receipt.receipt_id) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  };
  disputes.set(String(receipt.receipt_id), { idempotency_key: disputeKey, bundle });
  send(res, 201, bundle);
}

async function handleSupport(req, res) {
  const body = await readJson(req);
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message must be at most 4000 characters.");
  if (!message) return fail(res, 400, "validation", "invalid_message", "message is required.");
  const wantsHuman = /\b(human|person|damage|custom|complaint)\b/i.test(message);
  send(res, 201, {
    ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
    status: wantsHuman ? "pending_human" : "open",
    participant: { kind: "ai_agent", role: "business_agent", display_name: "Studio assistant", disclosure: "AI assistant for Maren & Oak" },
    handoff: wantsHuman
      ? { state: "requested", from_kind: "ai_agent", to_kind: "human", reason: "User request or sensitive topic", human_fallback_url: `${ORIGIN}/support` }
      : { state: "offered", from_kind: "ai_agent", to_kind: "human", human_fallback_url: `${ORIGIN}/support` },
    message: "I'm an AI assistant for Maren & Oak" + (wantsHuman ? " and I've handed this to Maren personally." : "; Maren can join this thread on request."),
    reply:
      `Thanks for writing to Maren & Oak. ` +
      // Cycle-18 privacy: support is unauthenticated, so it must not
      // confirm a receipt exists or disclose order status/ship date
      // (that bypassed authenticated receipt/status reads). Status is
      // available via the signed receipt/status read for the owner.
      (body.receipt_id
        ? "For order status, use the authenticated receipt/status read for that receipt. "
        : "") +
      "The studio agent has your message; Maren personally reads anything about damage or custom work. " +
      "Note: conversation can't change an order — changes go through a new quote you approve.",
    human_fallback: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
  });
}

// -------------------------------------------------------------- storefront
const storefrontHtml = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "storefront.html"), "utf8");

// ------------------------------------------------------------------ routes
// --- Cycle-4 state eviction ----------------------------------------------
// TTL sweep over every unbounded map. Invariants:
//   * a live commitment is never evicted: unexpired quotes, unconsumed
//     unexpired approvals, active/pending subscriptions, pending
//     deliveries, active grants;
//   * receipts + idempotency + executed/consumed markers are retained for
//     RECEIPT_RETENTION_MS (idempotent replay and dispute evidence depend
//     on them); only past retention do they go, together;
//   * approval/subscription nonces die with their record, which is only
//     evicted after the signed request that carried the nonce is itself
//     expired beyond replay usefulness;
//   * lifecycle events are bounded indirectly (finite events per receipt/
//     grant, both capped) and evict with their receipt/grant, so replay
//     gap detection over retained events stays exact.
// Eviction is in-memory; the JSONL log is bounded by MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES,
// replay rehydrates then re-sweeps, and cycle-5 snapshot compaction folds
// the swept state into the next snapshot (the snapshot carries
// eventSequence explicitly, so sequence validation stays exact).
let lastSweepAt = 0;
function sweepState(force = false) {
  const now = Date.now();
  if (!force && now - lastSweepAt < 250) return; // opportunistic calls are cheap
  lastSweepAt = now;
  emitExpiredQuotes(now); // before any quote eviction below
  for (const limiter of ALL_LIMITERS) limiter.prune();
  for (const [nonceKey, seen] of receiptReadNonces) {
    const at = isPlainObject(seen) ? seen.at : seen;
    if (typeof at !== "number" || now - at > 10 * 60_000) receiptReadNonces.delete(nonceKey);
  }
  // Receipts past retention, with everything that exists only for them.
  for (const [receiptId, receipt] of receipts) {
    const issuedMs = Date.parse(String(receipt.issued_at ?? receipt.executed_at ?? ""));
    if (!Number.isFinite(issuedMs) || now - issuedMs <= RECEIPT_RETENTION_MS) continue;
    receipts.delete(receiptId);
    orders.delete(receiptId);
    cancellations.delete(receiptId);
    eventsByReceipt.delete(receiptId);
    for (const [key, entry] of idempotency) {
      if (entry.receipt_id === receiptId) idempotency.delete(key);
    }
  }
  const receiptApprovalIds = new Set(
    [...receipts.values()].map((r) => String(r.approval_id)));
  // Approvals: unconsumed + expired past grace, or consumed whose receipt
  // has been evicted above. Nonce + quote binding go with the record.
  for (const [approvalId, approval] of approvals) {
    const expiresMs = Date.parse(String(approval.expires_at));
    const consumed = consumedApprovals.has(approvalId);
    const receiptGone = consumed && !receiptApprovalIds.has(approvalId);
    if (!receiptGone && (consumed || !Number.isFinite(expiresMs) ||
        now - expiresMs <= APPROVAL_RETENTION_MS)) continue;
    approvals.delete(approvalId);
    approvalNonces.delete(String(approval.nonce));
    if (approvalByQuote.get(String(approval.quote_id)) === approvalId) {
      approvalByQuote.delete(String(approval.quote_id));
    }
    consumedApprovals.delete(approvalId);
    invalidatedApprovals.delete(approvalId);
    const payment = isPlainObject(approval.payment_authorization) ? approval.payment_authorization : undefined;
    if (typeof payment?.authorization_id === "string") {
      voidedPaymentAuthorizations.delete(payment.authorization_id);
    }
  }
  // Quotes: expired past grace with no retained approval and not executed
  // (executed quotes go once their receipt/approval are gone).
  for (const [quoteId, quote] of quotes) {
    const expiresMs = Date.parse(String(quote.expires_at));
    if (!Number.isFinite(expiresMs) || now - expiresMs <= QUOTE_RETENTION_MS) continue;
    if (approvalByQuote.has(quoteId)) continue;
    quotes.delete(quoteId);
    quoteOwnerIp.delete(quoteId);
    if (!eventsByQuote.has(quoteId)) quoteOwnerAgent.delete(quoteId); // cycle 21: binding outlives quote while events retained
  }
  for (const quoteId of quoteOwnerIp.keys()) {
    const quote = quotes.get(quoteId);
    if (!quote || quote.executed ||
        Date.parse(String(quote.expires_at)) <= now) {
      quoteOwnerIp.delete(quoteId); // owner-agent binding retained (cycle 21)
    }
  }
  // Subscriptions: deleted / challenge_failed / expired past retention.
  // Active and pending (in-challenge) are live and never evicted.
  for (const [subId, sub] of eventSubscriptions) {
    const expired = Date.parse(sub.expires_at) <= now;
    const terminal = sub.status === "deleted" || sub.status === "challenge_failed" || expired;
    if (!terminal) continue; // active/pending unexpired: live, never evicted
    const sinceMs = sub.status === "active" || sub.status === "pending"
      ? Date.parse(sub.expires_at) : Date.parse(sub.created_at);
    if (now - sinceMs <= SUBSCRIPTION_RETENTION_MS) continue;
    eventSubscriptions.delete(subId);
    subscriptionNonces.delete(sub.nonce);
    for (const [deliveryId, timer] of deliveryTimers) {
      if (eventDeliveries.get(deliveryId)?.subscription_id === subId) {
        clearTimeout(timer);
        deliveryTimers.delete(deliveryId);
      }
    }
    for (const [deliveryId, delivery] of eventDeliveries) {
      if (delivery.subscription_id === subId && delivery.status !== "pending") {
        eventDeliveries.delete(deliveryId);
      }
    }
  }
  // Deliveries: terminal past event retention; pending never.
  if (EVENT_RETENTION_MS > 0) {
    for (const [deliveryId, delivery] of eventDeliveries) {
      if (delivery.status === "pending") continue;
      const updatedMs = Date.parse(delivery.updated_at);
      if (Number.isFinite(updatedMs) && now - updatedMs > EVENT_RETENTION_MS) {
        eventDeliveries.delete(deliveryId);
      }
    }
  }
  // Grants: revoked/expired past retention, with their events.
  for (const [grantId, grant] of grants) {
    const terminalMs = grant.status === "revoked"
      ? Date.parse(String(grant.revoked_at ?? grant.expires_at))
      : Date.parse(grant.expires_at);
    if (grant.status === "active" && Date.parse(grant.expires_at) > now) continue;
    if (!Number.isFinite(terminalMs) || now - terminalMs <= GRANT_RETENTION_MS) continue;
    grants.delete(grantId);
    eventsByGrant.delete(grantId);
  }
  // Quote/subscription-subject events: retained for the event-retention
  // window (replay), then evicted once their subject record is gone or
  // terminal — the persisted record remains the exactly-once marker in
  // the log, and a gone quote can never be re-emitted.
  if (EVENT_RETENTION_MS > 0) {
    for (const [quoteId, events] of eventsByQuote) {
      const quote = quotes.get(quoteId);
      if (quote && !quote.executed) continue;
      if (events.every((e) => now - Date.parse(e.occurred_at) > EVENT_RETENTION_MS)) {
        eventsByQuote.delete(quoteId);
        if (!quotes.has(quoteId)) quoteOwnerAgent.delete(quoteId);
      }
    }
    for (const [subId, events] of eventsBySubscription) {
      const sub = eventSubscriptions.get(subId);
      if (sub && sub.status !== "deleted") continue;
      if (events.every((e) => now - Date.parse(e.occurred_at) > EVENT_RETENTION_MS)) {
        eventsBySubscription.delete(subId);
      }
    }
  }
}
if (STATE_SWEEP_INTERVAL_MS > 0) {
  const sweepTimer = setInterval(() => {
    try { sweepState(true); } catch (err) {
      console.error(`[seller] state sweep failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }, STATE_SWEEP_INTERVAL_MS);
  sweepTimer.unref?.();
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/status\/(.+)$/);
  const subscriptionMatch = url.pathname.match(/^\/merchant-agent-protocol\/events\/subscriptions\/([^/]+)$/);
  const subscriptionRenewMatch = url.pathname.match(/^\/merchant-agent-protocol\/events\/subscriptions\/([^/]+)\/renew$/);
  const grantAuditMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)\/audit$/);
  const grantRevokeMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)\/revoke$/);
  const grantMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)$/);
  void (async () => {
    try {
      if (inboundRateLimited(req, res, url.pathname)) return;
      if (!negotiateExtensions(req, res)) return;
      if (route === "GET /") return send(res, 200, storefrontHtml, "text/html; charset=utf-8");
      if (route === "GET /api/products") return send(res, 200, { products: catalog.map(publicProduct) });
      if (route === "GET /.well-known/merchant-agent-protocol.json") return send(res, 200, discoveryDoc());
      if (route === "GET /merchant-agent-protocol/capabilities") return send(res, 200, capabilities());
      // Read-bucket rate limited like every GET (inboundRateLimited above).
      if (route === "GET /merchant-agent-protocol/openapi.json") return send(res, 200, openApiDoc());
      if (route === "GET /merchant-agent-protocol/events") return handleEventReplay(req, res, url,
        [...eventsByReceipt.values(), ...eventsByGrant.values(),
         ...eventsByQuote.values(), ...eventsBySubscription.values()].flat(),
        (id) => receipts.has(id));
      if (route === "POST /merchant-agent-protocol/grants") return await handleCreateGrant(req, res);
      if (route === "GET /merchant-agent-protocol/grants") return handleListGrants(req, res, url);
      if (req.method === "GET" && grantAuditMatch) {
        return handleGrantAudit(req, res, decodeURIComponent(grantAuditMatch[1]));
      }
      if (req.method === "POST" && grantRevokeMatch) {
        return await handleRevokeGrant(req, res, decodeURIComponent(grantRevokeMatch[1]));
      }
      if (req.method === "DELETE" && grantMatch) {
        return await handleRevokeGrant(req, res, decodeURIComponent(grantMatch[1]));
      }
      if (route === "POST /merchant-agent-protocol/events/subscriptions") return await handleCreateSubscription(req, res);
      if (route === "GET /merchant-agent-protocol/events/subscriptions") return handleListSubscriptions(req, res, url);
      if (req.method === "POST" && subscriptionRenewMatch) {
        return await handleRenewSubscription(req, res, decodeURIComponent(subscriptionRenewMatch[1]));
      }
      if (req.method === "DELETE" && subscriptionMatch) {
        return handleDeleteSubscription(req, res, decodeURIComponent(subscriptionMatch[1]));
      }
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "POST /merchant-agent-protocol/actions/search") return await handleSearch(req, res);
      if (route === "POST /merchant-agent-protocol/actions/quote") return await handleQuote(req, res);
      if (route === "POST /merchant-agent-protocol/actions/approve") return await handleApprove(req, res);
      if (route === "POST /merchant-agent-protocol/actions/execute") return await handleExecute(req, res);
      if (route === "POST /merchant-agent-protocol/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /merchant-agent-protocol/actions/dispute") return await handleDispute(req, res);
      if (route === "POST /merchant-agent-protocol/actions/support") return await handleSupport(req, res);
      if (req.method === "GET" && receiptMatch) {
        const receipt = receipts.get(decodeURIComponent(receiptMatch[1]));
        const readIssue = authenticatedReadIssue(req, receipt, "receipt.read", approvals);
        if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, undefined, NO_STORE_HEADERS);
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.", undefined, undefined, NO_STORE_HEADERS);
        return send(res, 200, receipt, "application/json", NO_STORE_HEADERS);
      }
      if (req.method === "GET" && statusMatch) {
        const id = decodeURIComponent(statusMatch[1]);
        const receipt = receipts.get(id);
        const readIssue = authenticatedReadIssue(req, receipt, "status.read", approvals);
        if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, undefined, NO_STORE_HEADERS);
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.", undefined, undefined, NO_STORE_HEADERS);
        const order = orders.get(id);
        return send(res, 200, {
          receipt_id: id,
          // status mirrors the receipt (transaction state); order_status is fulfillment.
          status: cancellations.has(id) ? "cancelled" : receipt.status,
          order_status: order?.status,
          order_reference: receipt.references?.business_reference,
          estimated_ship_date: order?.estimated_ship_date,
          outcome: receipt.outcome,
          lifecycle_events: eventsByReceipt.get(id) ?? [],
          last_sequence: (eventsByReceipt.get(id) ?? []).at(-1)?.sequence ?? null,
        }, "application/json", NO_STORE_HEADERS);
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      if (err instanceof StateCapacityError) return stateCapacityExceeded(res, err.resource, err.limit);
      console.error(`[internal_error] ${err instanceof Error ? err.message : err}`);
      return fail(res, 500, "business_fault", "internal_error", "Internal error; quote the correlation_id when reporting this.");
    }
  })();
});

// Resume subscription deliveries (and crash-recovery scan) before serving.
resumeEventSubscriptions();
sweepState(true); // evict replayed records already past retention

server.listen(PORT, HOST, () => {
  console.log(`Maren & Oak (independent seller example) listening on http://${displayHost}:${server.address().port}`);
  console.log(`Storefront (humans):  http://${displayHost}:${server.address().port}/`);
  console.log(`Discovery (agents):   http://${displayHost}:${server.address().port}/.well-known/merchant-agent-protocol.json`);
});
