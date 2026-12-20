// Maren & Oak — an independent seller's website + Business Agent.
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// One process serves both audiences from the same catalog/inventory:
//   Humans:  GET  /                                  storefront (storefront.html)
//            GET  /api/products                      catalog JSON for the storefront
//   Agents:  GET  /.well-known/business-agent.json   signed BAP discovery (L1)
//            GET  /bap/capabilities                  typed capabilities     (L2)
//            POST /bap/actions/search                product.search
//            POST /bap/actions/quote                 signed binding quote   (L2)
//            POST /bap/actions/approve               hash-bound approval    (L2)
//            POST /bap/actions/execute               idempotent order       (L3)
//            GET  /bap/actions/receipts/:id          signed receipt         (L3)
//            GET  /bap/actions/status/:receiptId     order status + events  (L4)
//            POST /bap/actions/cancel                cancel + refund        (L4)
//            POST /bap/actions/dispute               evidence bundle        (L4)
//            POST /bap/actions/support               support ticket         (L4)
//            POST /bap/events/subscriptions          PA event subscription  (L4)
//            GET  /bap/events/subscriptions          list subscriptions     (L4)
//            POST /bap/events/subscriptions/:id/renew  renew (+re-challenge)
//            DELETE /bap/events/subscriptions/:id    delete subscription
//            GET  /bap/events                        event replay (§8)
//
// Wire shapes follow the normative schemas in ../../schemas/.
//
// State is in-memory by default. Set BAP_STATE_FILE=/path/to/state.jsonl
// for durable persistence: an append-only JSONL store where every
// mutation (quote, approval, execution, cancellation) is written as one
// transaction line and fsynced BEFORE the success response, so a failed
// append is a 500 with no state change. On startup the log is replayed to
// rebuild quotes (incl. the executed flag), approvals/nonces, consumed
// approvals, receipts, orders, cancellations, idempotency keys, lifecycle
// events, event subscriptions/deliveries (pending deliveries resume), and
// catalog inventory (execution decrements / cancellation restocks applied
// exactly once). The signing key is persisted as PKCS8
// PEM in the first ("meta") record and reused across restarts; the file
// is created 0600 and must be protected like a private key. A torn or
// partial final line (crash mid-append) is truncated on startup before
// any new appends; a corrupt non-final line fails startup rather than
// silently dropping committed transactions. Single-process only: never
// run two servers against one state file.
//
// Signing keys otherwise persist via BAP_KEY_FILE / BAP_PRIVATE_KEY_PEM
// (docs/KEY-CUSTODY.md); without state file or either of those, an
// ephemeral dev key is used. Explicit key custody (env/file) takes
// precedence over the state-file meta key for signing/discovery. Serve
// behind HTTPS on the seller's domain.
import { createServer } from "node:http";
import {
  chmodSync, closeSync, existsSync, fchmodSync, fsyncSync, fstatSync,
  ftruncateSync, mkdirSync, openSync, readFileSync, renameSync, statSync,
  writeFileSync, writeSync,
} from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, timingSafeEqual, verify } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PORT = Number(process.env.PORT ?? 8791);
const PROTOCOL_VERSION = "0.1";
const DOMAIN = "marenandoak.example.com";
const LEGAL_NAME = "Maren & Oak Studio LLC (example)";
const ORIGIN = `https://${DOMAIN}`; // canonical URLs in signed docs (schemas require https)
// BAP_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL instance to exercise quote expiry); default 15 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.BAP_QUOTE_TTL_MS ?? 15 * 60 * 1000) || 15 * 60 * 1000);
const MAX_BODY_BYTES = 256 * 1024;
// BAP_STATE_FILE enables the append-only JSONL persistence described in
// the header; unset (or empty) keeps the original in-memory behavior.
const STATE_FILE = process.env.BAP_STATE_FILE || null;
const CANCELLATION_POLICY =
  "Free cancellation with a full refund until the order ships (usually within 3 business days). " +
  "After delivery, returns within 30 days; buyer pays return shipping unless the piece arrived damaged.";
const REFUND_POLICY = "Refunds go to the original payment method within 5 business days of cancellation or return receipt.";

// ---------------------------------------------------------------- catalog
// The single source of truth. The human storefront and the business agent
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
const hashesEqual = (a, b) => Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);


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
const approvals = new Map(); // approval_id -> approval as presented by the PA
const approvalNonces = new Set(); // replay protection (recorded approvals only)
const approvalByQuote = new Map(); // quote_id -> approval_id (one approval per quote)
const consumedApprovals = new Set(); // single-use: an approval executes at most once
const receipts = new Map(); // receipt_id -> signed receipt (orders + cancellations)
const orders = new Map(); // receipt_id -> {items, status, ...} fulfillment state
const cancellations = new Map(); // order receipt_id -> cancellation receipt
const idempotency = new Map(); // key -> {payload_hash, receipt_id}
const eventsByReceipt = new Map();
let eventSequence = 0;
// PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4) + webhook
// deliveries (§5). Subscription snapshots hold the management-token HASH
// only (the token itself is returned once, at registration); the optional
// subscription_secret is stored because it must be sent on every delivery.
const eventSubscriptions = new Map(); // subscription_id -> subscription snapshot
const eventDeliveries = new Map(); // delivery_id -> delivery snapshot
const subscriptionNonces = new Set(); // registration replay protection (persisted with each sub)
const subscriptionNonceReservations = new Set(); // in-flight registrations (pre-persist)
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

// ------------------------------------------------------------ persistence
// BAP_STATE_FILE append-only JSONL store (see header). One JSON object per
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
//                 management-token hash, never the token itself)
//   event_delivery     {delivery}      (snapshot upsert; carries the signed
//                 event so retries/redrive are byte-identical)
// The execution/cancellation records carry their signed lifecycle events
// and inventory deltas (items) so replay rebuilds everything atomically.
let stateNeedsNewline = false; // valid final line lacked its trailing "\n"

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
          typeof s.nonce !== "string") {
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
          !["pending", "delivered", "dead_letter"].includes(d.status) ||
          !Number.isSafeInteger(d.attempts) || d.attempts < 0 ||
          !(d.next_attempt_at === null || typeof d.next_attempt_at === "string") ||
          !(d.last_error === null || typeof d.last_error === "string") ||
          !isPlainObject(d.event) || d.event.event_id !== d.event_id) {
        throw new Error("event_delivery record must carry a delivery snapshot");
      }
      break;
    }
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
    try {
      const text = content.toString("utf8", line.start, line.end);
      if (!text.trim()) throw new Error("blank record");
      const record = JSON.parse(text);
      validateStateRecord(record);
      if (idx === 0 && record.type !== "meta") throw new Error("first record is not meta");
      if (idx > 0 && record.type === "meta") throw new Error("duplicate meta record");
      if (record.type === "meta") parsePrivateKey(record.signing_key_pkcs8_pem, "seller state file");
      records.push(record);
    } catch (err) {
      if (idx === lines.length - 1) {
        truncateStateFile(line.start);
        console.error(`[seller] truncated torn final state record at line ${idx + 1} in ${STATE_FILE}`);
        return records;
      }
      throw new Error(`BAP_STATE_FILE ${STATE_FILE}: corrupt record at line ${idx + 1}: ${err.message}`);
    }
  }
  if (lines.length > 0 && !lines[lines.length - 1].hasNewline) stateNeedsNewline = true;
  return records;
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
  const line = Buffer.from((stateNeedsNewline ? "\n" : "") + JSON.stringify(record) + "\n", "utf8");
  const fd = openSync(STATE_FILE, "a", 0o600);
  try {
    const sizeBefore = fstatSync(fd).size;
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
    fail(res, 500, "business_fault", "persistence_failed",
      `Failed to persist transaction to BAP_STATE_FILE; no state was changed. (${err.message})`);
    return false;
  }
}

function noteReplayedEvents(receiptId, events) {
  const prior = eventsByReceipt.get(receiptId) ?? [];
  prior.push(...events);
  eventsByReceipt.set(receiptId, prior);
  for (const event of events) eventSequence = Math.max(eventSequence, event.sequence + 1);
}

/** Apply one replayed record. Duplicate execution/cancellation lines are
 *  applied exactly once (inventory moves a single time). */
function replayStateRecord(record) {
  switch (record.type) {
    case "meta":
      return;
    case "quote":
      if (!quotes.has(record.quote.quote_id)) quotes.set(record.quote.quote_id, record.quote);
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
      if (!quote) throw new Error(`BAP_STATE_FILE ${STATE_FILE}: execution for unknown quote ${record.quote_id}`);
      for (const { sku, quantity } of record.items) {
        if (bySku.get(sku).inventory < quantity) {
          throw new Error(`BAP_STATE_FILE ${STATE_FILE}: execution would drive ${sku} inventory negative`);
        }
      }
      for (const { sku, quantity } of record.items) bySku.get(sku).inventory -= quantity;
      quote.executed = true;
      consumedApprovals.add(record.approval_id);
      receipts.set(receiptId, record.receipt);
      orders.set(receiptId, record.order);
      idempotency.set(record.idempotency.key, {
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
      if (!order) throw new Error(`BAP_STATE_FILE ${STATE_FILE}: cancellation for unknown order ${record.order_receipt_id}`);
      for (const { sku, quantity } of record.items) bySku.get(sku).inventory += quantity; // restock
      order.status = "cancelled";
      cancellations.set(record.order_receipt_id, record.cancellation);
      receipts.set(record.cancellation.receipt_id, record.cancellation);
      noteReplayedEvents(record.order_receipt_id, record.events);
      return;
    }
    case "event_subscription": {
      // Snapshot upsert: the last record for a subscription wins.
      const sub = record.subscription;
      eventSubscriptions.set(sub.subscription_id, sub);
      subscriptionNonces.add(sub.nonce);
      return;
    }
    case "event_delivery": {
      const delivery = record.delivery;
      eventDeliveries.set(delivery.delivery_id, delivery);
      return;
    }
  }
}

const stateRecords = STATE_FILE ? loadStateRecords() : [];
const stateMeta = stateRecords[0]?.type === "meta" ? stateRecords[0] : null;

// Signing key: explicit custody (BAP_PRIVATE_KEY_PEM / BAP_KEY_FILE) wins;
// otherwise a state file's meta key is reused across restarts, and on
// first creation the active key is persisted into the meta record.
const explicitKeyCustody = Boolean(process.env.BAP_PRIVATE_KEY_PEM || process.env.BAP_KEY_FILE);
const defaultKeyId = process.env.BAP_KEY_ID ?? "marenandoak-2026-1";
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
  keySet = loadKeySet({ file: process.env.BAP_KEY_FILE, privateKeyPem: process.env.BAP_PRIVATE_KEY_PEM,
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

function signDoc(doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: key.key_id, value, signed_at: new Date().toISOString() } };
}
function verifyDoc(doc, public_key) {
  const sig = doc?.signature;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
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

// --------------------------------------------------------------- plumbing


// --- Event replay (spec/EVENTS-AND-LIFECYCLE.md §8) -----------------------
// GET /bap/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /bap/events?since=<RFC3339>&limit=100   (cross-subject catch-up)
// Returns the same signed envelopes as status/webhook delivery, in global
// sequence order (sequences are global monotonic from 0 in this
// implementation; per-subject order is the subsequence, hash-chained via
// previous_event_hash). after_sequence is exclusive. Pagination is by
// opaque next_cursor bound to the query; pass it back as ?cursor=.
// Auth/scope (§6.4): event history is personal data. When BAP_EVENTS_TOKEN
// is set, every replay requires `Authorization: Bearer <token>` plus an
// `events.read` scope in the BAP-Scopes header. Without a token configured,
// subject-scoped replay treats the unguessable receipt_id as a capability
// (same model as status polling), but cross-subject `since` replay fails
// closed (401) — it would otherwise leak every customer's events.
// Production deployments bind this to the grant/OAuth session instead.
// Retention: events older than the window (default 30 days,
// BAP_EVENT_RETENTION_DAYS; BAP_EVENT_RETENTION_MS overrides for tests)
// are not returned; the response flags the truncation as a gap so the PA
// falls back to status polling (§9) instead of assuming completeness.
const EVENT_RETENTION_DAYS = Math.max(0, Number(process.env.BAP_EVENT_RETENTION_DAYS ?? 30) || 0);
const EVENT_RETENTION_MS = Math.max(0,
  Number(process.env.BAP_EVENT_RETENTION_MS ?? EVENT_RETENTION_DAYS * 86400_000) || 0);
const EVENTS_TOKEN = process.env.BAP_EVENTS_TOKEN || null;
function replayAuthError(req, crossSubject) {
  const scopes = String(req.headers["bap-scopes"] ?? "").split(/[,\s]+/).filter(Boolean);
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
        "Event replay requires the events.read scope (BAP-Scopes header)."];
    }
    return null;
  }
  if (crossSubject) {
    return [401, "consent", "event_replay_unauthorized",
      "Cross-subject event replay requires BAP_EVENTS_TOKEN + events.read scope; " +
      "subject-scoped replay (subject=receipt:<id>) is available without it."];
  }
  return null;
}
function handleEventReplay(req, res, url, allEvents, receiptExists) {
  const subjectParam = url.searchParams.get("subject");
  const receiptParam = url.searchParams.get("receipt_id");
  const sinceParam = url.searchParams.get("since");
  let receiptId = null;
  if (subjectParam) {
    const m = subjectParam.match(/^receipt:(.+)$/);
    if (!m) return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id>.");
    receiptId = m[1];
  } else if (receiptParam) receiptId = receiptParam;
  if (!receiptId && !sinceParam) {
    return fail(res, 400, "validation", "missing_replay_query",
      "Provide subject=receipt:<id> (optionally after_sequence) or since=<RFC3339>.");
  }
  const authError = replayAuthError(req, !receiptId);
  if (authError) return fail(res, ...authError);
  if (receiptId && !receiptExists(receiptId)) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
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
  const fingerprint = receiptId ? `receipt:${receiptId}` : `since:${new Date(sinceMs).toISOString()}`;
  const cursorParam = url.searchParams.get("cursor");
  if (cursorParam) {
    let cursor;
    try { cursor = JSON.parse(Buffer.from(cursorParam, "base64url").toString("utf8")); }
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
    (!receiptId || e.subject?.receipt_id === receiptId) &&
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
    (!receiptId || e.subject?.receipt_id === receiptId) &&
    (sinceMs === null || Date.parse(e.occurred_at) >= sinceMs));
  if (pruned.length) {
    gap = { detected: true, reason: "retention_window", scope: "global_sequence",
      missing_from_sequence: pruned[0].sequence,
      missing_to_sequence: pruned[pruned.length - 1].sequence,
      pruned_event_count: pruned.length,
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Poll status (GET /bap/actions/status/:receiptId) for authoritative state, " +
        "then resume replay from earliest_available_sequence." };
  } else if (sinceMs !== null && sinceMs < cutoffMs) {
    gap = { detected: true, reason: "retention_window", scope: "time",
      requested_since: new Date(sinceMs).toISOString(),
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Events before retained_from are no longer replayable; poll status per receipt." };
  }
  const chainLinked = page.every((e, i) => i === 0 ||
    (e.previous_event_hash?.value ?? null) === (page[i - 1].event_hash?.value ?? null) ||
    // Cross-subject pages interleave subjects; linkage is per subject.
    e.subject?.receipt_id !== page[i - 1].subject?.receipt_id);
  return send(res, 200, {
    events: page,
    count: page.length,
    has_more: hasMore,
    next_cursor: nextCursor,
    query: { subject: receiptId ? `receipt:${receiptId}` : null,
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
      also: "(subject.receipt_id, sequence)",
      guidance: "Replay returns byte-identical signed envelopes; deduplicate on event_id " +
        "(second line: subject+sequence), apply in sequence order per subject, and treat " +
        "sequence <= last_applied as already applied. A detected gap means: poll status, " +
        "mark sequences up to the fetched state applied, then resume replay.",
    },
  });
}

// Extension negotiation (spec/MUST-IGNORE-AND-VERSIONING.md): unknown
// optional extensions ignored; unknown required extensions refused.
const SUPPORTED_EXTENSIONS = ["org.businessagentprotocol.reference"];
function negotiateExtensions(req, res) {
  res.setHeader("bap-protocol-version", PROTOCOL_VERSION);
  const raw = req.headers["bap-extensions"];
  if (!raw) return true;
  const accepted = [];
  for (const part of String(raw).split(",")) {
    const [id, ...params] = part.trim().split(";").map((x) => x.trim());
    if (!id) continue;
    if (SUPPORTED_EXTENSIONS.includes(id)) { accepted.push(id); continue; }
    if (params.includes("required")) {
      fail(res, 400, "validation", "unsupported_extension",
        `Required extension ${id} is not supported. Supported: ${SUPPORTED_EXTENSIONS.join(", ")}`);
      return false;
    }
  }
  if (accepted.length) res.setHeader("bap-extensions-accepted", accepted.join(", "));
  return true;
}

function send(res, status, body, contentType = "application/json") {
  res.writeHead(status, { "content-type": contentType });
  res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
}
/** Schema-shaped error (schemas/error.schema.json), sent unwrapped. */
function fail(res, status, category, code, message, fieldErrors, details) {
  send(res, status, {
    code: `bap.${category}.${code}`,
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
/** Client error carrying taxonomy fields; thrown by readJson, mapped in the router. */
class RequestError extends Error {
  constructor(status, category, code, message) {
    super(message);
    this.status = status;
    this.category = category;
    this.code = code;
  }
}
/**
 * Read a JSON object body with a hard size cap. Oversized, malformed, and
 * non-object bodies are taxonomy errors, never 500s or unbounded reads.
 */
async function readJson(req) {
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
  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new RequestError(400, "validation", "invalid_json", "Request body is not valid JSON.");
  }
  if (!isPlainObject(parsed)) {
    throw new RequestError(400, "validation", "invalid_json", "Request body must be a JSON object.");
  }
  return parsed;
}

// --- PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4) ------------
// POST   /bap/events/subscriptions            register (signed) + challenge
// GET    /bap/events/subscriptions?subscriber_id=&platform=   list (token)
// POST   /bap/events/subscriptions/:id/renew  extend / re-challenge (token)
// DELETE /bap/events/subscriptions/:id        tombstone (token)
//
// Registration is signed by the PA's agent key exactly like an approval:
// extensions["org.businessagentprotocol.reference"].agent_signing_key names
// the key and signature verifies over the canonical body minus signature,
// with signed_at within ±5 minutes and a single-use nonce (persisted with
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
const EVENT_CHALLENGE_TIMEOUT_MS = envMs("BAP_EVENT_CHALLENGE_TIMEOUT_MS", 5000);
const EVENT_DELIVERY_TIMEOUT_MS = envMs("BAP_EVENT_DELIVERY_TIMEOUT_MS", 10000);
const EVENT_DELIVERY_RETRY_DELAYS_MS = (() => {
  const fallback = [60000, 300000, 1800000, 7200000, 21600000, 86400000, 86400000, 86400000];
  const raw = process.env.BAP_EVENT_DELIVERY_RETRY_DELAYS_MS;
  if (raw === undefined || raw.trim() === "") return fallback;
  const delays = raw.split(",").map((part) => Number(part.trim()));
  return delays.every((d) => Number.isFinite(d) && d >= 0)
    ? delays.map((d) => Math.min(d, 7 * SUBSCRIPTION_DAY_MS))
    : fallback;
})();
const SUBSCRIPTION_SCOPES = new Set(["events.read", "receipts.read"]);
const SUBSCRIPTION_EVENT_NAMESPACES = new Set(
  ["quote", "approval", "execution", "receipt", "cancellation", "order", "business"]);
const SUBSCRIPTION_FIELDS = new Set([
  "endpoint", "event_types", "subject_filter", "scopes", "subscriber",
  "expires_at", "subscription_secret", "nonce", "signature", "extensions",
]);

// --- endpoint safety (SSRF): https only, except http to a loopback literal
// (127.0.0.1 / localhost / ::1, for local PA development). Credentials and
// fragments are refused; private/reserved IP literals are refused; hostnames
// are DNS-resolved and refused if ANY address is private/reserved (loopback
// included — it is reachable only via the http loopback form above). The
// check runs at registration and again before every outbound POST, so a
// hostname that later rebinds to a private address stops receiving events.
function ipv6Bytes(ip) {
  let text = ip.toLowerCase();
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4[1].split(".").map(Number);
    text = text.slice(0, v4.index) +
      ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const [head, tail] = text.split("::");
  const headGroups = head ? head.split(":").filter(Boolean) : [];
  const tailGroups = tail ? tail.split(":").filter(Boolean) : [];
  const groups = text.includes("::")
    ? [...headGroups, ...Array(Math.max(0, 8 - headGroups.length - tailGroups.length)).fill("0"), ...tailGroups]
    : headGroups;
  if (groups.length !== 8) return null;
  const bytes = [];
  for (const group of groups) {
    const value = parseInt(group, 16);
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) return null;
    bytes.push(value >> 8, value & 0xff);
  }
  return bytes;
}
function isPrivateOrReservedIp(ip) {
  const family = isIP(ip);
  if (family === 4) {
    const [a, b, c] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || // "this host", private, loopback
      (a === 100 && b >= 64 && b <= 127) || // CGNAT shared address space
      (a === 169 && b === 254) || // link-local
      (a === 172 && b >= 16 && b <= 31) || // private
      (a === 192 && b === 0 && c === 0) || // IETF special registry /24
      (a === 192 && b === 0 && c === 2) || // TEST-NET-1
      (a === 192 && b === 88 && c === 99) || // deprecated 6to4 relay anycast
      (a === 192 && b === 168) || // private
      (a === 198 && (b === 18 || b === 19)) || // benchmarking
      (a === 198 && b === 51 && c === 100) || // TEST-NET-2
      (a === 203 && b === 0 && c === 113) || // TEST-NET-3
      a >= 224; // multicast + reserved (incl. broadcast)
  }
  if (family === 6) {
    const bytes = ipv6Bytes(ip);
    if (!bytes) return true;
    const embeddedV4 = bytes.slice(12).join(".");
    if (bytes.every((byte) => byte === 0)) return true; // :: unspecified
    if (bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1) return true; // ::1
    // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::a.b.c.d inherit the v4 verdict.
    if (bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
      return isPrivateOrReservedIp(embeddedV4);
    }
    if (bytes[0] === 0 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
      if (bytes[4] === 0 && bytes[5] === 1) return true; // 64:ff9b:1::/48 local-use NAT64
      if (bytes.slice(4, 12).every((byte) => byte === 0)) return isPrivateOrReservedIp(embeddedV4);
      return true;
    }
    if (bytes[0] === 0x01 && bytes.slice(1, 8).every((byte) => byte === 0)) return true; // 100::/64 discard
    if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] <= 0x01) return true; // 2001::/23 special registry
    if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) return true; // documentation
    if (bytes[0] === 0x20 && bytes[1] === 0x02) return isPrivateOrReservedIp(bytes.slice(2, 6).join(".")); // 6to4
    if (bytes[0] === 0x5f && bytes[1] === 0x00) return true; // SRv6 SIDs
    if ((bytes[0] & 0xfe) === 0xfc) return true; // fc00::/7 unique-local
    if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // fe80::/10 link-local
    if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0xc0) return true; // fec0::/10 site-local (deprecated)
    if (bytes[0] === 0xff) return true; // multicast
    return false;
  }
  return true;
}
class EndpointError extends Error {}
async function validateSubscriptionEndpoint(endpoint) {
  if (typeof endpoint !== "string" || !endpoint || endpoint.length > 2048 ||
      /[\s\u0000-\u001f\u007f]/.test(endpoint)) {
    throw new EndpointError("endpoint must be a URL string");
  }
  let url;
  try { url = new URL(endpoint); } catch { throw new EndpointError("endpoint is not a valid URL"); }
  if (url.username || url.password) throw new EndpointError("endpoint must not carry credentials");
  if (url.hash) throw new EndpointError("endpoint must not carry a fragment");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (!host) throw new EndpointError("endpoint must name a host");
  const loopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  if (url.protocol === "http:") {
    if (!loopback) throw new EndpointError("endpoint must be https (http is allowed only for loopback)");
    return url;
  }
  if (url.protocol !== "https:") throw new EndpointError("endpoint must be https (http is allowed only for loopback)");
  if (loopback) throw new EndpointError("loopback endpoints must use the http loopback form");
  if (isIP(host)) {
    if (isPrivateOrReservedIp(host)) throw new EndpointError("endpoint IP is private or reserved");
    return url;
  }
  if (!/^[a-z0-9.-]+$/.test(host)) throw new EndpointError("endpoint hostname is not valid");
  let addresses;
  try {
    addresses = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new EndpointError("endpoint hostname does not resolve");
  }
  if (!addresses.length || addresses.some(({ address }) => isPrivateOrReservedIp(address))) {
    throw new EndpointError("endpoint hostname resolves to a private or reserved address");
  }
  return url;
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
function receiptOwnedBy(receiptId, subscriber, agentPublicKey) {
  const receipt = receipts.get(receiptId);
  const approval = receipt ? approvals.get(receipt.approval_id) : null;
  if (!receipt || !approval) return false;
  const approver = approval.approver ?? {};
  const agentKey = isPlainObject(approval.extensions)
    ? approval.extensions["org.businessagentprotocol.reference"]?.agent_signing_key
    : null;
  return approver.pseudonymous_id === subscriber.pseudonymous_id &&
    approver.platform === subscriber.platform &&
    agentKey?.public_key === agentPublicKey;
}
const subscriptionStatus = (sub, now = Date.now()) =>
  sub.status === "active" && Date.parse(sub.expires_at) <= now ? "expired" : sub.status;
function subscriptionPublicView(sub) {
  const deliveries = { pending: 0, delivered: 0, dead_letter: 0 };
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
  if (!token || typeof sub.management_token_hash !== "string") return false;
  const presented = Buffer.from(managementTokenHash(token), "hex");
  const stored = Buffer.from(sub.management_token_hash, "hex");
  return presented.length === stored.length && timingSafeEqual(presented, stored);
}
const invalidManagementToken = (res) => fail(res, 403, "policy", "invalid_management_token",
  "A valid subscription management token (Authorization: Bearer <token>) is required.");

// --- outbound POST (challenge + delivery share headers/shape) -------------
async function readBodyCapped(res, capBytes) {
  if (!res.body) return { text: "", tooLarge: false };
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > capBytes) {
      try { await reader.cancel(); } catch { /* already failing the challenge */ }
      return { text: "", tooLarge: true };
    }
    chunks.push(value);
  }
  return { text: Buffer.concat(chunks).toString("utf8"), tooLarge: false };
}
async function postSubscriptionEvent(sub, event, timeoutMs, readCapBytes = 0) {
  const headers = {
    "content-type": "application/json",
    "bap-event-id": event.event_id,
    "bap-event-type": event.event_type,
    "bap-signature": event.signature.value,
    "bap-subscription-id": sub.subscription_id,
    ...(sub.subscription_secret ? { "bap-subscription-secret": sub.subscription_secret } : {}),
  };
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify(event),
    redirect: "manual", // a redirect is a failure, never followed to a new origin
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (readCapBytes > 0) {
    const { text, tooLarge } = await readBodyCapped(res, readCapBytes);
    return { status: res.status, headers: res.headers, text, tooLarge };
  }
  try { await res.body?.cancel(); } catch { /* outcome is the status line */ }
  return { status: res.status, headers: res.headers, text: "", tooLarge: false };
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
    try { body = JSON.parse(res.text); } catch { return false; }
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
  if (!sub || sub.status === "deleted") return;
  if (sub.status !== "active" || Date.parse(sub.expires_at) <= Date.now()) return;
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
  if (current?.status === "active" && Date.parse(current.expires_at) > Date.now()) {
    scheduleDelivery(delivery, delayMs);
  }
}
const subscriptionMatchesEvent = (sub, event, receiptId) =>
  eventTypeMatches(sub.event_types, event.event_type) &&
  (!sub.subject_filter || sub.subject_filter.receipt_ids.includes(receiptId)) &&
  receiptOwnedBy(receiptId, sub.subscriber, sub.agent_signing_key.public_key);
function enqueueDelivery(sub, event, receiptId, { schedule = true } = {}) {
  for (const existing of eventDeliveries.values()) {
    if (existing.subscription_id === sub.subscription_id && existing.event_id === event.event_id) return null;
  }
  const now = new Date().toISOString();
  const delivery = {
    delivery_id: `del_${randomUUID()}`,
    subscription_id: sub.subscription_id,
    event_id: event.event_id,
    event_type: event.event_type,
    receipt_id: receiptId,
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
      for (const event of events) {
        if (subscriptionMatchesEvent(sub, event, receiptId)) enqueueDelivery(sub, event, receiptId);
      }
    }
  } catch (err) {
    console.error(`[seller] WARNING: failed to enqueue event deliveries: ${err.message}`);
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
  const allEvents = [...eventsByReceipt.values()].flat()
    .sort((a, b) => a.sequence - b.sequence);
  for (const sub of eventSubscriptions.values()) {
    if (sub.status !== "active" || !sub.activated_at) continue;
    for (const event of allEvents) {
      const receiptId = event.subject?.receipt_id;
      if (!receiptId) continue;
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
  for (const field of Object.keys(body)) {
    if (!SUBSCRIPTION_FIELDS.has(field)) {
      return fail(res, 400, "validation", "unknown_field", `Unknown subscription field: ${field}`);
    }
  }
  const subscriber = body.subscriber;
  if (isPlainObject(subscriber)) {
    for (const field of Object.keys(subscriber)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return fail(res, 400, "validation", "unknown_field", `Unknown subscriber field: ${field}`);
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
    ? (body.extensions["org.businessagentprotocol.reference"]?.agent_signing_key ?? {})
    : {};
  const signedAt = Date.parse(body.signature?.signed_at ?? "");
  if (agentKey.algorithm !== "Ed25519" ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id ||
      typeof agentKey.public_key !== "string" || !agentKey.public_key ||
      body.signature?.algorithm !== "Ed25519" ||
      body.signature?.key_id !== agentKey.key_id ||
      typeof body.signature?.value !== "string" ||
      !Number.isFinite(signedAt) || Math.abs(Date.now() - signedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKey.public_key)) {
    return fail(res, 403, "consent", "invalid_subscription_signature",
      "Subscription signature does not verify against the agent signing key " +
      "(extensions[\"org.businessagentprotocol.reference\"].agent_signing_key), " +
      "or signed_at is outside the ±5 minute window.");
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
          return fail(res, 400, "validation", "unknown_field", `Unknown subject_filter field: ${field}`);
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
    const managementToken = randomBytes(32).toString("base64url");
    const sub = {
      subscription_id: `sub_${randomUUID()}`,
      status: "pending",
      endpoint: body.endpoint,
      event_types: [...body.event_types],
      scopes: [...new Set(body.scopes)],
      subject_filter: subjectFilter,
      subscriber: { pseudonymous_id: subscriber.pseudonymous_id, platform: subscriber.platform },
      expires_at: new Date(expiresAtMs).toISOString(),
      created_at: new Date(now).toISOString(),
      activated_at: null,
      activated_sequence: null,
      signing_kid: key.key_id,
      management_token_hash: managementTokenHash(managementToken),
      subscription_secret: body.subscription_secret ?? null,
      agent_signing_key: {
        algorithm: "Ed25519", key_id: agentKey.key_id, public_key: agentKey.public_key,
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
      const active = {
        ...sub, status: "active",
        activated_at: new Date().toISOString(), activated_sequence: eventSequence,
      };
      if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: active })) {
        const failed = { ...sub, status: "challenge_failed" };
        eventSubscriptions.set(sub.subscription_id, failed);
        persistSubscriptionSnapshot(failed);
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
        subscriber: active.subscriber,
        expires_at: active.expires_at,
        signing_kid: active.signing_kid,
        management_token: managementToken,
      });
    }
    const failed = { ...sub, status: "challenge_failed" };
    eventSubscriptions.set(sub.subscription_id, failed);
    persistSubscriptionSnapshot(failed);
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
  const subs = [...eventSubscriptions.values()]
    .filter((sub) => sub.status !== "deleted" &&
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
  if (!sub || sub.status === "deleted") {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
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
  if (sub.status === "active" && currentExpiryMs > now) {
    const renewed = { ...sub, expires_at: expiresAt };
    if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: renewed })) return;
    eventSubscriptions.set(subscriptionId, renewed);
    resumePendingDeliveries(subscriptionId);
    return send(res, 200, subscriptionPublicView(renewed));
  }
  // Expired (or challenge_failed): the endpoint must prove ownership again
  // before any further delivery.
  if (await runSubscriptionChallenge(sub)) {
    const latest = eventSubscriptions.get(subscriptionId);
    if (!latest || latest.status === "deleted") {
      return fail(res, 422, "policy", "subscription_challenge_failed",
        "Subscription was deleted during the renewal challenge.");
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
  if (!sub || sub.status === "deleted") {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  const deleted = { ...sub, status: "deleted" };
  if (!persistMutation(res, { v: 1, type: "event_subscription", subscription: deleted })) return;
  eventSubscriptions.set(subscriptionId, deleted);
  for (const delivery of eventDeliveries.values()) {
    if (delivery.subscription_id !== subscriptionId) continue;
    const timer = deliveryTimers.get(delivery.delivery_id);
    if (timer) clearTimeout(timer);
    deliveryTimers.delete(delivery.delivery_id);
  }
  return send(res, 200, { subscription_id: subscriptionId, status: "deleted" });
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[!-~]{8,128}$/; // printable ASCII, no spaces
const APPROVAL_METHODS = new Set(["explicit_confirmation", "biometric", "passkey", "delegated_mandate"]);
const PAYMENT_METHODS = new Set(["card_wallet", "card", "bank", "invoice", "escrow"]);
const APPROVAL_FIELDS = new Set([
  "approval_id", "quote_id", "capability_id", "commitment_hash", "approver",
  "approved_at", "expires_at", "single_use", "nonce", "scope",
  "approval_method", "payment_authorization", "signature", "extensions",
]);
const problem = (status, category, code, message) => ({ status, category, code, message });
const isMoney = (v) =>
  isPlainObject(v) && Number.isInteger(v.amount_minor) && v.amount_minor >= 0 &&
  typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);

/**
 * Validate an approval against its quote (schemas/approval.schema.json +
 * consent rules). Returns the first problem found, or null. Recording
 * (nonce/id/quote binding) happens only after this passes, so a rejected
 * approval never burns the quote for the legitimate approver.
 */
function validateApproval(body, quote) {
  const price = quote.price;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) {
      return problem(400, "validation", "unknown_field", `Unknown approval field: ${field}`);
    }
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (approvals.has(body.approval_id) || (typeof body.nonce === "string" && approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  // One live approval per quote. An EXPIRED recorded approval may be
  // superseded by a fresh one (faults.mjs clock-skew section): expiry
  // between approve and execute must not burn a still-valid quote.
  const priorApproval = approvals.get(approvalByQuote.get(quote.quote_id));
  if (priorApproval && Date.parse(priorApproval.expires_at) > Date.now()) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) return problem(400, "validation", "invalid_approver", "approver is required.");
  for (const field of Object.keys(approver)) {
    if (!["type", "pseudonymous_id", "platform"].includes(field)) {
      return problem(403, "policy", "data_overcollection", `approver.${field} is raw identity; only type/pseudonymous_id/platform are accepted.`);
    }
  }
  if (!["user", "delegate"].includes(approver.type) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(body.approved_at ?? "");
  const expiresAt = Date.parse(body.expires_at ?? "");
  // Clock-skew tolerance is symmetric (±5min): a slow approver clock may
  // stamp approved_at slightly before quote issuance, but an approval
  // backdated well before the quote existed cannot have approved it.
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
  const scope = body.scope;
  if (!isPlainObject(scope) || !isMoney(scope.max_amount) ||
      scope.max_amount.currency !== price.currency || scope.max_amount.amount_minor < price.amount_minor) {
    return problem(403, "consent", "scope_amount_insufficient", "scope.max_amount must cover the quote price in the quote currency.");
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
      if (!["authorization_id", "method", "provider", "token_reference", "amount_cap", "commitment_hash", "status"].includes(field)) {
        return problem(403, "policy", "data_overcollection", `payment_authorization.${field} is not accepted; raw payment credentials must never appear.`);
      }
    }
    const token = payment.token_reference;
    if (typeof token !== "string" || !token || token.length > 256 || /^[0-9][0-9 -]{11,}[0-9]$/.test(token)) {
      return problem(403, "policy", "data_overcollection", "token_reference must be an opaque provider token, never a card/account number.");
    }
    if (!PAYMENT_METHODS.has(payment.method) || payment.status !== "authorized" ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
        !isMoney(payment.amount_cap) || payment.amount_cap.currency !== price.currency ||
        payment.amount_cap.amount_minor < price.amount_minor) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Payment authorization must be authorized, bound to the commitment hash, with a cap >= quote price.");
    }
  }
  return null;
}

// -------------------------------------------------------------- discovery
function discoveryDoc() {
  return signDoc({
    bap_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    business: {
      legal_name: LEGAL_NAME,
      display_name: "Maren & Oak",
      domain: DOMAIN,
      service_areas: ["US"],
    },
    signing_keys: publicSigningKeys(keySet.keys, "discovery"),
    endpoints: {
      capabilities: `${ORIGIN}/bap/capabilities`,
      actions: `${ORIGIN}/bap/actions`,
      conversation: `${ORIGIN}/bap/actions/support`,
      events: `${ORIGIN}/bap/events`,
      webhooks: `${ORIGIN}/bap/events/subscriptions`,
    },
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: ["retail"],
    conformance_level: "L4",
    policies: {
      data_use_url: `${ORIGIN}/privacy`,
      agent_conduct_url: `${ORIGIN}/agent-policy`,
      terms_url: `${ORIGIN}/terms`,
      retention_days: 365,
      event_retention_days: EVENT_RETENTION_DAYS,
      rate_limits: { requests_per_minute: 60, burst: 10 },
    },
    verification_claims: [{ claim: "domain_control", issuer: DOMAIN }],
    human_fallback: { url: `${ORIGIN}/`, support_email: `hello@${DOMAIN}` },
    scopes_supported: [
      { id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" },
      { id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
      { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
      { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
    ],
    extensions_supported: [{ id: "org.businessagentprotocol.reference", version: "1", required: false }],
    graceful_gaps: {
      unsupported: [
        { action: "custom_commissions", reason: "Custom work needs a human conversation", alternative: `${ORIGIN}/support` },
        { action: "wholesale_orders", reason: "Wholesale is handled personally", alternative: `Email hello@${DOMAIN}` },
      ],
      feedback_endpoint: `${ORIGIN}/bap/feedback`,
      human_hours: "Mon-Fri 9:00-17:00 PT",
    },
    conversation_policy: {
      ai_disclosure_required: true, human_handoff_available: true,
      participant: { kind: "ai_agent", role: "business_agent", display_name: "Studio assistant", disclosure: "AI assistant for Maren & Oak" },
    },
    updated_at: new Date().toISOString(),
    extensions: {
      "org.businessagentprotocol.example": {
        storefront_url: `${ORIGIN}/`,
        note: "Independent seller example: humans shop the storefront, personal agents transact via BAP. Same catalog, same inventory.",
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
    rate_limits: { requests_per_minute: 60, burst: 10 },
    sla: { response_time_ms_p95: 2000, availability_percent: 99 },
  };
}

function capabilities() {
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
        commitment: { binding_quote: true, hold_duration_seconds: QUOTE_TTL_MS / 1000, cancellation_policy: CANCELLATION_POLICY },
        approval_requirement: "user_approval",
        data_required: DATA_REQUIRED_ORDER,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: [
          "bap.validation.unknown_capability",
          "bap.validation.unknown_sku",
          "bap.capacity.insufficient_inventory",
          "bap.consent.commitment_hash_mismatch",
          "bap.payment.payment_authorization_invalid",
        ],
        extensions: {
          "org.businessagentprotocol.reference": {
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
        error_codes: ["bap.validation.unknown_capability"],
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
        error_codes: ["bap.validation.unknown_receipt"],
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
        error_codes: ["bap.validation.unknown_receipt"],
      },
      {
        ...capabilityBase("shop.support", "support", "Message the studio", "Support conversation with the seller's business agent; a human (Maren) can join. Conversation never expands consent — changes go through quote/approve/execute."),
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
        error_codes: ["bap.validation.invalid_message"],
      },
    ],
  };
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
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? {};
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
  if (params.shipping_method !== undefined && SHIPPING_MINOR[params.shipping_method] === undefined) {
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
  const shippingRegion = String(params.shipping_region ?? "CA").toUpperCase();
  const shippingMethod = SHIPPING_MINOR[params.shipping_method] !== undefined ? params.shipping_method : "standard";
  const paymentPlan = params.payment_plan === "deposit" ? "deposit" : "full";

  const lineItems = items.map(({ sku, quantity }) => {
    const p = bySku.get(sku);
    return { description: p.name, quantity, unit_amount: money(p.price_minor), amount: money(p.price_minor * quantity) };
  });
  const subtotal = lineItems.reduce((sum, li) => sum + li.amount.amount_minor, 0);
  const shipping =
    shippingMethod === "standard" && subtotal >= FREE_SHIPPING_THRESHOLD_MINOR ? 0 : SHIPPING_MINOR[shippingMethod];
  const taxBps = TAX_BPS[shippingRegion] ?? DEFAULT_TAX_BPS;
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
    quote_id: randomUUID(),
    capability_id: "product.order",
    business: businessRef,
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + QUOTE_TTL_MS).toISOString(),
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
    hold: { hold_id: `hold_${randomUUID()}`, expires_at: new Date(now + QUOTE_TTL_MS).toISOString() },
    data_required: DATA_REQUIRED_ORDER,
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(total), // the cap is the whole deal, even on the deposit plan
      timing: paymentPlan === "deposit" ? "deposit_then_balance" : "on_execute",
    },
    approval_requirement: "user_approval",
    extensions: {
      "org.businessagentprotocol.example": {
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
  if (!persistMutation(res, { v: 1, type: "quote", quote: signed })) return;
  quotes.set(signed.quote_id, signed); // issuing the quote holds the inventory
  send(res, 200, signed);
}

// ---------------------------------------------------------------- approve
async function handleApprove(req, res) {
  const body = await readJson(req);
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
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
    ? (body.extensions["org.businessagentprotocol.reference"]?.agent_signing_key ?? {})
    : {};
  if (
    agentKey.algorithm !== "Ed25519" ||
    typeof agentKey.public_key !== "string" ||
    body.signature?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey.public_key)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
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
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const prior = idempotency.get(idempotencyKey);
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, receipts.get(prior.receipt_id)); // replay: same receipt, no double charge/decrement
  }
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  // Single-use enforcement: executed quote / consumed approval can never
  // execute again, even after cancellation restocks the inventory.
  if (quote.executed || consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  if (Date.parse(approval.expires_at) < Date.now()) {
    return fail(res, 410, "consent", "approval_expired", "Approval has expired.");
  }
  const payment = approval.payment_authorization ?? {};
  const cap = payment.amount_cap;
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) || !cap || cap.currency !== "USD" || cap.amount_minor < quote.price.amount_minor) {
    return fail(res, 402, "payment", "payment_authorization_invalid", "Payment authorization must be bound to the commitment hash with a cap >= quote total.");
  }
  const ext = quote.extensions["org.businessagentprotocol.example"];
  const charged = ext.amount_due_on_execute;
  const receiptId = randomUUID();
  const orderReference = `MO-${randomUUID().slice(0, 8).toUpperCase()}`;
  const executedAt = new Date();
  const estimatedShipDate = new Date(executedAt.getTime() + 3 * 86400_000).toISOString().slice(0, 10);
  const receipt = signDoc({
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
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
      route_url: `${ORIGIN}/bap/actions/dispute`,
    },
    support: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
  });
  const order = { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate };
  const events = buildEvents([
    { eventType: "quote.issued", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { price: quote.price } },
    { eventType: "approval.recorded", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { approval_id: approval.approval_id } },
    { eventType: "execution.completed", subject: { quote_id: quote.quote_id, receipt_id: receiptId }, payload: { status: "processing", order_reference: orderReference } },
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
    idempotency: { key: idempotencyKey, payload_hash: payloadHash, receipt_id: receiptId },
  })) return;
  // The quote held the inventory; converting the hold cannot oversell.
  for (const { sku, quantity } of quote.parameters.items) bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  consumedApprovals.add(String(approval.approval_id));
  receipts.set(receiptId, receipt);
  orders.set(receiptId, order);
  idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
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
  if (!receipt || !orders.has(String(body.receipt_id))) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
  const existing = cancellations.get(receipt.receipt_id);
  if (existing) return send(res, 200, existing); // idempotent
  const order = orders.get(receipt.receipt_id);
  const executedAt = new Date();
  const cancellation = signDoc({
    receipt_id: randomUUID(),
    quote_id: receipt.quote_id,
    approval_id: receipt.approval_id,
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
      route_url: `${ORIGIN}/bap/actions/dispute`,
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
  const receipt = receipts.get(String(body.receipt_id));
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const quote = quotes.get(String(receipt.quote_id));
  const approval = approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  const { executed: _held, ...quoteEvidence } = quote;
  const discovery = discoveryDoc();
  send(res, 201, {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason: DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other",
    description: String(body.description ?? "Dispute opened."),
    receipt_id: receipt.receipt_id,
    claim_amount: receipt.amount_charged,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        bap_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${ORIGIN}/.well-known/business-agent.json`,
      },
      quote: quoteEvidence,
      approval,
      receipt,
      lifecycle_events: eventsByReceipt.get(receipt.receipt_id) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  });
}

async function handleSupport(req, res) {
  const body = await readJson(req);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message must be at most 4000 characters.");
  if (!message) return fail(res, 400, "validation", "invalid_message", "message is required.");
  const order = body.receipt_id ? orders.get(String(body.receipt_id)) : undefined;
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
      (order
        ? `Your order is ${order.status} and estimated to ship by ${order.estimated_ship_date}. `
        : "") +
      "The studio agent has your message; Maren personally reads anything about damage or custom work. " +
      "Note: conversation can't change an order — changes go through a new quote you approve.",
    human_fallback: { url: `${ORIGIN}/support`, email: `hello@${DOMAIN}` },
  });
}

// -------------------------------------------------------------- storefront
const storefrontHtml = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "storefront.html"), "utf8");

// ------------------------------------------------------------------ routes
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/bap\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/bap\/actions\/status\/(.+)$/);
  const subscriptionMatch = url.pathname.match(/^\/bap\/events\/subscriptions\/([^/]+)$/);
  const subscriptionRenewMatch = url.pathname.match(/^\/bap\/events\/subscriptions\/([^/]+)\/renew$/);
  void (async () => {
    try {
      if (!negotiateExtensions(req, res)) return;
      if (route === "GET /") return send(res, 200, storefrontHtml, "text/html; charset=utf-8");
      if (route === "GET /api/products") return send(res, 200, { products: catalog.map(publicProduct) });
      if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc());
      if (route === "GET /bap/capabilities") return send(res, 200, capabilities());
      if (route === "GET /bap/events") return handleEventReplay(req, res, url,
        [...eventsByReceipt.values()].flat(), (id) => receipts.has(id));
      if (route === "POST /bap/events/subscriptions") return await handleCreateSubscription(req, res);
      if (route === "GET /bap/events/subscriptions") return handleListSubscriptions(req, res, url);
      if (req.method === "POST" && subscriptionRenewMatch) {
        return await handleRenewSubscription(req, res, decodeURIComponent(subscriptionRenewMatch[1]));
      }
      if (req.method === "DELETE" && subscriptionMatch) {
        return handleDeleteSubscription(req, res, decodeURIComponent(subscriptionMatch[1]));
      }
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "POST /bap/actions/search") return await handleSearch(req, res);
      if (route === "POST /bap/actions/quote") return await handleQuote(req, res);
      if (route === "POST /bap/actions/approve") return await handleApprove(req, res);
      if (route === "POST /bap/actions/execute") return await handleExecute(req, res);
      if (route === "POST /bap/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /bap/actions/dispute") return await handleDispute(req, res);
      if (route === "POST /bap/actions/support") return await handleSupport(req, res);
      if (req.method === "GET" && receiptMatch) {
        const receipt = receipts.get(decodeURIComponent(receiptMatch[1]));
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
        return send(res, 200, receipt);
      }
      if (req.method === "GET" && statusMatch) {
        const id = decodeURIComponent(statusMatch[1]);
        const receipt = receipts.get(id);
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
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
        });
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

// Resume subscription deliveries (and crash-recovery scan) before serving.
resumeEventSubscriptions();

server.listen(PORT, () => {
  console.log(`Maren & Oak (independent seller example) listening on http://127.0.0.1:${server.address().port}`);
  console.log(`Storefront (humans):  http://127.0.0.1:${server.address().port}/`);
  console.log(`Discovery (agents):   http://127.0.0.1:${server.address().port}/.well-known/business-agent.json`);
});
