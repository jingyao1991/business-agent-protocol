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
//
// Wire shapes follow the normative schemas in ../../schemas/. State is
// in-memory by design: this demonstrates protocol semantics for a small
// seller, not production storage/payments. The signing key is ephemeral
// per process; a real deployment loads a persistent key and serves this
// behind HTTPS on the seller's own domain.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { dirname, join } from "node:path";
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

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const key = {
  key_id: process.env.BAP_KEY_ID ?? "marenandoak-2026-1",
  privateKey,
  public_key: publicKey.export({ format: "jwk" }).x, // base64url raw public key
};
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

function recordEvent(eventType, subject, payload, receiptId) {
  const prior = receiptId ? eventsByReceipt.get(receiptId) ?? [] : [];
  const previous = prior[prior.length - 1];
  const unsigned = {
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: new Date().toISOString(),
    sequence: eventSequence++,
    actor: { type: "business", id: DOMAIN },
    subject: { ...subject, capability_id: "product.order", business: businessRef },
    previous_event_hash: previous ? previous.event_hash : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(unsigned);
  if (receiptId) {
    prior.push(event);
    eventsByReceipt.set(receiptId, prior);
  }
  return event;
}

// --------------------------------------------------------------- plumbing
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
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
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
  if (approvalByQuote.has(quote.quote_id)) {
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
  if (Number.isNaN(approvedAt) || approvedAt > now + 5 * 60_000) {
    return problem(400, "consent", "invalid_approval_time", "approved_at must be a valid date-time not in the future.");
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
    signing_keys: [{ key_id: key.key_id, algorithm: "Ed25519", public_key: key.public_key, use: "discovery", status: "active" }],
    endpoints: {
      capabilities: `${ORIGIN}/bap/capabilities`,
      actions: `${ORIGIN}/bap/actions`,
      conversation: `${ORIGIN}/bap/actions/support`,
    },
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: ["retail"],
    conformance_level: "L4",
    policies: {
      data_use_url: `${ORIGIN}/privacy`,
      agent_conduct_url: `${ORIGIN}/agent-policy`,
      terms_url: `${ORIGIN}/terms`,
      retention_days: 365,
      rate_limits: { requests_per_minute: 60, burst: 10 },
    },
    verification_claims: [{ claim: "domain_control", issuer: DOMAIN }],
    human_fallback: { url: `${ORIGIN}/`, support_email: `hello@${DOMAIN}` },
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

function capabilityBase(id, actionType, title, description) {
  return {
    capability_id: id,
    version: "1.0.0",
    action_type: actionType,
    title,
    description,
    business: businessRef,
    vertical_profiles: ["retail"],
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
  // The quote held the inventory; converting the hold cannot oversell.
  for (const { sku, quantity } of quote.parameters.items) bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  consumedApprovals.add(String(approval.approval_id));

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
  receipts.set(receiptId, receipt);
  orders.set(receiptId, { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate });
  idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
  recordEvent("quote.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { price: quote.price }, receiptId);
  recordEvent("approval.recorded", { quote_id: quote.quote_id, receipt_id: receiptId }, { approval_id: approval.approval_id }, receiptId);
  recordEvent("execution.completed", { quote_id: quote.quote_id, receipt_id: receiptId }, { status: "processing", order_reference: orderReference }, receiptId);
  recordEvent("receipt.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { receipt_id: receiptId, status: "completed" }, receiptId);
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
  for (const { sku, quantity } of order.items) bySku.get(sku).inventory += quantity; // restock
  order.status = "cancelled";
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
  cancellations.set(receipt.receipt_id, cancellation);
  receipts.set(cancellation.receipt_id, cancellation);
  recordEvent("cancellation.completed", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled", refund: receipt.amount_charged }, receipt.receipt_id);
  recordEvent("refund.issued", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { refund: receipt.amount_charged }, receipt.receipt_id);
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
  send(res, 201, {
    ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
    status: "open",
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
  void (async () => {
    try {
      if (route === "GET /") return send(res, 200, storefrontHtml, "text/html; charset=utf-8");
      if (route === "GET /api/products") return send(res, 200, { products: catalog.map(publicProduct) });
      if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc());
      if (route === "GET /bap/capabilities") return send(res, 200, capabilities());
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
        });
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

server.listen(PORT, () => {
  console.log(`Maren & Oak (independent seller example) listening on http://127.0.0.1:${server.address().port}`);
  console.log(`Storefront (humans):  http://127.0.0.1:${server.address().port}/`);
  console.log(`Discovery (agents):   http://127.0.0.1:${server.address().port}/.well-known/business-agent.json`);
});
