// Business Agent Protocol — hosted gateway prototype (multi-tenant).
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// The pass-through entity: independent brands onboard once with the gateway
// and become discoverable/transactable by personal agents (Muse and any
// BAP-speaking agent) without implementing the protocol themselves and
// without selling through a marketplace.
//
//   Operator:  POST /admin/brands                  onboard a brand tenant
//              GET  /admin/brands                  list tenants
//              GET  /admin/brands/:domain          tenant detail + inventory
//              GET  /admin/brands/:domain/webhooks order webhook log
//              POST /admin/brands/:domain/suspend  suspend a tenant
//              POST /admin/brands/:domain/activate reactivate a tenant
//   Agents:    GET  /discover?capability=&q=       registry-style discovery
//              GET  /brands/:domain/.well-known/business-agent.json
//              GET  /brands/:domain/bap/capabilities
//              POST /brands/:domain/bap/actions/search|quote|approve|
//                   execute|cancel|dispute|support
//              GET  /brands/:domain/bap/actions/receipts/:id
//              GET  /brands/:domain/bap/actions/status/:receiptId
//   Humans:    GET  /brands/:domain/               mini storefront
//
// Delegation model (spec/TRUST-AND-IDENTITY.md §1.4): each tenant gets a
// gateway-held delegated signing key. The brand's signed discovery document
// names the brand's own domain as the business identity and the gateway as
// delegate; canonical endpoint URLs live on the brand domain
// (https://<brand>/bap/...) and in production the brand points
// /.well-known/business-agent.json and /bap/* at the gateway (CNAME /
// reverse proxy). The /brands/:domain/ path prefix is how this prototype
// routes tenants on one host — it also makes the conformance validator
// work against http://host/brands/<domain> as the base URL.
// Delegation does not transfer liability: the brand remains bound by
// quotes/receipts issued under its delegation.
//
// State is in-memory and keys are ephemeral per process: this demonstrates
// multi-tenant protocol semantics, not production custody/storage/payments.
// See README.md for the production gap list.
import { createServer } from "node:http";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

const PORT = Number(process.env.PORT ?? 8792);
const PROTOCOL_VERSION = "0.1";
const GATEWAY_DOMAIN = process.env.GATEWAY_DOMAIN ?? "gateway.businessagentprotocol.example";
const GATEWAY_ORIGIN = `https://${GATEWAY_DOMAIN}`;
const ADMIN_TOKEN = process.env.GATEWAY_ADMIN_TOKEN ?? null; // if set, /admin/* requires x-admin-token
// BAP_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL twin instance for expired-quote attacks); default 15 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.BAP_QUOTE_TTL_MS ?? 15 * 60 * 1000) || 15 * 60 * 1000);
const MAX_BODY_BYTES = 256 * 1024;
const DELEGATION_TTL_MS = 365 * 86400_000;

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
const hashesEqual = (a, b) =>
  Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);
const money = (amount_minor, currency = "USD") => ({ amount_minor, currency });
const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function makeKey(keyId) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { key_id: keyId, privateKey, public_key: publicKey.export({ format: "jwk" }).x };
}
function signWith(key, doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: key.key_id, value, signed_at: new Date().toISOString() } };
}
function verifyDoc(doc, publicKeyB64) {
  const sig = doc?.signature;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- tenants
// Every tenant is a fully isolated silo: own catalog copy, delegated key,
// quotes, approvals, receipts, orders, idempotency keys, events, webhook
// log. Nothing is shared between brands except this process.
const tenants = new Map(); // domain -> tenant

const TAX_BPS = { CA: 863, NY: 888, WA: 1025, OR: 0, TX: 825 };
const DEFAULT_TAX_BPS = 600;
const DEFAULTS = {
  currency: "USD",
  shipping_minor: { standard: 700, expedited: 1800, local_pickup: 0 },
  free_shipping_threshold_minor: 7500,
  cancellation_policy:
    "Free cancellation with a full refund until the order ships (usually within 2 business days). " +
    "Unopened returns within 30 days of delivery; buyer pays return shipping unless the item arrived damaged.",
  refund_policy: "Refunds go to the original payment method within 5 business days of cancellation or return receipt.",
};

function createTenant(input) {
  const domain = String(input.domain).toLowerCase();
  const now = new Date();
  const catalog = input.catalog.map((p) => ({
    sku: String(p.sku),
    name: String(p.name),
    description: String(p.description ?? ""),
    price_minor: p.price_minor,
    inventory: p.inventory,
    tags: Array.isArray(p.tags) ? p.tags.map(String) : [],
  }));
  const tenant = {
    domain,
    name: String(input.name),
    legal_name: String(input.legal_name ?? input.name),
    status: "active",
    onboarded_at: now.toISOString(),
    vertical_profiles: Array.isArray(input.vertical_profiles) && input.vertical_profiles.length
      ? input.vertical_profiles.map(String)
      : ["retail", "beauty"],
    support_email: String(input.support_email ?? `hello@${domain}`),
    webhook_url: input.webhook_url ? String(input.webhook_url) : null,
    currency: String(input.currency ?? DEFAULTS.currency),
    shipping_minor: { ...DEFAULTS.shipping_minor, ...(input.shipping_minor ?? {}) },
    free_shipping_threshold_minor:
      input.free_shipping_threshold_minor ?? DEFAULTS.free_shipping_threshold_minor,
    cancellation_policy: String(input.cancellation_policy ?? DEFAULTS.cancellation_policy),
    refund_policy: String(input.refund_policy ?? DEFAULTS.refund_policy),
    catalog,
    bySku: new Map(catalog.map((p) => [p.sku, p])),
    // Delegated signing key: generated and held by the gateway under the
    // brand's delegation. Production: KMS/HSM custody, brand countersigns
    // the delegation after proving domain control (DNS TXT).
    key: makeKey(`${domain.replace(/[^a-z0-9]+/g, "-")}-gateway-1`),
    delegation: {
      delegate_domain: GATEWAY_DOMAIN,
      scope: ["capabilities:read", "search", "quote", "approve", "execute", "receipt", "cancel", "support"],
      valid_from: now.toISOString(),
      valid_until: new Date(now.getTime() + DELEGATION_TTL_MS).toISOString(),
    },
    quotes: new Map(),
    approvals: new Map(),
    approvalNonces: new Set(), // replay protection (recorded approvals only)
    approvalByQuote: new Map(), // quote_id -> approval_id (one approval per quote)
    consumedApprovals: new Set(), // single-use: an approval executes at most once
    receipts: new Map(),
    orders: new Map(),
    cancellations: new Map(),
    idempotency: new Map(),
    eventsByReceipt: new Map(),
    eventSequence: 0,
    webhookLog: [], // order webhook deliveries (and would-be deliveries)
    orderCounter: 0,
  };
  tenants.set(domain, tenant);
  return tenant;
}

const businessRef = (t) => ({ domain: t.domain, legal_name: t.legal_name });
const brandOrigin = (t) => `https://${t.domain}`;
const signDoc = (t, doc) => signWith(t.key, doc);

function heldUnits(t, sku, now = Date.now()) {
  let held = 0;
  for (const q of t.quotes.values()) {
    if (q.executed || Date.parse(q.expires_at) <= now) continue;
    for (const item of q.parameters.items) if (item.sku === sku) held += item.quantity;
  }
  return held;
}
const availableUnits = (t, product) => product.inventory - heldUnits(t, product.sku);

function recordEvent(t, eventType, subject, payload, receiptId) {
  const prior = receiptId ? t.eventsByReceipt.get(receiptId) ?? [] : [];
  const previous = prior[prior.length - 1];
  const unsigned = {
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: new Date().toISOString(),
    sequence: t.eventSequence++,
    actor: { type: "business", id: t.domain },
    subject: { ...subject, capability_id: "product.order", business: businessRef(t) },
    previous_event_hash: previous ? previous.event_hash : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(t, unsigned);
  if (receiptId) {
    prior.push(event);
    t.eventsByReceipt.set(receiptId, prior);
  }
  return event;
}

// ------------------------------------------------------------ order webhooks
// The brand's own systems (fulfillment, CRM, email) learn about agent orders
// via signed webhooks. Every order event is appended to the tenant's log
// whether or not a webhook_url is configured, so the log is the audit trail.
function emitOrderWebhook(t, type, data) {
  const unsigned = {
    event_id: randomUUID(),
    type,
    brand_domain: t.domain,
    occurred_at: new Date().toISOString(),
    data,
  };
  const payload = signDoc(t, unsigned); // brand can verify with the delegated public key
  const entry = {
    event_id: unsigned.event_id,
    type,
    brand_domain: t.domain,
    occurred_at: unsigned.occurred_at,
    webhook_url: t.webhook_url,
    status: t.webhook_url ? "pending" : "logged",
    attempts: 0,
    response_status: null,
    error: null,
    payload,
  };
  t.webhookLog.push(entry);
  if (t.webhook_url) {
    // Fire-and-forget with the log entry updated in place; production uses a
    // durable queue with retries/backoff and a dead-letter view.
    void (async () => {
      entry.attempts++;
      try {
        const res = await fetch(t.webhook_url, {
          method: "POST",
          headers: { "content-type": "application/json", "x-bap-event": type, "x-bap-brand": t.domain },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(3000),
        });
        entry.response_status = res.status;
        entry.status = res.ok ? "delivered" : "failed";
        if (!res.ok) entry.error = `webhook endpoint returned ${res.status}`;
      } catch (err) {
        entry.status = "failed";
        entry.error = err instanceof Error ? err.message : String(err);
      }
    })();
  }
  return entry;
}

// ---------------------------------------------------------------- plumbing
function send(res, status, body, contentType = "application/json") {
  res.writeHead(status, { "content-type": contentType });
  res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
}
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
 * consent rules), per tenant. Returns the first problem found, or null.
 * Recording (nonce/id/quote binding) happens only after this passes, so a
 * rejected approval never burns the quote for the legitimate approver.
 */
function validateApproval(t, body, quote) {
  const price = quote.price;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) {
      return problem(400, "validation", "unknown_field", `Unknown approval field: ${field}`);
    }
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (t.approvals.has(body.approval_id) || (typeof body.nonce === "string" && t.approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  if (t.approvalByQuote.has(quote.quote_id)) {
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
function requireAdmin(req, res) {
  if (!ADMIN_TOKEN) return true;
  if (req.headers["x-admin-token"] === ADMIN_TOKEN) return true;
  fail(res, 401, "consent", "admin_unauthorized", "x-admin-token header required for /admin/*.");
  return false;
}
function requireActiveTenant(res, domain) {
  const t = tenants.get(domain);
  if (!t) {
    fail(res, 404, "validation", "unknown_brand", `No onboarded brand for domain: ${domain}`);
    return null;
  }
  if (t.status !== "active") {
    fail(res, 410, "business_fault", "brand_suspended", `${t.name} is suspended on this gateway.`);
    return null;
  }
  return t;
}

// --------------------------------------------------------------- discovery
function discoveryDoc(t) {
  const origin = brandOrigin(t);
  return signDoc(t, {
    bap_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    business: {
      legal_name: t.legal_name,
      display_name: t.name,
      domain: t.domain,
      service_areas: ["US"],
    },
    signing_keys: [
      { key_id: t.key.key_id, algorithm: "Ed25519", public_key: t.key.public_key, use: "discovery", status: "active" },
    ],
    endpoints: {
      capabilities: `${origin}/bap/capabilities`,
      actions: `${origin}/bap/actions`,
      conversation: `${origin}/bap/actions/support`,
    },
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: t.vertical_profiles,
    conformance_level: "L4",
    policies: {
      data_use_url: `${origin}/privacy`,
      agent_conduct_url: `${origin}/agent-policy`,
      terms_url: `${origin}/terms`,
      retention_days: 365,
      rate_limits: { requests_per_minute: 120, burst: 20 },
    },
    verification_claims: [{ claim: "domain_control", issuer: GATEWAY_DOMAIN, subject: t.domain }],
    human_fallback: { url: `${origin}/`, support_email: t.support_email },
    updated_at: new Date().toISOString(),
    extensions: {
      "org.businessagentprotocol.gateway": {
        hosted_by: GATEWAY_DOMAIN,
        gateway_discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
        delegations: [
          {
            delegate_domain: t.delegation.delegate_domain,
            delegate_keys: [{ key_id: t.key.key_id, algorithm: "Ed25519", public_key: t.key.public_key }],
            scope: t.delegation.scope,
            valid_from: t.delegation.valid_from,
            valid_until: t.delegation.valid_until,
          },
        ],
        note:
          "Hosted business agent: the gateway operates this endpoint under the brand's delegation. " +
          "Delegation does not transfer liability; the brand remains bound by quotes/receipts issued here.",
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

function capabilities(t) {
  const base = (id, actionType, title, description) => ({
    capability_id: id,
    version: "1.0.0",
    action_type: actionType,
    title,
    description,
    business: businessRef(t),
    vertical_profiles: t.vertical_profiles,
    rate_limits: { requests_per_minute: 120, burst: 20 },
    sla: { response_time_ms_p95: 2000, availability_percent: 99 },
  });
  const firstSku = t.catalog.find((p) => p.inventory > 0)?.sku ?? t.catalog[0]?.sku;
  return {
    capabilities: [
      {
        // Listed first: the transactable capability (validator quotes it).
        ...base("product.order", "order", `Order from ${t.name}`,
          "Binding quote with shipping and tax, inventory held until quote expiry, then hash-bound approval and idempotent execution."),
        input_schema: {
          type: "object",
          required: ["items"],
          properties: {
            items: {
              type: "array", minItems: 1,
              items: {
                type: "object", required: ["sku", "quantity"],
                properties: { sku: { type: "string" }, quantity: { type: "integer", minimum: 1, maximum: 20 } },
                additionalProperties: false,
              },
            },
            shipping_region: { type: "string", description: "US state code for tax/shipping, e.g. CA. Full address is released only after approval." },
            shipping_method: { type: "string", enum: ["standard", "expedited", "local_pickup"] },
            payment_plan: { type: "string", enum: ["full", "deposit"] },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object", required: ["order_reference", "estimated_ship_date"],
          properties: { order_reference: { type: "string" }, estimated_ship_date: { type: "string", format: "date" } },
        },
        pricing: { model: "quoted", currency: t.currency, notes: "Catalog price + shipping + tax, fixed exactly in the signed quote." },
        commitment: { binding_quote: true, hold_duration_seconds: QUOTE_TTL_MS / 1000, cancellation_policy: t.cancellation_policy },
        approval_requirement: "user_approval",
        data_required: DATA_REQUIRED_ORDER,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: [
          "bap.validation.unknown_capability", "bap.validation.unknown_sku",
          "bap.capacity.insufficient_inventory", "bap.consent.commitment_hash_mismatch",
          "bap.payment.payment_authorization_invalid",
        ],
        extensions: {
          "org.businessagentprotocol.reference": {
            example_input: { items: [{ sku: firstSku, quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
          },
        },
      },
      {
        ...base("product.search", "search", `Search ${t.name}`,
          "Search the catalog by keyword, price, and live availability. No identity required."),
        input_schema: {
          type: "object",
          properties: {
            query: { type: "string" },
            max_price_minor: { type: "integer", minimum: 0 },
            in_stock_only: { type: "boolean" },
          },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["results"], properties: { results: { type: "array", items: { type: "object" } } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: "Search is informational; only a signed quote binds price and inventory." },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.unknown_capability"],
      },
      {
        ...base("order.cancel", "cancel", "Cancel an order", "Cancel before shipment for a full refund; idempotent, restocks inventory."),
        input_schema: {
          type: "object", required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" }, idempotency_key: { type: "string" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "user_approval",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Match the order to its buyer", required: false, retention_days: 365 }],
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: ["bap.validation.unknown_receipt"],
      },
      {
        ...base("order.status", "support", "Order status", "Fulfillment status and signed lifecycle events for an order receipt."),
        input_schema: {
          type: "object", required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.unknown_receipt"],
      },
      {
        ...base("shop.support", "support", `Message ${t.name}`,
          "Support conversation with the brand's business agent; a human can join. Conversation never expands consent."),
        input_schema: {
          type: "object", required: ["message"],
          properties: {
            message: { type: "string", minLength: 1 },
            receipt_id: { type: "string", format: "uuid" },
            pseudonymous_id: { type: "string" },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object", required: ["ticket_id", "reply"],
          properties: { ticket_id: { type: "string" }, reply: { type: "string" } },
        },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "none",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Thread the conversation without raw identity", required: false, retention_days: 365 }],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.invalid_message"],
      },
    ],
  };
}

// ------------------------------------------------------------------- admin
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;
const SKU_RE = /^[a-z0-9][a-z0-9-_]*$/i;

function validateBrandInput(body) {
  const errors = [];
  if (!body || typeof body !== "object") return ["body must be a JSON object"];
  if (!DOMAIN_RE.test(String(body.domain ?? "").toLowerCase())) errors.push("domain must be a valid hostname");
  if (!String(body.name ?? "").trim()) errors.push("name is required");
  if (!Array.isArray(body.catalog) || body.catalog.length === 0) {
    errors.push("catalog must be a non-empty array");
  } else {
    const seen = new Set();
    body.catalog.forEach((p, i) => {
      if (!SKU_RE.test(String(p?.sku ?? ""))) errors.push(`catalog[${i}].sku is invalid`);
      else if (seen.has(p.sku)) errors.push(`catalog[${i}].sku duplicates ${p.sku}`);
      else seen.add(p.sku);
      if (!String(p?.name ?? "").trim()) errors.push(`catalog[${i}].name is required`);
      if (!Number.isInteger(p?.price_minor) || p.price_minor < 0) errors.push(`catalog[${i}].price_minor must be an integer >= 0`);
      if (!Number.isInteger(p?.inventory) || p.inventory < 0) errors.push(`catalog[${i}].inventory must be an integer >= 0`);
    });
  }
  if (body.webhook_url !== undefined && body.webhook_url !== null) {
    try {
      const u = new URL(String(body.webhook_url));
      if (!["http:", "https:"].includes(u.protocol)) errors.push("webhook_url must be http(s)");
    } catch {
      errors.push("webhook_url must be a valid URL");
    }
  }
  return errors;
}

function tenantSummary(t) {
  return {
    domain: t.domain,
    name: t.name,
    legal_name: t.legal_name,
    status: t.status,
    onboarded_at: t.onboarded_at,
    vertical_profiles: t.vertical_profiles,
    discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
    canonical_discovery_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
    endpoints: {
      capabilities: `${brandOrigin(t)}/bap/capabilities`,
      actions: `${brandOrigin(t)}/bap/actions`,
    },
    delegated_key: { key_id: t.key.key_id, algorithm: "Ed25519", public_key: t.key.public_key },
    delegation: t.delegation,
    webhook_url: t.webhook_url,
    catalog_size: t.catalog.length,
    orders: t.orders.size,
  };
}

async function handleOnboard(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req);
  const errors = validateBrandInput(body);
  if (errors.length) {
    return fail(res, 400, "validation", "invalid_brand", "Brand onboarding input is invalid.",
      errors.map((issue) => ({ field: "brand", issue })));
  }
  const domain = String(body.domain).toLowerCase();
  if (tenants.has(domain)) {
    return fail(res, 409, "validation", "brand_already_onboarded", `${domain} is already onboarded on this gateway.`);
  }
  const t = createTenant(body);
  send(res, 201, {
    ...tenantSummary(t),
    next_steps: [
      `Point https://${t.domain}/.well-known/business-agent.json and https://${t.domain}/bap/* at this gateway (CNAME/reverse proxy), or link agents to the gateway discovery_url.`,
      "Verify the delegation by fetching the discovery document and checking the signature against delegated_key.public_key.",
      "Submit the brand domain to a verified registry for an expiring conformance badge; gateway listing alone is not independent verification.",
    ],
  });
}

// ---------------------------------------------------------------- discover
// Registry-style discovery across onboarded brands. This is the gateway's
// own directory (hosted brands only) — a convenience entry point, never a
// gatekeeper: agents can always go straight to a brand's well-known doc.
function handleDiscover(res, url) {
  const capability = url.searchParams.get("capability");
  const actionType = url.searchParams.get("action_type");
  const profile = url.searchParams.get("profile");
  const q = (url.searchParams.get("q") ?? "").toLowerCase().trim();
  const listings = [...tenants.values()]
    .filter((t) => t.status === "active")
    .map((t) => {
      const caps = capabilities(t).capabilities;
      const matchingProducts = q
        ? t.catalog
            .filter((p) => `${p.name} ${p.description} ${p.tags.join(" ")} ${p.sku}`.toLowerCase().includes(q))
            .map((p) => ({ sku: p.sku, name: p.name, price: money(p.price_minor, t.currency), in_stock: availableUnits(t, p) > 0 }))
        : undefined;
      return {
        domain: t.domain,
        name: t.name,
        legal_name: t.legal_name,
        status: t.status,
        vertical_profiles: t.vertical_profiles,
        conformance_level: "L4",
        discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
        canonical_discovery_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
        capabilities: caps.map((c) => ({ capability_id: c.capability_id, action_type: c.action_type, title: c.title })),
        hosted_by: GATEWAY_DOMAIN,
        onboarded_at: t.onboarded_at,
        ...(matchingProducts ? { matching_products: matchingProducts } : {}),
        _caps: caps,
      };
    })
    .filter((l) => !capability || l._caps.some((c) => c.capability_id === capability))
    .filter((l) => !actionType || l._caps.some((c) => c.action_type === actionType))
    .filter((l) => !profile || l.vertical_profiles.includes(profile))
    .filter((l) => !q || l.name.toLowerCase().includes(q) || (l.matching_products?.length ?? 0) > 0)
    .sort((a, b) => a.domain.localeCompare(b.domain)) // alphabetical; no pay-to-rank
    .map(({ _caps, ...listing }) => listing);
  send(res, 200, { gateway: GATEWAY_DOMAIN, count: listings.length, listings });
}

// ------------------------------------------------------------- BAP actions
function publicProduct(t, p) {
  const available = availableUnits(t, p);
  return {
    sku: p.sku,
    name: p.name,
    description: p.description,
    price: money(p.price_minor, t.currency),
    inventory_available: available,
    in_stock: available > 0,
    tags: p.tags,
    url: `${brandOrigin(t)}/products/${p.sku}`,
  };
}

async function handleSearch(t, req, res) {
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
  const results = t.catalog
    .map((p) => publicProduct(t, p))
    .filter((p) => !query || `${p.name} ${p.description} ${p.tags.join(" ")} ${p.sku}`.toLowerCase().includes(query))
    .filter((p) => params.max_price_minor === undefined || p.price.amount_minor <= params.max_price_minor)
    .filter((p) => !params.in_stock_only || p.in_stock);
  send(res, 200, { capability_id: "product.search", business: businessRef(t), results, result_count: results.length });
}

async function handleQuote(t, req, res) {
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
  if (params.shipping_method !== undefined && t.shipping_minor[params.shipping_method] === undefined) {
    return fail(res, 400, "validation", "invalid_shipping_method", "shipping_method must be standard, expedited, or local_pickup.");
  }
  if (params.payment_plan !== undefined && !["full", "deposit"].includes(params.payment_plan)) {
    return fail(res, 400, "validation", "invalid_payment_plan", "payment_plan must be full or deposit.");
  }
  const itemsIn = Array.isArray(params.items) ? params.items : [];
  if (itemsIn.length === 0) {
    return fail(res, 400, "validation", "missing_items", "parameters.items must contain at least one {sku, quantity}.",
      [{ field: "parameters.items", issue: "at least one item required" }]);
  }
  const merged = new Map();
  for (const item of itemsIn) {
    if (!isPlainObject(item) || Object.keys(item).some((f) => !["sku", "quantity"].includes(f))) {
      return fail(res, 400, "validation", "invalid_item", "Each item must be exactly {sku, quantity}.");
    }
    const sku = typeof item.sku === "string" ? item.sku : "";
    const quantity = item.quantity;
    if (!t.bySku.has(sku)) {
      return fail(res, 400, "validation", "unknown_sku", `Unknown sku for ${t.domain}: ${sku}`,
        [{ field: "parameters.items", issue: `unknown sku ${sku}` }]);
    }
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", "quantity must be an integer 1-20.",
        [{ field: "parameters.items", issue: "quantity must be an integer 1-20" }]);
    }
    merged.set(sku, (merged.get(sku) ?? 0) + quantity);
  }
  const items = [...merged.entries()].map(([sku, quantity]) => ({ sku, quantity }));
  for (const { sku, quantity } of items) {
    if (quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", `Merged quantity for ${sku} exceeds the per-item maximum of 20.`,
        [{ field: "parameters.items", issue: `merged quantity for ${sku} over maximum` }]);
    }
  }
  for (const { sku, quantity } of items) {
    const available = availableUnits(t, t.bySku.get(sku));
    if (quantity > available) {
      return fail(res, 409, "capacity", "insufficient_inventory",
        available === 0 ? `${t.bySku.get(sku).name} is sold out.` : `Only ${available} × ${t.bySku.get(sku).name} available; ${quantity} requested.`,
        [{ field: "parameters.items", issue: `insufficient inventory for ${sku}` }],
        { sku, requested: quantity, available });
    }
  }
  const shippingRegion = String(params.shipping_region ?? "CA").toUpperCase();
  const shippingMethod = t.shipping_minor[params.shipping_method] !== undefined ? params.shipping_method : "standard";
  const paymentPlan = params.payment_plan === "deposit" ? "deposit" : "full";

  const lineItems = items.map(({ sku, quantity }) => {
    const p = t.bySku.get(sku);
    return { description: p.name, quantity, unit_amount: money(p.price_minor, t.currency), amount: money(p.price_minor * quantity, t.currency) };
  });
  const subtotal = lineItems.reduce((sum, li) => sum + li.amount.amount_minor, 0);
  const shipping = shippingMethod === "standard" && subtotal >= t.free_shipping_threshold_minor
    ? 0
    : t.shipping_minor[shippingMethod];
  const taxBps = TAX_BPS[shippingRegion] ?? DEFAULT_TAX_BPS;
  const tax = Math.round((subtotal * taxBps) / 10000);
  lineItems.push({
    description: shipping === 0 && shippingMethod === "standard"
      ? `Shipping (standard, free over $${(t.free_shipping_threshold_minor / 100).toFixed(0)})`
      : `Shipping (${shippingMethod.replace("_", " ")})`,
    quantity: 1, unit_amount: money(shipping, t.currency), amount: money(shipping, t.currency),
  });
  lineItems.push({
    description: `Sales tax (${shippingRegion} ${(taxBps / 100).toFixed(2)}%)`,
    quantity: 1, unit_amount: money(tax, t.currency), amount: money(tax, t.currency),
  });
  const total = subtotal + shipping + tax;
  const depositDue = paymentPlan === "deposit" ? Math.round(total * 0.3) : total;
  const now = Date.now();
  const quote = {
    quote_id: randomUUID(),
    capability_id: "product.order",
    business: businessRef(t),
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + QUOTE_TTL_MS).toISOString(),
    parameters: { items, shipping_region: shippingRegion, shipping_method: shippingMethod, payment_plan: paymentPlan },
    price: money(total, t.currency),
    line_items: lineItems,
    taxes_included: false,
    terms: {
      summary:
        `${items.map((i) => `${i.quantity} × ${t.bySku.get(i.sku).name}`).join(", ")} from ${t.name} — ` +
        `$${(total / 100).toFixed(2)} total including shipping and ${shippingRegion} tax. ` +
        (paymentPlan === "deposit"
          ? `$${(depositDue / 100).toFixed(2)} deposit (30%) charged on order, $${((total - depositDue) / 100).toFixed(2)} balance on fulfillment; never more than the total.`
          : "Charged in full on order.") +
        " Ships within 2 business days. Inventory is held until this quote expires.",
      cancellation_policy: t.cancellation_policy,
      cancellation_deadline: new Date(now + 2 * 86400_000).toISOString(),
      refund_policy: t.refund_policy,
      terms_url: `${brandOrigin(t)}/terms`,
    },
    hold: { hold_id: `hold_${randomUUID()}`, expires_at: new Date(now + QUOTE_TTL_MS).toISOString() },
    data_required: DATA_REQUIRED_ORDER,
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(total, t.currency),
      timing: paymentPlan === "deposit" ? "deposit_then_balance" : "on_execute",
    },
    approval_requirement: "user_approval",
    extensions: {
      "org.businessagentprotocol.gateway": {
        hosted_by: GATEWAY_DOMAIN,
        subtotal: money(subtotal, t.currency),
        shipping: money(shipping, t.currency),
        tax: money(tax, t.currency),
        amount_due_on_execute: money(depositDue, t.currency),
        balance_due_on_fulfillment: money(total - depositDue, t.currency),
      },
    },
  };
  quote.commitment_hash = commitmentHash(quote);
  const signed = signDoc(t, quote);
  t.quotes.set(signed.quote_id, signed);
  send(res, 200, signed);
}

async function handleApprove(t, req, res) {
  const body = await readJson(req);
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Schema + consent validation (hash binding, replay, expiry, scope,
  // data minimization, payment binding). Nothing is recorded on failure.
  const issue = validateApproval(t, body, quote);
  if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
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
  t.approvals.set(String(body.approval_id), body);
  t.approvalNonces.add(String(body.nonce));
  t.approvalByQuote.set(quote.quote_id, String(body.approval_id));
  send(res, 200, body);
}

async function handleExecute(t, req, res) {
  const body = await readJson(req);
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const prior = t.idempotency.get(idempotencyKey);
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, t.receipts.get(prior.receipt_id));
  }
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  // Single-use enforcement: executed quote / consumed approval can never
  // execute again, even after cancellation restocks the inventory.
  if (quote.executed || t.consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  const approval = t.approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  const payment = approval.payment_authorization ?? {};
  const cap = payment.amount_cap;
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) || !cap || cap.currency !== t.currency || cap.amount_minor < quote.price.amount_minor) {
    return fail(res, 402, "payment", "payment_authorization_invalid", "Payment authorization must be bound to the commitment hash with a cap >= quote total.");
  }
  for (const { sku, quantity } of quote.parameters.items) t.bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  t.consumedApprovals.add(String(approval.approval_id));

  const ext = quote.extensions["org.businessagentprotocol.gateway"];
  const charged = ext.amount_due_on_execute;
  const receiptId = randomUUID();
  const prefix = t.name.replace(/[^A-Za-z]/g, "").slice(0, 2).toUpperCase() || "GW";
  const orderReference = `${prefix}-${(++t.orderCounter).toString().padStart(4, "0")}-${randomUUID().slice(0, 4).toUpperCase()}`;
  const executedAt = new Date();
  const estimatedShipDate = new Date(executedAt.getTime() + 2 * 86400_000).toISOString().slice(0, 10);
  const receipt = signDoc(t, {
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    capability_id: "product.order",
    business: businessRef(t),
    commitment_hash: quote.commitment_hash,
    status: "completed",
    executed_at: executedAt.toISOString(),
    idempotency_key: idempotencyKey,
    outcome: {
      summary: `Order ${orderReference} confirmed at ${t.name}: ${quote.parameters.items.map((i) => `${i.quantity} × ${t.bySku.get(i.sku).name}`).join(", ")}. Ships by ${estimatedShipDate}.`,
      details: {
        order_reference: orderReference,
        items: quote.parameters.items,
        shipping_method: quote.parameters.shipping_method,
        shipping_region: quote.parameters.shipping_region,
        shipping_address_provided: Boolean(body.shipping_address),
        estimated_ship_date: estimatedShipDate,
        order_total: quote.price,
        amount_charged_now: charged,
        balance_due_on_fulfillment: ext.balance_due_on_fulfillment,
        hosted_by: GATEWAY_DOMAIN,
      },
    },
    amount_charged: charged,
    line_items: quote.line_items,
    references: {
      business_reference: orderReference,
      payment_reference: String(payment.authorization_id ?? ""),
      confirmation_code: orderReference,
    },
    terms_snapshot: { cancellation_policy: t.cancellation_policy, refund_policy: t.refund_policy, terms_url: `${brandOrigin(t)}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${brandOrigin(t)}/bap/actions/dispute`,
    },
    support: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
  t.receipts.set(receiptId, receipt);
  t.orders.set(receiptId, { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate });
  t.idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
  recordEvent(t, "quote.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { price: quote.price }, receiptId);
  recordEvent(t, "approval.recorded", { quote_id: quote.quote_id, receipt_id: receiptId }, { approval_id: approval.approval_id }, receiptId);
  recordEvent(t, "execution.completed", { quote_id: quote.quote_id, receipt_id: receiptId }, { status: "processing", order_reference: orderReference }, receiptId);
  recordEvent(t, "receipt.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { receipt_id: receiptId, status: "completed" }, receiptId);
  emitOrderWebhook(t, "order.created", {
    order_reference: orderReference,
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    commitment_hash: quote.commitment_hash,
    items: quote.parameters.items,
    order_total: quote.price,
    amount_charged: charged,
    shipping_region: quote.parameters.shipping_region,
    shipping_method: quote.parameters.shipping_method,
    estimated_ship_date: estimatedShipDate,
    pseudonymous_id: approval.approver.pseudonymous_id,
  });
  send(res, 201, receipt);
}

async function handleCancel(t, req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = t.receipts.get(String(body.receipt_id));
  if (!receipt || !t.orders.has(String(body.receipt_id))) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  }
  const existing = t.cancellations.get(receipt.receipt_id);
  if (existing) return send(res, 200, existing);
  const order = t.orders.get(receipt.receipt_id);
  for (const { sku, quantity } of order.items) t.bySku.get(sku).inventory += quantity;
  order.status = "cancelled";
  const executedAt = new Date();
  const cancellation = signDoc(t, {
    receipt_id: randomUUID(),
    quote_id: receipt.quote_id,
    approval_id: receipt.approval_id,
    capability_id: "product.order",
    business: businessRef(t),
    commitment_hash: receipt.commitment_hash,
    status: "cancelled",
    executed_at: executedAt.toISOString(),
    idempotency_key: String(body.idempotency_key ?? `cancel_${receipt.receipt_id}`),
    outcome: {
      summary: `Order ${receipt.references.business_reference} at ${t.name} cancelled before shipment; $${(receipt.amount_charged.amount_minor / 100).toFixed(2)} refunded to the original payment method.`,
      details: { cancels_receipt_id: receipt.receipt_id, refund: receipt.amount_charged, restocked: order.items },
    },
    amount_charged: money(0, t.currency),
    references: receipt.references,
    terms_snapshot: { cancellation_policy: t.cancellation_policy, refund_policy: t.refund_policy, terms_url: `${brandOrigin(t)}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${brandOrigin(t)}/bap/actions/dispute`,
    },
    support: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
  t.cancellations.set(receipt.receipt_id, cancellation);
  t.receipts.set(cancellation.receipt_id, cancellation);
  recordEvent(t, "cancellation.completed", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled", refund: receipt.amount_charged }, receipt.receipt_id);
  recordEvent(t, "refund.issued", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { refund: receipt.amount_charged }, receipt.receipt_id);
  emitOrderWebhook(t, "order.cancelled", {
    order_reference: receipt.references.business_reference,
    receipt_id: receipt.receipt_id,
    cancellation_receipt_id: cancellation.receipt_id,
    refund: receipt.amount_charged,
    restocked: order.items,
  });
  send(res, 201, cancellation);
}

const DISPUTE_REASONS = new Set(["not_as_quoted", "not_fulfilled", "charged_incorrectly", "cancellation_refused", "data_misuse", "unauthorized", "other"]);
async function handleDispute(t, req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  const receipt = t.receipts.get(String(body.receipt_id));
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  const quote = t.quotes.get(String(receipt.quote_id));
  const approval = t.approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  const { executed: _held, ...quoteEvidence } = quote;
  const discovery = discoveryDoc(t);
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
        document_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
      },
      quote: quoteEvidence,
      approval,
      receipt,
      lifecycle_events: t.eventsByReceipt.get(receipt.receipt_id) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  });
}

async function handleSupport(t, req, res) {
  const body = await readJson(req);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message must be at most 4000 characters.");
  if (!message) return fail(res, 400, "validation", "invalid_message", "message is required.");
  const order = body.receipt_id ? t.orders.get(String(body.receipt_id)) : undefined;
  send(res, 201, {
    ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
    status: "open",
    reply:
      `Thanks for writing to ${t.name}. ` +
      (order ? `Your order is ${order.status} and estimated to ship by ${order.estimated_ship_date}. ` : "") +
      "The brand's business agent has your message; a human can join this thread. " +
      "Note: conversation can't change an order — changes go through a new quote you approve.",
    human_fallback: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
}

function storefrontHtml(t) {
  const items = t.catalog.map((p) => {
    const pub = publicProduct(t, p);
    return `<li><strong>${escapeHtml(p.name)}</strong> — $${(p.price_minor / 100).toFixed(2)} ` +
      `${pub.in_stock ? `(${pub.inventory_available} available)` : "(sold out)"}<br>${escapeHtml(p.description)}</li>`;
  }).join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>${escapeHtml(t.name)} — hosted on the BAP gateway</title></head><body>
<h1>${escapeHtml(t.name)}</h1>
<p>Independent brand, own domain (<code>${escapeHtml(t.domain)}</code>), business agent hosted by
<code>${escapeHtml(GATEWAY_DOMAIN)}</code> under delegation. Humans shop here; personal agents
discover <a href="/brands/${escapeHtml(t.domain)}/.well-known/business-agent.json">/.well-known/business-agent.json</a>
and transact via the Business Agent Protocol — no marketplace in between.</p>
<ul>\n${items}\n</ul>
</body></html>`;
}

// ------------------------------------------------------------------ routes
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  void (async () => {
    try {
      if (req.method === "GET" && path === "/health") return send(res, 200, { ok: true, brands: tenants.size });
      if (req.method === "GET" && path === "/") {
        return send(res, 200, {
          gateway: GATEWAY_DOMAIN,
          protocol: "business-agent-protocol",
          bap_version: PROTOCOL_VERSION,
          description: "Hosted business-agent gateway: brands onboard once, personal agents discover and transact via BAP.",
          endpoints: {
            onboard_brand: "POST /admin/brands",
            discover: "GET /discover?capability=product.order&q=serum",
            brand_discovery: "GET /brands/:domain/.well-known/business-agent.json",
            brand_actions: "POST /brands/:domain/bap/actions/{search,quote,approve,execute,cancel}",
          },
          brands_onboarded: tenants.size,
        });
      }
      if (req.method === "GET" && path === "/discover") return handleDiscover(res, url);
      if (req.method === "POST" && path === "/admin/brands") return await handleOnboard(req, res);
      if (req.method === "GET" && path === "/admin/brands") {
        if (!requireAdmin(req, res)) return;
        return send(res, 200, { brands: [...tenants.values()].map(tenantSummary) });
      }

      const adminMatch = path.match(/^\/admin\/brands\/([^/]+)(\/webhooks|\/suspend|\/activate)?$/);
      if (adminMatch) {
        if (!requireAdmin(req, res)) return;
        const domain = decodeURIComponent(adminMatch[1]).toLowerCase();
        const t = tenants.get(domain);
        if (!t) return fail(res, 404, "validation", "unknown_brand", `No onboarded brand for domain: ${domain}`);
        const sub = adminMatch[2] ?? "";
        if (req.method === "GET" && sub === "") {
          return send(res, 200, {
            ...tenantSummary(t),
            catalog: t.catalog.map((p) => publicProduct(t, p)),
            webhook_log_size: t.webhookLog.length,
          });
        }
        if (req.method === "GET" && sub === "/webhooks") {
          return send(res, 200, { domain: t.domain, count: t.webhookLog.length, webhooks: t.webhookLog });
        }
        if (req.method === "POST" && sub === "/suspend") {
          t.status = "suspended";
          return send(res, 200, tenantSummary(t));
        }
        if (req.method === "POST" && sub === "/activate") {
          t.status = "active";
          return send(res, 200, tenantSummary(t));
        }
        return fail(res, 404, "validation", "unknown_route", `No route for ${req.method} ${path}`);
      }

      const brandMatch = path.match(/^\/brands\/([^/]+)(\/.*)?$/);
      if (brandMatch) {
        const domain = decodeURIComponent(brandMatch[1]).toLowerCase();
        const rest = brandMatch[2] ?? "/";
        const t = requireActiveTenant(res, domain);
        if (!t) return;
        const route = `${req.method} ${rest}`;
        if (route === "GET /" || route === "GET ") return send(res, 200, storefrontHtml(t), "text/html; charset=utf-8");
        if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc(t));
        if (route === "GET /bap/capabilities") return send(res, 200, capabilities(t));
        if (route === "GET /health") return send(res, 200, { ok: true, brand: t.domain });
        if (route === "GET /api/products") return send(res, 200, { products: t.catalog.map((p) => publicProduct(t, p)) });
        if (route === "POST /bap/actions/search") return await handleSearch(t, req, res);
        if (route === "POST /bap/actions/quote") return await handleQuote(t, req, res);
        if (route === "POST /bap/actions/approve") return await handleApprove(t, req, res);
        if (route === "POST /bap/actions/execute") return await handleExecute(t, req, res);
        if (route === "POST /bap/actions/cancel") return await handleCancel(t, req, res);
        if (route === "POST /bap/actions/dispute") return await handleDispute(t, req, res);
        if (route === "POST /bap/actions/support") return await handleSupport(t, req, res);
        const receiptMatch = rest.match(/^\/bap\/actions\/receipts\/(.+)$/);
        if (req.method === "GET" && receiptMatch) {
          const receipt = t.receipts.get(decodeURIComponent(receiptMatch[1]));
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
          return send(res, 200, receipt);
        }
        const statusMatch = rest.match(/^\/bap\/actions\/status\/(.+)$/);
        if (req.method === "GET" && statusMatch) {
          const id = decodeURIComponent(statusMatch[1]);
          const receipt = t.receipts.get(id);
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
          const order = t.orders.get(id);
          return send(res, 200, {
            receipt_id: id,
            status: t.cancellations.has(id) ? "cancelled" : receipt.status,
            order_status: order?.status,
            order_reference: receipt.references?.business_reference,
            estimated_ship_date: order?.estimated_ship_date,
            outcome: receipt.outcome,
            lifecycle_events: t.eventsByReceipt.get(id) ?? [],
          });
        }
        return fail(res, 404, "validation", "unknown_route", `No route for ${route} on brand ${domain}`);
      }

      return fail(res, 404, "validation", "unknown_route", `No route for ${req.method} ${path}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

server.listen(PORT, () => {
  console.log(`BAP hosted gateway listening on http://127.0.0.1:${server.address().port}`);
  console.log(`Onboard a brand:  POST http://127.0.0.1:${server.address().port}/admin/brands`);
  console.log(`Discover brands:  GET  http://127.0.0.1:${server.address().port}/discover?capability=product.order`);
  if (!ADMIN_TOKEN) console.log("WARNING: GATEWAY_ADMIN_TOKEN unset — /admin/* is open (prototype only).");
});
