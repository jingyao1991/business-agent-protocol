#!/usr/bin/env node
// BrightNest Cleaning — fictional design-partner pilot business (Draft 0.1,
// zero adopters, simulated payments). Manifest-driven: manifest.json is the
// single authoring model; this server compiles it with the repo compiler,
// signs the compiled discovery with the partner key, and serves the Core
// lifecycle (quote -> approve -> execute -> receipt) for
// cleaning.book_visit. Nothing here is a real business or a real booking.
//
//   PORT=8795 node server.mjs
//   MERCHANT_AGENT_PROTOCOL_MANIFEST=<path>   manifest to serve (default ./manifest.json)
//   MERCHANT_AGENT_PROTOCOL_KEY_FILE=<path>   {"keys":[{key_id,public_key,private_key_pem,status}]}
//                         as written by tools/keygen.mjs. Without it an
//                         ephemeral key is generated and published in
//                         discovery (sandbox only; the manifest's example
//                         public key is replaced in memory, never on disk).
import http from "node:http";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compileManifest } from "../../tools/compile_manifest.mjs";
// Shared Core server kit: canonicalization, signing, error envelope,
// body cap, rate limiting, and the whole approval-verification floor
// live in kit/core.mjs (see kit/README-core.md) — not copy-pasted here.
import {
  canonicalize, hashOf, nowISO, createSigner, err, send, isObj, readBody,
  createRateLimiter, originRejected, verifyApproval, recordApproval,
  verifyExecuteBinding,
} from "../../kit/core.mjs";
export { canonicalize }; // preserved export for existing importers

const here = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8795);
const manifest = JSON.parse(readFileSync(process.env.MERCHANT_AGENT_PROTOCOL_MANIFEST || join(here, "manifest.json"), "utf8"));
const DOMAIN = manifest.business.domain;
const BASE = `https://${DOMAIN}`;
const BUSINESS = { domain: DOMAIN, legal_name: manifest.business.legal_name };
const QUOTE_TTL_MS = 15 * 60 * 1000;
const CREWS_PER_SLOT = 2; // two crews can start a visit at the same time

// ---------- partner key ----------
let KEY_ID, privateKey;
if (process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE) {
  const keys = JSON.parse(readFileSync(process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE, "utf8")).keys ?? [];
  const active = keys.find((k) => k.status === "active" && k.private_key_pem);
  if (!active) throw new Error("MERCHANT_AGENT_PROTOCOL_KEY_FILE has no active key with private_key_pem (see tools/keygen.mjs)");
  KEY_ID = active.key_id;
  privateKey = crypto.createPrivateKey(active.private_key_pem);
  // Publish exactly the keys the partner holds; the manifest must agree.
  manifest.signing_keys = keys.map(({ private_key_pem, ...pub }) => pub);
} else {
  const pair = crypto.generateKeyPairSync("ed25519");
  privateKey = pair.privateKey;
  KEY_ID = manifest.signing_keys.find((k) => k.status === "active")?.key_id ?? "brightnest-pilot-ephemeral";
  const t0 = Date.now();
  manifest.signing_keys = [{
    key_id: KEY_ID, algorithm: "Ed25519",
    public_key: pair.publicKey.export({ format: "jwk" }).x, status: "active",
    valid_from: new Date(t0 - 86400000).toISOString(),
    valid_until: new Date(t0 + 365 * 86400000).toISOString(),
  }];
  console.error("warning: no MERCHANT_AGENT_PROTOCOL_KEY_FILE; ephemeral signing key (sandbox only)");
}

const sign = createSigner({ privateKey, keyId: KEY_ID });

// ---------- compiled bindings are the served documents ----------
const bindings = compileManifest(manifest);
const discovery = sign({ ...bindings["merchant-agent-protocol.json"], updated_at: nowISO() });
const openapi = bindings["openapi.json"];
const capability = {
  ...manifest.capabilities.find((c) => c.capability_id === "cleaning.book_visit"),
  business: BUSINESS,
  capability_hash: discovery.capabilities.find((c) => c.capability_id === "cleaning.book_visit").capability_hash,
};

// ---------- state ----------
const quotes = new Map(), approvals = new Map(), receipts = new Map();
const seenNonces = new Set(), usedAuthIds = new Set(), idempotency = new Map();
const approvalState = { approvals, seenNonces, usedAuthIds }; // kit replay state

const PRICES = { standard: 9900, deep: 17900, move_out: 24900 }; // minor units, taxes included
const PER_EXTRA_BEDROOM = 2500, PER_ADD_ON = 3000;
const SERVICE_LABEL = { standard: "Standard clean", deep: "Deep clean", move_out: "Move-out clean" };
const ADD_ON_LABEL = { inside_fridge: "Inside fridge", inside_oven: "Inside oven", laundry: "Laundry" };

// Live crew holds: unexpired quotes plus executed bookings at the same start.
function slotTaken(startsAt) {
  // An executed booking's quote is still in `quotes` until expiry;
  // counting both would let one booking block both crews (cycle-14).
  const executedQuoteIds = new Set([...receipts.values()].map((r) => r.quote_id));
  let n = 0;
  for (const q of quotes.values())
    if (!executedQuoteIds.has(q.quote_id) &&
        q.parameters.starts_at === startsAt && Date.parse(q.expires_at) > Date.now()) n++;
  for (const r of receipts.values())
    if (r.outcome.details.starts_at === startsAt) n++;
  return n >= CREWS_PER_SLOT;
}

function handleQuote(req, res, body) {
  if (body.capability_id !== capability.capability_id)
    return err(res, 404, "merchant-agent-protocol.validation.unknown_capability", "Unknown capability_id");
  const p = body.parameters, fe = [];
  if (!isObj(p)) fe.push({ field: "parameters", issue: "must be an object" });
  else {
    for (const k of Object.keys(p))
      if (!["service_type", "bedrooms", "starts_at", "service_address", "add_ons"].includes(k))
        fe.push({ field: `parameters.${k}`, issue: "unknown field" });
    if (!Object.hasOwn(PRICES, p.service_type ?? ""))
      fe.push({ field: "parameters.service_type", issue: "must be standard, deep, or move_out" });
    if (!Number.isSafeInteger(p.bedrooms) || p.bedrooms < 1 || p.bedrooms > 6)
      fe.push({ field: "parameters.bedrooms", issue: "must be an integer 1..6" });
    const starts = Date.parse(p.starts_at ?? "");
    if (!starts || starts <= Date.now() || starts > Date.now() + 180 * 86400000)
      fe.push({ field: "parameters.starts_at", issue: "must be a future date-time within 180 days" });
    const a = p.service_address;
    if (!isObj(a) || ["line1", "city", "postal_code"].some((k) => typeof a[k] !== "string" || !a[k].trim()) ||
        Object.keys(a).some((k) => !["line1", "city", "postal_code"].includes(k)))
      fe.push({ field: "parameters.service_address", issue: "must be {line1, city, postal_code} non-empty strings" });
    if (p.add_ons !== undefined &&
        (!Array.isArray(p.add_ons) || new Set(p.add_ons).size !== p.add_ons.length ||
         p.add_ons.some((x) => !Object.hasOwn(ADD_ON_LABEL, x ?? ""))))
      fe.push({ field: "parameters.add_ons", issue: "must be unique values from inside_fridge, inside_oven, laundry" });
  }
  if (fe.length) return err(res, 400, "merchant-agent-protocol.validation.invalid_parameters", "Invalid parameters", { field_errors: fe });
  const parameters = {
    service_type: p.service_type, bedrooms: p.bedrooms,
    starts_at: new Date(Date.parse(p.starts_at)).toISOString(),
    service_address: { line1: p.service_address.line1, city: p.service_address.city, postal_code: p.service_address.postal_code },
    ...(p.add_ons?.length ? { add_ons: [...p.add_ons] } : {}),
  };
  if (slotTaken(parameters.starts_at))
    return err(res, 409, "merchant-agent-protocol.capacity.slot_unavailable", "No crew available at that start time; quote a different starts_at", { retryable: true });
  const lineItems = [{
    description: `${SERVICE_LABEL[p.service_type]} (${p.bedrooms} bedroom${p.bedrooms > 1 ? "s" : ""})`,
    quantity: 1,
    unit_amount: { amount_minor: PRICES[p.service_type] + PER_EXTRA_BEDROOM * (p.bedrooms - 1), currency: "USD" },
    amount: { amount_minor: PRICES[p.service_type] + PER_EXTRA_BEDROOM * (p.bedrooms - 1), currency: "USD" },
  }];
  for (const addOn of parameters.add_ons ?? [])
    lineItems.push({ description: ADD_ON_LABEL[addOn], quantity: 1,
      unit_amount: { amount_minor: PER_ADD_ON, currency: "USD" },
      amount: { amount_minor: PER_ADD_ON, currency: "USD" } });
  const total = lineItems.reduce((s, li) => s + li.amount.amount_minor, 0);
  const issued = new Date(), expires = new Date(issued.getTime() + QUOTE_TTL_MS);
  const quote = {
    quote_id: crypto.randomUUID(), capability_id: capability.capability_id, business: BUSINESS,
    status: "quoted", issued_at: issued.toISOString(), expires_at: expires.toISOString(),
    parameters,
    price: { amount_minor: total, currency: "USD" },
    line_items: lineItems, taxes_included: true,
    terms: {
      summary: `${SERVICE_LABEL[p.service_type]} for a ${p.bedrooms}-bedroom home in ${parameters.service_address.city} ` +
        `on ${parameters.starts_at} for USD ${(total / 100).toFixed(2)} (simulated payment; fictional pilot)`,
      cancellation_policy: capability.commitment.cancellation_policy,
      refund_policy: "Full refund of amounts captured if BrightNest cannot staff the visit or the visit is cancelled inside the free window.",
      terms_url: `${BASE}/terms`,
    },
    hold: { hold_id: crypto.randomUUID(), expires_at: expires.toISOString() },
    data_required: capability.data_required,
    payment: { required: true, methods: ["card_wallet", "card"], amount_cap: { amount_minor: total, currency: "USD" }, timing: "on_execute" },
    approval_requirement: capability.approval_requirement,
    capability_version: capability.version, capability_hash: capability.capability_hash,
    protocol_version: "0.1",
  };
  quote.commitment_hash = hashOf(quote);
  const signed = sign(quote);
  quotes.set(signed.quote_id, signed);
  send(res, 200, signed);
}

function handleApprove(req, res, a) {
  // Full consent floor (hash/expiry/cap/consent/single-use/payment/
  // signer) in kit/core.mjs verifyApproval; first failure wins with
  // the same status/code/message as before the extraction.
  const verdict = verifyApproval(a, quotes.get(a.quote_id), approvalState);
  if (!verdict.ok) return err(res, verdict.status, verdict.code, verdict.message);
  recordApproval(a, approvalState);
  send(res, 200, a);
}

function handleExecute(req, res, body) {
  if (!body.idempotency_key || typeof body.idempotency_key !== "string")
    return err(res, 400, "merchant-agent-protocol.validation.missing_idempotency_key", "idempotency_key is required");
  const payloadKey = canonicalize({ quote_id: body.quote_id ?? null, approval_id: body.approval_id ?? null });
  const prior = idempotency.get(body.idempotency_key);
  if (prior) {
    if (prior.payloadKey !== payloadKey)
      return err(res, 409, "merchant-agent-protocol.validation.idempotency_key_reuse", "Idempotency key reused with a different payload");
    return send(res, 200, prior.receipt);
  }
  const q = quotes.get(body.quote_id);
  if (!q) return err(res, 404, "merchant-agent-protocol.validation.unknown_quote", "Unknown quote_id");
  const a = approvals.get(body.approval_id);
  if (!a || a.quote_id !== q.quote_id)
    return err(res, 403, "merchant-agent-protocol.consent.commitment_hash_mismatch", "Approval does not belong to this quote");
  const binding = verifyExecuteBinding(a, q);
  if (!binding.ok) return err(res, binding.status, binding.code, binding.message);
  a._consumed = true;
  const receipt = sign({
    receipt_id: crypto.randomUUID(), quote_id: q.quote_id, approval_id: a.approval_id,
    ...(a.payment_authorization ? { payment_authorization_id: a.payment_authorization.authorization_id } : {}),
    capability_id: q.capability_id, business: BUSINESS, commitment_hash: q.commitment_hash,
    status: "completed", executed_at: nowISO(), idempotency_key: body.idempotency_key,
    outcome: {
      summary: `Booked ${SERVICE_LABEL[q.parameters.service_type].toLowerCase()} on ${q.parameters.starts_at} ` +
        `in ${q.parameters.service_address.city} (simulated payment; fictional pilot)`,
      details: { service_type: q.parameters.service_type, bedrooms: q.parameters.bedrooms, starts_at: q.parameters.starts_at },
    },
    amount_charged: q.price, line_items: q.line_items,
    references: {
      confirmation_code: "BN-" + crypto.randomBytes(4).toString("hex").toUpperCase(),
      business_reference: q.quote_id,
      payment_reference: a.payment_authorization?.authorization_id || "none",
    },
    terms_snapshot: { cancellation_policy: q.terms.cancellation_policy, refund_policy: q.terms.refund_policy, terms_url: q.terms.terms_url },
    dispute: { window_ends_at: new Date(Date.now() + 30 * 86400000).toISOString(), route_url: `${BASE}/book` },
    support: { url: `${BASE}/book`, email: `hello@${DOMAIN}` },
    protocol_version: "0.1",
  });
  receipts.set(receipt.receipt_id, receipt);
  idempotency.set(body.idempotency_key, { payloadKey, receipt });
  send(res, 200, receipt);
}

const rateLimited = createRateLimiter(); // 600/min fixed window (kit default)

export const server = http.createServer(async (req, res) => {
  try {
    const path = new URL(req.url, "http://localhost").pathname;
    if (rateLimited(req.socket.remoteAddress || "?"))
      return err(res, 429, "merchant-agent-protocol.policy.rate_limited", "Rate limited", { retryable: true, retry_after_seconds: 60, headers: { "Retry-After": "60" } });
    const pv = req.headers["merchant-agent-protocol-protocol-version"];
    if (pv && pv !== "0.1") return err(res, 400, "merchant-agent-protocol.validation.unsupported_version", `Unsupported Merchant-Agent-Protocol-Protocol-Version ${pv}`);
    if (req.headers["merchant-agent-protocol-extensions"] && /;required/.test(req.headers["merchant-agent-protocol-extensions"]))
      return err(res, 400, "merchant-agent-protocol.validation.unsupported_extension", "Required extension not supported; supported: none");
    if (req.method === "GET" && path === "/health") return send(res, 200, { ok: true, business: DOMAIN });
    if (req.method === "GET" && path === "/.well-known/merchant-agent-protocol.json")
      return send(res, 200, discovery, { "Cache-Control": "public, max-age=3600" });
    if (req.method === "GET" && path === "/merchant-agent-protocol/capabilities") return send(res, 200, { capabilities: [capability] });
    if (req.method === "GET" && path === "/merchant-agent-protocol/openapi.json") return send(res, 200, openapi);
    if (req.method === "GET" && path.startsWith("/merchant-agent-protocol/actions/receipts/")) {
      const r = receipts.get(decodeURIComponent(path.slice("/merchant-agent-protocol/actions/receipts/".length)));
      if (!r) return err(res, 404, "merchant-agent-protocol.validation.unknown_receipt", "Unknown receipt_id");
      return send(res, 200, r, { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    }
    if (req.method === "POST" && ["/merchant-agent-protocol/actions/quote", "/merchant-agent-protocol/actions/approve", "/merchant-agent-protocol/actions/execute"].includes(path)) {
      if (!(req.headers["content-type"] || "").startsWith("application/json"))
        return err(res, 400, "merchant-agent-protocol.validation.invalid_content_type", "Content-Type must be application/json");
      if (originRejected(req))
        return err(res, 403, "merchant-agent-protocol.policy.origin_rejected", "Cross-origin request rejected");
      const body = await readBody(req, res);
      if (body === undefined) return;
      if (path.endsWith("/quote")) return handleQuote(req, res, body);
      if (path.endsWith("/approve")) return handleApprove(req, res, body);
      return handleExecute(req, res, body);
    }
    return err(res, 404, "merchant-agent-protocol.validation.unknown_route", "Unknown route");
  } catch {
    return err(res, 503, "merchant-agent-protocol.transient.internal_error", "Internal error", { retryable: true });
  }
});
if (import.meta.url === `file://${process.argv[1]}`) {
  // Loopback only by default: this is a sandbox business with
  // unauthenticated quote/approve/execute and (with MERCHANT_AGENT_PROTOCOL_KEY_FILE) a
  // real signing key. Binding all interfaces while logging 127.0.0.1
  // would expose it to the LAN (cycle-14). HOST overrides explicitly.
  const HOST = process.env.HOST || "127.0.0.1";
  server.listen(PORT, HOST, () => console.log(`BrightNest pilot Merchant Agent Protocol server on http://${HOST}:${PORT} domain=${DOMAIN}`));
}
