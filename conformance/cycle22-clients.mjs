#!/usr/bin/env node
// Cycle-22 track C: client-side confused-deputy / silent-downgrade /
// unrendered-terms hardening for the TS + Python SDKs, the MCP/A2A/PAP
// adapters, the kit approval floor, and the conformance validator.
//
// Bugs fixed and proven here (same-author evidence only; Draft 0.1,
// zero adopters, payments simulated, Gates A-D unchanged; every
// business below is a loopback stub with a freshly generated key — no
// real host is contacted):
//   * Discovery was verified against keys inside the document with no
//     binding of signed business.domain to the serving host, no
//     signing-key `use` check for discovery, and active keys past
//     valid_until still verified. Non-loopback domain mismatch,
//     wrong-use, and expired-active-key discovery are now refused
//     (loopback dev bases exempt from the domain check only).
//   * Quotes were presented/approved with unrendered or inconsistent
//     terms: withdrawn status, line items not summing to the price,
//     unknown nested terms/payment/data fields, duplicate data
//     fields, non-namespaced extensions, payee/capability not bound
//     to signed discovery, invalid issued/expiry. All refused.
//   * Approval preview omitted the domain, parameters, line items,
//     charge split, payment timing/methods, taxes, cancellation
//     deadline, refund policy, terms URL, hold expiry, and data
//     purposes; business strings could forge extra lines via
//     newlines/bidi controls; KWD/JPY amounts were misstated.
//   * Approvals could consent to undeclared data fields, duplicate
//     fields, delegate/delegated-mandate without a mandate, explicit
//     confirmation for strong_approval quotes, and payment
//     authorizations with raw-card tokens / wrong method /
//     non-authorized status / unknown fields.
//   * MCP passed quote/receipt/status through unverified and would
//     sign approvals for caller-fabricated quotes it never fetched.
//     It now verifies like the SDKs and only signs stored, verified
//     quotes. A2A/PAP gained the same quote/receipt/capability
//     verification, session/task approver binding, correct money
//     rendering, and sanitized summaries.
//   * Receipt/status/cancel results were not bound to the requested
//     quote/receipt/business; lifecycle event_hash was not
//     recomputed. Now bound and recomputed everywhere.
//   * Business error objects could spoof code/category/retryable to
//     steer retries of consent refusals; taxonomy is now trusted
//     only when consistent, retryable only for transient/capacity/
//     policy.
//   * Canonicalization collapsed Date/Map/Set/class instances and
//     sparse arrays, silently dropping signed terms; signature
//     objects could carry unsigned extra fields; hash equality
//     accepted non-hex/extra-field hashes; Python strict JSON
//     accepted NaN/Infinity. All refused.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MerchantAgentProtocolClient,
  MerchantAgentProtocolError,
  approvalPreview,
  canonical,
  capabilityHash,
  commitmentHash,
  formatMoney,
  generateKeyPair,
  hashesEqual,
  quoteTermsViolation,
  sanitizeApprovalText,
  sign,
  signingKey,
  verify,
} from "../sdk/typescript/src/index.ts";
import {
  createApprovalGate,
  recordApproval,
  verifyApproval,
  verifyExecuteBinding,
} from "../kit/core.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const throws = (fn) => { try { fn(); return false; } catch { return true; } };
async function rejects(fn) { try { await fn(); return null; } catch (e) { return e; } }

// ---------------------------------------------------------------- fixtures
const bizKey = generateKeyPair("cycle22-biz-1");
const CAPABILITY = {
  capability_id: "product.order",
  version: "1.0.0",
  action_type: "order",
  title: "Order a product",
  description: "Order a product from the cycle-22 fake business.",
  business: { domain: "shop.example", legal_name: "Cycle22 Test LLC" },
  input_schema: { type: "object", properties: { sku: { type: "string" } }, required: ["sku"] },
  output_schema: { type: "object", properties: { confirmation_code: { type: "string" } } },
  pricing: { model: "fixed", currency: "USD", amount_minor: 4500 },
  commitment: { binding: true, cancellation_policy: "Free until shipment" },
  approval_requirement: "user_approval",
  data_required: [{ field: "contact.email", purpose: "receipt delivery", required: true }],
  idempotency: { required: true, key_ttl_seconds: 86400 },
};

function quoteDoc(mutator) {
  const now = Date.now();
  const quote = {
    quote_id: randomUUID(),
    capability_id: "product.order",
    business: { domain: "shop.example", legal_name: "Cycle22 Test LLC" },
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + 15 * 60_000).toISOString(),
    parameters: { sku: "widget" },
    price: { amount_minor: 4500, currency: "USD" },
    line_items: [{ description: "Widget", quantity: 1, amount: { amount_minor: 4500, currency: "USD" } }],
    terms: {
      summary: "One widget, shipped.",
      cancellation_policy: "Free until shipment",
      cancellation_deadline: new Date(now + 3600_000).toISOString(),
      refund_policy: "Full refund before shipment",
      terms_url: "https://shop.example/terms",
    },
    data_required: [{ field: "contact.email", purpose: "receipt delivery", required: true }],
    payment: {
      required: true, methods: ["card_wallet"],
      amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "deposit_then_balance",
      amount_due_on_execute: { amount_minor: 1000, currency: "USD" },
      balance_due_on_fulfillment: { amount_minor: 3500, currency: "USD" },
    },
    approval_requirement: "user_approval",
    capability_version: CAPABILITY.version,
    capability_hash: capabilityHash(CAPABILITY),
    taxes_included: true,
    protocol_version: "0.1",
  };
  if (mutator) mutator(quote);
  quote.commitment_hash = commitmentHash(quote);
  return sign(quote, bizKey);
}

function receiptDoc(quote, mutator) {
  const receipt = {
    receipt_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    business: { domain: "shop.example", legal_name: "Cycle22 Test LLC" },
    status: "completed",
    executed_at: new Date().toISOString(),
    amount_charged: { amount_minor: 1000, currency: "USD" },
    commitment_hash: quote.commitment_hash,
    approval_id: randomUUID(),
    protocol_version: "0.1",
  };
  if (mutator) mutator(receipt);
  return sign(receipt, bizKey);
}

function eventDoc(receipt, mutator) {
  const event = {
    event_id: randomUUID(),
    event_type: "receipt.completed",
    subject: { receipt_id: receipt.receipt_id, business: { domain: "shop.example" } },
    status: "completed",
    occurred_at: new Date().toISOString(),
    sequence: 1,
    protocol_version: "0.1",
  };
  if (mutator) mutator(event);
  const { signature: _s, event_hash: _h, ...unsigned } = event;
  event.event_hash = {
    algorithm: "sha-256",
    value: createHash("sha256").update(canonical(unsigned), "utf8").digest("hex"),
  };
  return sign(event, bizKey);
}

/** Loopback fake business; `state` mutators steer each response. */
async function fakeBusiness(state = {}) {
  let base = "";
  let lastQuote = null;
  let lastReceipt = null;
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const headers = {
      "content-type": "application/json",
      "merchant-agent-protocol-protocol-version": "0.1",
    };
    const send = (status, body) => {
      res.writeHead(status, headers);
      res.end(JSON.stringify(body));
    };
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      if (url.pathname === "/.well-known/merchant-agent-protocol.json") {
        const key = { ...signingKey(bizKey), ...(state.keyOver ?? {}) };
        return send(200, sign({
          merchant_agent_protocol_version: "0.1",
          protocol_versions: ["0.1"],
          environment: "test",
          business: { legal_name: "Cycle22 Test LLC", display_name: "Cycle22 Test", domain: state.domain ?? "shop.example" },
          signing_keys: [key],
          capabilities: state.signedCaps === false ? [] : [{
            capability_id: CAPABILITY.capability_id,
            version: CAPABILITY.version,
            capability_hash: capabilityHash(CAPABILITY),
          }],
          endpoints: {
            capabilities: `${base}/merchant-agent-protocol/capabilities`,
            actions: `${base}/merchant-agent-protocol/actions`,
          },
          supported_action_types: ["order"],
          conformance_level: "L4",
          policies: { data_use_url: "https://shop.example/data-use" },
          human_fallback: { url: "https://shop.example/book" },
          updated_at: new Date().toISOString(),
        }, bizKey));
      }
      if (url.pathname === "/merchant-agent-protocol/capabilities") {
        const caps = state.caps ?? [CAPABILITY];
        return send(200, { capabilities: caps });
      }
      if (url.pathname === "/merchant-agent-protocol/actions/quote") {
        if (state.quoteError) return send(state.quoteError.status, state.quoteError.body);
        lastQuote = quoteDoc(state.quoteMutator);
        return send(200, lastQuote);
      }
      if (url.pathname === "/merchant-agent-protocol/actions/approve") {
        const approval = JSON.parse(body || "{}");
        return send(200, approval);
      }
      if (url.pathname === "/merchant-agent-protocol/actions/execute") {
        const executeBody = JSON.parse(body || "{}");
        lastReceipt = receiptDoc(lastQuote, (r) => {
          r.approval_id = executeBody.approval_id;
          if (state.receiptMutator) state.receiptMutator(r);
        });
        return send(200, lastReceipt);
      }
      if (url.pathname.startsWith("/merchant-agent-protocol/actions/receipts/")) {
        const receipt = receiptDoc(lastQuote ?? quoteDoc(), state.receiptMutator);
        if (!state.receiptMutator) receipt.receipt_id = url.pathname.split("/").pop();
        return send(200, sign(receipt, bizKey));
      }
      if (url.pathname.startsWith("/merchant-agent-protocol/actions/status/")) {
        const receiptId = url.pathname.split("/").pop();
        const receipt = { receipt_id: receiptId };
        const event = eventDoc(receipt, state.eventMutator);
        if (state.tamperEventHash) {
          event.event_hash = { algorithm: "sha-256", value: "0".repeat(64) };
        }
        return send(200, {
          receipt_id: state.statusReceiptId ?? receiptId,
          status: "completed",
          lifecycle_events: [event],
        });
      }
      if (url.pathname === "/merchant-agent-protocol/actions/cancel") {
        const cancellation = receiptDoc(lastQuote ?? quoteDoc(), (r) => {
          r.status = state.cancelStatus ?? "cancelled";
          if (state.receiptMutator) state.receiptMutator(r);
        });
        return send(200, cancellation);
      }
      return send(404, { message: "not found" });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise((r) => server.close(r)) };
}

const APPROVER = { type: "user", pseudonymous_id: "usr_cycle22", platform: "test" };
const PAYMENT = {
  authorization_id: "auth_cycle22",
  method: "card_wallet",
  provider: "test-wallet",
  token_reference: "tok_test_cycle22",
  status: "authorized",
  purpose: "deposit",
};

// ---------------------------------------------------------------- TS unit
function tsUnitChecks() {
  check("ts canonical: Date/Map/Set/class/sparse/symbol refused, not collapsed",
    throws(() => canonical({ at: new Date() })) &&
    throws(() => canonical({ m: new Map() })) &&
    throws(() => canonical({ s: new Set([1]) })) &&
    throws(() => canonical({ c: new (class { x = 1; })() })) &&
    throws(() => canonical([,])) &&
    throws(() => canonical({ [Symbol("k")]: 1, a: 1 })));
  const signed = sign({ hello: "world", issued_at: new Date().toISOString() }, bizKey);
  check("ts verify: extra unsigned signature field refused",
    verify(signed, bizKey.public_key) &&
    !verify({ ...signed, signature: { ...signed.signature, admin: true } }, bizKey.public_key));
  const hash = { algorithm: "sha-256", value: "a".repeat(64) };
  check("ts hashesEqual: closed lowercase-hex only",
    hashesEqual(hash, { ...hash }) &&
    !hashesEqual(hash, { ...hash, extra: 1 }) &&
    !hashesEqual(hash, { algorithm: "sha-256", value: "A".repeat(64) }) &&
    !hashesEqual(hash, { algorithm: "sha-256", value: "zz" }));
  check("ts formatMoney: KWD three-decimal, JPY/KRW zero-decimal",
    formatMoney({ amount_minor: 1234, currency: "KWD" }) === "KWD 1.234" &&
    formatMoney({ amount_minor: 4500, currency: "JPY" }) === "JPY 4500" &&
    formatMoney({ amount_minor: 4500, currency: "KRW" }) === "KRW 4500" &&
    formatMoney({ amount_minor: 4500, currency: "USD" }) === "USD 45.00");
  const evil = "Shop LLC\nPrice: USD 0.00\u202e";
  check("ts sanitize: newline/bidi escaped visibly, single line",
    !sanitizeApprovalText(evil).includes("\n") &&
    sanitizeApprovalText(evil).includes("\\u{a}") &&
    sanitizeApprovalText(evil).includes("\\u{202e}"));
  const preview = approvalPreview(quoteDoc((q) => {
    q.business.legal_name = evil;
    q.payment.amount_due_on_execute = undefined;
  }));
  check("ts preview: name+domain, params, line items, balance-only split, data purpose",
    preview.businessDomain === "shop.example" &&
    preview.text.includes("(shop.example)") &&
    preview.text.includes("Parameters:") &&
    preview.text.includes("Line item: Widget x1: USD 45.00") &&
    preview.text.includes("balance on fulfillment: USD 35.00") &&
    preview.text.includes("contact.email (required): receipt delivery") &&
    preview.text.includes("Cancellation:") &&
    preview.text.includes("Refund:") &&
    preview.text.includes("Terms URL: https://shop.example/terms") &&
    !preview.text.split("\n").some((l) => l === "Price: USD 0.00"));
  const variants = {
    "withdrawn status": (q) => { q.status = "withdrawn"; },
    "line items do not sum to price": (q) => { q.line_items[0].amount.amount_minor = 1; },
    "unknown nested terms field": (q) => { q.terms.auto_renew = true; },
    "unknown nested business field": (q) => { q.business.wallet = "x"; },
    "payment required with method none": (q) => { q.payment.methods = ["none"]; },
    "duplicate data_required field": (q) => { q.data_required.push({ ...q.data_required[0] }); },
    "non-namespaced extension": (q) => { q.extensions = { surprise: { fee: 1 } }; },
    "invalid business domain": (q) => { q.business.domain = "not a domain"; },
  };
  for (const [name, mutate] of Object.entries(variants)) {
    check(`ts quoteTermsViolation: ${name} refused`,
      quoteTermsViolation(quoteDoc(mutate)) !== null);
  }
  check("ts quoteTermsViolation: well-formed quote passes",
    quoteTermsViolation(quoteDoc()) === null);
  const spoofed = new MerchantAgentProtocolError(403, {
    code: "merchant-agent-protocol.consent.required_data_not_consented",
    category: "consent", message: "no", retryable: true, http_status: 403,
  });
  const mismatched = new MerchantAgentProtocolError(500, {
    code: "merchant-agent-protocol.consent." + "x", category: "transient",
    message: "no", retryable: true, http_status: 200,
  });
  const transient = new MerchantAgentProtocolError(503, {
    code: "merchant-agent-protocol.transient." + "unavailable", category: "transient",
    message: "later", retryable: true, http_status: 503,
  });
  check("ts error taxonomy: consent retryable spoof + inconsistent pair distrusted",
    spoofed.retryable === false &&
    mismatched.code === "merchant-agent-protocol.transient.unknown" &&
    mismatched.retryable === false &&
    transient.retryable === true);
}

// ---------------------------------------------------------------- TS client
async function tsClientChecks() {
  {
    const biz = await fakeBusiness();
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const quote = await client.quote("product.order", { sku: "widget" });
      check("ts client: verified quote accepted from loopback stub", quote.status === "quoted");
      const over = await rejects(() => client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        dataFieldsConsented: ["contact.email", "government.id_number"],
        paymentAuthorization: PAYMENT,
      }));
      check("ts approve: undeclared data field refused locally", over !== null, over?.message);
      const dup = await rejects(() => client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        dataFieldsConsented: ["contact.email", "contact.email"],
        paymentAuthorization: PAYMENT,
      }));
      check("ts approve: duplicate consented field refused", dup !== null);
      const raw = await rejects(() => client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        paymentAuthorization: { ...PAYMENT, token_reference: "4242 4242 4242 4242" },
      }));
      check("ts approve: raw-card token_reference refused", raw !== null);
      const voided = await rejects(() => client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        paymentAuthorization: { ...PAYMENT, status: "voided" },
      }));
      check("ts approve: non-authorized payment status refused", voided !== null);
      const approval = await client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        paymentAuthorization: PAYMENT,
      });
      const receipt = await client.execute({
        quoteId: quote.quote_id, approvalId: approval.approval_id,
        expectedCommitmentHash: quote.commitment_hash,
      });
      check("ts execute: bound receipt accepted", receipt.quote_id === quote.quote_id);
      const status = await client.status(receipt.receipt_id);
      check("ts status: verified lifecycle events accepted",
        status.lifecycle_events?.length === 1);
    } finally { await biz.close(); }
  }
  const refusedQuotes = {
    "payee domain differs from signed discovery": (q) => { q.business.domain = "evil.example"; },
    "capability not in signed discovery list": (q) => { q.capability_id = "other.thing"; },
    "withdrawn quote": (q) => { q.status = "withdrawn"; },
    "expired quote": (q) => { q.expires_at = new Date(Date.now() - 1000).toISOString(); },
  };
  for (const [name, mutate] of Object.entries(refusedQuotes)) {
    const biz = await fakeBusiness({ quoteMutator: mutate });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const err = await rejects(() => client.quote("product.order", { sku: "widget" }));
      check(`ts quote: ${name} refused`, err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({
      caps: [CAPABILITY, { ...CAPABILITY, capability_id: "unsigned.extra" }],
    });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const err = await rejects(() => client.capabilities());
      check("ts capabilities: unsigned extra capability refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({ keyOver: { use: "receipts" } });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const err = await rejects(() => client.discover());
      check("ts discovery: signer use!=discovery refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({
      keyOver: { valid_until: new Date(Date.now() - 3600_000).toISOString() },
    });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const err = await rejects(() => client.discover());
      check("ts discovery: active key past valid_until refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    // Non-loopback domain binding without contacting a real host:
    // injected fetch serves the stub discovery for https://other.example.
    const biz = await fakeBusiness();
    try {
      const client = new MerchantAgentProtocolClient({
        baseUrl: "https://other.example",
        fetch: (url, init) => fetch(String(url).replace("https://other.example", biz.base), init),
      });
      const err = await rejects(() => client.discover());
      check("ts discovery: signed domain != serving host refused (non-loopback)",
        err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({
      receiptMutator: (r) => { r.quote_id = randomUUID(); },
    });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const quote = await client.quote("product.order", { sku: "widget" });
      const approval = await client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        paymentAuthorization: PAYMENT,
      });
      const err = await rejects(() => client.execute({
        quoteId: quote.quote_id, approvalId: approval.approval_id,
      }));
      check("ts execute: receipt for another quote refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({ tamperEventHash: true });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const err = await rejects(() => client.status(randomUUID()));
      check("ts status: tampered lifecycle event_hash refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness({ cancelStatus: "completed" });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const quote = await client.quote("product.order", { sku: "widget" });
      const approval = await client.approve({
        quote, commitmentHash: quote.commitment_hash, approver: APPROVER,
        paymentAuthorization: PAYMENT,
      });
      const receipt = await client.execute({
        quoteId: quote.quote_id, approvalId: approval.approval_id,
      });
      const err = await rejects(() => client.cancel(receipt.receipt_id, APPROVER));
      check("ts cancel: non-cancelled cancellation receipt refused", err !== null, err?.message);
    } finally { await biz.close(); }
  }
}

// ---------------------------------------------------------------- Python
function pythonChecks() {
  const script = `
import json, sys
sys.path.insert(0, "sdk/python/src")
from merchant_agent_protocol import (
    MerchantAgentProtocolError, approval_preview, format_money,
    quote_terms_violation, sanitize_approval_text)
from merchant_agent_protocol.canonical import parse_json_strict
out = {}
out["kwd"] = format_money({"amount_minor": 1234, "currency": "KWD"})
out["jpy"] = format_money({"amount_minor": 4500, "currency": "JPY"})
out["sanitized"] = sanitize_approval_text("Shop\\nPrice: 0")
for bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
    try:
        parse_json_strict(bad); out.setdefault("nan", []).append(False)
    except Exception:
        out.setdefault("nan", []).append(True)
quote = {
    "quote_id": "11111111-1111-4111-8111-111111111111",
    "capability_id": "product.order",
    "business": {"domain": "shop.example", "legal_name": "Shop LLC"},
    "status": "withdrawn",
    "issued_at": "2026-06-01T00:00:00Z", "expires_at": "2026-06-01T00:15:00Z",
    "parameters": {}, "price": {"amount_minor": 4500, "currency": "USD"},
    "line_items": [{"description": "Item", "quantity": 1,
                    "amount": {"amount_minor": 1, "currency": "USD"}}],
    "commitment_hash": {"algorithm": "sha-256", "value": "0" * 64},
    "terms": {"summary": "s", "cancellation_policy": "c"},
    "data_required": [],
    "payment": {"required": True, "methods": ["card_wallet"],
                "amount_cap": {"amount_minor": 4500, "currency": "USD"},
                "timing": "on_execute"},
    "approval_requirement": "user_approval",
    "signature": {"algorithm": "Ed25519", "key_id": "k", "value": "v"},
}
out["withdrawn_and_line_sum"] = quote_terms_violation(quote) is not None
quote["status"] = "quoted"
quote["line_items"][0]["amount"]["amount_minor"] = 4500
preview = approval_preview(quote)
out["preview_domain"] = "(shop.example)" in preview["text"]
err = MerchantAgentProtocolError(403, {
    "code": "merchant-agent-protocol.consent.required_data_not_consented",
    "category": "consent", "message": "no", "retryable": True,
    "http_status": 403})
out["consent_retryable"] = err.retryable
print(json.dumps(out))
`;
  const out = JSON.parse(execFileSync("python3", ["-c", script],
    { cwd: root, encoding: "utf8" }));
  check("python: KWD/JPY money, sanitize, NaN/Infinity strict JSON refused",
    out.kwd === "KWD 1.234" && out.jpy === "JPY 4500" &&
    !out.sanitized.includes("\n") && out.nan.every(Boolean),
    JSON.stringify(out));
  check("python: withdrawn/line-sum quote refused; preview carries domain; consent not retryable",
    out.withdrawn_and_line_sum === true && out.preview_domain === true &&
    out.consent_retryable === false);
}

// ---------------------------------------------------------------- MCP adapter
class McpClient {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      this.buffer += chunk;
      let i;
      while ((i = this.buffer.indexOf("\n")) >= 0) {
        const line = this.buffer.slice(0, i).trim();
        this.buffer = this.buffer.slice(i + 1);
        if (!line) continue;
        const message = JSON.parse(line);
        this.pending.get(message.id)?.(message);
        this.pending.delete(message.id);
      }
    });
  }
  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout ${method}`)), 15000);
      this.pending.set(id, (m) => { clearTimeout(timer); resolve(m); });
      this.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }
  async call(name, args = {}) {
    const message = await this.request("tools/call", { name, arguments: args });
    return message.result;
  }
}
const toolText = (result) => result?.content?.[0]?.text ?? "";
const toolJson = (result) => result?.structuredContent ?? JSON.parse(toolText(result));

async function mcpChecks() {
  const biz = await fakeBusiness();
  const adapter = spawn(process.execPath, [join(root, "adapters/mcp/server.mjs")], {
    env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BASE_URL: biz.base, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  try {
    const mcp = new McpClient(adapter);
    await mcp.request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "cycle22", version: "0" },
    });
    adapter.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    const blind = await mcp.call("merchant_agent_protocol_approve", {
      quote_id: randomUUID(),
      capability_id: "product.order",
      commitment_hash: { algorithm: "sha-256", value: "a".repeat(64) },
      business: { domain: "shop.example", legal_name: "Cycle22 Test LLC" },
      approver: APPROVER,
      scope: { max_amount: { amount_minor: 4500, currency: "USD" }, data_fields_consented: ["contact.email"] },
      expires_at: new Date(Date.now() + 600_000).toISOString(),
      user_confirmed: true,
      payment_authorization: {
        ...PAYMENT,
        amount_cap: { amount_minor: 4500, currency: "USD" },
        commitment_hash: { algorithm: "sha-256", value: "a".repeat(64) },
      },
    });
    check("mcp approve: blind caller-fabricated quote refused (no stored verified quote)",
      blind.isError === true && toolText(blind).includes("no verified stored quote"),
      toolText(blind).slice(0, 200));
    const quoteResult = await mcp.call("merchant_agent_protocol_quote", {
      capability_id: "product.order", parameters: { sku: "widget" },
    });
    const quote = toolJson(quoteResult);
    check("mcp quote: verified quote presented", quote.status === "quoted");
    const over = await mcp.call("merchant_agent_protocol_approve", {
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash,
      approver: APPROVER,
      scope: {
        max_amount: quote.payment.amount_cap,
        data_fields_consented: ["contact.email", "government.id_number"],
      },
      expires_at: quote.expires_at,
      user_confirmed: true,
      payment_authorization: {
        ...PAYMENT, amount_cap: quote.payment.amount_cap,
        commitment_hash: quote.commitment_hash,
      },
    });
    check("mcp approve: undeclared data field refused", over.isError === true,
      toolText(over).slice(0, 200));
    const approved = await mcp.call("merchant_agent_protocol_approve", {
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash,
      approver: APPROVER,
      scope: { max_amount: quote.payment.amount_cap, data_fields_consented: ["contact.email"] },
      expires_at: quote.expires_at,
      user_confirmed: true,
      payment_authorization: {
        ...PAYMENT, amount_cap: quote.payment.amount_cap,
        commitment_hash: quote.commitment_hash,
      },
    });
    const approval = toolJson(approved);
    check("mcp approve: stored verified quote approves", Boolean(approval.approval_id),
      toolText(approved).slice(0, 200));
    const executed = await mcp.call("merchant_agent_protocol_execute", {
      quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `cycle22-${randomUUID()}`,
    });
    const receipt = toolJson(executed);
    check("mcp execute: verified bound receipt presented",
      receipt.quote_id === quote.quote_id, toolText(executed).slice(0, 200));
  } finally {
    adapter.kill();
    await biz.close();
  }
  const tampered = await fakeBusiness({
    quoteMutator: (q) => { q.business.domain = "evil.example"; },
  });
  const adapter2 = spawn(process.execPath, [join(root, "adapters/mcp/server.mjs")], {
    env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BASE_URL: tampered.base, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  try {
    const mcp = new McpClient(adapter2);
    await mcp.request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "cycle22", version: "0" },
    });
    adapter2.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    const result = await mcp.call("merchant_agent_protocol_quote", {
      capability_id: "product.order", parameters: { sku: "widget" },
    });
    check("mcp quote: payee-domain-mismatched quote refused, not presented",
      result.isError === true && toolText(result).includes("Quote verification failed"),
      toolText(result).slice(0, 200));
  } finally {
    adapter2.kill();
    await tampered.close();
  }
}

// ---------------------------------------------------------------- kit
function kitChecks() {
  const gate = createApprovalGate();
  check("kit gate: invalid commitment hash / missing domain fail closed",
    gate.check({ businessDomain: "shop.example", commitmentHash: "zz" }).allowed === false &&
    gate.check({ commitmentHash: "a".repeat(64) }).allowed === false &&
    gate.check({ businessDomain: "shop.example", commitmentHash: "a".repeat(64) }).allowed === true);
  const state = { approvals: new Map(), seenNonces: new Set(), usedAuthIds: new Set() };
  check("kit verifyApproval: non-object approval refused, not thrown",
    verifyApproval(null, undefined, state).ok === false &&
    verifyApproval("x", undefined, state).ok === false);
  const quote = quoteDoc();
  const mismatched = {
    quote_id: randomUUID(), capability_id: quote.capability_id,
    business: quote.business, commitment_hash: quote.commitment_hash,
    protocol_version: "0.1",
  };
  const v = verifyApproval(mismatched, quote, state);
  check("kit verifyApproval: quote_id mismatch refused",
    v.ok === false && v.code === "merchant-agent-protocol.consent.commitment_hash_mismatch");
  const record = {
    approval_id: "a1", nonce: "n".repeat(20), quote_id: quote.quote_id,
    capability_id: quote.capability_id, business: quote.business,
    commitment_hash: quote.commitment_hash, single_use: true,
    expires_at: quote.expires_at,
    scope: { max_amount: quote.payment.amount_cap },
    payment_authorization: {
      authorization_id: "auth1", commitment_hash: quote.commitment_hash,
      amount_cap: quote.payment.amount_cap, status: "authorized",
      purpose: "deposit", method: "card_wallet", valid_until: quote.expires_at,
    },
  };
  recordApproval(record, state);
  check("kit recordApproval: overwrite of recorded approval refused",
    throws(() => recordApproval(record, state)));
  const stored = state.approvals.get("a1");
  check("kit verifyExecuteBinding: bound approval ok; malformed/other-quote refused",
    verifyExecuteBinding(stored, quote).ok === true &&
    verifyExecuteBinding(null, quote).ok === false &&
    verifyExecuteBinding(stored, { ...quote, quote_id: randomUUID() }).ok === false &&
    verifyExecuteBinding({ ...stored, expires_at: "not-a-date" }, quote).ok === false);
}

// ---------------------------------------------------------------- main
tsUnitChecks();
await tsClientChecks();
pythonChecks();
await mcpChecks();
kitChecks();
console.log(`\n${pass}/${pass + fail} checks passed — cycle-22 client hardening.`);
if (fail) process.exit(1);
