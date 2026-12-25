#!/usr/bin/env node
// Cycle-22 payments/refunds/disputes/receipt-lifecycle hardening.
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged.
//
// Findings fixed (each pinned below):
//  1. Mock provider: authorize() aliased caller objects, so mutating
//     amount_cap/commitment_hash after authorize widened the cap /
//     re-bound the authorization (capture above the approved cap).
//     Capture/refund idempotency keys were unbound: replaying a key
//     against a different authorization/amount silently returned the
//     first operation's record. Refund `decision` was unvalidated
//     (any non-"deny"/"fail" string settled). Void needed no hash.
//  2. Evidence bundle assembled "verified" evidence from a receipt
//     naming a different approval, an authorization naming a
//     different quote/payee/payer/purpose, a claim above the amount
//     charged, or payment records from another authorization /
//     refunding more than captured.
//  3. Reference/seller/gateway accepted any payment purpose
//     (hold/no_show_fee/subscription/deposit on an on_execute quote)
//     and any rail (invoice/escrow/bank) the quote never offered;
//     appointments accepted unoffered rails. Kit checked neither
//     status nor purpose, and its execute binding re-checked neither
//     the authorization nor its expiry; recordApproval aliased the
//     caller's nested cap/hash objects.
//  4. Dispute was not idempotent anywhere: the SDK's byte-identical
//     signed retry hit nonce_replay, a fresh-nonce retry minted a
//     second dispute_id, and claim_amount re-claimed money already
//     refunded by cancellation. Now one open dispute per receipt:
//     same key (exact replay or fresh nonce) returns the original
//     bundle, a different key is 409 dispute_already_open, and the
//     claim is net of refunds already issued.
//  5. Appointments cancel-quote execute recomputed fee/refund at
//     execute time (capturing above the cancel quote's cap once the
//     free-cancel deadline passed) and executed stale cancel/
//     reschedule quotes after the booking had changed. Quoted terms
//     are now honoured and a changed booking snapshot refuses with
//     booking_changed; execute also re-checks authorization
//     status/purpose/method/hash/valid_until.
//  6. Reference cancel always refunded in full despite its declared
//     "free until 2 hours before start; then 50% fee" policy.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MockPaymentProvider, PaymentError, buildEvidenceBundle,
         canonical, commitmentHashOf } from "../payments/mock-provider.mjs";
import { verifyApproval, verifyExecuteBinding, recordApproval,
         generateEd25519KeyPair, createSigner, hashOf } from "../kit/core.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const throwsCode = (fn, code) => {
  try { fn(); return false; } catch (e) { return e instanceof PaymentError && e.code === code; }
};
const H = (c) => ({ algorithm: "sha-256", value: c.repeat(64) });

// ---------- 1. mock provider ----------
{
  const p = new MockPaymentProvider();
  const cap = { amount_minor: 1000, currency: "USD" };
  const hash = H("a");
  const auth = p.authorize({ commitment_hash: hash, amount_cap: cap, token_reference: "tok_test_1" });
  cap.amount_minor = 999999; hash.value = "b".repeat(64);
  auth.amount_cap.amount_minor = 999999; auth.commitment_hash.value = "b".repeat(64);
  check("mock: post-authorize mutation cannot widen cap",
    throwsCode(() => p.capture(auth.authorization_id,
      { amount: { amount_minor: 50000, currency: "USD" }, commitment_hash: H("a"), idempotency_key: "k-over" }),
      "merchant-agent-protocol.payment.cap_exceeded"));
  check("mock: post-authorize mutation cannot re-bind hash",
    throwsCode(() => p.capture(auth.authorization_id,
      { amount: { amount_minor: 1000, currency: "USD" }, commitment_hash: H("b"), idempotency_key: "k-hash" }),
      "merchant-agent-protocol.payment.binding_mismatch"));
  const capRec = p.capture(auth.authorization_id,
    { amount: { amount_minor: 1000, currency: "USD" }, commitment_hash: H("a"), idempotency_key: "k-cap" });
  check("mock: capture at original cap settles", capRec.status === "settled");
  check("mock: capture key replay with different amount refused",
    throwsCode(() => p.capture(auth.authorization_id,
      { amount: { amount_minor: 1, currency: "USD" }, commitment_hash: H("a"), idempotency_key: "k-cap" }),
      "merchant-agent-protocol.payment.binding_mismatch"));
  const auth2 = p.authorize({ commitment_hash: H("c"), amount_cap: { amount_minor: 1000, currency: "USD" },
    token_reference: "tok_test_2" });
  check("mock: capture key replay against another authorization refused",
    throwsCode(() => p.capture(auth2.authorization_id,
      { amount: { amount_minor: 1000, currency: "USD" }, commitment_hash: H("c"), idempotency_key: "k-cap" }),
      "merchant-agent-protocol.payment.binding_mismatch"));
  check("mock: void without commitment_hash refused",
    throwsCode(() => p.void(auth2.authorization_id, {}),
      "merchant-agent-protocol.payment.binding_mismatch"));
  check("mock: refund invalid decision refused, no money moved",
    throwsCode(() => p.refund(auth.authorization_id,
      { amount: { amount_minor: 100, currency: "USD" }, idempotency_key: "r-bad", decision: "deny-please" }),
      "merchant-agent-protocol.payment.binding_mismatch"));
  const refund = p.refund(auth.authorization_id,
    { amount: { amount_minor: 400, currency: "USD" }, idempotency_key: "r-1" });
  check("mock: refund settles", refund.state === "settled");
  check("mock: refund key replay with different amount refused",
    throwsCode(() => p.refund(auth.authorization_id,
      { amount: { amount_minor: 401, currency: "USD" }, idempotency_key: "r-1" }),
      "merchant-agent-protocol.payment.binding_mismatch"));
  check("mock: non-string idempotency key refused",
    throwsCode(() => p.refund(auth.authorization_id,
      { amount: { amount_minor: 1, currency: "USD" }, idempotency_key: { toString: () => "r-1" } }),
      "merchant-agent-protocol.payment.binding_mismatch"));
}

// ---------- 2. evidence bundle ----------
{
  const biz = generateKeyPairSync("ed25519");
  const agent = generateKeyPairSync("ed25519");
  const signDoc = (doc, key, keyId) => ({ ...doc, signature: {
    algorithm: "Ed25519", key_id: keyId,
    value: sign(null, Buffer.from(canonical(doc), "utf8"), key).toString("base64url"),
    signed_at: new Date().toISOString() } });
  const PRICE = { amount_minor: 5462, currency: "USD" };
  const quote = { quote_id: randomUUID(), capability_id: "product.order",
    business: { domain: "marenandoak.example", legal_name: "Maren & Oak LLC" },
    status: "quoted", issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 900_000).toISOString(),
    parameters: { items: [{ sku: "mug", quantity: 1 }] }, price: PRICE,
    line_items: [{ description: "Mug", quantity: 1, unit_amount: PRICE, amount: PRICE }],
    taxes_included: true,
    terms: { summary: "One mug.", cancellation_policy: "Free cancel.",
             refund_policy: "Refund to original instrument." },
    data_required: [],
    payment: { required: true, methods: ["card_wallet"], amount_cap: PRICE, timing: "on_execute" },
    approval_requirement: "user_approval" };
  quote.commitment_hash = commitmentHashOf(quote);
  const signedQuote = signDoc(quote, biz.privateKey, "biz-1");
  const payAuth = { authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
    business: quote.business, payer: { pseudonymous_id: "usr_test", platform: "harness" },
    purpose: "full_payment", valid_until: quote.expires_at, method: "card_wallet",
    provider: "mock", token_reference: "tok_test_bundle", amount_cap: PRICE,
    commitment_hash: quote.commitment_hash, status: "authorized" };
  const approval = signDoc({ approval_id: randomUUID(), quote_id: quote.quote_id,
    capability_id: quote.capability_id, business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "usr_test", platform: "harness" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: PRICE, data_fields_consented: [], purpose: "bundle test" },
    approval_method: "explicit_confirmation", payment_authorization: payAuth },
    agent.privateKey, "agent-1");
  const receipt = signDoc({ receipt_id: randomUUID(), quote_id: quote.quote_id,
    approval_id: approval.approval_id, capability_id: quote.capability_id,
    business: quote.business, commitment_hash: quote.commitment_hash,
    status: "completed", executed_at: new Date().toISOString(),
    idempotency_key: `idem-${randomUUID()}`, outcome: { summary: "Order placed." },
    amount_charged: PRICE, line_items: quote.line_items,
    references: { business_reference: "MO-TEST", payment_reference: "pay_test" },
    terms_snapshot: { cancellation_policy: "Free cancel." },
    dispute: { window_ends_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
               route_url: "https://marenandoak.example/merchant-agent-protocol/disputes" },
    support: { url: "https://marenandoak.example/support" } }, biz.privateKey, "biz-1");
  const bundle = (over) => buildEvidenceBundle(
    { discovery: {}, quote: signedQuote, approval, receipt, ...over });
  check("bundle: well-formed chain assembles", Boolean(bundle({}).dispute_id));
  check("bundle: receipt naming another approval refused",
    throwsCode(() => bundle({ receipt: { ...receipt, approval_id: randomUUID() } }),
      "merchant-agent-protocol.dispute.evidence_incomplete"));
  check("bundle: claim above amount charged refused",
    throwsCode(() => bundle({ claim_amount: { amount_minor: 99999, currency: "USD" } }),
      "merchant-agent-protocol.dispute.evidence_incomplete"));
  const foreignRecord = { payment_record_id: randomUUID(), type: "capture",
    authorization_id: "auth_other", commitment_hash: quote.commitment_hash,
    amount: PRICE, rail_reference: "mock_x", status: "settled",
    signature: { algorithm: "Ed25519", key_id: "mock-1", value: "x", signed_at: new Date().toISOString() } };
  check("bundle: payment record from another authorization refused",
    throwsCode(() => bundle({ payment_records: [foreignRecord] }),
      "merchant-agent-protocol.dispute.evidence_incomplete"));
  const ownRecord = { ...foreignRecord, authorization_id: payAuth.authorization_id };
  const overRefund = { ...ownRecord, payment_record_id: randomUUID(), type: "refund",
    amount: { amount_minor: PRICE.amount_minor + 1, currency: "USD" } };
  check("bundle: refunds exceeding captures refused",
    throwsCode(() => bundle({ payment_records: [ownRecord, overRefund] }),
      "merchant-agent-protocol.dispute.evidence_incomplete"));
}

// ---------- 3. kit floor ----------
{
  const NOW = Date.parse("2026-12-20T12:00:00.000Z");
  const iso = (ms) => new Date(ms).toISOString();
  const agent = generateEd25519KeyPair();
  const agentSign = createSigner({ privateKey: agent.privateKey, keyId: "agent-1" });
  const CAP = { amount_minor: 15400, currency: "USD" };
  const q = { quote_id: "quote-1", capability_id: "cleaning.book_visit",
    business: { domain: "brightnest.example.com", legal_name: "BrightNest" },
    expires_at: iso(NOW + 15 * 60000), approval_requirement: "user_approval",
    data_required: [{ field: "user.pseudonymous_id", required: true }],
    payment: { required: true, methods: ["card_wallet", "card"], amount_cap: { ...CAP },
               timing: "on_execute" } };
  q.commitment_hash = hashOf({ quote_id: q.quote_id, cap: CAP });
  const makeApproval = (mutate) => {
    const a = { approval_id: "approval-1", quote_id: q.quote_id, capability_id: q.capability_id,
      business: { domain: q.business.domain }, commitment_hash: { ...q.commitment_hash },
      approver: { type: "user", pseudonymous_id: "user_1", platform: "agent-platform" },
      approved_at: iso(NOW), expires_at: iso(NOW + 10 * 60000), single_use: true,
      nonce: "nonce-0123456789abcdef", approval_method: "explicit_confirmation",
      scope: { max_amount: { ...CAP }, data_fields_consented: ["user.pseudonymous_id"] },
      payment_authorization: { authorization_id: "auth-1",
        commitment_hash: { ...q.commitment_hash }, amount_cap: { ...CAP },
        method: "card_wallet", status: "authorized", purpose: "full_payment",
        valid_until: iso(NOW + 10 * 60000), token_reference: "tok_test_simulated_123" },
      protocol_version: "0.1",
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference":
        { agent_signing_key: { public_key: agent.public_key, algorithm: "Ed25519", key_id: "agent-1" } } } };
    if (mutate) mutate(a);
    return agentSign(a);
  };
  const fresh = () => ({ approvals: new Map(), seenNonces: new Set(), usedAuthIds: new Set() });
  check("kit: voided authorization refused at approval",
    verifyApproval(makeApproval((a) => { a.payment_authorization.status = "voided"; }),
      q, fresh(), { now: NOW }).ok === false);
  check("kit: hold purpose refused on on_execute quote",
    verifyApproval(makeApproval((a) => { a.payment_authorization.purpose = "hold"; }),
      q, fresh(), { now: NOW }).ok === false);
  const state = fresh();
  const approval = makeApproval();
  const record = recordApproval(approval, state);
  approval.payment_authorization.amount_cap.amount_minor = 999999;
  approval.scope.max_amount.amount_minor = 999999;
  check("kit: recordApproval does not alias caller cap objects",
    record.payment_authorization.amount_cap.amount_minor === CAP.amount_minor &&
    record.scope.max_amount.amount_minor === CAP.amount_minor);
  check("kit: execute binding refuses expired authorization",
    verifyExecuteBinding(record, q, { now: NOW + 11 * 60000 }).ok === false);
  check("kit: execute binding accepts live authorization",
    verifyExecuteBinding(record, q, { now: NOW + 60000 }).ok === true);
}

// ---------- 4/5. live servers ----------
const canonicalJson = (v) => Array.isArray(v) ? `[${v.map(canonicalJson).join(",")}]`
  : v && typeof v === "object"
    ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`
    : JSON.stringify(v);
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const signDoc = (doc) => {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonicalJson(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  };
  return { key, signDoc };
}
const ext = (agent) => ({
  "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });
function signedQuoteFields(agent, capabilityId, parameters, audience) {
  const nonce = `qr-${randomUUID()}`;
  const requested_at = new Date().toISOString();
  const signed = agent.signDoc({ capability_id: capabilityId, parameters, nonce, requested_at, audience });
  return { agent_signing_key: agent.key,
    quote_request: { nonce, requested_at, audience, signature: signed.signature } };
}
function buildApproval(agent, approver, quote, capabilityId, mutate) {
  const cap = quote.payment.amount_cap;
  const approval = {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).filter((d) => d.required).map((d) => d.field),
      purpose: "cycle22" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle22-wallet",
      token_reference: "tok_test_cycle22_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  };
  if (mutate) mutate(approval);
  return agent.signDoc(approval);
}
const children = [];
async function start(script, env) {
  const proc = spawn("node", [script], {
    cwd: root, env: { ...process.env, PORT: "0", ...env }, stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
  return { proc, base };
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { status: res.status, ok: res.ok, json };
}
const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2035, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order", audience: "marenandoak.example.com",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order", audience: null,
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2035, 0, 1 + seq, 18)).toISOString(),
      party_size: 1, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg) {
  const domain = `cycle22-${cfg.label}-${instanceSeq++}.example.com`;
  const env = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_BURST: "10000",
    ...(cfg.label === "appointments"
      ? { MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1" } : {}),
    ...(cfg.label === "gateway"
      ? { GATEWAY_ADMIN_TOKEN: "cycle22-admin", GATEWAY_DEV_MODE: "1" } : {}),
  };
  const { proc, base } = await start(cfg.script, env);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle22-admin" },
      body: JSON.stringify({ domain, name: "Cycle22 Example",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status}`);
  }
  let seq = 0;
  const audience = cfg.audience ?? domain;
  const api = { proc, base, prefix, audience, cfg,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    async quote(agent, capabilityId = cfg.capabilityId, parameters = cfg.quoteParams(seq++)) {
      const res = await api.call("POST", "/merchant-agent-protocol/actions/quote",
        { capability_id: capabilityId, parameters,
          ...signedQuoteFields(agent, capabilityId, parameters, audience) });
      return res;
    },
  };
  return api;
}
function proofHeaders(agent, approver, action, fields) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = agent.signDoc({ action, ...fields, requester: approver,
    nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}
const receiptAction = (agent, approver, action, receiptId, key, extra = {}) =>
  agent.signDoc({ receipt_id: receiptId, idempotency_key: key, action,
    requester: approver, nonce: `nonce-${randomUUID()}`,
    requested_at: new Date().toISOString(), ...extra, extensions: ext(agent) });

async function exerciseServer(cfg) {
  const { label } = cfg;
  const api = await startInstance(cfg);
  const agent = makeAgent(`cycle22-${label}`);
  const approver = { type: "user", pseudonymous_id: "user_cycle22", platform: "cycle22-harness" };
  const approve = (quote, mutate) => api.call("POST", "/merchant-agent-protocol/actions/approve",
    buildApproval(agent, approver, quote, cfg.capabilityId, mutate));
  const execute = async (quote, approval) => {
    const body = { quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `exec_${randomUUID()}` };
    return api.call("POST", "/merchant-agent-protocol/actions/execute", body,
      proofHeaders(agent, approver, "execute", body));
  };

  // Purpose / rail binding at approval.
  const q1 = (await api.quote(agent)).json;
  const holdPurpose = await approve(q1, (a) => { a.payment_authorization.purpose = "hold"; });
  check(`${label}: hold purpose on on_execute quote refused`,
    holdPurpose.status === 402, `${holdPurpose.status} ${holdPurpose.json?.code}`);
  const invoiceRail = await approve(q1, (a) => { a.payment_authorization.method = "invoice"; });
  check(`${label}: unoffered rail (invoice) refused`,
    invoiceRail.status === 402, `${invoiceRail.status} ${invoiceRail.json?.code}`);

  // Legitimate flow, then dispute idempotency.
  const approval1 = buildApproval(agent, approver, q1, cfg.capabilityId);
  const recorded = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval1);
  check(`${label}: legitimate approval recorded`, recorded.ok, `${recorded.status}`);
  const exec1 = await execute(q1, approval1);
  check(`${label}: execute completes`, exec1.ok && exec1.json?.status === "completed",
    `${exec1.status}`);
  const receiptId = exec1.json.receipt_id;
  const disputeBody = receiptAction(agent, approver, "dispute", receiptId,
    "dispute-key-1", { reason: "charged_incorrectly", description: "cycle22" });
  const d1 = await api.call("POST", "/merchant-agent-protocol/actions/dispute", disputeBody);
  check(`${label}: dispute opens`, d1.status === 201 && Boolean(d1.json?.dispute_id),
    `${d1.status}`);
  const dReplay = await api.call("POST", "/merchant-agent-protocol/actions/dispute", disputeBody);
  check(`${label}: exact signed dispute replay returns original bundle`,
    dReplay.status === 200 && dReplay.json?.dispute_id === d1.json?.dispute_id,
    `${dReplay.status}`);
  const dFresh = await api.call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction(agent, approver, "dispute", receiptId, "dispute-key-1",
      { reason: "charged_incorrectly" }));
  check(`${label}: same-key fresh-nonce dispute returns original bundle`,
    dFresh.status === 200 && dFresh.json?.dispute_id === d1.json?.dispute_id,
    `${dFresh.status}`);
  const dSecond = await api.call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction(agent, approver, "dispute", receiptId, "dispute-key-2",
      { reason: "other" }));
  check(`${label}: second dispute with new key refused`,
    dSecond.status === 409 && dSecond.json?.code?.endsWith("dispute_already_open"),
    `${dSecond.status} ${dSecond.json?.code}`);

  // Cancel-then-dispute: claim is net of the refund already issued.
  const q2 = (await api.quote(agent)).json;
  const approval2 = buildApproval(agent, approver, q2, cfg.capabilityId);
  await api.call("POST", "/merchant-agent-protocol/actions/approve", approval2);
  const exec2 = await execute(q2, approval2);
  const receipt2 = exec2.json.receipt_id;
  const cancel = await api.call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction(agent, approver, "cancel", receipt2, `cancel_${randomUUID()}`));
  check(`${label}: cancel refunds`, cancel.ok && cancel.json?.status === "cancelled",
    `${cancel.status}`);
  const dAfterCancel = await api.call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction(agent, approver, "dispute", receipt2, "dispute-key-3",
      { reason: "charged_incorrectly" }));
  check(`${label}: dispute claim net of refund already issued`,
    dAfterCancel.status === 201 && dAfterCancel.json?.claim_amount?.amount_minor === 0,
    `${dAfterCancel.status} claim=${dAfterCancel.json?.claim_amount?.amount_minor}`);
  return { api, agent, approver };
}

try {
  let appointmentsCtx = null;
  let referenceCtx = null;
  for (const cfg of SERVERS) {
    const ctx = await exerciseServer(cfg);
    if (cfg.label === "appointments") appointmentsCtx = ctx;
    if (cfg.label === "reference") referenceCtx = ctx;
  }
  // Reference: late cancel (inside 2h) keeps the declared 50% fee.
  {
    const { api, agent, approver } = referenceCtx;
    const startsAt = new Date(Date.now() + 3600_000).toISOString();
    const qRes = await api.quote(agent, "appointment.reserve",
      { service_id: "haircut", starts_at: startsAt, party_size: 1 });
    const q = qRes.json;
    const approval = buildApproval(agent, approver, q, "appointment.reserve");
    await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    const body = { quote_id: q.quote_id, approval_id: approval.approval_id,
      idempotency_key: `exec_${randomUUID()}` };
    const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", body,
      proofHeaders(agent, approver, "execute", body));
    const cancel = await api.call("POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction(agent, approver, "cancel", exec.json.receipt_id, `cancel_${randomUUID()}`));
    const charged = exec.json.amount_charged.amount_minor;
    check("reference: late cancel refunds charged minus declared 50% fee",
      cancel.ok &&
      cancel.json.outcome.details.refund.amount_minor === charged - Math.round(charged / 2) &&
      cancel.json.outcome.details.fee_charged.amount_minor === Math.round(charged / 2),
      `${cancel.status} charged=${charged} refund=${cancel.json?.outcome?.details?.refund?.amount_minor}`);
  }
  // Appointments: stale cancel quote after a reschedule must refuse.
  const { api, agent, approver } = appointmentsCtx;
  const q = (await api.quote(agent)).json;
  const approval = buildApproval(agent, approver, q, "appointment.reserve");
  await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
  const execBody = { quote_id: q.quote_id, approval_id: approval.approval_id,
    idempotency_key: `exec_${randomUUID()}` };
  const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    proofHeaders(agent, approver, "execute", execBody));
  const receipt = exec.json;
  const bookingRef = receipt.outcome.details.booking_reference;
  const cancelQuoteRes = await api.quote(agent, "appointment.cancel",
    { receipt_id: receipt.receipt_id, booking_reference: bookingRef });
  const cancelQuote = cancelQuoteRes.json;
  check("appointments: cancel quote issued", Boolean(cancelQuote?.quote_id),
    `${cancelQuoteRes.status}`);
  const cancelApproval = buildApproval(agent, approver, cancelQuote, "appointment.cancel");
  await api.call("POST", "/merchant-agent-protocol/actions/approve", cancelApproval);
  const newStarts = new Date(Date.UTC(2035, 5, 1, 18)).toISOString();
  const reschedQuoteRes = await api.quote(agent, "appointment.reschedule",
    { receipt_id: receipt.receipt_id, booking_reference: bookingRef, new_starts_at: newStarts });
  const reschedQuote = reschedQuoteRes.json;
  const reschedApproval = buildApproval(agent, approver, reschedQuote, "appointment.reschedule");
  await api.call("POST", "/merchant-agent-protocol/actions/approve", reschedApproval);
  const reschedBody = { quote_id: reschedQuote.quote_id, approval_id: reschedApproval.approval_id,
    idempotency_key: `exec_${randomUUID()}` };
  const reschedExec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    reschedBody, proofHeaders(agent, approver, "execute", reschedBody));
  check("appointments: reschedule executes", reschedExec.ok, `${reschedExec.status}`);
  const staleBody = { quote_id: cancelQuote.quote_id, approval_id: cancelApproval.approval_id,
    idempotency_key: `exec_${randomUUID()}` };
  const staleExec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    staleBody, proofHeaders(agent, approver, "execute", staleBody));
  check("appointments: stale cancel quote after reschedule refused (no refund/capture)",
    staleExec.status === 409 && staleExec.json?.code?.endsWith("booking_changed"),
    `${staleExec.status} ${staleExec.json?.code}`);
} finally {
  for (const proc of children) proc.kill("SIGTERM");
}
console.log(`\n${pass} passed, ${fail} failed (cycle22-payments).`);
process.exit(fail ? 1 : 0);
