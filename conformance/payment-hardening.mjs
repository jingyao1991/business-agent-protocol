#!/usr/bin/env node
// Payment authorization hardening harness.
// Proves spec/PAYMENTS-AND-LIABILITY.md §§1-2, 5 against the mock
// provider (payments/mock-provider.mjs): amount_cap bound to one
// commitment_hash, single-use authorization, idempotent capture,
// refund state machine incl. partial refunds, and chargeback evidence
// bundles that verify the hash chain or refuse to assemble.
// Usage: node payment-hardening.mjs  (exit 0 = green; CI runs this)
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { MockPaymentProvider, PaymentError, buildEvidenceBundle,
         canonical, commitmentHashOf, verifyRecord } from "../payments/mock-provider.mjs";

let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}
function expectCode(name, code, fn) {
  try { fn(); } catch (e) {
    check(name, e instanceof PaymentError && e.code === code, e.code ?? e.message); return e;
  }
  throw new Error(`FAIL: ${name} — expected ${code}, call succeeded`);
}

// Signed quote/approval/receipt fixtures (business + agent keys).
const biz = generateKeyPairSync("ed25519");
const agent = generateKeyPairSync("ed25519");
const signDoc = (doc, key, keyId) => ({ ...doc, signature: {
  algorithm: "Ed25519", key_id: keyId,
  value: sign(null, Buffer.from(canonical(doc), "utf8"), key).toString("base64url"),
  signed_at: new Date().toISOString() } });
const PRICE = { amount_minor: 5462, currency: "USD" };
function makeQuote(price = PRICE) {
  const q = { quote_id: randomUUID(), capability_id: "product.order",
    business: { domain: "marenandoak.example", legal_name: "Maren & Oak LLC" },
    status: "quoted", issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 900_000).toISOString(),
    parameters: { items: [{ sku: "mug", quantity: 1 }] }, price,
    line_items: [{ description: "Mug + shipping + tax", quantity: 1, unit_amount: price, amount: price }],
    taxes_included: true,
    terms: { summary: "One mug, shipped.", cancellation_policy: "Free cancel before shipment.",
             refund_policy: "Refund to original instrument within 5 business days." },
    data_required: [],
    payment: { required: true, methods: ["card_wallet"], amount_cap: price, timing: "on_execute" },
    approval_requirement: "user_approval" };
  q.commitment_hash = commitmentHashOf(q);
  return signDoc(q, biz.privateKey, "biz-1");
}
function makeApproval(quote, payAuth) {
  return signDoc({ approval_id: randomUUID(), quote_id: quote.quote_id,
    capability_id: quote.capability_id, business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "usr_test", platform: "harness" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: [], purpose: "payment hardening test" },
    approval_method: "explicit_confirmation",
    payment_authorization: { ...payAuth, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "usr_test", platform: "harness" },
      purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, amount_cap: quote.payment.amount_cap } },
    agent.privateKey, "agent-1");
}
const makeReceipt = (quote, approval, charged = quote.price) => signDoc({
  receipt_id: randomUUID(), quote_id: quote.quote_id, approval_id: approval.approval_id,
  capability_id: quote.capability_id, business: quote.business,
  commitment_hash: quote.commitment_hash, status: "completed",
  executed_at: new Date().toISOString(), idempotency_key: `idem-${randomUUID()}`,
  outcome: { summary: "Order placed." }, amount_charged: charged,
  line_items: quote.line_items,
  references: { business_reference: "MO-TEST", payment_reference: "pay_test" },
  terms_snapshot: { cancellation_policy: quote.terms.cancellation_policy },
  dispute: { window_ends_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
             route_url: "https://marenandoak.example/merchant-agent-protocol/disputes" },
  support: { url: "https://marenandoak.example/support" } }, biz.privateKey, "biz-1");

const provider = new MockPaymentProvider();
const quote = makeQuote();
const auth = provider.authorize({ quote_id: quote.quote_id, commitment_hash: quote.commitment_hash,
  amount_cap: PRICE, token_reference: "tok_test_opaque_123" });
check("authorize binds cap to commitment_hash", auth.status === "authorized" && auth.amount_cap.amount_minor === 5462);
expectCode("duplicate authorization id rejected (reuse)", "merchant-agent-protocol.payment.authorization_reused",
  () => provider.authorize({ authorization_id: auth.authorization_id, quote_id: quote.quote_id,
    commitment_hash: quote.commitment_hash, amount_cap: PRICE, token_reference: "tok_test_x" }));
expectCode("PAN-shaped token rejected", "merchant-agent-protocol.payment.rail_declined",
  () => provider.authorize({ quote_id: quote.quote_id, commitment_hash: quote.commitment_hash,
    amount_cap: PRICE, token_reference: "4242 4242 4242 4242" }));
expectCode("malformed commitment_hash rejected", "merchant-agent-protocol.payment.binding_mismatch",
  () => provider.authorize({ quote_id: quote.quote_id, commitment_hash: { algorithm: "sha-256", value: "zz" },
    amount_cap: PRICE, token_reference: "tok_test_x" }));

console.log("Capture enforcement");
expectCode("over-cap capture rejected", "merchant-agent-protocol.payment.cap_exceeded",
  () => provider.capture(auth.authorization_id, { amount: { amount_minor: 5463, currency: "USD" },
    commitment_hash: quote.commitment_hash, idempotency_key: "cap-1" }));
const otherQuote = makeQuote({ amount_minor: 100, currency: "USD" });
expectCode("hash-mismatch capture rejected", "merchant-agent-protocol.payment.binding_mismatch",
  () => provider.capture(auth.authorization_id, { amount: PRICE,
    commitment_hash: otherQuote.commitment_hash, idempotency_key: "cap-2" }));
expectCode("currency-mismatch capture rejected", "merchant-agent-protocol.payment.binding_mismatch",
  () => provider.capture(auth.authorization_id, { amount: { amount_minor: 5462, currency: "EUR" },
    commitment_hash: quote.commitment_hash, idempotency_key: "cap-3" }));
const approval = makeApproval(quote, auth);
const receipt = makeReceipt(quote, approval);
const capture = provider.capture(auth.authorization_id, { amount: PRICE,
  commitment_hash: quote.commitment_hash, idempotency_key: "cap-4", receipt_id: receipt.receipt_id });
check("capture at cap settles, signed record verifies",
  capture.status === "settled" && verifyRecord(capture, provider.key.public_key));
const replay = provider.capture(auth.authorization_id, { amount: PRICE,
  commitment_hash: quote.commitment_hash, idempotency_key: "cap-4" });
check("idempotent capture replay returns original, no double charge",
  replay.payment_record_id === capture.payment_record_id);
expectCode("second capture with new key rejected (single-use)", "merchant-agent-protocol.payment.authorization_reused",
  () => provider.capture(auth.authorization_id, { amount: PRICE,
    commitment_hash: quote.commitment_hash, idempotency_key: "cap-5" }));
expectCode("authorization reuse for another quote's hash rejected", "merchant-agent-protocol.payment.authorization_reused",
  () => provider.capture(auth.authorization_id, { amount: otherQuote.price,
    commitment_hash: otherQuote.commitment_hash, idempotency_key: "cap-6" }));

console.log("Expiry and void");
let clock = new Date();
const timed = new MockPaymentProvider({ now: () => clock });
const expAuth = timed.authorize({ quote_id: quote.quote_id, commitment_hash: quote.commitment_hash,
  amount_cap: PRICE, token_reference: "tok_test_exp", valid_until: new Date(clock.getTime() + 60_000).toISOString() });
clock = new Date(clock.getTime() + 61_000);
expectCode("expired authorization capture rejected", "merchant-agent-protocol.payment.authorization_expired",
  () => timed.capture(expAuth.authorization_id, { amount: PRICE,
    commitment_hash: quote.commitment_hash, idempotency_key: "exp-1" }));
const voidAuth = provider.authorize({ quote_id: quote.quote_id, commitment_hash: quote.commitment_hash,
  amount_cap: PRICE, token_reference: "tok_test_void" });
check("void of unused authorization settles", provider.void(voidAuth.authorization_id,
  { commitment_hash: quote.commitment_hash }).type === "void");
expectCode("capture after void rejected", "merchant-agent-protocol.payment.authorization_reused",
  () => provider.capture(voidAuth.authorization_id, { amount: PRICE,
    commitment_hash: quote.commitment_hash, idempotency_key: "void-1" }));

console.log("Refund state machine + partial refunds");
const r1 = provider.refund(auth.authorization_id, { amount: { amount_minor: 2000, currency: "USD" },
  reason: "partial_cancellation", idempotency_key: "ref-1", auto_approved: true });
check("partial refund auto-approved -> submitted -> settled",
  r1.state === "settled" && r1.history.map((h) => h.state).join(">") === "requested>auto-approved>submitted>settled"
  && verifyRecord(r1.record, provider.key.public_key));
check("refund replay idempotent", provider.refund(auth.authorization_id,
  { amount: { amount_minor: 2000, currency: "USD" }, idempotency_key: "ref-1" }).refund_id === r1.refund_id);
expectCode("cumulative refund over capture rejected", "merchant-agent-protocol.payment.refund_denied",
  () => provider.refund(auth.authorization_id, { amount: { amount_minor: 3463, currency: "USD" },
    idempotency_key: "ref-2" }));
const denied = provider.refund(auth.authorization_id, { amount: { amount_minor: 100, currency: "USD" },
  idempotency_key: "ref-3", decision: "deny" });
check("denied refund carries reason, no money moved",
  denied.state === "denied" && denied.denial_reason && denied.record === null);
const failed = provider.refund(auth.authorization_id, { amount: { amount_minor: 100, currency: "USD" },
  idempotency_key: "ref-4", decision: "fail" });
check("failed refund does not consume refundable balance", failed.state === "failed");
const r2 = provider.refund(auth.authorization_id, { amount: { amount_minor: 3462, currency: "USD" },
  reason: "remainder", idempotency_key: "ref-5" });
check("remaining balance refundable to exactly capture total", r2.state === "settled");
expectCode("refund beyond fully-refunded capture rejected", "merchant-agent-protocol.payment.refund_denied",
  () => provider.refund(auth.authorization_id, { amount: { amount_minor: 1, currency: "USD" },
    idempotency_key: "ref-6" }));

console.log("Chargeback evidence bundle");
const bundle = buildEvidenceBundle({ discovery: { merchant_agent_protocol_version: "0.1", business: quote.business },
  quote, approval, receipt, payment_records: provider.recordsFor(auth.authorization_id) });
const ext = bundle.extensions["io.github.jingyao1991.merchant-agent-protocol.payments"];
check("bundle assembles with verified hash chain + bundle hash",
  ext.chain_verification.valid && /^[a-f0-9]{64}$/.test(ext.bundle_hash.value)
  && bundle.evidence.payment_authorization.authorization_id === auth.authorization_id
  && bundle.evidence.payment_records.length === 3);
const tampered = { ...quote, price: { amount_minor: 9999, currency: "USD" } };
const err = expectCode("tampered quote breaks chain, bundle refused",
  "merchant-agent-protocol.dispute.evidence_incomplete",
  () => buildEvidenceBundle({ discovery: {}, quote: tampered, approval, receipt }));
check("broken-chain report names the failing check",
  err.checks.some((c) => c.name === "quote_commitment_hash_recomputes" && !c.ok));
const overCharged = makeReceipt(quote, approval, { amount_minor: 6000, currency: "USD" });
expectCode("receipt charged over cap breaks chain", "merchant-agent-protocol.dispute.evidence_incomplete",
  () => buildEvidenceBundle({ discovery: {}, quote, approval, receipt: overCharged }));

if (process.env.MERCHANT_AGENT_PROTOCOL_BUNDLE_OUT) {
  const { writeFileSync } = await import("node:fs");
  writeFileSync(process.env.MERCHANT_AGENT_PROTOCOL_BUNDLE_OUT, JSON.stringify(bundle, null, 2));
}
console.log(`\nAll ${passed} payment-hardening checks passed.`);
