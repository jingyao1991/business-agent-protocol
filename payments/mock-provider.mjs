// Mock payment provider — reference enforcement of
// spec/PAYMENTS-AND-LIABILITY.md §§1-2, 5. Zero dependencies.
//
// Merchant Agent Protocol does not move money; this provider simulates the rail-side checks a
// real provider/business pair MUST enforce: amount_cap bound to one
// commitment_hash, single-use authorization, idempotent capture, refund
// state machine with partial refunds, and chargeback evidence bundles
// whose hash chain (quote -> approval -> authorization -> receipt)
// verifies or is reported broken. No raw credentials: token references
// only, PAN-shaped tokens rejected.
import { createHash, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

export class PaymentError extends Error {
  constructor(code, message, retryable = false, category = "payment") {
    super(message);
    this.code = `merchant-agent-protocol.${category}.${code}`; // wire taxonomy; spec/error-registry.json
    this.category = category;
    this.retryable = retryable;
  }
}

export function canonical(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isSafeInteger(v)) throw new TypeError("non-integer in canonical form");
    return JSON.stringify(v) ?? "null";
  }
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
export const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
export function commitmentHashOf(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return { algorithm: "sha-256", value: sha256Hex(rest) };
}
const hashesEqual = (a, b) =>
  a?.algorithm === "sha-256" && b?.algorithm === "sha-256" &&
  typeof a.value === "string" && a.value === b.value;
const isMoney = (m) => m && typeof m === "object" && !Array.isArray(m) &&
  Object.keys(m).length === 2 && Object.hasOwn(m, "amount_minor") &&
  Object.hasOwn(m, "currency") && Number.isSafeInteger(m.amount_minor) &&
  m.amount_minor >= 0 && /^[A-Z]{3}$/.test(m.currency ?? "");
const moneyEqual = (a, b) => isMoney(a) && isMoney(b) &&
  a.amount_minor === b.amount_minor && a.currency === b.currency;
const deepEqual = (a, b) => {
  try { return canonical(a) === canonical(b); } catch { return false; }
};
const PAYMENT_PURPOSES = new Set(["full_payment", "deposit", "hold", "no_show_fee", "subscription"]);
const PAYMENT_METHODS = new Set(["card_wallet", "card", "bank", "invoice", "escrow"]);
const clone = (v) => (v === undefined ? undefined : structuredClone(v));
// Cycle 22: an idempotency key names ONE money payload
// (authorization + amount [+ hash]); optional metadata a replay may
// omit (receipt_id, reason) is not part of the fingerprint. Replaying
// the key with a different authorization/amount/hash is a binding
// mismatch, never a silent return of the first operation's record
// (the caller would believe the second charge/refund settled).
const idempotencyKeyIssue = (k) =>
  typeof k !== "string" || !k || k.length > 256 || /[\s\u0000-\u001f\u007f]/.test(k);
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const PAN_SHAPED = /^[0-9][0-9 -]{11,}[0-9]$/;

export class MockPaymentProvider {
  constructor({ now = () => new Date(), keyId = "mock-provider-1" } = {}) {
    this.now = now;
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    this.privateKey = privateKey;
    this.key = { key_id: keyId, algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
    this.authorizations = new Map(); // id -> auth (single commitment, single use)
    this.records = new Map();        // payment_record_id -> signed record
    this.refunds = new Map();        // refund_id -> refund state machine entry
    this.byIdempotency = new Map();  // `${op}:${key}` -> result id
  }

  #sign(doc) {
    const { signature: _s, ...unsigned } = doc;
    return { ...unsigned, signature: {
      algorithm: "Ed25519", key_id: this.key.key_id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), this.privateKey).toString("base64url"),
      signed_at: this.now().toISOString(),
    } };
  }
  #record(type, auth, amount, extra = {}) {
    const rec = this.#sign({
      payment_record_id: randomUUID(), type,
      authorization_id: auth.authorization_id,
      commitment_hash: auth.commitment_hash,
      amount: clone(amount), rail_reference: `mock_${randomUUID()}`,
      status: "settled", created_at: this.now().toISOString(), ...extra,
    });
    this.records.set(rec.payment_record_id, rec);
    return rec;
  }

  // §1.1: one authorization = one commitment, cap is the maximum chargeable.
  authorize({ authorization_id = `auth_${randomUUID()}`, quote_id, business, payer,
              commitment_hash, amount_cap, token_reference, method = "card_wallet",
              provider = "mock", valid_until, purpose = "full_payment" }) {
    if (typeof authorization_id !== "string" || !authorization_id || authorization_id.length > 256)
      throw new PaymentError("binding_mismatch", "authorization_id must be a non-empty string (max 256 chars).");
    if (!PAYMENT_METHODS.has(method) || typeof provider !== "string" || !provider || provider.length > 128)
      throw new PaymentError("binding_mismatch", "method must be card_wallet|card|bank|invoice|escrow and provider a non-empty string.");
    if (this.authorizations.has(authorization_id))
      throw new PaymentError("authorization_reused", "Authorization id already exists; one authorization = one commitment.");
    if (!hashesEqual(commitment_hash, commitment_hash) || !/^[a-f0-9]{64}$/.test(commitment_hash?.value ?? ""))
      throw new PaymentError("binding_mismatch", "commitment_hash must be a sha-256 hash object.");
    if (!isMoney(amount_cap) || amount_cap.amount_minor <= 0)
      throw new PaymentError("binding_mismatch", "amount_cap must be positive integer minor units with ISO currency.");
    if (typeof token_reference !== "string" || !token_reference || token_reference.length > 256 || PAN_SHAPED.test(token_reference))
      throw new PaymentError("rail_declined", "token_reference must be an opaque provider token, never a raw credential.");
    // Optional binding fields, validated when present and returned so the
    // authorization embedded in an approval names its quote/payee/payer.
    if (quote_id !== undefined &&
        (typeof quote_id !== "string" ||
         !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(quote_id)))
      throw new PaymentError("binding_mismatch", "quote_id must be a UUID when present.");
    if (business !== undefined &&
        (!isPlainObject(business) ||
         Object.keys(business).some((f) => !["domain", "legal_name"].includes(f)) ||
         typeof business.domain !== "string" || !business.domain ||
         (business.legal_name !== undefined && typeof business.legal_name !== "string")))
      throw new PaymentError("binding_mismatch", "business must be {domain, legal_name?} when present.");
    if (payer !== undefined &&
        (!isPlainObject(payer) ||
         Object.keys(payer).some((f) => !["pseudonymous_id", "platform"].includes(f)) ||
         typeof payer.pseudonymous_id !== "string" || !payer.pseudonymous_id ||
         (payer.platform !== undefined &&
           (typeof payer.platform !== "string" || !payer.platform))))
      throw new PaymentError("binding_mismatch", "payer must be {pseudonymous_id, platform?} when present.");
    if (!PAYMENT_PURPOSES.has(purpose))
      throw new PaymentError("binding_mismatch",
        "purpose must be full_payment|deposit|hold|no_show_fee|subscription.");
    const validUntilMs = valid_until === undefined
      ? this.now().getTime() + 15 * 60_000 : Date.parse(valid_until);
    if (Number.isNaN(validUntilMs))
      throw new PaymentError("binding_mismatch", "valid_until must be a date-time when present.");
    if (validUntilMs <= this.now().getTime())
      throw new PaymentError("authorization_expired", "valid_until is already past.");
    // Clone every binding object: the stored cap/hash/payee must not
    // move when the caller later mutates the objects it passed in or
    // the objects this call returns (cap bypass by aliasing).
    const auth = { authorization_id, quote_id, business: clone(business), payer: clone(payer),
      commitment_hash: clone(commitment_hash), amount_cap: clone(amount_cap),
      token_reference, method, provider, purpose, status: "authorized",
      valid_until: new Date(validUntilMs).toISOString(),
      captured_minor: 0, refunded_minor: 0, capture_record_id: null };
    this.authorizations.set(authorization_id, auth);
    return { authorization_id,
      ...(quote_id !== undefined ? { quote_id } : {}),
      ...(business !== undefined ? { business: clone(business) } : {}),
      ...(payer !== undefined ? { payer: clone(payer) } : {}),
      purpose, valid_until: auth.valid_until,
      method, provider, token_reference,
      amount_cap: clone(amount_cap), commitment_hash: clone(commitment_hash), status: "authorized" };
  }

  // §2: capture <= cap, same hash, before expiry, single-use, idempotent.
  capture(authorization_id, { amount, commitment_hash, idempotency_key, receipt_id } = {}) {
    if (idempotencyKeyIssue(idempotency_key))
      throw new PaymentError("binding_mismatch", "capture requires a string idempotency_key (max 256 chars, no whitespace/control).");
    const fingerprint = sha256Hex({ op: "capture", authorization_id, amount, commitment_hash });
    const prior = this.byIdempotency.get(`capture:${idempotency_key}`);
    if (prior) {
      if (prior.fingerprint !== fingerprint)
        throw new PaymentError("binding_mismatch",
          "idempotency_key was already used for a different capture payload; refusing to replay another operation's record.");
      return clone(this.records.get(prior.id)); // replay: original record, no double charge
    }
    const auth = this.authorizations.get(authorization_id);
    if (!auth) throw new PaymentError("authorization_reused", "Unknown authorization.");
    if (auth.status !== "authorized")
      throw new PaymentError("authorization_reused", `Authorization already ${auth.status}; single-use.`);
    if (!hashesEqual(commitment_hash, auth.commitment_hash))
      throw new PaymentError("binding_mismatch", "Capture commitment_hash does not match the authorized commitment.");
    if (!isMoney(amount) || amount.amount_minor <= 0 || amount.currency !== auth.amount_cap.currency)
      throw new PaymentError("binding_mismatch", "Capture amount/currency does not match the authorization.");
    if (amount.amount_minor > auth.amount_cap.amount_minor)
      throw new PaymentError("cap_exceeded", `Capture ${amount.amount_minor} exceeds amount_cap ${auth.amount_cap.amount_minor}.`);
    if (this.now() > new Date(auth.valid_until))
      throw new PaymentError("authorization_expired", "Authorization past valid_until.");
    auth.status = "captured"; // consumed even on partial capture; remainder released
    auth.captured_minor = amount.amount_minor;
    const rec = this.#record("capture", auth, amount, { receipt_id, idempotency_key });
    auth.capture_record_id = rec.payment_record_id;
    this.byIdempotency.set(`capture:${idempotency_key}`, { id: rec.payment_record_id, fingerprint });
    return clone(rec);
  }

  void(authorization_id, { commitment_hash } = {}) {
    const auth = this.authorizations.get(authorization_id);
    if (!auth || auth.status !== "authorized")
      throw new PaymentError("authorization_reused", "Only an unused authorization can be voided.");
    // The authorization id alone is not a capability: voiding (which
    // kills the funding for a commitment) requires the bound hash.
    if (!hashesEqual(commitment_hash, auth.commitment_hash))
      throw new PaymentError("binding_mismatch", "Void requires the authorization's commitment_hash.");
    auth.status = "voided";
    return clone(this.#record("void", auth, { amount_minor: 0, currency: auth.amount_cap.currency }));
  }

  // §5.1 refund state machine:
  // requested -> approved|auto-approved|denied -> submitted -> settled|failed
  // Partial refunds accumulate; cumulative refunds never exceed capture.
  refund(authorization_id, { amount, reason = "cancellation", idempotency_key,
                             auto_approved = false, decision = "approve" } = {}) {
    if (idempotencyKeyIssue(idempotency_key))
      throw new PaymentError("binding_mismatch", "refund requires a string idempotency_key (max 256 chars, no whitespace/control).");
    if (!["approve", "deny", "fail"].includes(decision) || typeof auto_approved !== "boolean" ||
        typeof reason !== "string" || !reason || reason.length > 128)
      throw new PaymentError("binding_mismatch",
        "refund decision must be approve|deny|fail, auto_approved a boolean, reason a non-empty string.");
    const fingerprint = sha256Hex({ op: "refund", authorization_id, amount });
    const prior = this.byIdempotency.get(`refund:${idempotency_key}`);
    if (prior) {
      if (prior.fingerprint !== fingerprint)
        throw new PaymentError("binding_mismatch",
          "idempotency_key was already used for a different refund payload; refusing to replay another operation's refund.");
      return clone(this.refunds.get(prior.id));
    }
    const auth = this.authorizations.get(authorization_id);
    if (!auth || auth.status !== "captured")
      throw new PaymentError("refund_denied", "No captured payment to refund for this authorization.");
    if (!isMoney(amount) || amount.amount_minor <= 0 || amount.currency !== auth.amount_cap.currency)
      throw new PaymentError("binding_mismatch", "Refund amount/currency mismatch.");
    if (auth.refunded_minor + amount.amount_minor > auth.captured_minor)
      throw new PaymentError("refund_denied",
        `Cumulative refunds would exceed captured ${auth.captured_minor} (already refunded ${auth.refunded_minor}).`);
    const entry = { refund_id: randomUUID(), authorization_id, amount: clone(amount), reason,
      state: "requested", history: [{ state: "requested", at: this.now().toISOString() }],
      commitment_hash: clone(auth.commitment_hash), record: null };
    const move = (state) => { entry.state = state; entry.history.push({ state, at: this.now().toISOString() }); };
    if (decision === "deny") {
      move("denied"); entry.denial_reason = "outside_refund_policy";
    } else {
      move(auto_approved ? "auto-approved" : "approved");
      move("submitted");
      if (decision === "fail") { move("failed"); entry.failure_reason = "rail_rejected_retry_alternate"; }
      else {
        move("settled");
        auth.refunded_minor += amount.amount_minor;
        entry.record = this.#record("refund", auth, amount, { refund_id: entry.refund_id, reason });
      }
    }
    this.refunds.set(entry.refund_id, entry);
    this.byIdempotency.set(`refund:${idempotency_key}`, { id: entry.refund_id, fingerprint });
    return clone(entry);
  }

  recordsFor(authorization_id) {
    return clone([...this.records.values()].filter((r) => r.authorization_id === authorization_id));
  }
}

// §5.2 dispute/chargeback evidence bundle. Verifies the hash chain and
// cap before assembling; a broken chain throws dispute.evidence_incomplete
// with the per-check report attached, never a silently-assembled bundle.
export function buildEvidenceBundle({ dispute_id = randomUUID(), reason = "charged_incorrectly",
  description, opened_by = "user", requested_resolution = "refund", claim_amount,
  discovery, quote, approval, receipt, payment_authorization, payment_records = [], lifecycle_events = [] }) {
  const checks = [];
  const check = (name, ok) => { checks.push({ name, ok: !!ok }); return !!ok; };
  const payAuth = payment_authorization ?? approval?.payment_authorization;
  check("quote_commitment_hash_recomputes", hashesEqual(commitmentHashOf(quote ?? {}), quote?.commitment_hash));
  check("approval_bound_to_quote", hashesEqual(approval?.commitment_hash, quote?.commitment_hash) && approval?.quote_id === quote?.quote_id);
  check("payment_authorization_bound", hashesEqual(payAuth?.commitment_hash, quote?.commitment_hash));
  // The bundle authorization must be exactly the one embedded in the
  // approval — no substituting a different authorization as evidence.
  check("payment_authorization_matches_approval",
    deepEqual(payAuth, approval?.payment_authorization));
  // Cap equality: quote payment cap = approval scope cap = payment cap,
  // in the price currency and covering the price.
  check("caps_equal", moneyEqual(quote?.payment?.amount_cap, approval?.scope?.max_amount) &&
    moneyEqual(quote?.payment?.amount_cap, payAuth?.amount_cap) &&
    isMoney(quote?.price) && quote.payment.amount_cap.currency === quote.price.currency &&
    quote.payment.amount_cap.amount_minor >= quote.price.amount_minor);
  check("receipt_payment_authorization_id_matches",
    receipt?.payment_authorization_id === undefined ||
    receipt.payment_authorization_id === payAuth?.authorization_id);
  check("receipt_bound_to_quote", hashesEqual(receipt?.commitment_hash, quote?.commitment_hash) && receipt?.quote_id === quote?.quote_id);
  check("charged_within_cap", isMoney(receipt?.amount_charged) && isMoney(payAuth?.amount_cap) &&
    receipt.amount_charged.currency === payAuth.amount_cap.currency &&
    receipt.amount_charged.amount_minor <= payAuth.amount_cap.amount_minor);
  check("signatures_present", [quote, approval, receipt].every((d) => d?.signature?.value && d?.signature?.key_id));
  check("no_raw_credentials", typeof payAuth?.token_reference === "string" &&
    payAuth.token_reference.length > 0 && !PAN_SHAPED.test(payAuth.token_reference));
  // Cycle 22: the chain must name ONE deal end to end — a receipt for a
  // different approval/business/capability, an authorization naming a
  // different quote/payee/payer/purpose, an over-claim, or payment
  // records from another authorization (or refunding more than was
  // captured) must not assemble into "verified" evidence.
  check("receipt_approval_matches", receipt?.approval_id === approval?.approval_id);
  check("business_and_capability_match",
    approval?.business?.domain === quote?.business?.domain &&
    receipt?.business?.domain === quote?.business?.domain &&
    approval?.capability_id === quote?.capability_id &&
    receipt?.capability_id === quote?.capability_id);
  const expectedPurpose = quote?.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
  check("payment_authorization_binding_fields",
    (payAuth?.quote_id === undefined || payAuth.quote_id === quote?.quote_id) &&
    (payAuth?.business === undefined || payAuth.business?.domain === quote?.business?.domain) &&
    (payAuth?.payer === undefined ||
      payAuth.payer?.pseudonymous_id === approval?.approver?.pseudonymous_id) &&
    payAuth?.purpose === expectedPurpose &&
    (payAuth?.status === undefined || payAuth.status === "authorized") &&
    Number.isFinite(Date.parse(payAuth?.valid_until ?? "")) &&
    Date.parse(payAuth.valid_until) <= Date.parse(approval?.expires_at ?? "") &&
    Date.parse(payAuth.valid_until) <= Date.parse(quote?.expires_at ?? ""));
  const claim = claim_amount ?? receipt?.amount_charged;
  check("claim_within_charged", isMoney(claim) && isMoney(receipt?.amount_charged) &&
    claim.currency === receipt.amount_charged.currency &&
    claim.amount_minor <= receipt.amount_charged.amount_minor);
  check("dispute_fields_valid",
    ["not_as_quoted", "not_fulfilled", "charged_incorrectly", "cancellation_refused",
     "data_misuse", "unauthorized", "other"].includes(reason) &&
    ["user", "business", "payment_provider"].includes(opened_by) &&
    ["refund", "partial_refund", "re_fulfillment", "correction", "explanation"]
      .includes(requested_resolution) &&
    (description === undefined || (typeof description === "string" && description.length > 0)));
  const records = Array.isArray(payment_records) ? payment_records : null;
  const recordIds = records?.map((r) => r?.payment_record_id);
  const sumType = (types) => records?.filter((r) => types.includes(r?.type))
    .reduce((n, r) => n + (isMoney(r?.amount) ? r.amount.amount_minor : 0), 0);
  check("payment_records_bound", records !== null &&
    new Set(recordIds).size === recordIds.length &&
    records.every((r) => isPlainObject(r) &&
      typeof r.payment_record_id === "string" && r.payment_record_id &&
      r.authorization_id === payAuth?.authorization_id &&
      hashesEqual(r.commitment_hash, quote?.commitment_hash) &&
      ["hold", "capture", "charge", "refund", "release", "void"].includes(r.type) &&
      isMoney(r.amount) && r.amount.currency === payAuth?.amount_cap?.currency &&
      (r.type !== "void" && r.type !== "release" || r.amount.amount_minor === 0) &&
      r.signature?.value && r.signature?.key_id) &&
    sumType(["capture", "charge"]) <= (payAuth?.amount_cap?.amount_minor ?? -1) &&
    // Refunds in evidence never exceed captures in evidence (when a
    // capture record is present to bound them).
    (!records.some((r) => r.type === "capture" || r.type === "charge") ||
      sumType(["refund"]) <= sumType(["capture", "charge"])));
  const valid = checks.every((c) => c.ok);
  if (!valid) {
    const err = new PaymentError("evidence_incomplete", "Evidence hash chain is broken; bundle not assembled.", false, "dispute");
    err.checks = checks;
    throw err;
  }
  const bundle = {
    dispute_id, status: "opened", opened_at: new Date().toISOString(), opened_by, reason,
    description: description ?? "Chargeback evidence bundle generated from signed Merchant Agent Protocol documents.",
    receipt_id: receipt.receipt_id, claim_amount: claim_amount ?? receipt.amount_charged,
    requested_resolution,
    evidence: {
      discovery: { merchant_agent_protocol_version: discovery?.merchant_agent_protocol_version ?? "0.1",
        document_hash: { algorithm: "sha-256", value: sha256Hex(discovery ?? {}) },
        captured_at: new Date().toISOString(),
        ...(discovery?.document_url ? { document_url: discovery.document_url } : {}) },
      quote, approval, receipt, payment_authorization: payAuth,
      payment_records, lifecycle_events,
      payment_references: payment_records.map((r) => r.rail_reference).filter(Boolean),
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.payments": { chain_verification: { valid, checks } } },
  };
  bundle.extensions["io.github.jingyao1991.merchant-agent-protocol.payments"].bundle_hash =
    { algorithm: "sha-256", value: sha256Hex(bundle) };
  return bundle;
}

// Verify a signed payment record against the provider's published key.
export function verifyRecord(record, publicKeyB64Url) {
  const { signature, ...unsigned } = record ?? {};
  if (!signature?.value || signature.algorithm !== "Ed25519" ||
      typeof signature.key_id !== "string" || !signature.key_id ||
      !Number.isFinite(Date.parse(signature.signed_at ?? ""))) return false;
  try {
    const key = { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url };
    return verify(null, Buffer.from(canonical(unsigned), "utf8"),
      { key, format: "jwk" }, Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
