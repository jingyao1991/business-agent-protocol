#!/usr/bin/env node
// Merchant Agent Protocol -> Agent2Agent (A2A) adapter.
//
// Zero dependencies: Node.js builtins only (node:http, node:crypto, fetch).
// Requires Node >= 18.
//
//   MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8791 PORT=8795 node server.mjs
//
// Bridges ONE Merchant Agent Protocol business (MERCHANT_AGENT_PROTOCOL_BASE_URL: the independent-seller example,
// the reference business, or any conforming Merchant Agent Protocol endpoint) to A2A clients:
//
//   GET  /.well-known/agent-card.json   Agent Card generated live from the
//                                       business's signed Merchant Agent Protocol discovery
//                                       document + typed capabilities
//   GET  /.well-known/agent.json        legacy (A2A 0.3) alias
//   POST /a2a                           JSON-RPC 2.0 endpoint
//   GET  /health
//
// JSON-RPC methods — A2A 1.0 names, with 0.3 aliases accepted:
//   SendMessage  / message/send    start or continue a task
//   GetTask      / tasks/get       poll a task (refreshes Merchant Agent Protocol status)
//   CancelTask   / tasks/cancel    cancel a task (Merchant Agent Protocol cancel if executed)
//   ListTasks    / tasks/list      list tasks known to this adapter
//
// Lifecycle mapping (the point of the adapter): A2A is a messaging/task
// layer with no commitment semantics; Merchant Agent Protocol supplies them underneath.
//
//   SendMessage {data part: {merchant_agent_protocol:{action:"quote", capability_id,
//     parameters}}}          -> Merchant Agent Protocol quote; task pauses in
//                               TASK_STATE_INPUT_REQUIRED (0.3:
//                               "input-required") with the signed, binding
//                               quote as an artifact + status message.
//                               Nothing is charged; the quote is the deal
//                               the user must approve, hash and all.
//   SendMessage {taskId, data part: {merchant_agent_protocol:{action:"approve",
//     user_confirmed:true, commitment_hash, approver, scope,
//     payment_authorization, idempotency_key}}}
//                            -> Merchant Agent Protocol approve (single-use, hash-bound) then
//                               idempotent execute; task COMPLETED with
//                               the signed receipt as an artifact.
//   CancelTask               -> pre-execution: task CANCELED locally (the
//                               quote hold simply expires). Post-execution:
//                               Merchant Agent Protocol cancel, but only with
//                               metadata.user_confirmed === true; the
//                               signed cancellation receipt is an artifact.
//
// Approval safety: identical to the MCP adapter — NEVER auto-approve. The
// follow-up message must carry the quote's exact commitment_hash, explicit
// approver fields, consented scope, and user_confirmed: true, or the task
// stays in input-required with the refusal in its status message. The A2A
// client/host must gate that message behind a real user approval surface
// rendering the exact quote (spec/APPROVAL-UX.md); an agent deciding to
// send it is not user consent, and user_confirmed is a guardrail, not
// proof of consent.
//
// Verification: the adapter verifies the business's signatures
// (Ed25519/ES256/RS256, CANONICALIZATION §2.1) on discovery, quote,
// and receipt against the discovery signing keys, and
// recomputes the quote commitment_hash (spec/CANONICALIZATION.md), before
// surfacing them as artifacts. A quote/receipt that fails verification
// fails the task rather than being passed through as trustworthy.
//
// Environment:
//   MERCHANT_AGENT_PROTOCOL_BASE_URL       (required) Base URL of the Merchant Agent Protocol business,
//                      e.g. http://127.0.0.1:8791 or https://shop.example.
//                      Non-loopback bases must use https, and discovery
//                      endpoints must be same-origin with the base (see
//                      resolveEndpoint); auth is never sent cross-origin.
//   HOST               (optional) Adapter listen host. Default 127.0.0.1
//                      (loopback only). Set explicitly (e.g. 0.0.0.0) to
//                      expose the adapter beyond this machine — and set
//                      A2A_AUTH_TOKEN when you do.
//   PORT               (optional) Adapter listen port. Default 8795.
//   A2A_AUTH_TOKEN     (optional) If set, the Agent Card and JSON-RPC
//                      endpoints require `Authorization: Bearer <token>`
//                      (/health stays unauthenticated liveness only).
//                      Strongly recommended with a non-loopback HOST;
//                      the adapter warns at startup without it. Never logged.
//   A2A_PUBLIC_URL     (optional) Public base URL of THIS adapter, used in
//                      the Agent Card's interface URLs. Default
//                      http://127.0.0.1:<PORT>.
//   MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN   (optional) Authorization: Bearer <token> on Merchant Agent Protocol
//                      requests (e.g. a PAP/OAuth session token), sent
//                      only to the configured Merchant Agent Protocol origin. Never logged.
//   MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID   (optional) key_id for the approval signing key.
//                      Default "merchant-agent-protocol-a2a-adapter-1".
//   MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS     (optional) Per-request Merchant Agent Protocol timeout. Default 15000.
import { createServer } from "node:http";
import { createHash, generateKeyPairSync, randomUUID, sign, timingSafeEqual } from "node:crypto";
import { verifyDocument } from "../../identity/verify.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../../identity/strict-json.mjs";

const ADAPTER_NAME = "merchant-agent-protocol-a2a-adapter";
const ADAPTER_VERSION = "0.1.0";
const HOST = process.env.HOST?.trim() || "127.0.0.1";
const PORT = Number(process.env.PORT ?? 8795);
const A2A_AUTH_TOKEN = process.env.A2A_AUTH_TOKEN ?? "";
const BASE_URL = (process.env.MERCHANT_AGENT_PROTOCOL_BASE_URL ?? "").replace(/\/$/, "");
const PUBLIC_URL = (process.env.A2A_PUBLIC_URL ?? `http://127.0.0.1:${PORT}`).replace(/\/$/, "");
const BEARER_TOKEN = process.env.MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN ?? "";
const TIMEOUT_MS = (() => {
  const n = Number(process.env.MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS ?? 15000);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : 15000;
})();
const MAX_BODY_BYTES = 256 * 1024;

// --- Adapter agent signing key (approval signatures) -----------------------
// Ephemeral per process, like the MCP adapter / reference client. Production
// deployments should use a persistent platform key resolvable from the agent
// platform's own discovery document (spec/TRUST-AND-IDENTITY.md).
const agentKeyId = process.env.MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID ?? "merchant-agent-protocol-a2a-adapter-1";
const { privateKey: agentPrivateKey, publicKey: agentPublicKey } = generateKeyPairSync("ed25519");
const agentPublicKeyB64Url = agentPublicKey.export({ format: "jwk" }).x;

// --- Canonical JSON + signature/hash verification --------------------------
// spec/CANONICALIZATION.md: sorted keys recursively, no whitespace, safe
// integers only, no lone surrogates. Same strict rules as the SDKs.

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
  if (Array.isArray(value)) {
    if (Object.keys(value).length !== value.length ||
        Object.getOwnPropertySymbols(value).length !== 0) {
      throw new Error("array is not a plain JSON array in signed/hashed object");
    }
    return "[" + value.map(canonical).join(",") + "]";
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if ((proto !== Object.prototype && proto !== null) ||
        Object.getOwnPropertySymbols(value).length !== 0) {
      throw new Error("value is not a plain JSON object in signed/hashed object");
    }
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}

function signDoc(doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), agentPrivateKey).toString("base64url");
  return {
    ...unsigned,
    signature: { algorithm: "Ed25519", key_id: agentKeyId, value, signed_at: new Date().toISOString() },
  };
}

const agentSigningKey = () => ({
  key_id: agentKeyId, algorithm: "Ed25519", public_key: agentPublicKeyB64Url, status: "active",
});
const moneyEqual = (a, b) => {
  const closed = (m) => Boolean(m && typeof m === "object" && !Array.isArray(m) &&
    Object.keys(m).length === 2 && Number.isSafeInteger(m.amount_minor) &&
    m.amount_minor >= 0 && typeof m.currency === "string" &&
    /^[A-Z]{3}$/.test(m.currency));
  return Boolean(closed(a) && closed(b) &&
    a.amount_minor === b.amount_minor && a.currency === b.currency);
};
const paymentPurposeForQuote = (quote) =>
  quote?.parameters?.payment_plan === "deposit" || quote?.payment?.timing === "deposit_then_balance"
    ? "deposit"
    : "full_payment";

/** Signed cancel/dispute ownership body (same adapter key + approver). */
function signedReceiptAction(action, receiptId, idempotencyKey, approver, reason) {
  return signDoc({
    receipt_id: receiptId,
    idempotency_key: idempotencyKey,
    action,
    requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    nonce: `nonce-${randomUUID()}`,
    requested_at: new Date().toISOString(),
    ...(reason ? { reason } : {}),
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentSigningKey() },
    },
  });
}

/**
 * Verify a business-signed Merchant Agent Protocol document against discovery signing keys,
 * via the shared strict verifier (identity/verify.mjs,
 * CANONICALIZATION §2.1: Ed25519/ES256/RS256, algorithm bound to the
 * published key, strict unpadded base64url, exactly one key with the
 * signature's key_id). Live documents (discovery, quote) require an
 * `active` signer; archival documents (receipt, cancellation) accept
 * retiring/retired within valid_until, and revoked only when signed
 * before revocation. Mirrors the SDK verifier policy.
 */
function verifyBusinessDoc(doc, signingKeys, { archival = false, use } = {}) {
  // Closed signature + discovery-use + active valid_until (cycle 22):
  // signature extras are unsigned mutable terms; a quote/receipt/event
  // key must not mint discovery; an expired active key signs nothing.
  const sig = doc?.signature;
  if (!sig || typeof sig !== "object" || Array.isArray(sig) ||
      Object.keys(sig).some((k) =>
        !["algorithm", "key_id", "value", "signed_at"].includes(k))) return false;
  const matches = (Array.isArray(signingKeys) ? signingKeys : [])
    .filter((k) => k && typeof k === "object" && k.key_id === sig.key_id);
  if (matches.length !== 1) return false;
  const key = matches[0];
  // Key-use split (cycle 23): published `use` restricts to that
  // document class; absent = all. Unspecified purpose + restricted
  // key fails closed (verifyDocument enforces the same).
  if (key.use !== undefined && key.use !== use) return false;
  if (key.status === "active" && key.valid_until !== undefined) {
    const bodyTs = ["updated_at", "issued_at", "executed_at", "occurred_at", "approved_at"]
      .map((f) => doc?.[f]).find((v) => typeof v === "string");
    const signedMs = Date.parse(bodyTs), untilMs = Date.parse(key.valid_until);
    if (!Number.isFinite(signedMs) || !Number.isFinite(untilMs) || signedMs > untilMs) {
      return false;
    }
  }
  return verifyDocument(doc, signingKeys, { archival, use });
}

function commitmentHashOf(quote) {
  const { signature: _sig, commitment_hash: _hash, ...unsigned } = quote;
  return createHash("sha256").update(canonical(unsigned), "utf8").digest("hex");
}

// --- Cycle-22 client verification helpers ---------------------------------
// Mirrors the SDKs: discovery domain binding, capability-hash binding,
// closed-object quote terms, receipt binding, approval-input validation,
// and single-line sanitized money/terms rendering. A signature alone is
// not consent safety: the adapter signs approvals, so it must verify
// exactly what the user was shown before signing (confused-deputy floor).
const isObj22 = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function hashesEqualClosed(a, b) {
  const closed = (h) => isObj22(h) && Object.keys(h).length === 2 &&
    h.algorithm === "sha-256" && typeof h.value === "string" &&
    /^[0-9a-f]{64}$/.test(h.value);
  return closed(a) && closed(b) && a.value === b.value;
}
const CAPABILITY_SEMANTIC_FIELDS22 = [
  "capability_id", "version", "action_type", "business", "input_schema",
  "output_schema", "pricing", "commitment", "approval_requirement",
  "data_required", "idempotency", "scopes", "vertical_profiles",
  "error_codes", "deprecated", "deprecation_date",
];
function capabilityHashOf(capability) {
  const projection = Object.fromEntries(
    CAPABILITY_SEMANTIC_FIELDS22.filter((k) => capability?.[k] !== undefined)
      .map((k) => [k, capability[k]]));
  return { algorithm: "sha-256",
    value: createHash("sha256").update(canonical(projection), "utf8").digest("hex") };
}
function verifyCapabilitiesBinding(discovery, caps) {
  if (!Array.isArray(caps) || caps.some((c) => !isObj22(c) ||
      typeof c.capability_id !== "string")) {
    throw new MerchantAgentProtocolError(
      "Capabilities response does not carry a well-formed capabilities array.");
  }
  if (new Set(caps.map((c) => c.capability_id)).size !== caps.length) {
    throw new MerchantAgentProtocolError(
      "Capabilities response lists a capability_id more than once.");
  }
  const listed = discovery?.capabilities ?? [];
  if (!Array.isArray(listed) ||
      new Set(listed.map((c) => c?.capability_id)).size !== listed.length) {
    throw new MerchantAgentProtocolError(
      "Signed discovery lists a capability_id more than once.");
  }
  if (!listed.length) return caps;
  const listedIds = new Set(listed.map((c) => c.capability_id));
  const extra = caps.find((c) => !listedIds.has(c.capability_id));
  if (extra) {
    throw new MerchantAgentProtocolError(
      `Capabilities endpoint serves ${extra.capability_id}, which signed discovery does not list; refusing unsigned capability semantics.`);
  }
  for (const entry of listed) {
    const served = caps.find((c) => c.capability_id === entry.capability_id);
    if (!served || served.version !== entry.version ||
        !hashesEqualClosed(served.capability_hash, entry.capability_hash) ||
        !hashesEqualClosed(capabilityHashOf(served), entry.capability_hash)) {
      throw new MerchantAgentProtocolError(
        `Capability ${entry.capability_id} semantics hash does not match signed discovery; refusing to transact.`);
    }
  }
  return caps;
}
const isMoneyClosed22 = (m) => isObj22(m) && Object.keys(m).length === 2 &&
  Number.isSafeInteger(m.amount_minor) && m.amount_minor >= 0 &&
  typeof m.currency === "string" && /^[A-Z]{3}$/.test(m.currency);
function quoteTermsViolation22(quote) {
  if (!isObj22(quote)) return "quote is not an object";
  const unknown = (obj, known) => isObj22(obj)
    ? Object.keys(obj).filter((k) => !known.includes(k)) : ["<missing>"];
  const QUOTE_FIELDS = ["quote_id", "capability_id", "business", "status",
    "issued_at", "expires_at", "parameters", "price", "line_items",
    "taxes_included", "commitment_hash", "terms", "hold", "data_required",
    "payment", "approval_requirement", "signature", "extensions",
    "protocol_version", "capability_version", "capability_hash"];
  let bad = unknown(quote, QUOTE_FIELDS);
  if (bad.length) return `quote carries unknown critical field(s): ${bad.join(", ")}`;
  bad = unknown(quote.payment, ["required", "methods", "amount_cap", "timing",
    "amount_due_on_execute", "balance_due_on_fulfillment"]);
  if (bad.length) return `quote.payment carries unknown critical field(s): ${bad.join(", ")}`;
  bad = unknown(quote.business, ["domain", "legal_name"]);
  if (bad.length) return `quote.business carries unknown critical field(s): ${bad.join(", ")}`;
  bad = unknown(quote.terms, ["summary", "cancellation_policy",
    "cancellation_deadline", "refund_policy", "terms_url"]);
  if (bad.length) return `quote.terms carries unknown critical field(s): ${bad.join(", ")}`;
  if (quote.hold !== undefined) {
    bad = unknown(quote.hold, ["hold_id", "expires_at"]);
    if (bad.length) return `quote.hold carries unknown critical field(s): ${bad.join(", ")}`;
  }
  if (!isMoneyClosed22(quote.price) || !isMoneyClosed22(quote.payment?.amount_cap)) {
    return "quote price/payment.amount_cap is not valid closed money";
  }
  const price = quote.price, cap = quote.payment.amount_cap;
  if (cap.currency !== price.currency) return "quote cap currency does not match price currency";
  if (cap.amount_minor < price.amount_minor) return "quote cap is below the price";
  let dueTotal = 0;
  for (const field of ["amount_due_on_execute", "balance_due_on_fulfillment"]) {
    const leg = quote.payment[field];
    if (leg === undefined) continue;
    if (!isMoneyClosed22(leg) || leg.currency !== cap.currency) {
      return `quote.payment.${field} is not valid closed money in the cap currency`;
    }
    dueTotal += leg.amount_minor;
  }
  if (dueTotal > cap.amount_minor) return "quote payment charge split exceeds the amount_cap";
  if (quote.status !== "quoted") return `quote status ${String(quote.status)} is not "quoted"`;
  if (typeof quote.business?.domain !== "string" ||
      !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(quote.business.domain)) {
    return "quote.business.domain is not a valid business domain";
  }
  if (!quote.terms?.summary || !quote.terms?.cancellation_policy) {
    return "quote.terms.summary and cancellation_policy are required";
  }
  if (quote.terms.terms_url !== undefined &&
      !String(quote.terms.terms_url).startsWith("https://")) {
    return "quote.terms.terms_url must be an https URL";
  }
  if (!Array.isArray(quote.line_items) || !quote.line_items.length) {
    return "quote.line_items must be a non-empty array";
  }
  let lineTotal = 0;
  for (const item of quote.line_items) {
    bad = unknown(item, ["description", "quantity", "unit_amount", "amount"]);
    if (bad.length) return `quote.line_items[] carries unknown critical field(s): ${bad.join(", ")}`;
    if (!item.description || !Number.isSafeInteger(item.quantity) || item.quantity < 1 ||
        !isMoneyClosed22(item.amount) || item.amount.currency !== price.currency ||
        (item.unit_amount !== undefined &&
          (!isMoneyClosed22(item.unit_amount) || item.unit_amount.currency !== price.currency))) {
      return "quote.line_items[] carries invalid description/quantity/money";
    }
    lineTotal += item.amount.amount_minor;
  }
  if (lineTotal !== price.amount_minor) {
    return `quote.line_items total ${lineTotal} does not equal the price`;
  }
  if (!Array.isArray(quote.data_required)) return "quote.data_required must be an array";
  const fields = new Set();
  for (const entry of quote.data_required) {
    bad = unknown(entry, ["field", "purpose", "required", "retention_days"]);
    if (bad.length) return `quote.data_required[] carries unknown critical field(s): ${bad.join(", ")}`;
    if (typeof entry.field !== "string" ||
        !/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/.test(entry.field) ||
        !entry.purpose || typeof entry.required !== "boolean" || fields.has(entry.field)) {
      return "quote.data_required[] carries an invalid or duplicate field";
    }
    fields.add(entry.field);
  }
  const payment = quote.payment;
  if (typeof payment.required !== "boolean" || !Array.isArray(payment.methods) ||
      !payment.methods.length ||
      payment.methods.some((m) => !["card_wallet", "card", "bank", "invoice", "escrow", "none"].includes(m)) ||
      new Set(payment.methods).size !== payment.methods.length ||
      !["on_execute", "on_fulfillment", "deposit_then_balance"].includes(payment.timing)) {
    return "quote.payment required/methods/timing are not recognized values";
  }
  if (payment.required && payment.methods.includes("none")) {
    return "quote.payment.required is true but methods includes \"none\"";
  }
  if (quote.extensions !== undefined && (!isObj22(quote.extensions) ||
      Object.keys(quote.extensions).some((k) => !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(k)))) {
    return "quote.extensions must be an object with namespaced keys";
  }
  if (!["none", "user_approval", "strong_approval"].includes(quote.approval_requirement)) {
    return `quote approval_requirement ${String(quote.approval_requirement)} is not recognized`;
  }
  if (quote.approval_requirement === "none" &&
      (price.amount_minor > 0 || cap.amount_minor > 0 || payment.required)) {
    return "quote claims approval_requirement \"none\" but carries a price/cap or requires payment (silent commitment)";
  }
  return null;
}
function verifyQuoteDoc22(quote, discovery, capabilityId) {
  if (!isObj22(quote)) return "quote is not an object";
  if (capabilityId !== undefined && quote.capability_id !== capabilityId) {
    return `quote capability_id ${String(quote.capability_id)} does not match the requested ${capabilityId}`;
  }
  if (!verifyBusinessDoc(quote, discovery?.signing_keys, { use: "quote" })) {
    return "quote signature does not verify against the business signing keys";
  }
  let recomputed = null;
  try {
    recomputed = { algorithm: "sha-256", value: commitmentHashOf(quote) };
  } catch { /* non-canonical quote */ }
  if (!hashesEqualClosed(quote.commitment_hash, recomputed)) {
    return "quote commitment_hash does not recompute from the quote";
  }
  const termsIssue = quoteTermsViolation22(quote);
  if (termsIssue) return termsIssue;
  const issuedMs = Date.parse(quote.issued_at), expiresMs = Date.parse(quote.expires_at);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) ||
      expiresMs <= issuedMs || expiresMs < Date.now()) {
    return "quote has invalid or expired issued_at/expires_at";
  }
  if (quote.business?.domain !== discovery?.business?.domain) {
    return "quote business.domain does not match signed discovery (payee substitution)";
  }
  const listed = discovery?.capabilities ?? [];
  const entry = Array.isArray(listed)
    ? listed.find((c) => c?.capability_id === quote.capability_id) : undefined;
  if (Array.isArray(listed) && listed.length && !entry) {
    return "quote capability is not in signed discovery";
  }
  if (entry && (!hashesEqualClosed(quote.capability_hash, entry.capability_hash) ||
      quote.capability_version !== entry.version)) {
    return "quote capability_hash/version does not match signed discovery";
  }
  if (quote.protocol_version !== undefined &&
      negotiatedProtocolVersion && quote.protocol_version !== negotiatedProtocolVersion) {
    return "quote protocol_version does not match the negotiated version";
  }
  return null;
}
function verifyReceiptDoc22(receipt, discovery, { quote } = {}) {
  if (!isObj22(receipt) || typeof receipt.receipt_id !== "string" || !receipt.receipt_id) {
    return "receipt is not an object with a receipt_id";
  }
  if (!verifyBusinessDoc(receipt, discovery?.signing_keys, { archival: true, use: "receipt" })) {
    return "receipt signature does not verify against the business signing keys";
  }
  if (receipt.business?.domain !== discovery?.business?.domain) {
    return "receipt business.domain does not match signed discovery";
  }
  if (receipt.amount_charged !== undefined && !isMoneyClosed22(receipt.amount_charged)) {
    return "receipt amount_charged is not valid closed money";
  }
  if (quote && (receipt.quote_id !== quote.quote_id ||
      !hashesEqualClosed(receipt.commitment_hash, quote.commitment_hash))) {
    return "receipt does not bind the approved quote/commitment_hash";
  }
  if (receipt.protocol_version !== undefined &&
      negotiatedProtocolVersion && receipt.protocol_version !== negotiatedProtocolVersion) {
    return "receipt protocol_version does not match the negotiated version";
  }
  return null;
}
function sanitizeText22(value) {
  return String(value ?? "").replace(
    /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g,
    (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`);
}
function moneyText22(money) {
  if (!isMoneyClosed22(money)) return "invalid money";
  const ZERO = ["BIF","CLP","DJF","GNF","ISK","JPY","KMF","KRW","PYG","RWF","UGX","VND","VUV","XAF","XOF","XPF"];
  const THREE = ["BHD","IQD","JOD","KWD","LYD","OMR","TND"];
  const exponent = ZERO.includes(money.currency) ? 0
    : THREE.includes(money.currency) ? 3 : 2;
  if (exponent === 0) return `${money.amount_minor} ${money.currency}`;
  const scale = 10 ** exponent;
  return `${Math.floor(money.amount_minor / scale)}.` +
    `${String(money.amount_minor % scale).padStart(exponent, "0")} ${money.currency}`;
}
function validateApprovalInputs22({ quote, approver, scope, approvalMethod, payment }) {
  if (approver?.type !== "user") {
    fail("Refusing to sign a delegate approval: this adapter carries no mandate, and an unbacked delegation is not user consent.");
  }
  if (approvalMethod === "delegated_mandate") {
    fail("Refusing delegated_mandate approval: this adapter carries no mandate.");
  }
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(approvalMethod)) {
    fail("Quote requires strong_approval (biometric/passkey); refusing a silent downgrade.");
  }
  const declared = new Set((quote.data_required ?? []).map((d) => d.field));
  declared.add("user.pseudonymous_id");
  const consented = scope?.data_fields_consented;
  if (!Array.isArray(consented) ||
      consented.some((f) => typeof f !== "string" || !declared.has(f)) ||
      new Set(consented).size !== consented.length) {
    fail("\"scope.data_fields_consented\" must list each consented field once and only fields the quote declares; refusing over-collection.");
  }
  if (payment !== undefined) {
    if (!isObj22(payment) ||
        Object.keys(payment).some((k) => !["authorization_id", "quote_id",
          "business", "payer", "purpose", "valid_until", "method", "provider",
          "token_reference", "amount_cap", "commitment_hash", "status",
          "grant_id", "mandate_ref"].includes(k)) ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        typeof payment.token_reference !== "string" || !payment.token_reference ||
        /^[0-9 -]{13,25}$/.test(payment.token_reference) ||
        payment.status !== "authorized" ||
        !(quote.payment?.methods ?? []).includes(payment.method) ||
        (payment.provider !== undefined && typeof payment.provider !== "string")) {
      fail("Payment authorization must be an authorized token reference (never a raw credential) by a method the quote offers, with no unknown fields.");
    }
  }
}
function assertDiscoveryDomain22(discovery, base) {
  // Loopback exemption (cycle 23): exact loopback host AND signed
  // environment:"test" only. Production/absent/invalid environment
  // claiming another domain from loopback is refused, not exempted.
  if (isLoopbackHost(base.hostname) && discovery?.environment === "test") return;
  let domain = "";
  try {
    domain = new URL(`https://${String(discovery?.business?.domain ?? "")}`)
      .hostname.toLowerCase().replace(/\.$/, "");
  } catch { /* handled below */ }
  if (!domain || domain !== base.hostname.toLowerCase().replace(/\.$/, "")) {
    throw new MerchantAgentProtocolError(
      `Discovery business.domain ${JSON.stringify(discovery?.business?.domain ?? null)} does not match the serving host ${base.hostname} (merchant-agent-protocol.consent.domain_mismatch); refusing to trust its keys or endpoints.`);
  }
}
async function readBoundedText22(res, url) {
  const MAX = 1024 * 1024;
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX) {
        await reader.cancel().catch(() => undefined);
        throw new MerchantAgentProtocolError(
          `Merchant Agent Protocol business response from ${url} exceeds ${MAX} bytes; refusing the document.`);
      }
      chunks.push(Buffer.from(value));
    }
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks));
    } catch {
      throw new MerchantAgentProtocolError(
        `Merchant Agent Protocol business response from ${url} is not UTF-8 JSON.`);
    }
  }
  const text = await res.text();
  if (text.length > MAX) {
    throw new MerchantAgentProtocolError(
      `Merchant Agent Protocol business response from ${url} exceeds ${MAX} bytes; refusing the document.`);
  }
  return text;
}
function normalizeErrorBody22(body, status) {
  if (!isObj22(body)) return body;
  const match = typeof body.code === "string"
    ? /^merchant-agent-protocol\.(validation|consent|payment|capacity|policy|transient|business_fault|agent_fault|dispute)\.[a-z_]+$/.exec(body.code)
    : null;
  const consistent = Boolean(match && body.category === match[1] &&
    (body.http_status === undefined || body.http_status === status));
  if (!consistent) {
    return { ...body, code: "merchant-agent-protocol.transient.unknown",
      category: "transient", retryable: false };
  }
  return { ...body,
    retryable: body.retryable === true &&
      ["transient", "capacity", "policy"].includes(match[1]) };
}

// --- Merchant Agent Protocol HTTP bridge --------------------------------------------------------

class MerchantAgentProtocolError extends Error {
  constructor(message, body) {
    super(message);
    this.body = body; // schema-shaped Merchant Agent Protocol error object, when the business sent one
  }
}

// --- Merchant Agent Protocol version negotiation (cycle 21) ------------------
// Read protocol_versions from the signature-verified discovery document,
// select the highest mutually supported version, and send it as the
// Merchant-Agent-Protocol-Protocol-Version header on every later request
// (spec/MUST-IGNORE-AND-VERSIONING.md section 4, spec/TRANSPORT-BINDING.md
// section 3). No mutual version is a clear refusal, never a silent
// downgrade to a version the business did not declare. The discovery
// fetch itself carries no version header: negotiation reads the signed
// document first.
const MERCHANT_AGENT_PROTOCOL_SUPPORTED_VERSIONS = ["0.1"];
let negotiatedProtocolVersion = null;

function negotiateProtocolVersion(discovery) {
  const versions = discovery?.protocol_versions;
  if (!Array.isArray(versions) || versions.length === 0 ||
      versions.some((v) => typeof v !== "string" || !/^[0-9]+\.[0-9]+$/.test(v)) ||
      new Set(versions).size !== versions.length) {
    throw new MerchantAgentProtocolError(
      `Discovery protocol_versions must be a non-empty list of unique "major.minor" versions, got ${JSON.stringify(versions)}; ` +
      "refusing to guess which semantics the business speaks (merchant-agent-protocol.validation.unsupported_version).");
  }
  const preferred = discovery?.merchant_agent_protocol_version;
  if (preferred !== undefined && !versions.includes(preferred)) {
    throw new MerchantAgentProtocolError(
      `Discovery merchant_agent_protocol_version ${JSON.stringify(preferred)} is not a member of protocol_versions [${versions.join(", ")}]; ` +
      "the signed declaration is inconsistent, refusing to negotiate.");
  }
  const mutual = versions.filter((v) => MERCHANT_AGENT_PROTOCOL_SUPPORTED_VERSIONS.includes(v))
    .sort((a, b) => {
      const [aMajor, aMinor] = a.split(".").map(Number);
      const [bMajor, bMinor] = b.split(".").map(Number);
      return aMajor - bMajor || aMinor - bMinor;
    });
  if (mutual.length === 0) {
    throw new MerchantAgentProtocolError(
      `No mutually supported Merchant Agent Protocol version: the business speaks [${versions.join(", ")}], ` +
      `this adapter supports [${MERCHANT_AGENT_PROTOCOL_SUPPORTED_VERSIONS.join(", ")}] ` +
      "(merchant-agent-protocol.validation.unsupported_version); refusing rather than silently downgrading.");
  }
  const negotiated = mutual[mutual.length - 1];
  if (negotiatedProtocolVersion !== null && negotiated !== negotiatedProtocolVersion) {
    throw new MerchantAgentProtocolError(
      `Discovery now negotiates protocol version ${negotiated}, but this adapter already negotiated ` +
      `${negotiatedProtocolVersion} with this business; refusing a mid-session version switch.`);
  }
  negotiatedProtocolVersion = negotiated;
  return negotiated;
}

/** Loopback hostnames: localhost (+ subdomains), 127.0.0.0/8, ::1. */
function isLoopbackHost(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  // Exact loopback only (cycle 23): *.localhost and 127.0.0.0/8
  // spellings get no http/domain-binding exemption.
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function requireBaseUrl() {
  if (!BASE_URL) throw new MerchantAgentProtocolError("MERCHANT_AGENT_PROTOCOL_BASE_URL environment variable is not set; the adapter does not know which Merchant Agent Protocol business to bridge.");
  let base;
  try {
    base = new URL(BASE_URL);
  } catch {
    throw new MerchantAgentProtocolError(`MERCHANT_AGENT_PROTOCOL_BASE_URL is not a valid URL: ${BASE_URL}`);
  }
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new MerchantAgentProtocolError(`MERCHANT_AGENT_PROTOCOL_BASE_URL must use http or https, not ${base.protocol}`);
  }
  if (base.username || base.password) {
    throw new MerchantAgentProtocolError("MERCHANT_AGENT_PROTOCOL_BASE_URL must not contain credentials; use MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN instead.");
  }
  if (!isLoopbackHost(base.hostname) && base.protocol !== "https:") {
    throw new MerchantAgentProtocolError(
      `MERCHANT_AGENT_PROTOCOL_BASE_URL must use https for a non-loopback business (got ${base.origin}); ` +
        "http is only accepted for loopback development bases.",
    );
  }
  return base;
}

/**
 * Resolve a discovery endpoint URL against the configured base, with
 * endpoint-origin containment: a (signed) discovery document must not be
 * able to redirect this adapter — or its Merchant Agent Protocol bearer token — to another
 * origin.
 *
 * - Non-loopback base: the endpoint must be https and same-origin with
 *   the base (scheme + host + port). Cross-origin, subdomain, other-port,
 *   http-downgrade, credentialed, and non-http(s) endpoints are refused.
 *   Relative endpoints resolve against the base and are same-origin.
 * - Loopback dev exception: discovery documents carry canonical https
 *   endpoint URLs naming the public host even for a local business, so
 *   only the pathname+query is taken and the request is rewritten onto
 *   the configured base origin (same host/port/scheme as MERCHANT_AGENT_PROTOCOL_BASE_URL).
 *   The named host is never contacted.
 */
function resolveEndpoint(endpointUrl) {
  const base = requireBaseUrl();
  if (typeof endpointUrl !== "string" || endpointUrl.length === 0) {
    throw new MerchantAgentProtocolError("Discovery endpoint is missing or not a string.");
  }
  let endpoint;
  try {
    endpoint = new URL(endpointUrl, base);
  } catch {
    throw new MerchantAgentProtocolError(`Discovery endpoint is not a valid URL: ${endpointUrl}`);
  }
  if (endpoint.protocol !== "http:" && endpoint.protocol !== "https:") {
    throw new MerchantAgentProtocolError(`Refusing discovery endpoint with non-http(s) scheme: ${endpointUrl}`);
  }
  if (endpoint.username || endpoint.password) {
    throw new MerchantAgentProtocolError(`Refusing credentialed discovery endpoint: ${endpoint.origin}`);
  }
  endpoint.hash = "";
  if (isLoopbackHost(base.hostname)) {
    const path = endpoint.pathname.replace(/\/$/, "") || "/";
    return new URL(path + endpoint.search, base.origin).toString().replace(/\/$/, "");
  }
  if (endpoint.protocol !== "https:") {
    throw new MerchantAgentProtocolError(`Refusing non-https discovery endpoint for a non-loopback business: ${endpointUrl}`);
  }
  if (endpoint.origin !== base.origin) {
    throw new MerchantAgentProtocolError(
      `Refusing cross-origin discovery endpoint ${endpoint.origin}: endpoints must be same-origin with MERCHANT_AGENT_PROTOCOL_BASE_URL (${base.origin}).`,
    );
  }
  return endpoint.toString().replace(/\/$/, "");
}

async function merchantAgentProtocolRequest(method, url, body) {
  // Defense in depth: every Merchant Agent Protocol request (and therefore the bearer token)
  // goes to the configured base origin only, whatever URL a caller or a
  // discovery document produced. Redirects are refused rather than
  // followed, so a 3xx cannot bounce the token to another origin either.
  const base = requireBaseUrl();
  const target = new URL(url);
  if (target.origin !== base.origin) {
    throw new MerchantAgentProtocolError(`Refusing cross-origin Merchant Agent Protocol request to ${target.origin}; only ${base.origin} is allowed and auth is never sent cross-origin.`);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let res;
  try {
    res = await fetch(url, {
      method,
      signal: controller.signal,
      redirect: "error",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...(BEARER_TOKEN ? { authorization: `Bearer ${BEARER_TOKEN}` } : {}),
        ...(negotiatedProtocolVersion
          ? { "merchant-agent-protocol-protocol-version": negotiatedProtocolVersion }
          : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    const reason = err?.name === "AbortError" ? `timed out after ${TIMEOUT_MS}ms` : err?.message ?? String(err);
    throw new MerchantAgentProtocolError(`Merchant Agent Protocol request failed: ${method} ${url} — ${reason}`);
  } finally {
    clearTimeout(timer);
  }
  // A present response version header differing from the negotiated
  // version is a silent downgrade/switch: refuse the document. Absent
  // is tolerated in Draft 0.1 (servers MUST send it).
  const echoedVersion = res.headers.get("merchant-agent-protocol-protocol-version");
  if (negotiatedProtocolVersion && echoedVersion !== null && echoedVersion !== negotiatedProtocolVersion) {
    throw new MerchantAgentProtocolError(
      `Merchant Agent Protocol business answered ${method} ${url} with Merchant-Agent-Protocol-Protocol-Version: ${echoedVersion}, ` +
      `but ${negotiatedProtocolVersion} was negotiated; refusing a silent version switch.`);
  }
  const text = await readBoundedText22(res, url);
  let json;
  try {
    json = parseJsonStrict(text);
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) {
      throw new MerchantAgentProtocolError(`Merchant Agent Protocol business returned duplicate JSON keys (merchant-agent-protocol.validation.duplicate_keys) for ${method} ${url}; refusing the document.`);
    }
    throw new MerchantAgentProtocolError(`Merchant Agent Protocol business returned non-JSON (HTTP ${res.status}) for ${method} ${url}: ${text.slice(0, 200)}`);
  }
  if (!res.ok) {
    const errorBody = normalizeErrorBody22(json, res.status);
    throw new MerchantAgentProtocolError(errorBody?.message ?? `Merchant Agent Protocol business returned HTTP ${res.status} for ${method} ${url}`, errorBody);
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    throw new MerchantAgentProtocolError(
      `Merchant Agent Protocol business response from ${url} is not a JSON object; refusing the document.`);
  }
  return json;
}

// Discovery + capabilities, cached briefly: the Agent Card is generated
// from them, and every task needs the action endpoints + signing keys.
let businessCache = null; // {at, discovery, capabilities, capabilitiesUrl, actionsUrl}
const CACHE_MS = 30_000;

async function business() {
  if (businessCache && Date.now() - businessCache.at < CACHE_MS) return businessCache;
  const base = requireBaseUrl();
  const discovery = await merchantAgentProtocolRequest("GET", `${base.origin}${base.pathname.replace(/\/$/, "")}/.well-known/merchant-agent-protocol.json`);
  assertDiscoveryDomain22(discovery, base);
  if (!verifyBusinessDoc(discovery, discovery.signing_keys, { use: "discovery" })) {
    throw new MerchantAgentProtocolError("Discovery document signature does not verify against its published signing keys; refusing to bridge an unverifiable business.");
  }
  negotiateProtocolVersion(discovery);
  const eps = discovery?.endpoints ?? {};
  if (!eps.capabilities || !eps.actions) {
    throw new MerchantAgentProtocolError("Discovery document does not declare endpoints.capabilities and endpoints.actions.");
  }
  const capabilitiesUrl = resolveEndpoint(eps.capabilities);
  const actionsUrl = resolveEndpoint(eps.actions);
  const capsDoc = await merchantAgentProtocolRequest("GET", capabilitiesUrl);
  const capabilities = verifyCapabilitiesBinding(discovery, capsDoc?.capabilities);
  businessCache = { at: Date.now(), discovery, capabilities, capabilitiesUrl, actionsUrl };
  return businessCache;
}

// --- Agent Card generation ---------------------------------------------------
// A2A 1.0 shape: supportedInterfaces (JSONRPC binding), skills, capabilities.
// Legacy fields (url, protocolVersion) are included alongside so 0.3
// clients can still read the card; see README for the honest gap list
// (no JWS card signature, no streaming/push, no extended card).

function agentCard({ discovery, capabilities }) {
  const biz = discovery.business ?? {};
  const name = biz.display_name ?? biz.legal_name ?? biz.domain ?? "Merchant Agent Protocol business";
  const skills = capabilities.map((cap) => {
    const exampleInput = cap.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.example_input;
    return {
      id: cap.capability_id,
      name: cap.title ?? cap.capability_id,
      description:
        `${cap.description ?? ""} ` +
        `[Merchant Agent Protocol capability: action_type=${cap.action_type}, approval_requirement=${cap.approval_requirement ?? "none"}, ` +
        `binding_quote=${cap.commitment?.binding_quote === true}. Start with a data part ` +
        `{"merchant-agent-protocol":{"action":"quote","capability_id":"${cap.capability_id}","parameters":{...}}} ` +
        `conforming to the capability input schema; the task pauses in input-required with the signed quote; ` +
        `approve by sending a follow-up message on the same task with the exact commitment_hash and user_confirmed:true.]`,
      tags: [cap.action_type, ...(cap.vertical_profiles ?? []), "merchant-agent-protocol"].filter(Boolean),
      ...(exampleInput ? { examples: [JSON.stringify({ merchant_agent_protocol: { action: "quote", capability_id: cap.capability_id, parameters: exampleInput } })] } : {}),
      inputModes: ["application/json", "text/plain"],
      outputModes: ["application/json", "text/plain"],
    };
  });
  return {
    name: `${name} (via Merchant Agent Protocol)`,
    description:
      `${biz.legal_name ?? name}${biz.domain ? ` (${biz.domain})` : ""} exposed to A2A clients through a ` +
      `Merchant Agent Protocol adapter. Quotes are signed and binding, approval is single-use and bound to the ` +
      `quote commitment_hash, execution is idempotent, and the signed receipt is returned as a task artifact. ` +
      `Merchant Agent Protocol discovery: ${discovery.endpoints?.capabilities ? new URL("/.well-known/merchant-agent-protocol.json", discovery.endpoints.capabilities).toString() : "see business domain"}; ` +
      `conformance level ${discovery.conformance_level ?? "unknown"}, Merchant Agent Protocol version ${discovery.merchant_agent_protocol_version ?? "0.1"}.`,
    version: ADAPTER_VERSION,
    provider: {
      organization: biz.legal_name ?? name,
      ...(discovery.human_fallback?.url ? { url: discovery.human_fallback.url } : {}),
    },
    supportedInterfaces: [
      { url: `${PUBLIC_URL}/a2a`, protocolBinding: "JSONRPC", protocolVersion: "1.0" },
      { url: `${PUBLIC_URL}/a2a`, protocolBinding: "JSONRPC", protocolVersion: "0.3" },
    ],
    // Legacy 0.3 fields, kept for older clients.
    url: `${PUBLIC_URL}/a2a`,
    protocolVersion: "0.3",
    preferredTransport: "JSONRPC",
    // extendedAgentCard is the 1.0 field; stateTransitionHistory and
    // supportsAuthenticatedExtendedCard are legacy 0.3 spellings.
    capabilities: { streaming: false, pushNotifications: false, extendedAgentCard: false, stateTransitionHistory: true },
    securitySchemes: A2A_AUTH_TOKEN ? { bearerAuth: { type: "http", scheme: "bearer" } } : {},
    securityRequirements: A2A_AUTH_TOKEN ? [{ bearerAuth: [] }] : [],
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills,
    supportsAuthenticatedExtendedCard: false,
  };
}

// --- A2A wire shapes ---------------------------------------------------------
// Two dialects: 1.0 (SendMessage, TASK_STATE_*, ROLE_*, parts as
// {text}/{data}) and 0.3 (message/send, lowercase-hyphen states, role
// "user"/"agent", parts as {kind:"text"|"data", ...}). The dialect is
// chosen per request: A2A-Version header if present, else the method name.

const STATES = {
  submitted: ["TASK_STATE_SUBMITTED", "submitted"],
  working: ["TASK_STATE_WORKING", "working"],
  inputRequired: ["TASK_STATE_INPUT_REQUIRED", "input-required"],
  completed: ["TASK_STATE_COMPLETED", "completed"],
  canceled: ["TASK_STATE_CANCELED", "canceled"],
  failed: ["TASK_STATE_FAILED", "failed"],
  rejected: ["TASK_STATE_REJECTED", "rejected"],
};

function dialectFor(req, method) {
  const header = String(req.headers["a2a-version"] ?? "").trim();
  if (header.startsWith("1.")) return "1.0";
  if (header.startsWith("0.")) return "0.3";
  return method.includes("/") ? "0.3" : "1.0";
}

function stateName(state, dialect) {
  return STATES[state][dialect === "1.0" ? 0 : 1];
}

function textPart(text, dialect) {
  return dialect === "1.0" ? { text, mediaType: "text/plain" } : { kind: "text", text };
}

function dataPart(data, dialect) {
  return dialect === "1.0" ? { data, mediaType: "application/json" } : { kind: "data", data };
}

function agentMessage(text, data, dialect, task) {
  return {
    messageId: randomUUID(),
    role: dialect === "1.0" ? "ROLE_AGENT" : "agent",
    parts: [textPart(text, dialect), ...(data !== undefined ? [dataPart(data, dialect)] : [])],
    ...(task ? { taskId: task.id, contextId: task.contextId } : {}),
    ...(dialect === "0.3" ? { kind: "message" } : {}),
  };
}

function artifact(name, description, data, dialect, text) {
  return {
    artifactId: randomUUID(),
    name,
    description,
    parts: [...(text ? [textPart(text, dialect)] : []), dataPart(data, dialect)],
  };
}

/** Extract the structured Merchant Agent Protocol payload from an inbound A2A message. */
function merchantAgentProtocolPayload(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  for (const part of parts) {
    const data = part?.data;
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (data.merchant_agent_protocol && typeof data.merchant_agent_protocol === "object") return data.merchant_agent_protocol;
      if (data.capability_id || data.action) return data;
    }
  }
  return null;
}

function messageText(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  return parts.map((p) => (typeof p?.text === "string" ? p.text : "")).filter(Boolean).join("\n");
}

// --- Tasks -------------------------------------------------------------------
// In-memory, like the other adapters. A task wraps one Merchant Agent Protocol lifecycle:
// quote (input-required) -> approve+execute (completed, receipt artifact),
// or search (completed immediately), or cancel.

const tasks = new Map(); // id -> task record

function newTask(contextId) {
  const task = {
    id: randomUUID(),
    contextId: contextId ?? randomUUID(),
    state: "submitted",
    history: [], // {state, at, note}
    artifacts: [], // {name, description, data, text}
    statusText: "Task submitted.",
    statusData: undefined,
    quote: null,
    approval: null,
    approver: null, // approver used at approve time; signs cancel ownership proof
    receipt: null,
    cancellation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  tasks.set(task.id, task);
  return task;
}

function transition(task, state, statusText, statusData) {
  task.state = state;
  task.statusText = statusText;
  task.statusData = statusData;
  task.updatedAt = new Date().toISOString();
  task.history.push({ state, at: task.updatedAt, note: statusText });
}

const MAX_HISTORY_LENGTH = 100;

function renderTask(task, dialect, { historyLength, includeArtifacts = true } = {}) {
  const historyLimit =
    historyLength === undefined || historyLength === null
      ? null
      : Math.min(MAX_HISTORY_LENGTH, Math.max(0, Math.floor(historyLength) || 0));
  const history = historyLimit === 0 ? [] : task.history.slice(-(historyLimit ?? MAX_HISTORY_LENGTH));
  return {
    id: task.id,
    contextId: task.contextId,
    status: {
      state: stateName(task.state, dialect),
      message: agentMessage(task.statusText, task.statusData, dialect, task),
      timestamp: task.updatedAt,
    },
    artifacts: includeArtifacts ? task.artifacts.map((a) => artifact(a.name, a.description, a.data, dialect, a.text)) : [],
    history: history.map((h) => ({
      messageId: randomUUID(),
      role: dialect === "1.0" ? "ROLE_AGENT" : "agent",
      parts: [textPart(`[${h.at}] ${stateName(h.state, dialect)} — ${h.note}`, dialect)],
      taskId: task.id,
      contextId: task.contextId,
      ...(dialect === "0.3" ? { kind: "message" } : {}),
    })),
    ...(dialect === "0.3" ? { kind: "task" } : {}),
  };
}

const TERMINAL = new Set(["completed", "canceled", "failed", "rejected"]);

// --- Approval construction (never auto-approve; mirrors MCP adapter) --------

function fail(message) {
  throw new MerchantAgentProtocolError(message);
}

function requireObject(args, field) {
  const value = args?.[field];
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(`"${field}" is required and must be an object.`);
  return value;
}

function requireString(args, field) {
  const value = args?.[field];
  if (typeof value !== "string" || value.length === 0) fail(`"${field}" is required and must be a non-empty string.`);
  return value;
}

function requireHash(args, field) {
  const hash = requireObject(args, field);
  if (hash.algorithm !== "sha-256" || typeof hash.value !== "string" || !/^[0-9a-f]{64}$/.test(hash.value)) {
    fail(`"${field}" must be {"algorithm":"sha-256","value":"<64 lowercase hex chars>"} copied exactly from the quote.`);
  }
  return { algorithm: "sha-256", value: hash.value };
}

function requireMoney(args, field) {
  const money = requireObject(args, field);
  if (!Number.isSafeInteger(money.amount_minor) || money.amount_minor < 0 || typeof money.currency !== "string" || !/^[A-Z]{3}$/.test(money.currency)) {
    fail(`"${field}" must be {"amount_minor":<integer>,"currency":"<ISO 4217, e.g. USD>"}.`);
  }
  return { amount_minor: money.amount_minor, currency: money.currency };
}

function buildApproval(task, payload) {
  if (payload.user_confirmed !== true) {
    fail(
      'Refusing to approve: "user_confirmed" must be true. Show the user the exact quote (price, terms, expiry, ' +
        "commitment_hash) and only send the approval message after explicit confirmation. This adapter never auto-approves.",
    );
  }
  const quote = task.quote;
  const commitment_hash = requireHash(payload, "commitment_hash");
  if (commitment_hash.value !== quote.commitment_hash.value) {
    fail("commitment_hash does not match the quote on this task; approval must bind to the exact quoted deal.");
  }
  const approver = requireObject(payload, "approver");
  if (!["user", "delegate"].includes(approver.type)) fail('"approver.type" must be "user" or "delegate".');
  requireString(approver, "pseudonymous_id");
  requireString(approver, "platform");
  const scope = requireObject(payload, "scope");
  const max_amount = requireMoney(scope, "max_amount");
  if (!Array.isArray(scope.data_fields_consented) || scope.data_fields_consented.some((f) => typeof f !== "string")) {
    fail('"scope.data_fields_consented" must be an array of data-field strings the user consented to share.');
  }
  const expires_at = payload.expires_at ?? quote.expires_at;
  if (typeof expires_at !== "string" || Number.isNaN(Date.parse(expires_at))) fail('"expires_at" must be an ISO 8601 date-time.');
  if (expires_at !== quote.expires_at) {
    fail(`"expires_at" must equal the quote's expires_at (${quote.expires_at}).`);
  }
  // Canonical cap: scope.max_amount and the payment amount_cap must
  // each exactly equal quote.payment.amount_cap.
  const cap = quote.payment?.amount_cap;
  if (!cap) fail("Quote carries no payment.amount_cap; refusing to approve without the canonical cap.");
  if (!moneyEqual(max_amount, cap)) {
    fail(
      `scope.max_amount ${max_amount.amount_minor} ${max_amount.currency} must exactly equal ` +
      `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}.`,
    );
  }
  if (payload.business !== undefined && canonical(payload.business) !== canonical(quote.business)) {
    fail('"business" does not equal quote.business; refusing to approve a different business.');
  }
  const approval_method = payload.approval_method ?? "explicit_confirmation";
  if (!["explicit_confirmation", "biometric", "passkey", "delegated_mandate"].includes(approval_method)) {
    fail('"approval_method" is not a recognized approval method.');
  }
  validateApprovalInputs22({ quote, approver, scope, approvalMethod: approval_method,
    payment: payload.payment_authorization });
  let payment_authorization;
  if (payload.payment_authorization !== undefined) {
    const payment = requireObject(payload, "payment_authorization");
    const paymentHash = requireHash(payment, "commitment_hash");
    if (paymentHash.value !== commitment_hash.value) fail("Payment authorization must be bound to the same commitment_hash as the approval.");
    const amount_cap = requireMoney(payment, "amount_cap");
    if (!moneyEqual(amount_cap, cap)) {
      fail(
        `payment_authorization.amount_cap ${amount_cap.amount_minor} ${amount_cap.currency} must exactly equal ` +
        `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}.`,
      );
    }
    const binding = {
      quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: paymentPurposeForQuote(quote),
      valid_until: quote.expires_at,
    };
    for (const [field, expected] of Object.entries(binding)) {
      if (payment[field] !== undefined && canonical(payment[field]) !== canonical(expected)) {
        fail(`payment_authorization.${field} does not match the quote/approver binding; refusing to approve.`);
      }
    }
    payment_authorization = {
      authorization_id: requireString(payment, "authorization_id"),
      ...binding,
      method: requireString(payment, "method"),
      ...(payment.provider ? { provider: payment.provider } : {}),
      token_reference: requireString(payment, "token_reference"),
      amount_cap: cap,
      commitment_hash: paymentHash,
      status: requireString(payment, "status"),
    };
  }
  task.approver = { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
  return signDoc({
    protocol_version: negotiatedProtocolVersion ?? "0.1",
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    business: quote.business,
    commitment_hash,
    approver: { type: approver.type, pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    approved_at: new Date().toISOString(),
    expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: cap,
      data_fields_consented: scope.data_fields_consented,
      ...(scope.purpose ? { purpose: scope.purpose } : {}),
    },
    approval_method,
    ...(payment_authorization ? { payment_authorization } : {}),
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentSigningKey() },
    },
  });
}

// --- Task operations ----------------------------------------------------------

function moneyText(money) {
  return moneyText22(money);
}

async function startTask(message) {
  const task = newTask(message?.contextId);
  const payload = merchantAgentProtocolPayload(message);
  try {
    const { discovery, capabilities, actionsUrl } = await business();
    if (!payload) {
      transition(
        task,
        "inputRequired",
        "Send a data part {\"merchant-agent-protocol\":{\"action\":\"quote\",\"capability_id\":\"<id>\",\"parameters\":{...}}} " +
          `(capabilities: ${capabilities.map((c) => c.capability_id).join(", ") || "none"}), ` +
          "or {\"merchant-agent-protocol\":{\"action\":\"search\",\"parameters\":{...}}} where the business offers search. " +
          "Free-text-only messages cannot create a binding quote.",
        { merchant_agent_protocol: { phase: "awaiting_structured_request", capabilities: capabilities.map((c) => c.capability_id) } },
      );
      return task;
    }
    const action = payload.action ?? "quote";
    if (action === "search") {
      transition(task, "working", "Searching the business catalog…");
      const parameters = payload.parameters ?? {};
      const result = await merchantAgentProtocolRequest("POST", `${actionsUrl}/search`, {
        ...(payload.capability_id ? { capability_id: payload.capability_id } : {}),
        ...parameters,
      });
      task.artifacts.push({
        name: "search-results",
        description: "Merchant Agent Protocol search results from the business (indicative; only a signed quote binds price/terms).",
        data: { merchant_agent_protocol: { phase: "search_results", result } },
        text: `Found ${result.result_count ?? result.results?.length ?? 0} result(s).`,
      });
      transition(task, "completed", "Search complete. Quote a chosen item to get binding terms.", {
        merchant_agent_protocol: { phase: "search_results", result_count: result.result_count ?? null },
      });
      return task;
    }
    if (action !== "quote") fail(`Unsupported starting action "${String(action)}"; use "quote" or "search".`);
    const capability_id = requireString(payload, "capability_id");
    const parameters = requireObject(payload, "parameters");
    transition(task, "working", `Requesting a signed, binding quote for ${capability_id}…`);
    const quote = await merchantAgentProtocolRequest("POST", `${actionsUrl}/quote`, {
      capability_id, parameters, protocol_version: negotiatedProtocolVersion ?? "0.1",
    });
    const quoteIssue = verifyQuoteDoc22(quote, discovery, capability_id);
    if (quoteIssue) {
      transition(task, "failed", `Quote verification failed (${quoteIssue}); refusing to present it as binding.`, {
        merchant_agent_protocol: { phase: "verification_failed", quote_id: quote.quote_id ?? null },
      });
      return task;
    }
    task.quote = quote;
    task.artifacts.push({
      name: "quote",
      description: "Signed, binding Merchant Agent Protocol quote. Approval must bind to its commitment_hash; nothing is charged yet.",
      data: { merchant_agent_protocol: { phase: "quote", quote } },
      text: `Quote ${quote.quote_id} from ${sanitizeText22(quote.business?.legal_name ?? "")} (${sanitizeText22(quote.business?.domain ?? "")}): ${moneyText(quote.price)} (max charge ${moneyText(quote.payment?.amount_cap)}) — ${sanitizeText22(quote.terms?.summary ?? "")} Cancellation: ${sanitizeText22(quote.terms?.cancellation_policy ?? "")} Expires ${quote.expires_at}.`,
    });
    transition(
      task,
      "inputRequired",
      `Binding quote issued: ${moneyText(quote.price)} total, expires ${quote.expires_at}. ` +
        "Show the user the exact quote and, only after explicit confirmation, send a follow-up message on this task " +
        "with data part {\"merchant-agent-protocol\":{\"action\":\"approve\",\"user_confirmed\":true,\"commitment_hash\":<quote hash>," +
        "\"approver\":{...},\"scope\":{...},\"payment_authorization\":{...},\"idempotency_key\":\"...\"}}.",
      {
        merchant_agent_protocol: {
          phase: "quote",
          quote_id: quote.quote_id,
          capability_id: quote.capability_id,
          price: quote.price,
          expires_at: quote.expires_at,
          commitment_hash: quote.commitment_hash,
          approval_required: {
            user_confirmed: true,
            commitment_hash: quote.commitment_hash,
            approver: ["type", "pseudonymous_id", "platform"],
            scope: ["max_amount", "data_fields_consented"],
            payment_authorization: quote.payment?.required ? "required, bound to the same commitment_hash, token references only" : "optional",
          },
        },
      },
    );
    return task;
  } catch (err) {
    transition(task, "failed", err.message, { merchant_agent_protocol: { phase: "error", error: err.body ?? { message: err.message } } });
    return task;
  }
}

async function continueTask(task, message) {
  const payload = merchantAgentProtocolPayload(message);
  if (TERMINAL.has(task.state)) {
    fail(`Task ${task.id} is ${task.state} (terminal); start a new task instead of sending follow-up messages.`);
  }
  if (!payload) {
    transition(task, task.state, "Send a structured data part to continue this task (see the quote artifact / status message).", task.statusData);
    return task;
  }
  const action = payload.action ?? (task.quote ? "approve" : undefined);
  if (action === "approve" || action === "approve_and_execute" || action === "execute") {
    if (!task.quote) fail("This task has no quote to approve yet.");
    if (task.receipt) {
      // Idempotent at the adapter level too: re-sending approval after
      // completion returns the same completed task/receipt.
      return task;
    }
    try {
      const { discovery, actionsUrl } = await business();
      if (!task.approval) {
        const approval = buildApproval(task, payload); // throws refusal -> stays input-required
        task.approval = await merchantAgentProtocolRequest("POST", `${actionsUrl}/approve`, approval);
      }
      if (payload.execute === false) {
        transition(task, "inputRequired", "Approval recorded (single-use, hash-bound). Send {\"merchant-agent-protocol\":{\"action\":\"execute\",\"idempotency_key\":\"...\"}} to execute.", {
          merchant_agent_protocol: { phase: "approved", approval_id: task.approval.approval_id, quote_id: task.quote.quote_id },
        });
        return task;
      }
      const idempotency_key = payload.idempotency_key ?? `a2a-${task.id}`;
      if (typeof idempotency_key !== "string" || idempotency_key.length < 8) fail('"idempotency_key" must be at least 8 characters.');
      transition(task, "working", "Approval recorded; executing idempotently…");
      const receipt = await merchantAgentProtocolRequest("POST", `${actionsUrl}/execute`, {
        quote_id: task.quote.quote_id,
        approval_id: task.approval.approval_id,
        idempotency_key,
      });
      const receiptIssue = verifyReceiptDoc22(receipt, discovery, { quote: task.quote });
      if (receiptIssue) {
        transition(task, "failed", `Receipt verification failed (${receiptIssue}).`, {
          merchant_agent_protocol: { phase: "verification_failed", receipt_id: receipt.receipt_id ?? null },
        });
        return task;
      }
      task.receipt = receipt;
      task.artifacts.push({
        name: "receipt",
        description: "Signed Merchant Agent Protocol receipt: outcome, amount charged, terms snapshot, dispute window/route. Proof of the exact approved deal.",
        data: { merchant_agent_protocol: { phase: "receipt", receipt } },
        text: `Receipt ${receipt.receipt_id}: ${receipt.outcome?.summary ?? receipt.status} Charged ${moneyText(receipt.amount_charged)}.`,
      });
      transition(task, "completed", `Executed. ${receipt.outcome?.summary ?? "Receipt issued."}`, {
        merchant_agent_protocol: {
          phase: "receipt",
          receipt_id: receipt.receipt_id,
          quote_id: receipt.quote_id,
          commitment_hash: receipt.commitment_hash,
          amount_charged: receipt.amount_charged,
          references: receipt.references ?? null,
          dispute: receipt.dispute ?? null,
        },
      });
      return task;
    } catch (err) {
      // Refusals and consent errors keep the task alive in input-required so
      // the client can correct and retry; the quote is not burned by a
      // rejected approval. Other execute failures are terminal for the task.
      const code = err.body?.code ?? "";
      const recoverable =
        !task.approval ||
        code.startsWith("merchant-agent-protocol.consent.") ||
        code.startsWith("merchant-agent-protocol.validation.") ||
        code.startsWith("merchant-agent-protocol.payment.");
      if (recoverable && !task.receipt) {
        transition(task, "inputRequired", `Approval/execution not completed: ${err.message}`, {
          merchant_agent_protocol: { phase: task.approval ? "approved" : "quote", error: err.body ?? { message: err.message } },
        });
      } else {
        transition(task, "failed", err.message, { merchant_agent_protocol: { phase: "error", error: err.body ?? { message: err.message } } });
      }
      return task;
    }
  }
  fail(`Unsupported follow-up action "${String(action)}"; use "approve" (approve+execute) on a quoted task.`);
}

async function cancelTask(task, params) {
  if (task.state === "canceled") return task;
  if (task.receipt && !task.cancellation) {
    if (params?.metadata?.user_confirmed !== true && params?.user_confirmed !== true) {
      fail(
        "Refusing to cancel an executed order without metadata.user_confirmed: true. " +
          "Confirm the cancellation (and its refund terms in the receipt) with the user first.",
      );
    }
    const approver =
      params?.metadata?.approver ?? params?.approver ?? task.approver ?? task.approval?.approver;
    const recordedApprover = task.approver ?? task.approval?.approver;
    if (recordedApprover && approver &&
        (approver.pseudonymous_id !== recordedApprover.pseudonymous_id ||
         approver.platform !== recordedApprover.platform)) {
      fail("Refusing to cancel for a different approver than the one who approved this task; the adapter will not sign an ownership proof for another identity.");
    }
    if (!approver?.pseudonymous_id || !approver?.platform) {
      fail(
        "Refusing to cancel without the approver who approved this task: cancel requires a signed " +
        "ownership proof for the original approver (pass metadata.approver {pseudonymous_id, platform}).",
      );
    }
    const { discovery, actionsUrl } = await business();
    const cancellation = await merchantAgentProtocolRequest("POST", `${actionsUrl}/cancel`, signedReceiptAction(
      "cancel",
      task.receipt.receipt_id,
      params?.metadata?.idempotency_key ?? `a2a-cancel-${task.id}`,
      approver,
      params?.metadata?.reason ?? params?.reason,
    ));
    const cancellationIssue = verifyReceiptDoc22(cancellation, discovery, { quote: task.quote });
    if (cancellationIssue || cancellation.status !== "cancelled") {
      fail(`Cancellation receipt verification failed (${cancellationIssue ?? "status is not cancelled"}).`);
    }
    task.cancellation = cancellation;
    task.artifacts.push({
      name: "cancellation-receipt",
      description: "Signed Merchant Agent Protocol cancellation receipt (refund terms per the original quote).",
      data: { merchant_agent_protocol: { phase: "cancellation", receipt: cancellation } },
      text: `Cancellation receipt ${cancellation.receipt_id}: ${cancellation.outcome?.summary ?? cancellation.status}`,
    });
    transition(task, "canceled", "Order cancelled at the business; signed cancellation receipt attached.", {
      merchant_agent_protocol: { phase: "cancellation", receipt_id: cancellation.receipt_id },
    });
    return task;
  }
  if (TERMINAL.has(task.state)) fail(`Task ${task.id} is ${task.state} (terminal) and cannot be canceled.`);
  transition(task, "canceled", "Task canceled before execution; no approval was executed and any quote hold expires on its own.", {
    merchant_agent_protocol: { phase: "canceled_before_execution", quote_id: task.quote?.quote_id ?? null },
  });
  return task;
}

async function refreshTask(task) {
  if (!task.receipt || task.cancellation) return task;
  try {
    const { discovery, actionsUrl } = await business();
    const status = await merchantAgentProtocolRequest("GET", `${actionsUrl}/status/${encodeURIComponent(task.receipt.receipt_id)}`);
    if ((status.receipt_id !== undefined && status.receipt_id !== task.receipt.receipt_id) ||
        (status.lifecycle_events !== undefined && !Array.isArray(status.lifecycle_events))) {
      return task;
    }
    for (const event of status.lifecycle_events ?? []) {
      const { signature: _sig, event_hash: eventHash, ...unsigned } = event ?? {};
      const subject = event?.subject;
      if (!event?.signature ||
          !verifyBusinessDoc(event, discovery.signing_keys, { archival: true, use: "event" }) ||
          !hashesEqualClosed(eventHash,
            { algorithm: "sha-256",
              value: createHash("sha256").update(canonical(unsigned), "utf8").digest("hex") }) ||
          (subject?.receipt_id !== undefined && subject.receipt_id !== task.receipt.receipt_id) ||
          (subject?.business?.domain !== undefined &&
            subject.business.domain !== discovery.business?.domain)) {
        return task; // unverified status is never stored/presented
      }
    }
    task.statusData = { ...(task.statusData ?? {}), merchant_agent_protocol_status: status };
  } catch {
    // Status refresh is best-effort; GetTask still returns the task.
  }
  return task;
}

// --- JSON-RPC dispatch --------------------------------------------------------

const METHOD_ALIASES = {
  SendMessage: "send",
  "message/send": "send",
  GetTask: "get",
  "tasks/get": "get",
  CancelTask: "cancel",
  "tasks/cancel": "cancel",
  ListTasks: "list",
  "tasks/list": "list",
};

class RpcError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

async function dispatch(method, params, dialect) {
  const op = METHOD_ALIASES[method];
  if (!op) {
    throw new RpcError(
      -32601,
      `Method not found: ${method}. Supported: SendMessage/message/send, GetTask/tasks/get, CancelTask/tasks/cancel, ListTasks/tasks/list. ` +
        "Streaming (SendStreamingMessage/message/stream), push notifications, and GetExtendedAgentCard are not implemented by this adapter.",
    );
  }
  if (op === "send") {
    const message = params?.message;
    if (!message || typeof message !== "object") throw new RpcError(-32602, 'params.message is required (A2A Message with parts).');
    let task;
    if (message.taskId) {
      task = tasks.get(message.taskId);
      if (!task) throw new RpcError(-32001, `Task not found: ${message.taskId}`);
      try {
        task = await continueTask(task, message);
      } catch (err) {
        throw new RpcError(-32602, err.message, err.body);
      }
    } else {
      task = await startTask(message);
    }
    return dialect === "1.0" ? { task: renderTask(task, dialect) } : renderTask(task, dialect);
  }
  // GetTask/CancelTask return the bare Task in both dialects; only
  // SendMessage wraps it ({task: ...} is the 1.0 SendMessageResponse
  // oneof). Verified against the official @a2a-js/sdk client, which
  // parses GetTask/CancelTask results directly as Task.
  if (op === "get") {
    const id = params?.id ?? params?.taskId;
    const task = tasks.get(id);
    if (!task) throw new RpcError(-32001, `Task not found: ${String(id)}`);
    await refreshTask(task);
    return renderTask(task, dialect, { historyLength: params?.historyLength });
  }
  if (op === "cancel") {
    const id = params?.id ?? params?.taskId;
    const task = tasks.get(id);
    if (!task) throw new RpcError(-32001, `Task not found: ${String(id)}`);
    try {
      await cancelTask(task, params);
    } catch (err) {
      throw new RpcError(-32602, err.message, err.body);
    }
    return renderTask(task, dialect);
  }
  // list: honor the 1.0 ListTasksRequest filters/pagination, scoped and
  // capped. Scope: contextId (when given) is an exact-match filter, and
  // totalSize counts only the filtered scope; reaching this method at
  // all requires loopback (default bind) or the A2A_AUTH_TOKEN bearer
  // when one is configured. Invalid filters are errors, never silently
  // widened to "all tasks". Status arrives as TASK_STATE_* (1.0) or
  // lowercase-hyphen (0.3). Page size is capped (default 50, max 100),
  // historyLength is capped in renderTask, and artifacts are omitted
  // unless includeArtifacts is explicitly true (both dialects).
  const MAX_LIST_PAGE_SIZE = 100;
  const DEFAULT_LIST_PAGE_SIZE = 50;
  if (params?.contextId !== undefined && typeof params.contextId !== "string") {
    throw new RpcError(-32602, "ListTasks contextId must be a string.");
  }
  const wantedState = Object.entries(STATES).find(([, names]) => names.includes(params?.status))?.[0];
  if (params?.status !== undefined && params.status !== "" && !wantedState) {
    throw new RpcError(-32602, `ListTasks status is not a recognized task state: ${String(params.status)}`);
  }
  if (
    params?.statusTimestampAfter !== undefined &&
    params.statusTimestampAfter !== "" &&
    (typeof params.statusTimestampAfter !== "string" || Number.isNaN(Date.parse(params.statusTimestampAfter)))
  ) {
    throw new RpcError(-32602, "ListTasks statusTimestampAfter must be an ISO 8601 date-time.");
  }
  if (params?.pageSize !== undefined && (typeof params.pageSize !== "number" || !Number.isFinite(params.pageSize))) {
    throw new RpcError(-32602, "ListTasks pageSize must be a number.");
  }
  let offset = 0;
  if (params?.pageToken !== undefined && params.pageToken !== "") {
    if (typeof params.pageToken !== "string" || !/^\d+$/.test(params.pageToken)) {
      throw new RpcError(-32602, "ListTasks pageToken must be a non-negative integer token from a previous response.");
    }
    offset = Number(params.pageToken);
    if (!Number.isSafeInteger(offset)) throw new RpcError(-32602, "ListTasks pageToken is out of range.");
  }
  let filtered = [...tasks.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  if (params?.contextId) filtered = filtered.filter((t) => t.contextId === params.contextId);
  if (wantedState) filtered = filtered.filter((t) => t.state === wantedState);
  if (params?.statusTimestampAfter) {
    filtered = filtered.filter((t) => t.updatedAt >= params.statusTimestampAfter);
  }
  const totalSize = filtered.length;
  const pageSize =
    params?.pageSize === undefined
      ? DEFAULT_LIST_PAGE_SIZE
      : Math.min(MAX_LIST_PAGE_SIZE, Math.max(1, Math.floor(params.pageSize)));
  const page = filtered.slice(offset, offset + pageSize);
  return {
    tasks: page.map((t) =>
      renderTask(t, dialect, {
        historyLength: params?.historyLength,
        includeArtifacts: params?.includeArtifacts === true,
      }),
    ),
    nextPageToken: offset + page.length < totalSize ? String(offset + page.length) : "",
    pageSize: page.length,
    totalSize,
  };
}

// --- HTTP server ---------------------------------------------------------------

function sendJson(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(body), ...headers });
  res.end(body);
}

/**
 * Bearer auth for the adapter itself (A2A_AUTH_TOKEN). When no token is
 * configured the adapter relies on its loopback-only default bind (or
 * the operator's explicit HOST choice, warned about at startup). The
 * comparison is constant-time over digests so token length/content do
 * not leak through timing.
 */
function isAuthorized(req) {
  if (!A2A_AUTH_TOKEN) return true;
  const header = String(req.headers.authorization ?? "");
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) return false;
  const presented = createHash("sha256").update(match[1]).digest();
  const expected = createHash("sha256").update(A2A_AUTH_TOKEN).digest();
  return timingSafeEqual(presented, expected);
}

function sendUnauthorized(res) {
  return sendJson(
    res,
    401,
    { error: "Unauthorized: this A2A adapter requires an Authorization: Bearer <A2A_AUTH_TOKEN> header." },
    { "www-authenticate": "Bearer" },
  );
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new RpcError(-32600, "Request body too large.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  try {
    if (req.method === "GET" && url.pathname === "/health") {
      // Unauthenticated liveness only: no business/task details.
      return sendJson(res, 200, { ok: true, adapter: ADAPTER_NAME, version: ADAPTER_VERSION });
    }
    if (req.method === "GET" && (url.pathname === "/.well-known/agent-card.json" || url.pathname === "/.well-known/agent.json")) {
      if (!isAuthorized(req)) return sendUnauthorized(res);
      try {
        return sendJson(res, 200, agentCard(await business()));
      } catch (err) {
        return sendJson(res, 502, { error: err.message, ...(err.body ? { merchant_agent_protocol_error: err.body } : {}) });
      }
    }
    if (req.method === "POST" && (url.pathname === "/a2a" || url.pathname === "/")) {
      if (!isAuthorized(req)) return sendUnauthorized(res);
      let rpc;
      try {
        rpc = parseJsonStrict(await readBody(req));
      } catch (err) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id: null,
          error: { code: err instanceof RpcError ? err.code : -32700, message: err instanceof RpcError ? err.message
            : isDuplicateJsonKeyError(err)
              ? "Parse error: duplicate JSON object keys are rejected (merchant-agent-protocol.validation.duplicate_keys)."
              : "Parse error: expected JSON-RPC 2.0." },
        });
      }
      const { id, method, params } = rpc ?? {};
      if (typeof method !== "string") {
        return sendJson(res, 200, { jsonrpc: "2.0", id: id ?? null, error: { code: -32600, message: "Invalid Request: method is required." } });
      }
      const dialect = dialectFor(req, method);
      try {
        const result = await dispatch(method, params ?? {}, dialect);
        return sendJson(res, 200, { jsonrpc: "2.0", id: id ?? null, result });
      } catch (err) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id: id ?? null,
          error: {
            code: err instanceof RpcError ? err.code : -32603,
            message: err.message ?? String(err),
            ...(err.data ? { data: err.data } : {}),
          },
        });
      }
    }
    return sendJson(res, 404, { error: `Not found: ${req.method} ${url.pathname}. Try GET /.well-known/agent-card.json or POST /a2a.` });
  } catch (err) {
    console.error(`[${ADAPTER_NAME}] unhandled error:`, err);
    return sendJson(res, 500, { error: `Internal error: ${err?.message ?? String(err)}` });
  }
});

if (!isLoopbackHost(HOST) && !A2A_AUTH_TOKEN) {
  console.error(
    `[${ADAPTER_NAME}] WARNING: HOST=${HOST} exposes this adapter beyond loopback with no A2A_AUTH_TOKEN set; ` +
      "anyone who can reach it can list tasks and drive quote/approve/execute. Set A2A_AUTH_TOKEN (and put TLS in front) before exposing it.",
  );
}

server.listen(PORT, HOST, () => {
  const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
  console.error(
    `[${ADAPTER_NAME}] A2A adapter on http://${displayHost}:${PORT} (card: /.well-known/agent-card.json, JSON-RPC: POST /a2a` +
      `${A2A_AUTH_TOKEN ? ", bearer auth required" : ""}); bridging Merchant Agent Protocol business at ${BASE_URL || "(MERCHANT_AGENT_PROTOCOL_BASE_URL not set)"}`,
  );
});
