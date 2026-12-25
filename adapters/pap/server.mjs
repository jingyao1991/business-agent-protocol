#!/usr/bin/env node
// Merchant Agent Protocol -> Personal Agent Protocol (PAP / "Poppy")
// live surface.
//
// Zero dependencies: Node.js builtins only (node:http, node:crypto,
// node:dns, fetch). Requires Node >= 18.
//
//   node ../../examples/independent-seller/server.mjs   # Merchant Agent Protocol seller :8791
//   MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8791 node server.mjs  # Poppy surface :8797
//
// Bridges ONE Merchant Agent Protocol business (MERCHANT_AGENT_PROTOCOL_BASE_URL: the independent-seller example,
// the reference business, or any conforming Merchant Agent Protocol endpoint) to Poppy 1.0
// personal agents, as specified in adapters/pap/README.md + mapping.md:
//
//   GET  /.well-known/poppy.json          generated live from the business's
//                                         signed Merchant Agent Protocol discovery + capabilities;
//                                         Merchant Agent Protocol cross-advertised via the
//                                         domain-namespaced extension
//                                         jingyao1991.github.io/merchant-agent-protocol
//   GET  /.well-known/merchant-agent-protocol.json proxied signed Merchant Agent Protocol discovery, so
//                                         the cross-advertisement resolves
//                                         on this host too
//   GET  /merchant-agent-protocol/capabilities, /merchant-agent-protocol/openapi.json
//                                         proxied Merchant Agent Protocol documents (the OpenAPI
//                                         API poppy.json advertises)
//   GET  /.well-known/oauth-protected-resource
//                                         issuerless guest declaration:
//                                         authorization_servers is empty
//   GET  /.well-known/oauth-authorization-server
//                                         501, honestly: there is no OAuth
//                                         issuer and no sign-in (see below)
//   POST /poppy/conversations             start a conversation (Poppy 8.3)
//   POST /poppy/conversations/:id/messages
//   GET  /poppy/conversations/:id/events  cursor/wait reads + SSE (8.5/8.6)
//   POST /poppy/conversations/:id/handoff[/cancel]   (8.9)
//   POST /poppy/conversations/:id/close              (8.12)
//   GET  /poppy/tasks                     excluded tasks + feedback (9)
//   POST /poppy/feedback                  task feedback reports (9.3)
//   GET  /health                          unauthenticated liveness only
//
// Conversation mapping (the point of the adapter): Poppy is the session /
// conversation layer with no commitment semantics; Merchant Agent Protocol supplies them.
// A personal agent sends structured intent in message.data.merchant_agent_protocol (message
// `data` keys are company-defined in Poppy 8.4):
//
//   {merchant_agent_protocol:{action:"search", parameters}}            -> Merchant Agent Protocol search results
//   {merchant_agent_protocol:{action:"quote", capability_id, parameters}}
//                                                  -> signed, binding Merchant Agent Protocol
//     quote; the company reply carries the commitment_hash + a summary
//     rendered from the quote, and — when the request declares the
//     operations extension ("operations";v="3") — an operations-extension
//     operation whose revision IS the commitment hash and whose terms
//     embed the full signed quote. Nothing is charged.
//   {merchant_agent_protocol:{action:"approve", user_confirmed:true, commitment_hash,
//     approver, scope, payment_authorization, idempotency_key}}
//     and/or extensions.operations.approval {operation_id, revision,
//     approver:"user"}                             -> Merchant Agent Protocol approve
//     (single-use, hash-bound) then idempotent execute; the company reply
//     carries the signed receipt. NEVER auto-approve: no user_confirmed,
//     a wrong hash/revision, an agent (not user) operations approval, or
//     a missing payment authorization all refuse and execute nothing.
//     The adapter never fabricates a payment authorization.
//   {merchant_agent_protocol:{action:"cancel", user_confirmed:true}}   -> Merchant Agent Protocol cancel (signed
//     cancellation receipt) after execution; before execution it just
//     abandons the quote hold.
//   free text                                      -> Merchant Agent Protocol support action
//     when the business offers one. Conversation text NEVER approves,
//     executes, or expands consent, whatever it says.
//
// Auth stance — honest guest only: this surface has NO OAuth issuer and
// offers NO sign-in. poppy.json declares auth.disabled:true with no
// issuer, protected-resource metadata lists no authorization servers, and
// the authorization-server metadata path answers 501 instead of fake
// metadata. Requests are signed-out Poppy sessions: the Poppy-Session
// JWT (ES256, delegated key, CIMD client identity — Poppy 5.2/5.3) is
// verified before any session claim is used (conversation ownership is
// the verified client_id + pairwise sub). A bearer access token is
// rejected: there is no issuer that could have minted a valid one.
// Account access / sign-in remains future work for a deployment that
// runs a real issuer; scopes would gate account access only, never
// per-commitment approval.
//
// Advertised URLs: poppy.json endpoints must be HTTPS on
// organization.domain (Poppy 3/3.1), and that domain must be the Merchant Agent Protocol
// business's domain (identity anchor, README §3). By default the
// document therefore advertises https://<merchant-agent-protocol-domain>/poppy/... even when
// this process is reached over loopback HTTP in development; the routes
// are the same paths. In production, terminate TLS for that domain in
// front of this process (or set POPPY_PUBLIC_URL to that HTTPS origin —
// a different host is refused, never silently re-anchored).
//
// State is in-memory only (conversations, request-ID dedupe, feedback):
// a restart forgets conversations. Merchant Agent Protocol quotes/receipts live at the
// business and survive; a personal agent can start a new conversation
// and reference a receipt_id. Payments are whatever the Merchant Agent Protocol business
// does — simulated in every example in this repo; no live rails here.
//
// Environment / flags (flags win):
//   MERCHANT_AGENT_PROTOCOL_BASE_URL       Base URL of the Merchant Agent Protocol business.
//                      Default http://127.0.0.1:8791 (independent seller).
//                      Non-loopback bases must use https, and discovery
//                      endpoints must be same-origin with the base;
//                      auth is never sent cross-origin.
//                      Flag: --merchant-agent-protocol-base-url <url>
//   HOST               Listen host. Default 127.0.0.1 (loopback only).
//                      Flag: --host <host>
//   PORT               Listen port. Default 8797. Flag: --port <n>
//   POPPY_PUBLIC_URL   Public HTTPS origin advertised in poppy.json.
//                      Default https://<merchant-agent-protocol business domain>.
//                      Flag: --public-url <url>
//   MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN   Optional Authorization: Bearer <token> on Merchant Agent Protocol
//                      requests, sent only to the configured Merchant Agent Protocol origin.
//                      Never logged.
//   MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID   key_id for the approval signing key.
//                      Default "merchant-agent-protocol-pap-adapter-1".
//   MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS     Per-request Merchant Agent Protocol timeout. Default 15000.
//   POPPY_ALLOW_INSECURE_SESSION_ISSUER
//                      DEV/TEST ONLY. "1" allows Poppy-Session issuers
//                      (CIMD client_id / jwks_uri) on http and/or
//                      loopback/private hosts, so tests can mint real
//                      session JWTs against a local identity document.
//                      Never set in production: session verification
//                      would trust identity documents from the local
//                      network. Warned about at startup.
import { createServer } from "node:http";
import {
  constants as cryptoConstants,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
  verify,
} from "node:crypto";
import { lookup } from "node:dns/promises";
// Shared strict verifier (identity/verify.mjs, CANONICALIZATION §2.1):
// business discovery/quote/receipt verify under Ed25519, ES256, or
// RS256 alike, algorithm bound to the published signing_keys entry.
import { verifyDocument } from "../../identity/verify.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../../identity/strict-json.mjs";

const ADAPTER_NAME = "merchant-agent-protocol-pap-adapter";
const ADAPTER_VERSION = "0.1.0";
const POPPY_VERSION = "1.0";
const MERCHANT_AGENT_PROTOCOL_EXTENSION = "jingyao1991.github.io/merchant-agent-protocol";

function flagValue(name) {
  const i = process.argv.indexOf(name);
  return i !== -1 ? process.argv[i + 1] : undefined;
}

if (process.argv.includes("--help") || process.argv.includes("-h")) {
  console.log(
    "Usage: MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8791 node server.mjs [--merchant-agent-protocol-base-url <url>] " +
      "[--host <host>] [--port <n>] [--public-url <https-url>]\n" +
      "Serves the Poppy 1.0 guest surface (poppy.json, conversations, tasks, feedback) " +
      "for one Merchant Agent Protocol business. See adapters/pap/README.md section 9.",
  );
  process.exit(0);
}

const HOST = flagValue("--host") ?? process.env.HOST?.trim() ?? "127.0.0.1";
const PORT = Number(flagValue("--port") ?? process.env.PORT ?? 8797);
const BASE_URL = (flagValue("--merchant-agent-protocol-base-url") ?? process.env.MERCHANT_AGENT_PROTOCOL_BASE_URL ?? "http://127.0.0.1:8791").replace(/\/$/, "");
const PUBLIC_URL = (flagValue("--public-url") ?? process.env.POPPY_PUBLIC_URL ?? "").replace(/\/$/, "");
const BEARER_TOKEN = process.env.MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN?.trim() || "";
const TIMEOUT_MS = (() => {
  const n = Number(process.env.MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS ?? 15000);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : 15000;
})();
const ALLOW_INSECURE_ISSUER = process.env.POPPY_ALLOW_INSECURE_SESSION_ISSUER === "1";
const MAX_BODY_BYTES = 256 * 1024;
const MAX_CONVERSATIONS = 1000;
const MAX_EVENTS_PER_CONVERSATION = 500;
const MAX_REQUEST_IDS = 5000;
const MAX_FEEDBACK = 1000;
const SESSION_IAT_WINDOW_SECONDS = 300;

// --- Adapter agent signing key (approval signatures) -----------------------
// Ephemeral per process, like the A2A/MCP adapters. Production deployments
// should use a persistent platform key resolvable from the agent platform's
// own discovery document (spec/TRUST-AND-IDENTITY.md).
const agentKeyId = process.env.MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID ?? "merchant-agent-protocol-pap-adapter-1";
const { privateKey: agentPrivateKey, publicKey: agentPublicKey } = generateKeyPairSync("ed25519");
const agentPublicKeyB64Url = agentPublicKey.export({ format: "jwk" }).x;

// --- Canonical JSON + signature/hash verification --------------------------
// spec/CANONICALIZATION.md: sorted keys recursively, no whitespace, safe
// integers only, no lone surrogates. Same strict rules as the SDKs and the
// A2A adapter.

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
 * CANONICALIZATION §2.1): Ed25519/ES256/RS256, signature algorithm and
 * key_id bound to exactly one published signing_keys entry, strict
 * unpadded base64url, DER-form ES256 and PSS-as-RS256 refused. Live
 * documents (discovery, quote) require an `active` signer; archival
 * documents (receipt) also accept retiring/retired signed at/before
 * valid_until, and revoked only when signed strictly before
 * revoked_at. An ES256/RS256-only business transacts through this
 * adapter exactly as an Ed25519 one does.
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

// --- Merchant Agent Protocol HTTP bridge (same containment rules as the A2A adapter) -----------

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

function isPrivateIp(ip) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  const lower = ip.toLowerCase();
  return lower === "::1" || lower.startsWith("fe8") || lower.startsWith("fe9") ||
    lower.startsWith("fea") || lower.startsWith("feb") ||
    lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("::ffff:127.") ||
    lower.startsWith("::ffff:10.") || lower.startsWith("::ffff:192.168.");
}

function requireBaseUrl() {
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
 * origin. Loopback dev exception: only pathname+query is taken and the
 * request is rewritten onto the configured base origin; the named
 * canonical host is never contacted. (Identical to the A2A adapter.)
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
  // goes to the configured base origin only. Redirects are refused rather
  // than followed, so a 3xx cannot bounce the token to another origin.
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

// Discovery + capabilities, cached briefly: poppy.json is generated from
// them, and every conversation needs the action endpoints + signing keys.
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

/**
 * Public HTTPS origin advertised in poppy.json. Defaults to the Merchant Agent Protocol
 * business's own domain (the identity anchor). An explicit
 * POPPY_PUBLIC_URL must be https on that same host: a Poppy surface on a
 * different domain than the Merchant Agent Protocol discovery document would be a different
 * (untrusted) business, so it is refused rather than re-anchored.
 */
function publicBase(discovery) {
  const domain = discovery?.business?.domain;
  if (typeof domain !== "string" || !domain.includes(".")) {
    throw new MerchantAgentProtocolError("Merchant Agent Protocol discovery business.domain is missing or not a dotted domain; cannot anchor a poppy.json identity.");
  }
  if (!PUBLIC_URL) return `https://${domain.toLowerCase()}`;
  let url;
  try {
    url = new URL(PUBLIC_URL);
  } catch {
    throw new MerchantAgentProtocolError(`POPPY_PUBLIC_URL is not a valid URL: ${PUBLIC_URL}`);
  }
  if (url.protocol !== "https:") {
    throw new MerchantAgentProtocolError(`POPPY_PUBLIC_URL must use https (Poppy endpoints are HTTPS URLs); got ${url.origin}.`);
  }
  if (url.hostname.toLowerCase() !== domain.toLowerCase()) {
    throw new MerchantAgentProtocolError(
      `POPPY_PUBLIC_URL host ${url.hostname} does not match the Merchant Agent Protocol business domain ${domain}; ` +
        "poppy.json organization.domain, the Merchant Agent Protocol discovery domain, and the serving host must all match.",
    );
  }
  return url.origin;
}

// --- poppy.json generation ---------------------------------------------------
// Shape follows the upstream kit poppy schema (PAP 1.0): agent.protocols
// entries are {type, endpoint, description}, apis entries carry a
// description, extensions are lists of {version: string, ...} entries.
// Only interfaces this process (or the Merchant Agent Protocol business behind it) actually
// serves are advertised: no MCP API, no browser-session endpoint, no
// OAuth issuer — advertising endpoints that do not exist would be a
// false conformance claim.

function poppyDocument({ discovery, capabilities }) {
  const base = publicBase(discovery);
  const biz = discovery.business ?? {};
  const displayName = biz.display_name ?? biz.legal_name ?? biz.domain;
  const eps = discovery.endpoints ?? {};
  const capIds = capabilities.map((c) => c.capability_id).filter(Boolean);
  const titles = capabilities.map((c) => c.title).filter(Boolean);
  return {
    protocol_version: POPPY_VERSION,
    organization: { name: displayName, domain: biz.domain.toLowerCase() },
    // Guest / signed-out only: no issuer, no sign-in. auth.disabled is
    // the explicit declaration; protected-resource metadata agrees
    // (authorization_servers: []).
    auth: { disabled: true },
    agent: {
      protocols: [{
        type: "poppy",
        endpoint: `${base}/poppy/conversations`,
        description:
          `${displayName} Merchant Agent Protocol (AI): ${titles.join("; ") || capIds.join(", ")}. ` +
          "Structured Merchant Agent Protocol intent goes in message.data.merchant_agent_protocol; binding quotes need hash-bound user approval before anything executes.",
        access: "session",
      }],
    },
    apis: eps.openapi
      ? [{
          type: "openapi",
          url: eps.openapi,
          description: `${displayName} structured actions (Merchant Agent Protocol capabilities) as OpenAPI`,
        }]
      : [],
    tasks: { endpoint: `${base}/poppy/tasks` },
    extensions: {
      operations: [{ version: "3" }],
      [MERCHANT_AGENT_PROTOCOL_EXTENSION]: [{
        version: "1",
        endpoint: `${base}/.well-known/merchant-agent-protocol.json`,
        merchant_agent_protocol_versions: discovery.protocol_versions ?? [discovery.merchant_agent_protocol_version ?? "0.1"],
        discovery_url: `${base}/.well-known/merchant-agent-protocol.json`,
        endpoints: {
          ...(eps.capabilities ? { capabilities: eps.capabilities } : {}),
          ...(eps.actions ? { actions: eps.actions } : {}),
        },
        capabilities: capIds,
        supported_action_types: discovery.supported_action_types ?? [],
        ...(discovery.vertical_profiles ? { vertical_profiles: discovery.vertical_profiles } : {}),
        conformance_level: discovery.conformance_level ?? null,
        approval: { binding: "commitment_hash", operations_mapping: true },
        session: {
          guest_allowed: true,
          sign_in: "none",
          oauth_scopes: [],
          pap_session_required: true,
        },
      }],
    },
  };
}

// --- Poppy-Session verification (Poppy 5.2 / 5.3, CIMD 4.1) ---------------
// Verified before any claim is used: conversation ownership is the
// verified (client_id, sub) pair. Unverified claims are never used to
// attribute a request or look up state.

class PoppyError extends Error {
  constructor(status, error, errorDescription, extra = {}) {
    super(errorDescription ?? error);
    this.status = status;
    this.error = error;
    this.errorDescription = errorDescription;
    this.extra = extra;
  }
}

const invalidSession = (why) => new PoppyError(400, "invalid_session", why);

function parseJwt(token, what) {
  if (typeof token !== "string") throw invalidSession(`${what} is missing.`);
  const parts = token.split(".");
  if (parts.length !== 3) throw invalidSession(`${what} is not a compact JWT.`);
  let header, claims;
  try {
    // Strict: a JWT whose header/claims carry duplicate keys is a
    // parser differential against every other verifier; reject it
    // as an invalid session, like malformed base64url JSON.
    header = parseJsonStrict(Buffer.from(parts[0], "base64url").toString("utf8"));
    claims = parseJsonStrict(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    throw invalidSession(`${what} header/payload is not base64url JSON.`);
  }
  if (!header || typeof header !== "object" || !claims || typeof claims !== "object") {
    throw invalidSession(`${what} header/payload must be JSON objects.`);
  }
  return { header, claims, signingInput: `${parts[0]}.${parts[1]}`, signature: Buffer.from(parts[2], "base64url") };
}

function verifyJose(alg, jwk, signingInput, signature) {
  let key;
  try {
    key = createPublicKey({ key: jwk, format: "jwk" });
  } catch {
    return false;
  }
  const data = Buffer.from(signingInput, "utf8");
  try {
    if (alg === "ES256") {
      if (jwk.kty !== "EC" || jwk.crv !== "P-256") return false;
      return verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, signature);
    }
    if (alg === "PS384") {
      if (jwk.kty !== "RSA") return false;
      return verify("sha384", data, {
        key,
        padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
        saltLength: 48,
        mgf1Hash: "sha384",
      }, signature);
    }
  } catch {
    return false;
  }
  return false;
}

function ecThumbprint(jwk) {
  // RFC 7638 for EC keys: required members in lexicographic order.
  const canonicalJwk = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return createHash("sha256").update(canonicalJwk, "utf8").digest("base64url");
}

/**
 * Fetch a personal agent's CIMD metadata / JWKS with SSRF containment:
 * https only, no redirects, size/time caps, and (unless the dev flag is
 * set) no loopback/private/link-local destinations. DNS is checked
 * before connecting; a rebinding race between check and connect remains
 * possible in principle and is a documented limit of this zero-dep
 * implementation — the fetched document still has to name itself
 * (client_id) and produce keys that verify the delegation signature.
 */
async function fetchIdentityJson(urlString, what) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    throw invalidSession(`${what} is not a valid URL.`);
  }
  if (url.username || url.password) throw invalidSession(`${what} must not contain credentials.`);
  const loopback = isLoopbackHost(url.hostname);
  if (url.protocol !== "https:" && !(ALLOW_INSECURE_ISSUER && url.protocol === "http:" && loopback)) {
    throw invalidSession(`${what} must be an https URL.`);
  }
  if (!ALLOW_INSECURE_ISSUER) {
    if (loopback || isPrivateIp(url.hostname.replace(/^\[|\]$/g, ""))) {
      throw invalidSession(`${what} points at a non-public address.`);
    }
    let addresses;
    try {
      addresses = await lookup(url.hostname, { all: true });
    } catch {
      throw invalidSession(`Cannot resolve ${what} host.`);
    }
    if (!addresses.length || addresses.some((a) => isPrivateIp(a.address))) {
      throw invalidSession(`${what} resolves to a non-public address.`);
    }
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  let res;
  try {
    res = await fetch(url, { signal: controller.signal, redirect: "error", headers: { accept: "application/json" } });
  } catch {
    throw invalidSession(`Cannot fetch ${what}.`);
  } finally {
    clearTimeout(timer);
  }
  if (!res.ok) throw invalidSession(`${what} fetch returned HTTP ${res.status}.`);
  const text = await readBoundedText22(res, url);
  if (text.length > 256 * 1024) throw invalidSession(`${what} is too large.`);
  try {
    return parseJsonStrict(text);
  } catch {
    throw invalidSession(`${what} is not JSON.`);
  }
}

const identityCache = new Map(); // iss -> {at, keys: Map kid -> jwk}
const IDENTITY_CACHE_MS = 5 * 60_000;

async function issuerKeys(iss) {
  const cached = identityCache.get(iss);
  if (cached && Date.now() - cached.at < IDENTITY_CACHE_MS) return cached.keys;
  const metadata = await fetchIdentityJson(iss, "client metadata document (iss)");
  if (metadata?.client_id !== iss) {
    throw invalidSession("Client metadata client_id does not equal the session iss.");
  }
  const jwksUri = metadata?.jwks_uri;
  if (typeof jwksUri !== "string") throw invalidSession("Client metadata has no jwks_uri.");
  let jwksUrl, issUrl;
  try {
    jwksUrl = new URL(jwksUri);
    issUrl = new URL(iss);
  } catch {
    throw invalidSession("jwks_uri is not a valid URL.");
  }
  if (jwksUrl.hostname.toLowerCase() !== issUrl.hostname.toLowerCase()) {
    throw invalidSession("jwks_uri must be on the same domain as client_id.");
  }
  const jwks = await fetchIdentityJson(jwksUri, "jwks_uri");
  const keys = new Map();
  for (const key of Array.isArray(jwks?.keys) ? jwks.keys : []) {
    if (key && typeof key.kid === "string" && !("d" in key)) keys.set(key.kid, key);
  }
  if (!keys.size) throw invalidSession("jwks_uri publishes no usable public keys.");
  identityCache.set(iss, { at: Date.now(), keys });
  return keys;
}

const seenSessionJtis = new Map(); // iss\njti -> expiresAtMs

function checkJtiReplay(iss, jti) {
  const now = Date.now();
  for (const [k, exp] of seenSessionJtis) if (exp < now) seenSessionJtis.delete(k);
  const key = `${iss}\n${jti}`;
  if (seenSessionJtis.has(key)) throw invalidSession("Session JWT jti was already used (replay).");
  if (seenSessionJtis.size >= 10000) {
    // Bounded: drop oldest insertions rather than grow without limit.
    for (const k of seenSessionJtis.keys()) {
      seenSessionJtis.delete(k);
      if (seenSessionJtis.size < 9000) break;
    }
  }
  seenSessionJtis.set(key, now + (SESSION_IAT_WINDOW_SECONDS * 2 + 60) * 1000);
}

const ID_PATTERN = /^[A-Za-z0-9_-]{1,256}$/;

/**
 * Verify the Poppy-Session header + Poppy-Version for one request.
 * Returns {clientId, sub, sid, agentId} from verified claims only.
 * `audience` is the company identifier: https://<organization.domain>
 * (issuerless, Poppy 3.2).
 */
async function verifySession(req, url, audience) {
  if (req.headers.authorization !== undefined) {
    // Guest-only surface: no issuer exists that could have minted a
    // valid access token, so any bearer token is invalid here. This is
    // an OAuth token error (401 + challenge), not invalid_session.
    throw new PoppyError(
      401,
      "invalid_token",
      "This Poppy surface is guest/signed-out only and has no OAuth issuer; do not send an access token.",
    );
  }
  const token = req.headers["poppy-session"];
  if (typeof token !== "string" || !token) {
    throw invalidSession("Poppy-Session header is required on conversation, tasks, and feedback requests.");
  }
  const version = req.headers["poppy-version"];
  if (typeof version !== "string" || !/^1\.\d+$/.test(version.trim())) {
    throw new PoppyError(400, "version_unsupported",
      `Poppy-Version must declare a 1.x version this company serves (it serves ${POPPY_VERSION}).`);
  }
  const session = parseJwt(token.trim(), "Poppy-Session");
  const { header, claims } = session;
  if (header.typ !== "poppy-session+jwt" || header.alg !== "ES256" || typeof header.kid !== "string" ||
      typeof header.poppy_dlg !== "string") {
    throw invalidSession("Session JWT must be ES256, typ poppy-session+jwt, with kid and a poppy_dlg delegation.");
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  for (const field of ["iss", "aud", "sid", "sub", "htm", "htu", "jti"]) {
    if (typeof claims[field] !== "string" || !claims[field]) throw invalidSession(`Session JWT is missing ${field}.`);
  }
  if (!Number.isInteger(claims.iat)) throw invalidSession("Session JWT iat must be integer Unix seconds.");
  if (Math.abs(nowSeconds - claims.iat) > SESSION_IAT_WINDOW_SECONDS) {
    throw invalidSession("Session JWT iat is outside the acceptance window.");
  }
  if (claims.aud !== audience) throw invalidSession("Session JWT aud is not this company's identifier.");
  if (!ID_PATTERN.test(claims.sid)) throw invalidSession("Session JWT sid has invalid characters.");
  if (claims.sub.length > 256) throw invalidSession("Session JWT sub is too long.");
  if (claims.agent_id !== undefined && (typeof claims.agent_id !== "string" || claims.agent_id.length > 256)) {
    throw invalidSession("Session JWT agent_id is invalid.");
  }
  if (claims.ath !== undefined) {
    throw invalidSession("Session JWT carries ath but the request has no access token (guest surface).");
  }
  if (claims.htm !== req.method) throw invalidSession("Session JWT htm does not match the request method.");
  // htu candidates: the advertised public origin (TLS-proxy deployment)
  // and the origin this process actually received the request on
  // (loopback development). Both name this deployment; nothing else does.
  const scheme = req.socket?.encrypted ? "https" : "http";
  const candidates = new Set([`${scheme}://${req.headers.host ?? ""}${url.pathname}`]);
  try {
    const { discovery } = await business();
    candidates.add(`${publicBase(discovery)}${url.pathname}`);
  } catch {
    // Business unreachable: audience check already ran; htu can still be
    // checked against the received origin, and the Merchant Agent Protocol call will fail
    // honestly downstream.
  }
  if (!candidates.has(claims.htu)) throw invalidSession("Session JWT htu does not match the request URL.");

  // Delegation: signed by a key from the issuer's jwks_uri, naming the
  // delegated key that signed this session JWT (Poppy 5.2).
  const delegation = parseJwt(header.poppy_dlg, "poppy_dlg delegation");
  const dHeader = delegation.header;
  const dClaims = delegation.claims;
  if (dHeader.typ !== "poppy-delegation+jwt" || !["ES256", "PS384"].includes(dHeader.alg) ||
      typeof dHeader.kid !== "string") {
    throw invalidSession("Delegation must be ES256/PS384, typ poppy-delegation+jwt, with kid.");
  }
  if (dClaims.iss !== claims.iss) throw invalidSession("Delegation iss does not match session iss.");
  const delegatedJwk = dClaims.cnf?.jwk;
  if (!delegatedJwk || delegatedJwk.kty !== "EC" || delegatedJwk.crv !== "P-256" ||
      typeof delegatedJwk.x !== "string" || typeof delegatedJwk.y !== "string" || "d" in delegatedJwk) {
    throw invalidSession("Delegation cnf.jwk must be a public EC P-256 key.");
  }
  if (!Number.isInteger(dClaims.iat) || !Number.isInteger(dClaims.exp) ||
      dClaims.exp <= nowSeconds || dClaims.exp - dClaims.iat > 24 * 3600 || dClaims.iat > nowSeconds + SESSION_IAT_WINDOW_SECONDS) {
    throw invalidSession("Delegation iat/exp are invalid or it has expired.");
  }
  if (typeof dClaims.jti !== "string" || !dClaims.jti) throw invalidSession("Delegation is missing jti.");
  const keys = await issuerKeys(claims.iss);
  const issuerKey = keys.get(dHeader.kid);
  if (!issuerKey) throw invalidSession("Delegation kid is not in the issuer's jwks_uri.");
  if (!verifyJose(dHeader.alg, issuerKey, delegation.signingInput, delegation.signature)) {
    throw invalidSession("Delegation signature does not verify.");
  }
  if (header.kid !== ecThumbprint(delegatedJwk)) {
    throw invalidSession("Session JWT kid is not the delegated key's thumbprint.");
  }
  if (!verifyJose("ES256", delegatedJwk, session.signingInput, session.signature)) {
    throw invalidSession("Session JWT signature does not verify.");
  }
  checkJtiReplay(claims.iss, claims.jti);
  return { clientId: claims.iss, sub: claims.sub, sid: claims.sid, agentId: claims.agent_id ?? null };
}

/** Declared Poppy-Extensions: Map name -> version string. Unparseable = none (3.4). */
function declaredExtensions(req) {
  const header = req.headers["poppy-extensions"];
  const declared = new Map();
  if (typeof header !== "string") return declared;
  // RFC 9651 List of Strings with a v parameter:
  //   "operations";v="3", "links";v="1"
  for (const match of header.matchAll(/"([^"\\]+)"\s*;\s*v="([^"\\]*)"/g)) {
    declared.set(match[1], match[2]);
  }
  return declared;
}

// --- Conversations -----------------------------------------------------------

const conversations = new Map(); // id -> conversation record
const requestIds = new Map(); // owner\nrequestId -> {path, bodyHash, status, conversationId}
const feedbackReports = []; // {task, description, at} — bounded, in-memory only

const newId = (prefix) => `${prefix}${randomBytes(12).toString("base64url")}`;
const ownerKeyOf = (session) => `${session.clientId}\n${session.sub}`;

function newConversation(owner, { parentId = null } = {}) {
  if (conversations.size >= MAX_CONVERSATIONS) {
    // Evict oldest closed conversations first; never evict an open one.
    for (const [id, conv] of conversations) {
      if (conversations.size < MAX_CONVERSATIONS) break;
      if (conv.closed) conversations.delete(id);
    }
    if (conversations.size >= MAX_CONVERSATIONS) {
      throw new PoppyError(429, "rate_limited", "Too many open conversations; close one and retry.", { retryAfter: 30 });
    }
  }
  const conv = {
    id: newId("cnv_"),
    owner,
    parentId,
    openDirectId: null,
    events: [],
    working: false,
    handoff: "none",
    responder: "agent",
    closed: false,
    context: {},
    quote: null,
    operationId: null,
    approval: null,
    approver: null,
    receipt: null,
    cancellation: null,
    quoteAbandoned: false,
    listeners: new Set(), // SSE response objects
    createdAt: new Date().toISOString(),
  };
  conversations.set(conv.id, conv);
  return conv;
}

function appendEvent(conv, event) {
  const full = { id: newId("evt_"), created_at: new Date().toISOString(), ...event };
  conv.events.push(full);
  if (conv.events.length > MAX_EVENTS_PER_CONVERSATION) {
    conv.events.splice(0, conv.events.length - MAX_EVENTS_PER_CONVERSATION);
  }
  for (const res of conv.listeners) {
    try {
      res.write(`id: ${full.id}\ndata: ${JSON.stringify(full)}\n\n`);
    } catch {
      conv.listeners.delete(res);
    }
  }
  return full;
}

function appendStateEvent(conv) {
  return appendEvent(conv, {
    type: "state",
    handoff: conv.handoff,
    responder: conv.responder,
    closed: conv.closed,
  });
}

function appendCompanyMessage(conv, requestId, message) {
  return appendEvent(conv, {
    type: "message",
    message: {
      id: newId("msg_"),
      role: "company",
      author: { type: "agent" },
      ...(requestId ? { as_of_request: requestId } : {}),
      ...message,
    },
  });
}

function eventsResponse(conv, cursor) {
  let start = 0;
  if (cursor !== undefined && cursor !== null && cursor !== "") {
    const idx = conv.events.findIndex((e) => e.id === cursor);
    if (idx === -1) {
      throw new PoppyError(400, "invalid_cursor", "Cursor is unknown or does not belong to this conversation.");
    }
    start = idx + 1;
  }
  const events = conv.events.slice(start);
  return {
    conversation_id: conv.id,
    events,
    cursor: events.length ? events[events.length - 1].id : (cursor || null),
    has_more: false,
    working: conv.working,
    handoff: conv.handoff,
    responder: conv.responder,
    closed: conv.closed,
  };
}

function parseWait(url) {
  const raw = url.searchParams.get("wait");
  if (raw === null) return null;
  if (!/^\d+$/.test(raw)) {
    throw new PoppyError(400, "invalid_request", "wait must be a whole number of seconds.");
  }
  return Math.min(Number(raw), 30); // cap, never reject for being large (8.5)
}

async function readEvents(conv, url) {
  const wait = parseWait(url);
  const cursor = url.searchParams.get("cursor");
  let response = eventsResponse(conv, cursor);
  if (wait && response.events.length === 0 && !conv.closed) {
    const deadline = Date.now() + wait * 1000;
    while (Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      response = eventsResponse(conv, cursor);
      if (response.events.length || !conv.working) break;
    }
  }
  return response;
}

function validateMessage(message, { required = true } = {}) {
  if (message === undefined) {
    if (required) throw new PoppyError(400, "invalid_request", "message is required.");
    return null;
  }
  if (!message || typeof message !== "object" || Array.isArray(message)) {
    throw new PoppyError(400, "invalid_request", "message must be an object.");
  }
  const authorType = message.author?.type;
  if (!["agent", "human"].includes(authorType)) {
    throw new PoppyError(400, "invalid_request", 'message.author.type must be "agent" or "human".');
  }
  if (authorType === "human" && (message.as_of_request !== undefined || message.as_of_cursor !== undefined)) {
    throw new PoppyError(400, "invalid_request", "A human-authored message must not carry as_of_request/as_of_cursor.");
  }
  if (message.text !== undefined && typeof message.text !== "string") {
    throw new PoppyError(400, "invalid_request", "message.text must be a string.");
  }
  if (message.data !== undefined && (!message.data || typeof message.data !== "object" || Array.isArray(message.data))) {
    throw new PoppyError(400, "invalid_request", "message.data must be a JSON object.");
  }
  if (message.context !== undefined && (!message.context || typeof message.context !== "object" || Array.isArray(message.context))) {
    throw new PoppyError(400, "invalid_request", "message.context must be a JSON object.");
  }
  if (message.extensions !== undefined &&
      (!message.extensions || typeof message.extensions !== "object" || Array.isArray(message.extensions))) {
    throw new PoppyError(400, "invalid_request", "message.extensions must be a JSON object.");
  }
  if (message.text === undefined && message.data === undefined &&
      message.context === undefined && message.extensions === undefined) {
    throw new PoppyError(400, "invalid_request", "A message must have at least one of text, data, context, or extensions.");
  }
  return message;
}

function validateRequestId(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new PoppyError(400, "invalid_request", "Request body must be a JSON object with an id.");
  }
  if (typeof body.id !== "string" || !ID_PATTERN.test(body.id)) {
    throw new PoppyError(400, "invalid_request", "Request id is required and must be 1-256 URL-safe characters.");
  }
  return body.id;
}

/**
 * Request-ID dedupe (8.3): same owner + id + path + body returns the
 * original response without acting again; same id with a different path
 * or body is request_id_conflict. Query parameters are not part of the
 * path, so a retry may change cursor/wait.
 */
function dedupeLookup(owner, requestId, path, body) {
  const key = `${owner}\n${requestId}`;
  const bodyHash = createHash("sha256").update(canonical(body), "utf8").digest("hex");
  const existing = requestIds.get(key);
  if (existing) {
    if (existing.path !== path || existing.bodyHash !== bodyHash) {
      throw new PoppyError(409, "request_id_conflict",
        "This request id was already accepted with a different path or body.");
    }
    return existing;
  }
  return { key, bodyHash, fresh: true };
}

function dedupeStore(lookupResult, path, status, conversationId) {
  if (requestIds.size >= MAX_REQUEST_IDS) {
    for (const k of requestIds.keys()) {
      requestIds.delete(k);
      if (requestIds.size < MAX_REQUEST_IDS - 500) break;
    }
  }
  requestIds.set(lookupResult.key, { path, bodyHash: lookupResult.bodyHash, status, conversationId });
}

function ownedConversation(id, owner) {
  const conv = conversations.get(id);
  // Unknown and someone else's conversation are the same error (8.2/8.13).
  if (!conv || conv.owner !== owner) {
    throw new PoppyError(404, "conversation_not_found", "Conversation not found.");
  }
  return conv;
}

function assertConversationWritable(conv) {
  if (conv.closed) {
    throw new PoppyError(409, "conversation_closed", "This conversation is closed; start a new one.");
  }
  if (conv.openDirectId) {
    throw new PoppyError(409, "direct_conversation_open",
      "This conversation has an open Direct Conversation; send messages there.",
      { conversation_id: conv.openDirectId });
  }
}

// --- Approval construction (never auto-approve; mirrors A2A adapter) --------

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

/**
 * Build the signed Merchant Agent Protocol approval from a Poppy approval message. Two
 * carriers, one rule set:
 *  - message.data.merchant_agent_protocol {action:"approve", user_confirmed, commitment_hash,
 *    approver, scope, payment_authorization, idempotency_key}
 *  - message.extensions.operations.approval {operation_id, revision,
 *    approver:"user"} (operations extension v3), where revision must be
 *    the quote's commitment hash. Approver identity then defaults to the
 *    verified session (sub + client_id) and scope to the quote cap +
 *    required data fields — but user_confirmed and, when the quote
 *    requires payment, an explicit payment_authorization in data.merchant_agent_protocol are
 *    still mandatory. An operations "agent" approval is refused for
 *    user-approval capabilities: agent-asserted approval is not
 *    hash-bound user approval (README §6), and mandates are not
 *    implemented here.
 */
function buildApproval(conv, payload, operationsApproval, session) {
  const quote = conv.quote;
  if (operationsApproval) {
    if (operationsApproval.operation_id !== conv.operationId) {
      fail("operations approval operation_id does not match the operation on this conversation.");
    }
    if (operationsApproval.revision !== quote.commitment_hash.value) {
      fail("operations approval revision is not the quote commitment_hash; approval must bind to the exact quoted deal.");
    }
    if (operationsApproval.approver !== "user") {
      fail('Refusing agent approval: this capability requires user approval of the exact commitment_hash. ' +
        "An operations approver:\"agent\" assertion is not hash-bound user approval, and standing mandates are not implemented by this adapter.");
    }
    if (operationsApproval.approved_at !== undefined && !Number.isInteger(operationsApproval.approved_at)) {
      fail("operations approval approved_at must be integer Unix seconds.");
    }
  }
  if (payload.user_confirmed !== true) {
    fail(
      'Refusing to approve: data.merchant_agent_protocol.user_confirmed must be true. Show the user the exact quote (price, terms, expiry, ' +
        "commitment_hash) and only send the approval after explicit confirmation. This adapter never auto-approves, " +
        "and conversation text is never consent.",
    );
  }
  const commitment_hash = payload.commitment_hash !== undefined
    ? requireHash(payload, "commitment_hash")
    : { algorithm: "sha-256", value: operationsApproval.revision };
  if (commitment_hash.value !== quote.commitment_hash.value) {
    fail("commitment_hash does not match the quote on this conversation; approval must bind to the exact quoted deal.");
  }
  const approver = payload.approver !== undefined
    ? requireObject(payload, "approver")
    : { type: "user", pseudonymous_id: session.sub, platform: session.clientId };
  if (!["user", "delegate"].includes(approver.type)) fail('"approver.type" must be "user" or "delegate".');
  requireString(approver, "pseudonymous_id");
  requireString(approver, "platform");
  const cap = quote.payment?.amount_cap;
  if (!cap) fail("Quote carries no payment.amount_cap; refusing to approve without the canonical cap.");
  const scope = payload.scope !== undefined
    ? requireObject(payload, "scope")
    : {
        max_amount: cap,
        data_fields_consented: (quote.data_required ?? []).filter((d) => d.required).map((d) => d.field),
      };
  const max_amount = requireMoney(scope, "max_amount");
  if (!Array.isArray(scope.data_fields_consented) || scope.data_fields_consented.some((f) => typeof f !== "string")) {
    fail('"scope.data_fields_consented" must be an array of data-field strings the user consented to share.');
  }
  const expires_at = payload.expires_at ?? quote.expires_at;
  if (typeof expires_at !== "string" || Number.isNaN(Date.parse(expires_at))) fail('"expires_at" must be an ISO 8601 date-time.');
  if (expires_at !== quote.expires_at) {
    fail(`"expires_at" must equal the quote's expires_at (${quote.expires_at}).`);
  }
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
  // Session binding (cycle 22): a payload approver must be the verified
  // session identity, never another user the caller names.
  if (approver.type !== "user" || approver.pseudonymous_id !== session.sub ||
      approver.platform !== session.clientId) {
    fail("Approver does not match the verified session identity; refusing to sign an approval for another identity.");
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
  } else if (quote.payment?.required) {
    fail(
      "Quote requires payment, but no payment_authorization was supplied in data.merchant_agent_protocol. " +
      "This adapter never fabricates one (payments in this repo's examples are simulated; " +
      "supply the wallet's authorization bound to the same commitment_hash and amount cap).",
    );
  }
  conv.approver = { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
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

// --- Conversation message processing -----------------------------------------

function moneyText(money) {
  return moneyText22(money);
}

/** Summary rendered from the signed quote, never free-written (README §5). */
function quoteSummary(quote) {
  const data = (quote.data_required ?? [])
    .map((d) => `${sanitizeText22(d.field)}${d.required ? " (required)" : " (optional)"}`)
    .join(", ") || "none";
  return (
    `${sanitizeText22(quote.business?.legal_name ?? "")} (${sanitizeText22(quote.business?.domain ?? "")}): ` +
    `${sanitizeText22(quote.terms?.summary ?? "")} Total ${moneyText(quote.price)}; ` +
    `approval cap ${moneyText(quote.payment?.amount_cap)}; expires ${quote.expires_at}. ` +
    `Cancellation: ${sanitizeText22(quote.terms?.cancellation_policy ?? "see quote terms")}. ` +
    `Data shared: ${data}. Commitment hash ${quote.commitment_hash.value}. ` +
    "Nothing is charged until the user approves this exact hash."
  );
}

function guidanceMessage(capabilities, extraText) {
  const capIds = capabilities.map((c) => c.capability_id);
  return {
    text:
      `${extraText ? `${extraText} ` : ""}` +
      "Send structured Merchant Agent Protocol intent in message.data.merchant_agent_protocol: " +
      '{"merchant-agent-protocol":{"action":"search","parameters":{...}}}, ' +
      '{"merchant-agent-protocol":{"action":"quote","capability_id":"<id>","parameters":{...}}}, then approve the signed quote ' +
      'with {"merchant-agent-protocol":{"action":"approve","user_confirmed":true,"commitment_hash":{...},"approver":{...},' +
      '"scope":{...},"payment_authorization":{...},"idempotency_key":"..."}} or an operations-extension approval. ' +
      `Capabilities: ${capIds.join(", ") || "none"}. Free text reaches support and never approves or executes anything.`,
    data: { merchant_agent_protocol: { phase: "awaiting_structured_request", capabilities: capIds } },
  };
}

async function processMessage(conv, message, session, declared) {
  const payload = message.data?.merchant_agent_protocol && typeof message.data.merchant_agent_protocol === "object" && !Array.isArray(message.data.merchant_agent_protocol)
    ? message.data.merchant_agent_protocol
    : null;
  const operationsDeclared = declared.get("operations") === "3";
  const operationsApproval = message.extensions?.operations?.approval ?? null;

  // Context-only update: recorded, no reply needed (8.4).
  if (!payload && !operationsApproval && message.text === undefined &&
      message.data === undefined && message.extensions === undefined) {
    return null;
  }

  let biz;
  try {
    biz = await business();
  } catch (err) {
    return {
      text: `The business is unreachable right now (${err.message}). Nothing was quoted, approved, or executed.`,
      data: { merchant_agent_protocol: { phase: "error", error: err.body ?? { message: err.message } } },
    };
  }
  const { discovery, capabilities, actionsUrl } = biz;

  try {
    if (operationsApproval && !operationsDeclared) {
      return {
        text: 'An operations approval arrived without declaring the extension. Declare Poppy-Extensions: "operations";v="3" ' +
          "and resend; nothing was approved or executed.",
        data: { merchant_agent_protocol: { phase: "approval_refused", reason: "operations extension not declared" } },
      };
    }

    const action = payload?.action ?? (operationsApproval ? "approve" : undefined);

    if (action === "search") {
      const parameters = payload.parameters ?? {};
      if (!parameters || typeof parameters !== "object" || Array.isArray(parameters)) {
        fail('"parameters" must be an object.');
      }
      const result = await merchantAgentProtocolRequest("POST", `${actionsUrl}/search`, {
        ...(payload.capability_id ? { capability_id: payload.capability_id } : {}),
        parameters,
      });
      return {
        text: `Found ${result.result_count ?? result.results?.length ?? 0} result(s). ` +
          "Search results are indicative; only a signed quote binds price and terms.",
        data: { merchant_agent_protocol: { phase: "search_results", result } },
      };
    }

    if (action === "quote") {
      if (conv.receipt) {
        return {
          text: "This conversation already executed and holds a signed receipt. Start a new conversation for a new order.",
          data: { merchant_agent_protocol: { phase: "receipt", receipt_id: conv.receipt.receipt_id } },
        };
      }
      const capability_id = requireString(payload, "capability_id");
      const parameters = requireObject(payload, "parameters");
      const quote = await merchantAgentProtocolRequest("POST", `${actionsUrl}/quote`, {
        capability_id, parameters, protocol_version: negotiatedProtocolVersion ?? "0.1",
      });
      const quoteIssue = verifyQuoteDoc22(quote, discovery, capability_id);
      if (quoteIssue) {
        return {
          text: `Quote verification failed (${quoteIssue}); refusing to present it as binding.`,
          data: { merchant_agent_protocol: { phase: "verification_failed", quote_id: quote.quote_id ?? null } },
        };
      }
      conv.quote = quote;
      conv.approval = null;
      conv.quoteAbandoned = false;
      conv.operationId = `op_${String(quote.quote_id).replace(/[^A-Za-z0-9_-]/g, "")}`;
      const summary = quoteSummary(quote);
      const reply = {
        text:
          `Binding quote issued. ${summary} Show the user this exact quote and, only after explicit confirmation, ` +
          "approve it in this conversation (data.merchant_agent_protocol approve with user_confirmed:true and the exact commitment_hash, " +
          "or an operations-extension approval of this revision).",
        data: {
          merchant_agent_protocol: {
            phase: "approval_required",
            quote_id: quote.quote_id,
            capability_id: quote.capability_id,
            price: quote.price,
            expires_at: quote.expires_at,
            commitment_hash: quote.commitment_hash,
            summary,
            quote,
          },
        },
      };
      if (operationsDeclared) {
        // Operations extension (v3): revision IS the commitment hash;
        // terms embed the full signed quote (README §5).
        reply.extensions = {
          operations: {
            operation: {
              operation_id: conv.operationId,
              revision: quote.commitment_hash.value,
              summary,
              terms: {
                capability_id: quote.capability_id,
                quote_id: quote.quote_id,
                commitment_hash: quote.commitment_hash,
                price: quote.price,
                payment: quote.payment,
                parameters: quote.parameters,
                terms: quote.terms,
                data_required: quote.data_required,
                approval_requirement: quote.approval_requirement,
                merchant_agent_protocol_quote: quote,
              },
              expires_at: quote.expires_at,
            },
          },
        };
      }
      return reply;
    }

    if (action === "approve" || action === "approve_and_execute" || action === "execute") {
      if (conv.receipt) {
        // Idempotent at the adapter level too: re-approval returns the
        // same receipt; the order is never executed twice.
        return {
          text: `Already executed. ${conv.receipt.outcome?.summary ?? "Receipt issued."}`,
          data: { merchant_agent_protocol: { phase: "receipt", receipt: conv.receipt } },
        };
      }
      if (!conv.quote || conv.quoteAbandoned) {
        return {
          text: "There is no live quote on this conversation to approve. Request a quote first; approval binds to its commitment_hash.",
          data: { merchant_agent_protocol: { phase: "approval_refused", reason: "no live quote" } },
        };
      }
      const approvePayload = payload ?? {};
      try {
        if (!conv.approval) {
          const approval = buildApproval(conv, approvePayload, operationsApproval, session);
          conv.approval = await merchantAgentProtocolRequest("POST", `${actionsUrl}/approve`, approval);
        } else {
          // Approval already recorded: still re-check the guardrails on
          // the retry message before executing.
          buildApproval(conv, approvePayload, operationsApproval, session);
        }
      } catch (err) {
        return {
          text: `Approval not completed; nothing was executed. ${err.message}`,
          data: {
            merchant_agent_protocol: {
              phase: "approval_refused",
              commitment_hash: conv.quote.commitment_hash,
              error: err.body ?? { message: err.message },
            },
          },
        };
      }
      if (approvePayload.execute === false) {
        return {
          text: "Approval recorded (single-use, hash-bound). Send data.merchant_agent_protocol {action:\"execute\", user_confirmed:true, idempotency_key:\"...\"} to execute.",
          data: { merchant_agent_protocol: { phase: "approved", approval_id: conv.approval.approval_id, quote_id: conv.quote.quote_id } },
        };
      }
      const idempotency_key = approvePayload.idempotency_key ?? `pap-${conv.id}`;
      if (typeof idempotency_key !== "string" || idempotency_key.length < 8) {
        return {
          text: 'Execution not completed: "idempotency_key" must be at least 8 characters. Approval remains recorded.',
          data: { merchant_agent_protocol: { phase: "approved", approval_id: conv.approval.approval_id } },
        };
      }
      let receipt;
      try {
        receipt = await merchantAgentProtocolRequest("POST", `${actionsUrl}/execute`, {
          quote_id: conv.quote.quote_id,
          approval_id: conv.approval.approval_id,
          idempotency_key,
        });
      } catch (err) {
        return {
          text: `Execution not completed. ${err.message} Retry with the same idempotency_key; execution is idempotent at the business.`,
          data: { merchant_agent_protocol: { phase: "approved", error: err.body ?? { message: err.message } } },
        };
      }
      if (verifyReceiptDoc22(receipt, discovery, { quote: conv.quote })) {
        return {
          text: "The receipt does not verify against the business keys / approved commitment_hash; treating the outcome as unconfirmed. Resolve via status, do not assume success.",
          data: { merchant_agent_protocol: { phase: "verification_failed", receipt_id: receipt.receipt_id ?? null } },
        };
      }
      conv.receipt = receipt;
      return {
        text: `Executed. ${receipt.outcome?.summary ?? "Receipt issued."} Charged ${moneyText(receipt.amount_charged)}. ` +
          "The signed receipt in data.merchant_agent_protocol.receipt is the proof of the exact approved deal.",
        data: { merchant_agent_protocol: { phase: "receipt", receipt } },
      };
    }

    if (action === "cancel") {
      if (payload.user_confirmed !== true) {
        return {
          text: "Refusing to cancel without data.merchant_agent_protocol.user_confirmed:true. Confirm the cancellation (and refund terms) with the user first.",
          data: { merchant_agent_protocol: { phase: "cancel_refused" } },
        };
      }
      if (conv.cancellation) {
        return {
          text: `Already cancelled. ${conv.cancellation.outcome?.summary ?? ""}`,
          data: { merchant_agent_protocol: { phase: "cancellation", receipt: conv.cancellation } },
        };
      }
      if (!conv.receipt) {
        conv.quoteAbandoned = true;
        return {
          text: "Quote abandoned before execution; no approval was executed and any hold expires on its own.",
          data: { merchant_agent_protocol: { phase: "canceled_before_execution", quote_id: conv.quote?.quote_id ?? null } },
        };
      }
      const approver = payload.approver ?? conv.approver ?? conv.approval?.approver;
      if (approver && (approver.pseudonymous_id !== session.sub ||
          approver.platform !== session.clientId)) {
        return {
          text: "Refusing to cancel for a different identity than the verified session; the adapter will not sign an ownership proof for another user.",
          data: { merchant_agent_protocol: { phase: "cancel_refused" } },
        };
      }
      if (!approver?.pseudonymous_id || !approver?.platform) {
        return {
          text: "Refusing to cancel without the approver who approved this order (cancel needs a signed ownership proof).",
          data: { merchant_agent_protocol: { phase: "cancel_refused" } },
        };
      }
      const cancellation = await merchantAgentProtocolRequest("POST", `${actionsUrl}/cancel`, signedReceiptAction(
        "cancel",
        conv.receipt.receipt_id,
        payload.idempotency_key ?? `pap-cancel-${conv.id}`,
        approver,
        payload.reason,
      ));
      if (verifyReceiptDoc22(cancellation, discovery, { quote: conv.quote }) ||
          cancellation.status !== "cancelled") {
        return {
          text: "The cancellation receipt signature does not verify; treating the outcome as unconfirmed.",
          data: { merchant_agent_protocol: { phase: "verification_failed", receipt_id: cancellation.receipt_id ?? null } },
        };
      }
      conv.cancellation = cancellation;
      return {
        text: `Cancelled at the business. ${cancellation.outcome?.summary ?? ""}`,
        data: { merchant_agent_protocol: { phase: "cancellation", receipt: cancellation } },
      };
    }

    if (action === "status") {
      const receipt_id = requireString(payload, "receipt_id");
      if (!conv.receipt || conv.receipt.receipt_id !== receipt_id) {
        return {
          text: "Status is only available for this conversation's own receipt; refusing to fetch another receipt by id.",
          data: { merchant_agent_protocol: { phase: "status_refused" } },
        };
      }
      const status = await merchantAgentProtocolRequest("GET", `${actionsUrl}/status/${encodeURIComponent(receipt_id)}`);
      const events = status.lifecycle_events ?? [];
      const eventsOk = Array.isArray(events) &&
        (status.receipt_id === undefined || status.receipt_id === receipt_id) &&
        events.every((event) => {
          const { signature: _sig, event_hash: eventHash, ...unsigned } = event ?? {};
          const subject = event?.subject;
          return Boolean(event?.signature) &&
            verifyBusinessDoc(event, discovery.signing_keys, { archival: true, use: "event" }) &&
            hashesEqualClosed(eventHash,
              { algorithm: "sha-256",
                value: createHash("sha256").update(canonical(unsigned), "utf8").digest("hex") }) &&
            (subject?.receipt_id === undefined || subject.receipt_id === receipt_id) &&
            (subject?.business?.domain === undefined ||
              subject.business.domain === discovery.business?.domain);
        });
      if (!eventsOk) {
        return {
          text: "Status lifecycle events do not verify; treating the outcome as unconfirmed.",
          data: { merchant_agent_protocol: { phase: "verification_failed", receipt_id } },
        };
      }
      return {
        text: `Status for receipt ${receipt_id}: ${sanitizeText22(status.status ?? "unknown")}.`,
        data: { merchant_agent_protocol: { phase: "status", status } },
      };
    }

    if (action === "support" || (!payload && typeof message.text === "string" && message.text.trim())) {
      const text = action === "support" ? requireString(payload, "message") : message.text;
      try {
        const result = await merchantAgentProtocolRequest("POST", `${actionsUrl}/support`, {
          message: text,
          ...(payload?.receipt_id ? { receipt_id: payload.receipt_id } : {}),
        });
        return {
          text: result.reply ?? result.message ?? "Support message recorded.",
          data: {
            merchant_agent_protocol: {
              phase: "support",
              ticket_id: result.ticket_id ?? null,
              status: result.status ?? null,
              handoff: result.handoff ?? null,
              note: "Conversation never approves, executes, or expands consent; commitments go through quote -> approve -> execute.",
            },
          },
        };
      } catch {
        return guidanceMessage(capabilities, "Support is unavailable at this business right now.");
      }
    }

    if (payload) return guidanceMessage(capabilities, `Unsupported data.merchant_agent_protocol action "${String(action)}".`);
    return guidanceMessage(capabilities);
  } catch (err) {
    return {
      text: `That request could not be completed; nothing was approved or executed. ${err.message}`,
      data: { merchant_agent_protocol: { phase: "error", error: err.body ?? { message: err.message } } },
    };
  }
}

/** Record the personal agent's message as an event, then process it. */
async function acceptMessage(conv, requestId, message, session, declared) {
  if (message.context) {
    for (const [k, v] of Object.entries(message.context)) {
      if (v === null) delete conv.context[k];
      else conv.context[k] = v;
    }
  }
  appendEvent(conv, {
    type: "message",
    message: {
      id: requestId,
      role: "user",
      author: { type: message.author.type },
      ...(message.as_of_cursor !== undefined && message.author.type === "agent"
        ? { as_of_cursor: message.as_of_cursor } : {}),
      ...(message.text !== undefined ? { text: message.text } : {}),
      ...(message.data !== undefined ? { data: message.data } : {}),
      ...(message.context !== undefined ? { context: message.context } : {}),
      ...(message.extensions !== undefined ? { extensions: message.extensions } : {}),
    },
  });
  conv.working = true;
  try {
    const reply = await processMessage(conv, message, session, declared);
    if (reply) appendCompanyMessage(conv, requestId, reply);
  } finally {
    conv.working = false;
  }
}

// --- HTTP server ---------------------------------------------------------------

function sendJson(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    ...headers,
  });
  res.end(body);
}

function sendPoppyError(res, err) {
  const headers = {};
  if (err.error === "invalid_token") {
    headers["www-authenticate"] = 'Bearer error="invalid_token"';
  }
  if (err.extra?.retryAfter) headers["retry-after"] = String(err.extra.retryAfter);
  const { retryAfter: _ignored, ...extra } = err.extra ?? {};
  return sendJson(res, err.status, {
    error: err.error,
    ...(err.errorDescription ? { error_description: err.errorDescription } : {}),
    ...extra,
  }, headers);
}

async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      throw new PoppyError(400, "invalid_request", "Request body too large.");
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text) return {};
  try {
    return parseJsonStrict(text);
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) {
      throw new PoppyError(400, "invalid_request",
        `Request body contains duplicate JSON object key ${JSON.stringify(err.key)}; duplicate keys are rejected (merchant-agent-protocol.validation.duplicate_keys).`);
    }
    throw new PoppyError(400, "invalid_request", "Request body must be JSON.");
  }
}

async function audience() {
  const { discovery } = await business();
  const domain = discovery?.business?.domain;
  if (typeof domain !== "string" || !domain.includes(".")) {
    throw new MerchantAgentProtocolError("Merchant Agent Protocol discovery business.domain is missing or not a dotted domain.");
  }
  return `https://${domain.toLowerCase()}`;
}

async function requireSession(req, url) {
  return verifySession(req, url, await audience());
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  const path = url.pathname.replace(/\/$/, "") || "/";
  try {
    if (req.method === "GET" && path === "/health") {
      // Unauthenticated liveness only: no business/conversation details.
      return sendJson(res, 200, { ok: true, adapter: ADAPTER_NAME, version: ADAPTER_VERSION });
    }

    if (req.method === "GET" && path === "/.well-known/poppy.json") {
      try {
        return sendJson(res, 200, poppyDocument(await business()),
          { "cache-control": "public, max-age=60" });
      } catch (err) {
        return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
      }
    }

    if (req.method === "GET" && path === "/.well-known/merchant-agent-protocol.json") {
      try {
        const { discovery } = await business();
        return sendJson(res, 200, discovery, { "cache-control": "public, max-age=60" });
      } catch (err) {
        return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
      }
    }

    if (req.method === "GET" && path === "/merchant-agent-protocol/capabilities") {
      try {
        const { capabilities } = await business();
        return sendJson(res, 200, { capabilities }, { "cache-control": "public, max-age=60" });
      } catch (err) {
        return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
      }
    }

    if (req.method === "GET" && path === "/merchant-agent-protocol/openapi.json") {
      try {
        const { discovery } = await business();
        const openapiUrl = discovery.endpoints?.openapi;
        if (!openapiUrl) return sendJson(res, 404, { error: "not_found", error_description: "The Merchant Agent Protocol business does not publish an OpenAPI document." });
        const doc = await merchantAgentProtocolRequest("GET", resolveEndpoint(openapiUrl));
        return sendJson(res, 200, doc, { "cache-control": "public, max-age=60" });
      } catch (err) {
        return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
      }
    }

    if (req.method === "GET" && path === "/.well-known/oauth-protected-resource") {
      // Issuerless guest declaration (Poppy 3.2): valid metadata with an
      // empty authorization_servers list means the company has no issuer
      // and offers no sign-in. resource is exactly https://{domain}.
      try {
        return sendJson(res, 200, {
          resource: await audience(),
          authorization_servers: [],
          scopes_supported: [],
        }, { "cache-control": "public, max-age=60" });
      } catch (err) {
        return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
      }
    }

    if (path === "/.well-known/oauth-authorization-server" || path.startsWith("/oauth/")) {
      // Honest stub: there is no authorization server behind this
      // surface. Fake RFC 8414 metadata would send personal agents to
      // token endpoints that do not exist; 501 says so plainly. The
      // spec-shaped discovery signal is the protected-resource
      // document above (no issuer = signed-out sessions only).
      return sendJson(res, 501, {
        error: "authorization_server_not_implemented",
        error_description:
          "This Poppy surface is guest/signed-out only: it has no OAuth issuer, offers no sign-in, " +
          "and issues no tokens. See /.well-known/oauth-protected-resource (authorization_servers: []). " +
          "Signed-out Poppy sessions (Poppy-Session header) are the only credential.",
      });
    }

    // --- Tasks + feedback (Poppy 9) ---
    if (req.method === "GET" && path === "/poppy/tasks") {
      const session = await requireSession(req, url);
      void session;
      const { discovery } = await business();
      const base = publicBase(discovery);
      const excluded = (discovery.graceful_gaps?.unsupported ?? []).map((gap) => {
        const task = String(gap.action ?? "unsupported task").replace(/[_-]+/g, " ");
        const alternativeText = typeof gap.alternative === "string" ? gap.alternative : "";
        const isUrl = /^https:\/\//.test(alternativeText);
        return {
          task: task.charAt(0).toUpperCase() + task.slice(1),
          alternative: {
            instructions: [gap.reason, isUrl ? "" : alternativeText].filter(Boolean).join(" ") ||
              "Ask the business through its human fallback.",
            ...(isUrl ? { references: [{ type: "web", url: alternativeText }] } : {}),
          },
        };
      });
      return sendJson(res, 200, {
        excluded_tasks: excluded,
        feedback: { endpoint: `${base}/poppy/feedback` },
        // No skill_index: this adapter publishes no agent skills, and
        // omitting it is the honest declaration.
      }, { "cache-control": "private, no-store" });
    }

    if (req.method === "POST" && path === "/poppy/feedback") {
      await requireSession(req, url);
      const body = await readJsonBody(req);
      if (typeof body?.task !== "string" || !body.task || body.task.length > 200 ||
          typeof body?.description !== "string" || !body.description || body.description.length > 2000) {
        throw new PoppyError(400, "invalid_request",
          "Feedback requires task (string, at most 200 characters) and description (string, at most 2000 characters).");
      }
      feedbackReports.push({ task: body.task, description: body.description, at: new Date().toISOString() });
      if (feedbackReports.length > MAX_FEEDBACK) feedbackReports.splice(0, feedbackReports.length - MAX_FEEDBACK);
      res.writeHead(202, { "cache-control": "no-store" });
      return res.end();
    }

    // --- Conversations (Poppy 8) ---
    if (req.method === "POST" && path === "/poppy/conversations") {
      const session = await requireSession(req, url);
      const owner = ownerKeyOf(session);
      const body = await readJsonBody(req);
      const requestId = validateRequestId(body);
      const dedupe = dedupeLookup(owner, requestId, path, body);
      if (!dedupe.fresh) {
        const conv = conversations.get(dedupe.conversationId);
        if (parseWait(url) !== null && conv) return sendJson(res, dedupe.status, await readEvents(conv, url));
        return sendJson(res, dedupe.status, { conversation_id: dedupe.conversationId });
      }
      let parent = null;
      if (body.parent_conversation_id !== undefined) {
        if (typeof body.parent_conversation_id !== "string" || !ID_PATTERN.test(body.parent_conversation_id)) {
          throw new PoppyError(400, "invalid_request", "parent_conversation_id has invalid characters.");
        }
        parent = ownedConversation(body.parent_conversation_id, owner);
        if (parent.parentId) {
          throw new PoppyError(400, "invalid_request", "The parent conversation is itself a Direct Conversation.");
        }
        if (parent.closed) {
          throw new PoppyError(409, "conversation_closed", "The parent conversation is closed.");
        }
        if (parent.openDirectId) {
          throw new PoppyError(409, "direct_conversation_open",
            "The parent conversation already has an open Direct Conversation.",
            { conversation_id: parent.openDirectId });
        }
      }
      if (body.user_requested_event_id !== undefined) {
        if (!parent) {
          throw new PoppyError(400, "invalid_request", "user_requested_event_id requires parent_conversation_id.");
        }
        const named = parent.events.find((e) => e.id === body.user_requested_event_id && e.type === "user_requested");
        if (!named) {
          throw new PoppyError(400, "invalid_request",
            "user_requested_event_id does not name a user_requested event in the parent conversation.");
        }
      }
      const message = validateMessage(body.message, { required: body.user_requested_event_id === undefined });
      const conv = newConversation(owner, { parentId: parent?.id ?? null });
      if (parent) {
        parent.openDirectId = conv.id;
        appendEvent(parent, { type: "direct_opened", conversation_id: conv.id });
      }
      dedupeStore(dedupe, path, 201, conv.id);
      if (message) await acceptMessage(conv, requestId, message, session, declaredExtensions(req));
      if (parseWait(url) !== null) return sendJson(res, 201, await readEvents(conv, url));
      return sendJson(res, 201, { conversation_id: conv.id });
    }

    const convMatch = path.match(/^\/poppy\/conversations\/([A-Za-z0-9_-]{1,256})(\/messages|\/events|\/handoff\/cancel|\/handoff|\/close)?$/);
    if (convMatch) {
      const [, convId, sub] = convMatch;
      const session = await requireSession(req, url);
      const owner = ownerKeyOf(session);
      const conv = ownedConversation(convId, owner);

      if (req.method === "GET" && sub === "/events") {
        if (String(req.headers.accept ?? "").includes("text/event-stream")) {
          // SSE (8.6): backlog, then live events; Last-Event-ID wins
          // over cursor. The stream is closed after 60s; clients
          // reconnect with Last-Event-ID.
          const cursor = req.headers["last-event-id"] ?? url.searchParams.get("cursor");
          const backlog = eventsResponse(conv, cursor); // validates cursor first
          res.writeHead(200, {
            "content-type": "text/event-stream",
            "cache-control": "no-store",
            connection: "keep-alive",
          });
          for (const event of backlog.events) {
            res.write(`id: ${event.id}\ndata: ${JSON.stringify(event)}\n\n`);
          }
          res.write(`event: working\ndata: ${JSON.stringify({ working: conv.working })}\n\n`);
          conv.listeners.add(res);
          const heartbeat = setInterval(() => {
            try { res.write(": heartbeat\n\n"); } catch { /* closed below */ }
          }, 15000);
          const closeStream = () => {
            clearInterval(heartbeat);
            conv.listeners.delete(res);
            try { res.end(); } catch { /* already closed */ }
          };
          const lifetime = setTimeout(closeStream, 60000);
          req.on("close", () => {
            clearTimeout(lifetime);
            closeStream();
          });
          return;
        }
        return sendJson(res, 200, await readEvents(conv, url));
      }

      if (req.method === "POST" && (sub === "/messages" || sub === "/handoff" || sub === "/handoff/cancel" || sub === "/close")) {
        const body = await readJsonBody(req);
        const requestId = validateRequestId(body);
        const dedupe = dedupeLookup(owner, requestId, path, body);
        if (!dedupe.fresh) {
          if (parseWait(url) !== null) return sendJson(res, dedupe.status, await readEvents(conv, url));
          return sendJson(res, dedupe.status, { conversation_id: conv.id });
        }

        if (sub === "/messages") {
          const message = validateMessage(body.message);
          assertConversationWritable(conv);
          dedupeStore(dedupe, path, 202, conv.id);
          await acceptMessage(conv, requestId, message, session, declaredExtensions(req));
        } else if (sub === "/handoff") {
          assertConversationWritable(conv);
          dedupeStore(dedupe, path, 202, conv.id);
          if (conv.handoff !== "pending" && conv.responder !== "human") {
            conv.handoff = "pending";
            appendStateEvent(conv);
            let fallback = "";
            try {
              const { discovery } = await business();
              const hf = discovery.human_fallback ?? {};
              fallback = [hf.url, hf.support_email].filter(Boolean).join(" / ");
            } catch { /* fallback text is best-effort */ }
            appendCompanyMessage(conv, requestId, {
              text:
                "A person has been requested. No human has joined yet — this adapter cannot conjure one; " +
                `the business's human fallback is ${fallback || "listed in its Merchant Agent Protocol discovery document"}. ` +
                "The AI assistant keeps answering meanwhile, and nothing about approval changes.",
              data: { merchant_agent_protocol: { phase: "handoff_requested", responder: conv.responder } },
            });
          }
        } else if (sub === "/handoff/cancel") {
          assertConversationWritable(conv);
          dedupeStore(dedupe, path, 202, conv.id);
          if (conv.handoff === "pending") {
            conv.handoff = "none";
            appendStateEvent(conv);
          }
        } else if (sub === "/close") {
          dedupeStore(dedupe, path, 202, conv.id);
          if (!conv.closed) {
            // Closing a parent also closes its open Direct Conversation.
            if (conv.openDirectId) {
              const direct = conversations.get(conv.openDirectId);
              if (direct && !direct.closed) {
                direct.closed = true;
                direct.handoff = "none";
                direct.working = false;
                appendStateEvent(direct);
              }
              appendEvent(conv, { type: "direct_closed", conversation_id: conv.openDirectId });
              conv.openDirectId = null;
            }
            conv.closed = true;
            conv.handoff = "none";
            conv.working = false;
            appendStateEvent(conv);
            if (conv.parentId) {
              const parent = conversations.get(conv.parentId);
              if (parent && parent.openDirectId === conv.id) {
                parent.openDirectId = null;
                appendEvent(parent, { type: "direct_closed", conversation_id: conv.id });
              }
            }
          }
        }
        if (parseWait(url) !== null) return sendJson(res, 202, await readEvents(conv, url));
        return sendJson(res, 202, { conversation_id: conv.id });
      }

      throw new PoppyError(405, "invalid_request", `Method not allowed: ${req.method} ${path}.`);
    }

    if (path === "/poppy/conversations" || path.startsWith("/poppy/")) {
      throw new PoppyError(404, "not_found",
        `Not found: ${req.method} ${path}. Conversations start at POST /poppy/conversations; tasks at GET /poppy/tasks.`);
    }
    return sendJson(res, 404, {
      error: "not_found",
      error_description: `Not found: ${req.method} ${path}. Try GET /.well-known/poppy.json.`,
    });
  } catch (err) {
    if (err instanceof PoppyError) return sendPoppyError(res, err);
    if (err instanceof MerchantAgentProtocolError) {
      return sendJson(res, 502, { error: "business_unavailable", error_description: err.message });
    }
    console.error(`[${ADAPTER_NAME}] unhandled error:`, err);
    return sendJson(res, 500, { error: "internal_error", error_description: String(err?.message ?? err) });
  }
});

if (ALLOW_INSECURE_ISSUER) {
  console.error(
    `[${ADAPTER_NAME}] WARNING: POPPY_ALLOW_INSECURE_SESSION_ISSUER=1 — session issuers on http/loopback/private ` +
      "hosts are trusted for identity documents. Development/testing only; never set this in production.",
  );
}
if (!isLoopbackHost(HOST)) {
  console.error(
    `[${ADAPTER_NAME}] WARNING: HOST=${HOST} exposes this adapter beyond loopback. Poppy-Session verification ` +
      "still applies, but put TLS for the business domain in front of it before serving real personal agents.",
  );
}

server.listen(PORT, HOST, () => {
  const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
  console.error(
    `[${ADAPTER_NAME}] Poppy surface on http://${displayHost}:${PORT} ` +
      `(poppy.json: /.well-known/poppy.json, conversations: /poppy/conversations, tasks: /poppy/tasks; ` +
      `guest/signed-out only, no OAuth issuer); bridging Merchant Agent Protocol business at ${BASE_URL}`,
  );
});
