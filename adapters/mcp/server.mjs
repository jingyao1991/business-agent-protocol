#!/usr/bin/env node
// Merchant Agent Protocol -> Model Context Protocol (MCP) adapter.
//
// Zero dependencies: Node.js builtins only (global fetch, node:crypto).
// Requires Node >= 18.
//
//   MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8787 node server.mjs
//
// Speaks MCP over stdio: newline-delimited JSON-RPC 2.0 on stdin/stdout.
// All diagnostics go to stderr; stdout carries protocol messages only.
// The same tools/logic are served over Streamable HTTP by
// http-server.mjs, which imports handleMessage() from this module;
// the stdio loop below only runs when this file is the entry point.
//
// The adapter bridges one Merchant Agent Protocol business (MERCHANT_AGENT_PROTOCOL_BASE_URL) to any MCP host
// (Claude Desktop, Claude Code, other MCP clients). It fetches the
// business's signed discovery document (/.well-known/merchant-agent-protocol.json)
// and typed capabilities, and exposes the Merchant Agent Protocol lifecycle as MCP tools:
//
//   merchant_agent_protocol_discover            GET  /.well-known/merchant-agent-protocol.json
//   merchant_agent_protocol_list_capabilities   GET  endpoints.capabilities
//   merchant_agent_protocol_quote               POST endpoints.actions/quote
//   merchant_agent_protocol_approve             POST endpoints.actions/approve
//   merchant_agent_protocol_execute             POST endpoints.actions/execute
//   merchant_agent_protocol_receipt             GET  endpoints.actions/receipts/:id
//   merchant_agent_protocol_status              GET  endpoints.actions/status/:id
//   merchant_agent_protocol_cancel              POST endpoints.actions/cancel
//
// Approval safety: merchant_agent_protocol_approve NEVER auto-approves. The caller must supply
// the exact commitment_hash from a quote the user has seen, explicit
// approver fields, the consented scope, and user_confirmed: true. The
// adapter signs that approval with its own Ed25519 agent key (ephemeral
// per process; see README) and forwards it. An MCP host must gate
// merchant_agent_protocol_approve (and merchant_agent_protocol_cancel) behind a real user approval surface —
// a model deciding to call the tool is not user consent.
//
// Verification: the adapter verifies the business's signature
// (Ed25519/ES256/RS256, CANONICALIZATION §2.1) on the discovery
// document (active signer, exactly one matching key, domain bound to
// the serving host), capability semantics hashes, and every quote /
// receipt / lifecycle event before presenting or signing against it
// (cycle 22), and enforces endpoint-origin containment (below).
//
// Environment:
//   MERCHANT_AGENT_PROTOCOL_BASE_URL       (required) Base URL of the Merchant Agent Protocol business,
//                      e.g. http://127.0.0.1:8787 or https://studio.example.
//                      Non-loopback bases must use https, and discovery
//                      endpoints must be same-origin with the base;
//                      auth is never sent cross-origin.
//   MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN   (optional) Sent as Authorization: Bearer <token> on
//                      Merchant Agent Protocol requests (e.g. a PAP/OAuth session token), only
//                      to the configured Merchant Agent Protocol origin. Never logged.
//   MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID   (optional) key_id for the adapter's approval
//                      signing key. Default "merchant-agent-protocol-mcp-adapter-1".
//   MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS     (optional) Per-request timeout. Default 15000.
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { verifyDocument } from "../../identity/verify.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../../identity/strict-json.mjs";

const SERVER_NAME = "merchant-agent-protocol-mcp-adapter";
const SERVER_VERSION = "0.1.0";
// Newest first. 2024-11-05 is stdio-only here: that revision's HTTP
// transport was the separate HTTP+SSE endpoint pair, which this adapter
// does not implement (http-server.mjs offers the 2025-03-26+ Streamable
// HTTP transport only).
export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

const BASE_URL = (process.env.MERCHANT_AGENT_PROTOCOL_BASE_URL ?? "").replace(/\/$/, "");
const BEARER_TOKEN = process.env.MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN ?? "";
const TIMEOUT_MS = (() => {
  const n = Number(process.env.MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS ?? 15000);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 120000) : 15000;
})();

// --- Adapter agent signing key (approval signatures) -----------------------
// Ephemeral per process, like the reference client. Production deployments
// should use a persistent platform key resolvable from the agent platform's
// own discovery document (spec/TRUST-AND-IDENTITY.md).
const agentKeyId = process.env.MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID ?? "merchant-agent-protocol-mcp-adapter-1";
const { privateKey: agentPrivateKey, publicKey: agentPublicKey } = generateKeyPairSync("ed25519");
const agentPublicKeyB64Url = agentPublicKey.export({ format: "jwk" }).x;

/** Canonical JSON (spec/CANONICALIZATION.md): sorted keys recursively, no whitespace. */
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

// Cycle-2 binding state, in-process only: quotes seen via merchant_agent_protocol_quote
// (canonical cap/business/purpose source for merchant_agent_protocol_approve) and the
// approver recorded at merchant_agent_protocol_approve, mapped to the receipt at
// merchant_agent_protocol_execute so merchant_agent_protocol_cancel can sign the ownership proof for the same
// approver/key. Callers whose quote/approval happened elsewhere pass
// business (approve) / approver (cancel) explicitly instead.
const quotesById = new Map();
const approverByApproval = new Map();
const approverByReceipt = new Map();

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
  if (!BASE_URL) {
    throw new MerchantAgentProtocolError("MERCHANT_AGENT_PROTOCOL_BASE_URL environment variable is not set; the adapter does not know which Merchant Agent Protocol business to bridge.");
  }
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

async function merchantAgentProtocolRequest(method, url, body, extraHeaders = {}) {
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
        ...extraHeaders,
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
    // Merchant Agent Protocol errors are schema-shaped (schemas/error.schema.json), sent unwrapped.
    const errorBody = normalizeErrorBody22(json, res.status);
    throw new MerchantAgentProtocolError(errorBody?.message ?? `Merchant Agent Protocol business returned HTTP ${res.status} for ${method} ${url}`, errorBody);
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) {
    throw new MerchantAgentProtocolError(
      `Merchant Agent Protocol business response from ${url} is not a JSON object; refusing the document.`);
  }
  return json;
}

/**
 * Verify the discovery document's signature against its own published
 * signing keys, via the shared strict verifier (identity/verify.mjs,
 * CANONICALIZATION §2.1: Ed25519/ES256/RS256, algorithm bound to the
 * published key, strict unpadded base64url). Discovery is a live
 * document: the signer must be exactly one published key with status
 * `active` (pending/retiring/retired/revoked/unknown never verify a
 * fresh discovery — same policy as the SDKs and the A2A adapter).
 * Without this, anyone who can answer at the base URL could hand the
 * adapter attacker endpoints and keys.
 */
function verifyDiscoveryDoc(doc) {
  return verifyBusinessDoc(doc, doc?.signing_keys, { use: "discovery" });
}
function verifyBusinessDoc(doc, signingKeys, { archival = false, use } = {}) {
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

async function discover() {
  const base = requireBaseUrl();
  const doc = await merchantAgentProtocolRequest("GET", `${base.origin}${base.pathname.replace(/\/$/, "")}/.well-known/merchant-agent-protocol.json`);
  assertDiscoveryDomain22(doc, base);
  if (!verifyDiscoveryDoc(doc)) {
    throw new MerchantAgentProtocolError(
      "Discovery document signature does not verify against its published active signing keys; refusing to trust its endpoints.",
    );
  }
  negotiateProtocolVersion(doc);
  // Containment is checked here too, so merchant_agent_protocol_discover never presents
  // cross-origin/downgrade endpoints as trustworthy and no later tool
  // can be steered to them.
  const eps = doc?.endpoints ?? {};
  if (eps.capabilities) resolveEndpoint(eps.capabilities);
  if (eps.actions) resolveEndpoint(eps.actions);
  return doc;
}

async function endpoints() {
  const discovery = await discover();
  const eps = discovery?.endpoints ?? {};
  if (!eps.capabilities || !eps.actions) {
    throw new MerchantAgentProtocolError("Discovery document does not declare endpoints.capabilities and endpoints.actions.");
  }
  return {
    discovery,
    capabilitiesUrl: resolveEndpoint(eps.capabilities),
    actionsUrl: resolveEndpoint(eps.actions),
  };
}

// --- Argument validation ----------------------------------------------------
// Deliberately explicit: tool arguments come from a model, so every field
// the approval binds to is checked before anything is signed or sent.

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

// --- Tools ------------------------------------------------------------------

const HASH_SCHEMA = {
  type: "object",
  description: "Commitment hash copied exactly from the quote (schemas/common.schema.json#/$defs/hash).",
  properties: {
    algorithm: { type: "string", const: "sha-256" },
    value: { type: "string", pattern: "^[0-9a-f]{64}$" },
  },
  required: ["algorithm", "value"],
  additionalProperties: false,
};

const MONEY_SCHEMA = {
  type: "object",
  description: "Money in integer minor units (e.g. cents).",
  properties: {
    amount_minor: { type: "integer", minimum: 0 },
    currency: { type: "string", pattern: "^[A-Z]{3}$", description: "ISO 4217 code, e.g. USD." },
  },
  required: ["amount_minor", "currency"],
  additionalProperties: false,
};

const TOOLS = [
  {
    name: "merchant_agent_protocol_discover",
    description:
      "Fetch the Merchant Agent Protocol business's signed discovery document (/.well-known/merchant-agent-protocol.json): identity, signing keys, endpoints, policies, conformance level. Call this first to learn who the business is.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async () => discover(),
  },
  {
    name: "merchant_agent_protocol_list_capabilities",
    description:
      "List the business's typed capabilities: action types with input/output JSON Schemas, pricing model, commitment and cancellation terms, approval requirement, data required, idempotency. Use a capability's input_schema to build merchant_agent_protocol_quote parameters.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async () => {
      const { discovery, capabilitiesUrl } = await endpoints();
      const body = await merchantAgentProtocolRequest("GET", capabilitiesUrl);
      verifyCapabilitiesBinding(discovery, body?.capabilities);
      return body;
    },
  },
  {
    name: "merchant_agent_protocol_quote",
    description:
      "Request a signed, binding quote for a capability. The quote fixes exact price, terms, expiry, and a commitment_hash. Show the quote to the user; approval binds to its commitment_hash and cannot be reused for different terms.",
    inputSchema: {
      type: "object",
      properties: {
        capability_id: { type: "string", description: "Capability id from merchant_agent_protocol_list_capabilities, e.g. appointment.reserve." },
        parameters: {
          type: "object",
          description: "Parameters conforming to the capability's input_schema.",
          additionalProperties: true,
        },
      },
      required: ["capability_id", "parameters"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    handler: async (args) => {
      const capability_id = requireString(args, "capability_id");
      const parameters = requireObject(args, "parameters");
      const { discovery, actionsUrl } = await endpoints();
      const quote = await merchantAgentProtocolRequest("POST", `${actionsUrl}/quote`, {
        capability_id, parameters, protocol_version: negotiatedProtocolVersion ?? "0.1",
      });
      const quoteIssue = verifyQuoteDoc22(quote, discovery, capability_id);
      if (quoteIssue) {
        fail(`Quote verification failed (${quoteIssue}); refusing to present it as binding or approve against it.`);
      }
      if (quotesById.size >= 1000 && !quotesById.has(quote.quote_id)) {
        quotesById.delete(quotesById.keys().next().value);
      }
      quotesById.set(quote.quote_id, quote);
      return quote;
    },
  },
  {
    name: "merchant_agent_protocol_approve",
    description:
      "Record the user's approval of one exact quote. NEVER auto-approve: only call this after the user has seen the quote (price, terms, expiry) and explicitly confirmed on the host's approval surface. Requires the quote's exact commitment_hash, explicit approver fields, consented scope, and user_confirmed: true. The approval is single-use and bound to that hash.",
    inputSchema: {
      type: "object",
      properties: {
        quote_id: { type: "string", description: "quote_id from merchant_agent_protocol_quote." },
        capability_id: { type: "string", description: "capability_id from the quote." },
        business: {
          type: "object",
          description:
            "Business from the quote (quote.business). Optional; filled from the verified stored quote. Must equal quote.business when supplied.",
          properties: {
            domain: { type: "string" },
            legal_name: { type: "string" },
          },
          required: ["domain"],
          additionalProperties: true,
        },
        commitment_hash: HASH_SCHEMA,
        approver: {
          type: "object",
          description: "Who approved. pseudonymous_id is per-business and must never be raw user identity.",
          properties: {
            type: { type: "string", enum: ["user", "delegate"] },
            pseudonymous_id: { type: "string", minLength: 1 },
            platform: { type: "string", minLength: 1, description: "Personal-agent platform presenting the approval." },
          },
          required: ["type", "pseudonymous_id", "platform"],
          additionalProperties: false,
        },
        scope: {
          type: "object",
          description: "What the user consented to: maximum amount and exact data fields.",
          properties: {
            max_amount: MONEY_SCHEMA,
            data_fields_consented: { type: "array", items: { type: "string" }, uniqueItems: true },
            purpose: { type: "string" },
          },
          required: ["max_amount", "data_fields_consented"],
          additionalProperties: false,
        },
        expires_at: { type: "string", description: "Approval expiry (ISO 8601); use the quote's expires_at." },
        user_confirmed: {
          type: "boolean",
          const: true,
          description: "Must be true, and only set after the user explicitly confirmed this exact quote. The adapter refuses to approve without it.",
        },
        approval_method: {
          type: "string",
          enum: ["explicit_confirmation", "biometric", "passkey", "delegated_mandate"],
          default: "explicit_confirmation",
        },
        payment_authorization: {
          type: "object",
          description:
            "Optional payment authorization bound to the same commitment_hash; amount_cap must exactly equal quote.payment.amount_cap (the canonical cap, also scope.max_amount). Binding fields (quote_id, business, payer, purpose, valid_until) are filled by the adapter from the quote/approver; supplied values that disagree are refused. Token references only — never raw card or bank credentials. Required by most businesses before merchant_agent_protocol_execute.",
          properties: {
            authorization_id: { type: "string" },
            quote_id: { type: "string" },
            business: { type: "object", additionalProperties: true },
            payer: {
              type: "object",
              properties: { pseudonymous_id: { type: "string" }, platform: { type: "string" } },
              required: ["pseudonymous_id", "platform"],
              additionalProperties: false,
            },
            purpose: { type: "string", enum: ["full_payment", "deposit", "hold", "no_show_fee", "subscription"] },
            valid_until: { type: "string" },
            method: { type: "string", enum: ["card_wallet", "card", "bank", "invoice", "escrow"] },
            provider: { type: "string" },
            token_reference: { type: "string", minLength: 1 },
            amount_cap: MONEY_SCHEMA,
            commitment_hash: HASH_SCHEMA,
            status: { type: "string", enum: ["authorized", "captured", "voided", "expired"] },
          },
          required: ["authorization_id", "method", "token_reference", "amount_cap", "commitment_hash", "status"],
          additionalProperties: false,
        },
      },
      required: ["quote_id", "capability_id", "commitment_hash", "approver", "scope", "expires_at", "user_confirmed"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    handler: async (args) => {
      if (args?.user_confirmed !== true) {
        fail(
          "Refusing to approve: \"user_confirmed\" must be true. Show the user the exact quote (price, terms, expiry, commitment_hash) and only call merchant_agent_protocol_approve after explicit confirmation. This adapter never auto-approves.",
        );
      }
      const quote_id = requireString(args, "quote_id");
      const capability_id = requireString(args, "capability_id");
      const commitment_hash = requireHash(args, "commitment_hash");
      const approver = requireObject(args, "approver");
      if (!["user", "delegate"].includes(approver.type)) fail('"approver.type" must be "user" or "delegate".');
      requireString(approver, "pseudonymous_id");
      requireString(approver, "platform");
      const scope = requireObject(args, "scope");
      const max_amount = requireMoney(scope, "max_amount");
      if (!Array.isArray(scope.data_fields_consented) || scope.data_fields_consented.some((f) => typeof f !== "string")) {
        fail('"scope.data_fields_consented" must be an array of data-field strings the user consented to share.');
      }
      const expires_at = requireString(args, "expires_at");
      if (Number.isNaN(Date.parse(expires_at))) fail('"expires_at" must be an ISO 8601 date-time (use the quote\'s expires_at).');
      const approval_method = args.approval_method ?? "explicit_confirmation";
      if (!["explicit_confirmation", "biometric", "passkey", "delegated_mandate"].includes(approval_method)) {
        fail('"approval_method" is not a recognized approval method.');
      }
      // Canonical cap + binding fields come from the verified stored
      // quote merchant_agent_protocol_quote issued in this process (cycle 22:
      // no blind signing for caller-supplied terms).
      const quote = quotesById.get(quote_id);
      if (quote) {
        validateApprovalInputs22({ quote, approver, scope,
          approvalMethod: approval_method, payment: args.payment_authorization });
        if (Date.parse(quote.expires_at) <= Date.now()) {
          fail("Stored quote has expired; request a fresh quote before approving.");
        }
      }
      let business, cap, purpose, valid_until;
      if (quote) {
        if (quote.capability_id !== capability_id) {
          fail(`"capability_id" does not match the stored quote (${quote.capability_id}).`);
        }
        if (quote.commitment_hash?.value !== commitment_hash.value) {
          fail("commitment_hash does not match the stored quote; approval must bind to the exact quoted deal.");
        }
        if (expires_at !== quote.expires_at) {
          fail(`"expires_at" must equal the quote's expires_at (${quote.expires_at}).`);
        }
        business = quote.business;
        cap = quote.payment?.amount_cap;
        if (!cap) fail("Stored quote carries no payment.amount_cap; refusing to approve without the canonical cap.");
        purpose = paymentPurposeForQuote(quote);
        valid_until = quote.expires_at;
      } else {
        // Cycle 22: never sign an approval for a quote this adapter did
        // not itself fetch and verify. Caller-supplied business/cap/hash
        // would make the adapter a blind signing deputy for terms it
        // never saw verified.
        fail(
          "This adapter has no verified stored quote for quote_id; quote via merchant_agent_protocol_quote first. " +
          "Approval is only signed against a quote this adapter fetched and verified.",
        );
      }
      if (args.business !== undefined && canonical(args.business) !== canonical(business)) {
        fail('"business" does not equal quote.business; refusing to approve a different business.');
      }
      if (!moneyEqual(max_amount, cap)) {
        fail(
          `scope.max_amount ${max_amount.amount_minor} ${max_amount.currency} must exactly equal ` +
          `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}.`,
        );
      }
      let payment_authorization;
      if (args.payment_authorization !== undefined) {
        const payment = requireObject(args, "payment_authorization");
        const paymentHash = requireHash(payment, "commitment_hash");
        if (paymentHash.value !== commitment_hash.value) {
          fail("Payment authorization must be bound to the same commitment_hash as the approval.");
        }
        const amount_cap = requireMoney(payment, "amount_cap");
        if (!moneyEqual(amount_cap, cap)) {
          fail(
            `payment_authorization.amount_cap ${amount_cap.amount_minor} ${amount_cap.currency} must exactly equal ` +
            `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}.`,
          );
        }
        const payer = { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
        const binding = { quote_id, business, payer, purpose, valid_until };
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
      const approval = signDoc({
        protocol_version: negotiatedProtocolVersion ?? "0.1",
        approval_id: randomUUID(),
        quote_id,
        capability_id,
        business,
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
          // Same reference profile as reference/typescript/src/client.ts: the
          // adapter's signing key travels in a namespaced extension for
          // signature verification.
          "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentSigningKey() },
        },
      });
      const { actionsUrl } = await endpoints();
      const recorded = await merchantAgentProtocolRequest("POST", `${actionsUrl}/approve`, approval);
      approverByApproval.set(approval.approval_id, {
        pseudonymous_id: approver.pseudonymous_id, platform: approver.platform,
      });
      return recorded;
    },
  },
  {
    name: "merchant_agent_protocol_execute",
    description:
      "Execute an approved quote. Idempotent: retrying with the same idempotency_key and payload returns the original signed receipt instead of double-executing. Returns the signed receipt (keep its receipt_id for status/cancel/dispute).",
    inputSchema: {
      type: "object",
      properties: {
        quote_id: { type: "string" },
        approval_id: { type: "string", description: "approval_id returned by merchant_agent_protocol_approve." },
        idempotency_key: {
          type: "string",
          minLength: 8,
          description: "Caller-generated unique key for this execution; reuse the same key on retries of the same execution, never for a different one.",
        },
      },
      required: ["quote_id", "approval_id", "idempotency_key"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    handler: async (args) => {
      const quote_id = requireString(args, "quote_id");
      const approval_id = requireString(args, "approval_id");
      const idempotency_key = requireString(args, "idempotency_key");
      if (idempotency_key.length < 8) fail('"idempotency_key" must be at least 8 characters.');
      const { discovery, actionsUrl } = await endpoints();
      const approverForProof = approverByApproval.get(approval_id);
      const proofHeaders = approverForProof ? (() => {
        const nonce = `nonce-${randomUUID()}`;
        const requested_at = new Date().toISOString();
        const signed = signDoc({ action: "execute", quote_id, approval_id,
          idempotency_key,
          requester: { type: "user", pseudonymous_id: approverForProof.pseudonymous_id,
            platform: approverForProof.platform },
          nonce, requested_at });
        return {
          "merchant-agent-protocol-read-requester": approverForProof.pseudonymous_id,
          "merchant-agent-protocol-read-platform": approverForProof.platform,
          "merchant-agent-protocol-read-nonce": nonce,
          "merchant-agent-protocol-read-requested-at": requested_at,
          "merchant-agent-protocol-read-key-id": agentKeyId,
          "merchant-agent-protocol-read-signature": signed.signature.value,
        };
      })() : {};
      const receipt = await merchantAgentProtocolRequest("POST", `${actionsUrl}/execute`,
        { quote_id, approval_id, idempotency_key }, proofHeaders);
      const receiptIssue = verifyReceiptDoc22(receipt, discovery,
        { quote: quotesById.get(quote_id) });
      if (receiptIssue || receipt.quote_id !== quote_id) {
        fail(`Receipt verification failed (${receiptIssue ?? "quote_id mismatch"}); treating the outcome as unconfirmed.`);
      }
      const approver = approverByApproval.get(approval_id);
      if (approver && receipt?.receipt_id) approverByReceipt.set(receipt.receipt_id, approver);
      return receipt;
    },
  },
  {
    name: "merchant_agent_protocol_receipt",
    description: "Fetch the signed receipt for a receipt_id (what happened, amount charged, terms snapshot, dispute window and route).",
    inputSchema: {
      type: "object",
      properties: { receipt_id: { type: "string" } },
      required: ["receipt_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async (args) => {
      const receipt_id = requireString(args, "receipt_id");
      const { discovery, actionsUrl } = await endpoints();
      const receipt = await merchantAgentProtocolRequest("GET", `${actionsUrl}/receipts/${encodeURIComponent(receipt_id)}`);
      const issue = verifyReceiptDoc22(receipt, discovery);
      if (issue || receipt.receipt_id !== receipt_id) {
        fail(`Receipt verification failed (${issue ?? "receipt_id mismatch"}).`);
      }
      return receipt;
    },
  },
  {
    name: "merchant_agent_protocol_status",
    description: "Follow up on a receipt: current status, outcome, and signed lifecycle events.",
    inputSchema: {
      type: "object",
      properties: { receipt_id: { type: "string" } },
      required: ["receipt_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async (args) => {
      const receipt_id = requireString(args, "receipt_id");
      const { discovery, actionsUrl } = await endpoints();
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
      if (!eventsOk) fail("Status lifecycle events do not verify; treating the outcome as unconfirmed.");
      return status;
    },
  },
  {
    name: "merchant_agent_protocol_cancel",
    description:
      "Cancel a completed execution by receipt_id, per the cancellation policy in the quote/receipt terms. The adapter signs an ownership proof with its agent key for the approver recorded at merchant_agent_protocol_approve (or the approver passed here when approval happened elsewhere). Idempotent at the business. Only call after the user explicitly confirms the cancellation (user_confirmed: true). Returns a signed cancellation receipt.",
    inputSchema: {
      type: "object",
      properties: {
        receipt_id: { type: "string" },
        user_confirmed: {
          type: "boolean",
          const: true,
          description: "Must be true, and only set after the user explicitly confirmed cancelling this receipt.",
        },
        approver: {
          type: "object",
          description:
            "Approver who approved this receipt ({pseudonymous_id, platform}). Optional when merchant_agent_protocol_approve/merchant_agent_protocol_execute ran in this adapter process (stored); required otherwise.",
          properties: {
            pseudonymous_id: { type: "string", minLength: 1 },
            platform: { type: "string", minLength: 1 },
          },
          required: ["pseudonymous_id", "platform"],
          additionalProperties: true,
        },
        reason: { type: "string", description: "Optional cancellation reason." },
        idempotency_key: { type: "string", description: "Optional caller-generated key for this cancellation." },
      },
      required: ["receipt_id", "user_confirmed"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    handler: async (args) => {
      if (args?.user_confirmed !== true) {
        fail('Refusing to cancel: "user_confirmed" must be true. Confirm the cancellation with the user first.');
      }
      const receipt_id = requireString(args, "receipt_id");
      let approver;
      if (args.approver !== undefined) {
        const given = requireObject(args, "approver");
        approver = {
          pseudonymous_id: requireString(given, "pseudonymous_id"),
          platform: requireString(given, "platform"),
        };
      } else {
        approver = approverByReceipt.get(receipt_id);
      }
      if (!approver) {
        fail(
          "Refusing to cancel without an approver: this adapter has none stored for this receipt " +
          "(approve/execute via this adapter, or pass \"approver\" {pseudonymous_id, platform} from the approval). " +
          "Cancel requires a signed ownership proof for the original approver.",
        );
      }
      const recordedApprover = approverByReceipt.get(receipt_id);
      if (recordedApprover &&
          (approver.pseudonymous_id !== recordedApprover.pseudonymous_id ||
           approver.platform !== recordedApprover.platform)) {
        fail("Refusing to cancel for a different approver than the one recorded for this receipt.");
      }
      const { discovery, actionsUrl } = await endpoints();
      const cancellation = await merchantAgentProtocolRequest("POST", `${actionsUrl}/cancel`, signedReceiptAction(
        "cancel",
        receipt_id,
        args.idempotency_key ? String(args.idempotency_key) : `mcp-cancel-${receipt_id}`,
        approver,
        args.reason ? String(args.reason) : undefined,
      ));
      const issue = verifyReceiptDoc22(cancellation, discovery);
      if (issue || cancellation.status !== "cancelled") {
        fail(`Cancellation receipt verification failed (${issue ?? "status is not cancelled"}).`);
      }
      return cancellation;
    },
  },
];

const TOOL_BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]));

// --- MCP message handling (transport-agnostic) ------------------------------
// handleMessage() is shared by the stdio loop below and the Streamable
// HTTP transport in http-server.mjs. It returns the JSON-RPC response
// object to send back, or null for notifications (no response). Tool
// state (stored quotes/approvers) is process-global: one adapter process
// bridges one Merchant Agent Protocol business for one trusted host/tenant, whichever
// transport it serves; MCP sessions are protocol sessions, not tenant
// isolation.

export { SERVER_NAME, SERVER_VERSION };

function resultMessage(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function errorMessage(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

function toolResult(value) {
  return {
    content: [{ type: "text", text: JSON.stringify(value, null, 2) }],
    structuredContent: value,
    isError: false,
  };
}

function toolError(err) {
  const body = err instanceof MerchantAgentProtocolError && err.body ? err.body : { error: err?.message ?? String(err) };
  return {
    content: [{ type: "text", text: JSON.stringify(body, null, 2) }],
    structuredContent: body,
    isError: true,
  };
}

/**
 * Handle one JSON-RPC message. `supportedVersions` lets a transport
 * narrow protocol negotiation (HTTP excludes 2024-11-05, see above);
 * an unsupported requested version negotiates down to the newest
 * version the transport supports, per MCP lifecycle rules, and the
 * client disconnects if it cannot speak that version.
 */
export async function handleMessage(message, { supportedVersions = SUPPORTED_PROTOCOL_VERSIONS } = {}) {
  const { id, method, params } = message ?? {};
  const isNotification = !message || !("id" in message);

  switch (method) {
    case "initialize": {
      if (isNotification) return null;
      const requested = params?.protocolVersion;
      return resultMessage(id, {
        protocolVersion: supportedVersions.includes(requested) ? requested : supportedVersions[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions:
          "Bridges one Merchant Agent Protocol business. Flow: merchant_agent_protocol_discover -> merchant_agent_protocol_list_capabilities -> merchant_agent_protocol_quote -> show the user the exact quote -> merchant_agent_protocol_approve (only after explicit user confirmation; never auto-approve) -> merchant_agent_protocol_execute -> merchant_agent_protocol_receipt/merchant_agent_protocol_status. Approval binds to the quote's commitment_hash.",
      });
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return null; // notifications: no response
    case "ping":
      return isNotification ? null : resultMessage(id, {});
    case "tools/list":
      if (isNotification) return null;
      return resultMessage(id, {
        tools: TOOLS.map(({ name, description, inputSchema, annotations }) => ({
          name,
          description,
          inputSchema,
          annotations,
        })),
      });
    case "tools/call": {
      if (isNotification) return null;
      const tool = TOOL_BY_NAME.get(params?.name);
      if (!tool) return errorMessage(id, -32602, `Unknown tool: ${String(params?.name)}`);
      try {
        const value = await tool.handler(params?.arguments ?? {});
        return resultMessage(id, toolResult(value));
      } catch (err) {
        // Tool execution errors are results with isError, per MCP convention;
        // Merchant Agent Protocol error objects pass through unwrapped.
        return resultMessage(id, toolError(err));
      }
    }
    default:
      return isNotification ? null : errorMessage(id, -32601, `Method not found: ${String(method)}`);
  }
}

// --- MCP over stdio (newline-delimited JSON-RPC 2.0) ------------------------
// Only when run directly (`node server.mjs`); importing this module (as
// http-server.mjs does) must not touch stdin/stdout.

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const send = (message) => process.stdout.write(JSON.stringify(message) + "\n");
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let message;
    try {
      message = parseJsonStrict(trimmed);
    } catch (err) {
      send(errorMessage(null, -32700, isDuplicateJsonKeyError(err)
        ? "Parse error: duplicate JSON object keys are rejected (merchant-agent-protocol.validation.duplicate_keys)."
        : "Parse error: expected newline-delimited JSON-RPC 2.0."));
      return;
    }
    handleMessage(message)
      .then((response) => {
        if (response) send(response);
      })
      .catch((err) => {
        console.error(`[${SERVER_NAME}] unhandled error:`, err);
        if (message && "id" in message) {
          send(errorMessage(message.id, -32603, `Internal error: ${err?.message ?? String(err)}`));
        }
      });
  });

  console.error(
    `[${SERVER_NAME}] stdio MCP server ready; bridging Merchant Agent Protocol business at ${BASE_URL || "(MERCHANT_AGENT_PROTOCOL_BASE_URL not set)"}`,
  );
}
