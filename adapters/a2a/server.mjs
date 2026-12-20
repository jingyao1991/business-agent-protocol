#!/usr/bin/env node
// Business Agent Protocol (BAP) -> Agent2Agent (A2A) adapter.
//
// Zero dependencies: Node.js builtins only (node:http, node:crypto, fetch).
// Requires Node >= 18.
//
//   BAP_BASE_URL=http://127.0.0.1:8791 PORT=8795 node server.mjs
//
// Bridges ONE BAP business (BAP_BASE_URL: the independent-seller example,
// the reference business, or any conforming BAP endpoint) to A2A clients:
//
//   GET  /.well-known/agent-card.json   Agent Card generated live from the
//                                       business's signed BAP discovery
//                                       document + typed capabilities
//   GET  /.well-known/agent.json        legacy (A2A 0.3) alias
//   POST /a2a                           JSON-RPC 2.0 endpoint
//   GET  /health
//
// JSON-RPC methods — A2A 1.0 names, with 0.3 aliases accepted:
//   SendMessage  / message/send    start or continue a task
//   GetTask      / tasks/get       poll a task (refreshes BAP status)
//   CancelTask   / tasks/cancel    cancel a task (BAP cancel if executed)
//   ListTasks    / tasks/list      list tasks known to this adapter
//
// Lifecycle mapping (the point of the adapter): A2A is a messaging/task
// layer with no commitment semantics; BAP supplies them underneath.
//
//   SendMessage {data part: {bap:{action:"quote", capability_id,
//     parameters}}}          -> BAP quote; task pauses in
//                               TASK_STATE_INPUT_REQUIRED (0.3:
//                               "input-required") with the signed, binding
//                               quote as an artifact + status message.
//                               Nothing is charged; the quote is the deal
//                               the user must approve, hash and all.
//   SendMessage {taskId, data part: {bap:{action:"approve",
//     user_confirmed:true, commitment_hash, approver, scope,
//     payment_authorization, idempotency_key}}}
//                            -> BAP approve (single-use, hash-bound) then
//                               idempotent execute; task COMPLETED with
//                               the signed receipt as an artifact.
//   CancelTask               -> pre-execution: task CANCELED locally (the
//                               quote hold simply expires). Post-execution:
//                               BAP cancel, but only with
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
// Verification: the adapter verifies the business's Ed25519 signatures on
// discovery, quote, and receipt against the discovery signing keys, and
// recomputes the quote commitment_hash (spec/CANONICALIZATION.md), before
// surfacing them as artifacts. A quote/receipt that fails verification
// fails the task rather than being passed through as trustworthy.
//
// Environment:
//   BAP_BASE_URL       (required) Base URL of the BAP business,
//                      e.g. http://127.0.0.1:8791 or https://shop.example
//   PORT               (optional) Adapter listen port. Default 8795.
//   A2A_PUBLIC_URL     (optional) Public base URL of THIS adapter, used in
//                      the Agent Card's interface URLs. Default
//                      http://127.0.0.1:<PORT>.
//   BAP_BEARER_TOKEN   (optional) Authorization: Bearer <token> on BAP
//                      requests (e.g. a PAP/OAuth session token).
//                      Never logged.
//   BAP_AGENT_KEY_ID   (optional) key_id for the approval signing key.
//                      Default "bap-a2a-adapter-1".
//   BAP_TIMEOUT_MS     (optional) Per-request BAP timeout. Default 15000.
import { createServer } from "node:http";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

const ADAPTER_NAME = "business-agent-protocol-a2a-adapter";
const ADAPTER_VERSION = "0.1.0";
const PORT = Number(process.env.PORT ?? 8795);
const BASE_URL = (process.env.BAP_BASE_URL ?? "").replace(/\/$/, "");
const PUBLIC_URL = (process.env.A2A_PUBLIC_URL ?? `http://127.0.0.1:${PORT}`).replace(/\/$/, "");
const BEARER_TOKEN = process.env.BAP_BEARER_TOKEN ?? "";
const TIMEOUT_MS = Number(process.env.BAP_TIMEOUT_MS ?? 15000);
const MAX_BODY_BYTES = 256 * 1024;

// --- Adapter agent signing key (approval signatures) -----------------------
// Ephemeral per process, like the MCP adapter / reference client. Production
// deployments should use a persistent platform key resolvable from the agent
// platform's own discovery document (spec/TRUST-AND-IDENTITY.md).
const agentKeyId = process.env.BAP_AGENT_KEY_ID ?? "bap-a2a-adapter-1";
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
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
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

/**
 * Verify a business-signed BAP document against discovery signing keys.
 * Live documents (discovery, quote) require an `active` signer; archival
 * documents (receipt) accept retiring/retired, and revoked only when
 * signed before revocation. Mirrors the SDK verifier policy.
 */
function verifyBusinessDoc(doc, signingKeys, { archival = false } = {}) {
  const sig = doc?.signature;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const candidates = (signingKeys ?? []).filter((k) => k.key_id === sig.key_id && k.algorithm === "Ed25519");
  if (candidates.length !== 1) return false;
  const key = candidates[0];
  const status = key.status ?? "active";
  if (archival) {
    if (status === "pending") return false;
    if (status === "revoked" && !(sig.signed_at && key.revoked_at && sig.signed_at < key.revoked_at)) return false;
    if ((status === "retiring" || status === "retired") && key.valid_until && sig.signed_at > key.valid_until) return false;
  } else if (status !== "active") return false;
  try {
    const { signature: _sig, ...unsigned } = doc;
    const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), publicKey, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}

function commitmentHashOf(quote) {
  const { signature: _sig, commitment_hash: _hash, ...unsigned } = quote;
  return createHash("sha256").update(canonical(unsigned), "utf8").digest("hex");
}

// --- BAP HTTP bridge --------------------------------------------------------

class BapError extends Error {
  constructor(message, body) {
    super(message);
    this.body = body; // schema-shaped BAP error object, when the business sent one
  }
}

function requireBaseUrl() {
  if (!BASE_URL) throw new BapError("BAP_BASE_URL environment variable is not set; the adapter does not know which BAP business to bridge.");
  try {
    return new URL(BASE_URL);
  } catch {
    throw new BapError(`BAP_BASE_URL is not a valid URL: ${BASE_URL}`);
  }
}

/**
 * Resolve a discovery endpoint URL against the configured base. Discovery
 * documents carry canonical https endpoint URLs; when bridging a local
 * business (localhost base) only the pathname is meaningful, so it is
 * mapped onto the base origin — the same rule the reference client and
 * MCP adapter use. Remote bases use endpoint URLs verbatim.
 */
function resolveEndpoint(endpointUrl) {
  const base = requireBaseUrl();
  const endpoint = new URL(endpointUrl, base);
  const localHosts = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
  if (localHosts.has(base.hostname)) {
    return new URL(endpoint.pathname.replace(/\/$/, "") + endpoint.search, base).toString().replace(/\/$/, "");
  }
  return endpoint.toString().replace(/\/$/, "");
}

async function bapRequest(method, url, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let res;
  try {
    res = await fetch(url, {
      method,
      signal: controller.signal,
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...(BEARER_TOKEN ? { authorization: `Bearer ${BEARER_TOKEN}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    const reason = err?.name === "AbortError" ? `timed out after ${TIMEOUT_MS}ms` : err?.message ?? String(err);
    throw new BapError(`BAP request failed: ${method} ${url} — ${reason}`);
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new BapError(`BAP business returned non-JSON (HTTP ${res.status}) for ${method} ${url}: ${text.slice(0, 200)}`);
  }
  if (!res.ok) {
    throw new BapError(json?.message ?? `BAP business returned HTTP ${res.status} for ${method} ${url}`, json);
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
  const discovery = await bapRequest("GET", `${base.origin}${base.pathname.replace(/\/$/, "")}/.well-known/business-agent.json`);
  if (!verifyBusinessDoc(discovery, discovery.signing_keys)) {
    throw new BapError("Discovery document signature does not verify against its published signing keys; refusing to bridge an unverifiable business.");
  }
  const eps = discovery?.endpoints ?? {};
  if (!eps.capabilities || !eps.actions) {
    throw new BapError("Discovery document does not declare endpoints.capabilities and endpoints.actions.");
  }
  const capabilitiesUrl = resolveEndpoint(eps.capabilities);
  const actionsUrl = resolveEndpoint(eps.actions);
  const capsDoc = await bapRequest("GET", capabilitiesUrl);
  const capabilities = Array.isArray(capsDoc?.capabilities) ? capsDoc.capabilities : [];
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
  const name = biz.display_name ?? biz.legal_name ?? biz.domain ?? "BAP business";
  const skills = capabilities.map((cap) => {
    const exampleInput = cap.extensions?.["org.businessagentprotocol.reference"]?.example_input;
    return {
      id: cap.capability_id,
      name: cap.title ?? cap.capability_id,
      description:
        `${cap.description ?? ""} ` +
        `[BAP capability: action_type=${cap.action_type}, approval_requirement=${cap.approval_requirement ?? "none"}, ` +
        `binding_quote=${cap.commitment?.binding_quote === true}. Start with a data part ` +
        `{"bap":{"action":"quote","capability_id":"${cap.capability_id}","parameters":{...}}} ` +
        `conforming to the capability input schema; the task pauses in input-required with the signed quote; ` +
        `approve by sending a follow-up message on the same task with the exact commitment_hash and user_confirmed:true.]`,
      tags: [cap.action_type, ...(cap.vertical_profiles ?? []), "business-agent-protocol"].filter(Boolean),
      ...(exampleInput ? { examples: [JSON.stringify({ bap: { action: "quote", capability_id: cap.capability_id, parameters: exampleInput } })] } : {}),
      inputModes: ["application/json", "text/plain"],
      outputModes: ["application/json", "text/plain"],
    };
  });
  return {
    name: `${name} (via Business Agent Protocol)`,
    description:
      `${biz.legal_name ?? name}${biz.domain ? ` (${biz.domain})` : ""} exposed to A2A clients through a ` +
      `Business Agent Protocol adapter. Quotes are signed and binding, approval is single-use and bound to the ` +
      `quote commitment_hash, execution is idempotent, and the signed receipt is returned as a task artifact. ` +
      `BAP discovery: ${discovery.endpoints?.capabilities ? new URL("/.well-known/business-agent.json", discovery.endpoints.capabilities).toString() : "see business domain"}; ` +
      `conformance level ${discovery.conformance_level ?? "unknown"}, BAP version ${discovery.bap_version ?? "0.1"}.`,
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
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: true },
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

/** Extract the structured BAP payload from an inbound A2A message. */
function bapPayload(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  for (const part of parts) {
    const data = part?.data;
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (data.bap && typeof data.bap === "object") return data.bap;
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
// In-memory, like the other adapters. A task wraps one BAP lifecycle:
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

function renderTask(task, dialect) {
  return {
    id: task.id,
    contextId: task.contextId,
    status: {
      state: stateName(task.state, dialect),
      message: agentMessage(task.statusText, task.statusData, dialect, task),
      timestamp: task.updatedAt,
    },
    artifacts: task.artifacts.map((a) => artifact(a.name, a.description, a.data, dialect, a.text)),
    history: task.history.map((h) => ({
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
  throw new BapError(message);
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
  if (!Number.isInteger(money.amount_minor) || money.amount_minor < 0 || typeof money.currency !== "string" || !/^[A-Z]{3}$/.test(money.currency)) {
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
  const approval_method = payload.approval_method ?? "explicit_confirmation";
  if (!["explicit_confirmation", "biometric", "passkey", "delegated_mandate"].includes(approval_method)) {
    fail('"approval_method" is not a recognized approval method.');
  }
  let payment_authorization;
  if (payload.payment_authorization !== undefined) {
    const payment = requireObject(payload, "payment_authorization");
    const paymentHash = requireHash(payment, "commitment_hash");
    if (paymentHash.value !== commitment_hash.value) fail("Payment authorization must be bound to the same commitment_hash as the approval.");
    payment_authorization = {
      authorization_id: requireString(payment, "authorization_id"),
      method: requireString(payment, "method"),
      ...(payment.provider ? { provider: payment.provider } : {}),
      token_reference: requireString(payment, "token_reference"),
      amount_cap: requireMoney(payment, "amount_cap"),
      commitment_hash: paymentHash,
      status: requireString(payment, "status"),
    };
  }
  return signDoc({
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    commitment_hash,
    approver: { type: approver.type, pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    approved_at: new Date().toISOString(),
    expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount,
      data_fields_consented: scope.data_fields_consented,
      ...(scope.purpose ? { purpose: scope.purpose } : {}),
    },
    approval_method,
    ...(payment_authorization ? { payment_authorization } : {}),
    extensions: {
      "org.businessagentprotocol.reference": {
        agent_signing_key: { key_id: agentKeyId, algorithm: "Ed25519", public_key: agentPublicKeyB64Url, status: "active" },
      },
    },
  });
}

// --- Task operations ----------------------------------------------------------

function moneyText(money) {
  if (!money) return "";
  return `${(money.amount_minor / 100).toFixed(2)} ${money.currency}`;
}

async function startTask(message) {
  const task = newTask(message?.contextId);
  const payload = bapPayload(message);
  try {
    const { discovery, capabilities, actionsUrl } = await business();
    if (!payload) {
      transition(
        task,
        "inputRequired",
        "Send a data part {\"bap\":{\"action\":\"quote\",\"capability_id\":\"<id>\",\"parameters\":{...}}} " +
          `(capabilities: ${capabilities.map((c) => c.capability_id).join(", ") || "none"}), ` +
          "or {\"bap\":{\"action\":\"search\",\"parameters\":{...}}} where the business offers search. " +
          "Free-text-only messages cannot create a binding quote.",
        { bap: { phase: "awaiting_structured_request", capabilities: capabilities.map((c) => c.capability_id) } },
      );
      return task;
    }
    const action = payload.action ?? "quote";
    if (action === "search") {
      transition(task, "working", "Searching the business catalog…");
      const parameters = payload.parameters ?? {};
      const result = await bapRequest("POST", `${actionsUrl}/search`, {
        ...(payload.capability_id ? { capability_id: payload.capability_id } : {}),
        ...parameters,
      });
      task.artifacts.push({
        name: "search-results",
        description: "BAP search results from the business (indicative; only a signed quote binds price/terms).",
        data: { bap: { phase: "search_results", result } },
        text: `Found ${result.result_count ?? result.results?.length ?? 0} result(s).`,
      });
      transition(task, "completed", "Search complete. Quote a chosen item to get binding terms.", {
        bap: { phase: "search_results", result_count: result.result_count ?? null },
      });
      return task;
    }
    if (action !== "quote") fail(`Unsupported starting action "${String(action)}"; use "quote" or "search".`);
    const capability_id = requireString(payload, "capability_id");
    const parameters = requireObject(payload, "parameters");
    transition(task, "working", `Requesting a signed, binding quote for ${capability_id}…`);
    const quote = await bapRequest("POST", `${actionsUrl}/quote`, { capability_id, parameters });
    if (!verifyBusinessDoc(quote, discovery.signing_keys)) {
      transition(task, "failed", "Quote signature does not verify against the business signing keys; refusing to present it as binding.", {
        bap: { phase: "verification_failed", quote_id: quote.quote_id ?? null },
      });
      return task;
    }
    if (commitmentHashOf(quote) !== quote.commitment_hash?.value) {
      transition(task, "failed", "Quote commitment_hash does not recompute from the quote; refusing to present it as binding.", {
        bap: { phase: "verification_failed", quote_id: quote.quote_id ?? null },
      });
      return task;
    }
    task.quote = quote;
    task.artifacts.push({
      name: "quote",
      description: "Signed, binding BAP quote. Approval must bind to its commitment_hash; nothing is charged yet.",
      data: { bap: { phase: "quote", quote } },
      text: `Quote ${quote.quote_id}: ${moneyText(quote.price)} — ${quote.terms?.summary ?? ""} Expires ${quote.expires_at}.`,
    });
    transition(
      task,
      "inputRequired",
      `Binding quote issued: ${moneyText(quote.price)} total, expires ${quote.expires_at}. ` +
        "Show the user the exact quote and, only after explicit confirmation, send a follow-up message on this task " +
        "with data part {\"bap\":{\"action\":\"approve\",\"user_confirmed\":true,\"commitment_hash\":<quote hash>," +
        "\"approver\":{...},\"scope\":{...},\"payment_authorization\":{...},\"idempotency_key\":\"...\"}}.",
      {
        bap: {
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
    transition(task, "failed", err.message, { bap: { phase: "error", error: err.body ?? { message: err.message } } });
    return task;
  }
}

async function continueTask(task, message) {
  const payload = bapPayload(message);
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
        task.approval = await bapRequest("POST", `${actionsUrl}/approve`, approval);
      }
      if (payload.execute === false) {
        transition(task, "inputRequired", "Approval recorded (single-use, hash-bound). Send {\"bap\":{\"action\":\"execute\",\"idempotency_key\":\"...\"}} to execute.", {
          bap: { phase: "approved", approval_id: task.approval.approval_id, quote_id: task.quote.quote_id },
        });
        return task;
      }
      const idempotency_key = payload.idempotency_key ?? `a2a-${task.id}`;
      if (typeof idempotency_key !== "string" || idempotency_key.length < 8) fail('"idempotency_key" must be at least 8 characters.');
      transition(task, "working", "Approval recorded; executing idempotently…");
      const receipt = await bapRequest("POST", `${actionsUrl}/execute`, {
        quote_id: task.quote.quote_id,
        approval_id: task.approval.approval_id,
        idempotency_key,
      });
      if (!verifyBusinessDoc(receipt, discovery.signing_keys, { archival: true })) {
        transition(task, "failed", "Receipt signature does not verify against the business signing keys.", {
          bap: { phase: "verification_failed", receipt_id: receipt.receipt_id ?? null },
        });
        return task;
      }
      if (receipt.commitment_hash?.value !== task.quote.commitment_hash.value) {
        transition(task, "failed", "Receipt commitment_hash does not match the approved quote.", {
          bap: { phase: "verification_failed", receipt_id: receipt.receipt_id ?? null },
        });
        return task;
      }
      task.receipt = receipt;
      task.artifacts.push({
        name: "receipt",
        description: "Signed BAP receipt: outcome, amount charged, terms snapshot, dispute window/route. Proof of the exact approved deal.",
        data: { bap: { phase: "receipt", receipt } },
        text: `Receipt ${receipt.receipt_id}: ${receipt.outcome?.summary ?? receipt.status} Charged ${moneyText(receipt.amount_charged)}.`,
      });
      transition(task, "completed", `Executed. ${receipt.outcome?.summary ?? "Receipt issued."}`, {
        bap: {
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
        code.startsWith("bap.consent.") ||
        code.startsWith("bap.validation.") ||
        code.startsWith("bap.payment.");
      if (recoverable && !task.receipt) {
        transition(task, "inputRequired", `Approval/execution not completed: ${err.message}`, {
          bap: { phase: task.approval ? "approved" : "quote", error: err.body ?? { message: err.message } },
        });
      } else {
        transition(task, "failed", err.message, { bap: { phase: "error", error: err.body ?? { message: err.message } } });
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
    const { discovery, actionsUrl } = await business();
    const cancellation = await bapRequest("POST", `${actionsUrl}/cancel`, {
      receipt_id: task.receipt.receipt_id,
      idempotency_key: params?.metadata?.idempotency_key ?? `a2a-cancel-${task.id}`,
    });
    if (!verifyBusinessDoc(cancellation, discovery.signing_keys, { archival: true })) {
      fail("Cancellation receipt signature does not verify against the business signing keys.");
    }
    task.cancellation = cancellation;
    task.artifacts.push({
      name: "cancellation-receipt",
      description: "Signed BAP cancellation receipt (refund terms per the original quote).",
      data: { bap: { phase: "cancellation", receipt: cancellation } },
      text: `Cancellation receipt ${cancellation.receipt_id}: ${cancellation.outcome?.summary ?? cancellation.status}`,
    });
    transition(task, "canceled", "Order cancelled at the business; signed cancellation receipt attached.", {
      bap: { phase: "cancellation", receipt_id: cancellation.receipt_id },
    });
    return task;
  }
  if (TERMINAL.has(task.state)) fail(`Task ${task.id} is ${task.state} (terminal) and cannot be canceled.`);
  transition(task, "canceled", "Task canceled before execution; no approval was executed and any quote hold expires on its own.", {
    bap: { phase: "canceled_before_execution", quote_id: task.quote?.quote_id ?? null },
  });
  return task;
}

async function refreshTask(task) {
  if (!task.receipt || task.cancellation) return task;
  try {
    const { actionsUrl } = await business();
    const status = await bapRequest("GET", `${actionsUrl}/status/${encodeURIComponent(task.receipt.receipt_id)}`);
    task.statusData = { ...(task.statusData ?? {}), bap_status: status };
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
  if (op === "get") {
    const id = params?.id ?? params?.taskId;
    const task = tasks.get(id);
    if (!task) throw new RpcError(-32001, `Task not found: ${String(id)}`);
    await refreshTask(task);
    return dialect === "1.0" ? { task: renderTask(task, dialect) } : renderTask(task, dialect);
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
    return dialect === "1.0" ? { task: renderTask(task, dialect) } : renderTask(task, dialect);
  }
  // list
  const all = [...tasks.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  return { tasks: all.map((t) => renderTask(t, dialect)) };
}

// --- HTTP server ---------------------------------------------------------------

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(body) });
  res.end(body);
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
      return sendJson(res, 200, { ok: true, adapter: ADAPTER_NAME, version: ADAPTER_VERSION, bap_base_url: BASE_URL || null });
    }
    if (req.method === "GET" && (url.pathname === "/.well-known/agent-card.json" || url.pathname === "/.well-known/agent.json")) {
      try {
        return sendJson(res, 200, agentCard(await business()));
      } catch (err) {
        return sendJson(res, 502, { error: err.message, ...(err.body ? { bap_error: err.body } : {}) });
      }
    }
    if (req.method === "POST" && (url.pathname === "/a2a" || url.pathname === "/")) {
      let rpc;
      try {
        rpc = JSON.parse(await readBody(req));
      } catch (err) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id: null,
          error: { code: err instanceof RpcError ? err.code : -32700, message: err instanceof RpcError ? err.message : "Parse error: expected JSON-RPC 2.0." },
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

server.listen(PORT, () => {
  console.error(
    `[${ADAPTER_NAME}] A2A adapter on http://127.0.0.1:${PORT} (card: /.well-known/agent-card.json, JSON-RPC: POST /a2a); ` +
      `bridging BAP business at ${BASE_URL || "(BAP_BASE_URL not set)"}`,
  );
});
