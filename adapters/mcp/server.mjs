#!/usr/bin/env node
// Business Agent Protocol (BAP) -> Model Context Protocol (MCP) adapter.
//
// Zero dependencies: Node.js builtins only (global fetch, node:crypto).
// Requires Node >= 18.
//
//   BAP_BASE_URL=http://127.0.0.1:8787 node server.mjs
//
// Speaks MCP over stdio: newline-delimited JSON-RPC 2.0 on stdin/stdout.
// All diagnostics go to stderr; stdout carries protocol messages only.
//
// The adapter bridges one BAP business (BAP_BASE_URL) to any MCP host
// (Claude Desktop, Claude Code, other MCP clients). It fetches the
// business's signed discovery document (/.well-known/business-agent.json)
// and typed capabilities, and exposes the BAP lifecycle as MCP tools:
//
//   bap_discover            GET  /.well-known/business-agent.json
//   bap_list_capabilities   GET  endpoints.capabilities
//   bap_quote               POST endpoints.actions/quote
//   bap_approve             POST endpoints.actions/approve
//   bap_execute             POST endpoints.actions/execute
//   bap_receipt             GET  endpoints.actions/receipts/:id
//   bap_status              GET  endpoints.actions/status/:id
//   bap_cancel              POST endpoints.actions/cancel
//
// Approval safety: bap_approve NEVER auto-approves. The caller must supply
// the exact commitment_hash from a quote the user has seen, explicit
// approver fields, the consented scope, and user_confirmed: true. The
// adapter signs that approval with its own Ed25519 agent key (ephemeral
// per process; see README) and forwards it. An MCP host must gate
// bap_approve (and bap_cancel) behind a real user approval surface —
// a model deciding to call the tool is not user consent.
//
// Environment:
//   BAP_BASE_URL       (required) Base URL of the BAP business,
//                      e.g. http://127.0.0.1:8787 or https://studio.example
//   BAP_BEARER_TOKEN   (optional) Sent as Authorization: Bearer <token> on
//                      BAP requests (e.g. a PAP/OAuth session token).
//                      Never logged.
//   BAP_AGENT_KEY_ID   (optional) key_id for the adapter's approval
//                      signing key. Default "bap-mcp-adapter-1".
//   BAP_TIMEOUT_MS     (optional) Per-request timeout. Default 15000.
import { createInterface } from "node:readline";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";

const SERVER_NAME = "business-agent-protocol-mcp-adapter";
const SERVER_VERSION = "0.1.0";
const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION = "2025-03-26";

const BASE_URL = (process.env.BAP_BASE_URL ?? "").replace(/\/$/, "");
const BEARER_TOKEN = process.env.BAP_BEARER_TOKEN ?? "";
const TIMEOUT_MS = Number(process.env.BAP_TIMEOUT_MS ?? 15000);

// --- Adapter agent signing key (approval signatures) -----------------------
// Ephemeral per process, like the reference client. Production deployments
// should use a persistent platform key resolvable from the agent platform's
// own discovery document (spec/TRUST-AND-IDENTITY.md).
const agentKeyId = process.env.BAP_AGENT_KEY_ID ?? "bap-mcp-adapter-1";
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

// --- BAP HTTP bridge --------------------------------------------------------

class BapError extends Error {
  constructor(message, body) {
    super(message);
    this.body = body; // schema-shaped BAP error object, when the business sent one
  }
}

function requireBaseUrl() {
  if (!BASE_URL) {
    throw new BapError("BAP_BASE_URL environment variable is not set; the adapter does not know which BAP business to bridge.");
  }
  try {
    return new URL(BASE_URL);
  } catch {
    throw new BapError(`BAP_BASE_URL is not a valid URL: ${BASE_URL}`);
  }
}

/**
 * Resolve a discovery endpoint URL against the configured base.
 * Discovery documents carry canonical https endpoint URLs; when bridging a
 * local business (localhost base, e.g. the reference server) only the
 * pathname is meaningful, so it is mapped onto the base origin — the same
 * rule the reference client uses. For a remote base the endpoint URL is
 * used verbatim.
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
    // BAP errors are schema-shaped (schemas/error.schema.json), sent unwrapped.
    throw new BapError(json?.message ?? `BAP business returned HTTP ${res.status} for ${method} ${url}`, json);
  }
  return json;
}

async function discover() {
  const base = requireBaseUrl();
  return bapRequest("GET", `${base.origin}${base.pathname.replace(/\/$/, "")}/.well-known/business-agent.json`);
}

async function endpoints() {
  const discovery = await discover();
  const eps = discovery?.endpoints ?? {};
  if (!eps.capabilities || !eps.actions) {
    throw new BapError("Discovery document does not declare endpoints.capabilities and endpoints.actions.");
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
    name: "bap_discover",
    description:
      "Fetch the BAP business's signed discovery document (/.well-known/business-agent.json): identity, signing keys, endpoints, policies, conformance level. Call this first to learn who the business is.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async () => discover(),
  },
  {
    name: "bap_list_capabilities",
    description:
      "List the business's typed capabilities: action types with input/output JSON Schemas, pricing model, commitment and cancellation terms, approval requirement, data required, idempotency. Use a capability's input_schema to build bap_quote parameters.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
    handler: async () => {
      const { capabilitiesUrl } = await endpoints();
      return bapRequest("GET", capabilitiesUrl);
    },
  },
  {
    name: "bap_quote",
    description:
      "Request a signed, binding quote for a capability. The quote fixes exact price, terms, expiry, and a commitment_hash. Show the quote to the user; approval binds to its commitment_hash and cannot be reused for different terms.",
    inputSchema: {
      type: "object",
      properties: {
        capability_id: { type: "string", description: "Capability id from bap_list_capabilities, e.g. appointment.reserve." },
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
      const { actionsUrl } = await endpoints();
      return bapRequest("POST", `${actionsUrl}/quote`, { capability_id, parameters });
    },
  },
  {
    name: "bap_approve",
    description:
      "Record the user's approval of one exact quote. NEVER auto-approve: only call this after the user has seen the quote (price, terms, expiry) and explicitly confirmed on the host's approval surface. Requires the quote's exact commitment_hash, explicit approver fields, consented scope, and user_confirmed: true. The approval is single-use and bound to that hash.",
    inputSchema: {
      type: "object",
      properties: {
        quote_id: { type: "string", description: "quote_id from bap_quote." },
        capability_id: { type: "string", description: "capability_id from the quote." },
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
            "Optional payment authorization bound to the same commitment_hash and amount cap. Token references only — never raw card or bank credentials. Required by most businesses before bap_execute.",
          properties: {
            authorization_id: { type: "string" },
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
          "Refusing to approve: \"user_confirmed\" must be true. Show the user the exact quote (price, terms, expiry, commitment_hash) and only call bap_approve after explicit confirmation. This adapter never auto-approves.",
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
      let payment_authorization;
      if (args.payment_authorization !== undefined) {
        const payment = requireObject(args, "payment_authorization");
        const paymentHash = requireHash(payment, "commitment_hash");
        if (paymentHash.value !== commitment_hash.value) {
          fail("Payment authorization must be bound to the same commitment_hash as the approval.");
        }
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
      const approval = signDoc({
        approval_id: randomUUID(),
        quote_id,
        capability_id,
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
          // Same reference profile as reference/typescript/src/client.ts: the
          // approval schema has no agent-key field, so the adapter's signing
          // key travels in a namespaced extension for signature verification.
          "org.businessagentprotocol.reference": {
            agent_signing_key: {
              key_id: agentKeyId,
              algorithm: "Ed25519",
              public_key: agentPublicKeyB64Url,
              status: "active",
            },
          },
        },
      });
      const { actionsUrl } = await endpoints();
      return bapRequest("POST", `${actionsUrl}/approve`, approval);
    },
  },
  {
    name: "bap_execute",
    description:
      "Execute an approved quote. Idempotent: retrying with the same idempotency_key and payload returns the original signed receipt instead of double-executing. Returns the signed receipt (keep its receipt_id for status/cancel/dispute).",
    inputSchema: {
      type: "object",
      properties: {
        quote_id: { type: "string" },
        approval_id: { type: "string", description: "approval_id returned by bap_approve." },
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
      const { actionsUrl } = await endpoints();
      return bapRequest("POST", `${actionsUrl}/execute`, { quote_id, approval_id, idempotency_key });
    },
  },
  {
    name: "bap_receipt",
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
      const { actionsUrl } = await endpoints();
      return bapRequest("GET", `${actionsUrl}/receipts/${encodeURIComponent(receipt_id)}`);
    },
  },
  {
    name: "bap_status",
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
      const { actionsUrl } = await endpoints();
      return bapRequest("GET", `${actionsUrl}/status/${encodeURIComponent(receipt_id)}`);
    },
  },
  {
    name: "bap_cancel",
    description:
      "Cancel a completed execution by receipt_id, per the cancellation policy in the quote/receipt terms. Idempotent at the business. Only call after the user explicitly confirms the cancellation (user_confirmed: true). Returns a signed cancellation receipt.",
    inputSchema: {
      type: "object",
      properties: {
        receipt_id: { type: "string" },
        user_confirmed: {
          type: "boolean",
          const: true,
          description: "Must be true, and only set after the user explicitly confirmed cancelling this receipt.",
        },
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
      const { actionsUrl } = await endpoints();
      return bapRequest("POST", `${actionsUrl}/cancel`, {
        receipt_id,
        ...(args.idempotency_key ? { idempotency_key: String(args.idempotency_key) } : {}),
      });
    },
  },
];

const TOOL_BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]));

// --- MCP over stdio (newline-delimited JSON-RPC 2.0) ------------------------

function send(message) {
  process.stdout.write(JSON.stringify(message) + "\n");
}

function sendResult(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

function toolResult(value) {
  return {
    content: [{ type: "text", text: JSON.stringify(value, null, 2) }],
    structuredContent: value,
    isError: false,
  };
}

function toolError(err) {
  const body = err instanceof BapError && err.body ? err.body : { error: err?.message ?? String(err) };
  return {
    content: [{ type: "text", text: JSON.stringify(body, null, 2) }],
    structuredContent: body,
    isError: true,
  };
}

async function handle(message) {
  const { id, method, params } = message;
  const isNotification = id === undefined || id === null;

  switch (method) {
    case "initialize": {
      const requested = params?.protocolVersion;
      sendResult(id, {
        protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : DEFAULT_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions:
          "Bridges one Business Agent Protocol business. Flow: bap_discover -> bap_list_capabilities -> bap_quote -> show the user the exact quote -> bap_approve (only after explicit user confirmation; never auto-approve) -> bap_execute -> bap_receipt/bap_status. Approval binds to the quote's commitment_hash.",
      });
      return;
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return; // notifications: no response
    case "ping":
      if (!isNotification) sendResult(id, {});
      return;
    case "tools/list":
      sendResult(id, {
        tools: TOOLS.map(({ name, description, inputSchema, annotations }) => ({
          name,
          description,
          inputSchema,
          annotations,
        })),
      });
      return;
    case "tools/call": {
      const tool = TOOL_BY_NAME.get(params?.name);
      if (!tool) {
        sendError(id, -32602, `Unknown tool: ${String(params?.name)}`);
        return;
      }
      try {
        const value = await tool.handler(params?.arguments ?? {});
        sendResult(id, toolResult(value));
      } catch (err) {
        // Tool execution errors are results with isError, per MCP convention;
        // BAP error objects pass through unwrapped.
        sendResult(id, toolError(err));
      }
      return;
    }
    default:
      if (!isNotification) sendError(id, -32601, `Method not found: ${String(method)}`);
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    sendError(null, -32700, "Parse error: expected newline-delimited JSON-RPC 2.0.");
    return;
  }
  handle(message).catch((err) => {
    console.error(`[${SERVER_NAME}] unhandled error:`, err);
    if (message?.id !== undefined && message?.id !== null) {
      sendError(message.id, -32603, `Internal error: ${err?.message ?? String(err)}`);
    }
  });
});

console.error(
  `[${SERVER_NAME}] stdio MCP server ready; bridging BAP business at ${BASE_URL || "(BAP_BASE_URL not set)"}`,
);
