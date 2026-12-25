#!/usr/bin/env node
// Merchant Agent Protocol -> Model Context Protocol (MCP) adapter,
// Streamable HTTP transport (the remote-host binding).
//
// Zero dependencies: Node.js builtins only. Requires Node >= 18.
//
//   MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8787 node http-server.mjs
//   # MCP endpoint: POST http://127.0.0.1:8796/mcp
//
// This is the same adapter as server.mjs (stdio) — same 8 Merchant Agent Protocol tools,
// same discovery verification, endpoint-origin containment, and
// never-auto-approve approval safety, imported from ./server.mjs —
// served over the MCP Streamable HTTP transport (protocol revisions
// 2025-03-26 and 2025-06-18) so a remote MCP host can connect by URL
// instead of launching a local process:
//
//   POST   /mcp     JSON-RPC 2.0: initialize, ping, tools/list,
//                   tools/call, notifications/* (202, no body).
//                   Responses are a single application/json body, or a
//                   one-event text/event-stream body when the client
//                   accepts SSE but not JSON. initialize assigns an
//                   Mcp-Session-Id response header; the client must
//                   send it back on every subsequent request (400 if
//                   missing, 404 if unknown/expired — re-initialize),
//                   and DELETE /mcp terminates the session.
//   GET    /mcp     405: this server offers no server-initiated SSE
//                   stream (tools only, listChanged: false, no
//                   sampling/elicitation/roots requests), which the
//                   transport explicitly allows a server to decline.
//   DELETE /mcp     Terminate the Mcp-Session-Id session (204).
//   GET    /health  Unauthenticated liveness only.
//
// Approval safety is unchanged and transport-independent: merchant_agent_protocol_approve
// NEVER auto-approves (exact commitment_hash + explicit approver +
// consented scope + user_confirmed: true, or refusal before anything
// is signed), and merchant_agent_protocol_execute without a recorded approval_id fails at
// the business. The MCP host must still gate merchant_agent_protocol_approve/merchant_agent_protocol_cancel
// behind a real user approval surface; user_confirmed is a guardrail,
// not proof of consent (see README, spec/APPROVAL-UX.md).
//
// Trust model: one adapter process bridges ONE Merchant Agent Protocol business for ONE
// trusted host/tenant. MCP sessions are protocol sessions, not tenant
// isolation — tool state (stored quotes/approvers, the ephemeral agent
// signing key) is process-global, exactly as in the stdio adapter.
// Do not expose one process to mutually distrusting clients.
//
// Environment:
//   MERCHANT_AGENT_PROTOCOL_BASE_URL         (required) Base URL of the Merchant Agent Protocol business (see
//                        server.mjs; https required unless loopback,
//                        discovery endpoints same-origin contained).
//   HOST                 (optional) Listen host. Default 127.0.0.1
//                        (loopback only). Set explicitly (e.g. 0.0.0.0)
//                        to expose beyond this machine — and set
//                        MCP_AUTH_TOKEN and put TLS in front when you do.
//   PORT                 (optional) Listen port. Default 8796.
//   MCP_AUTH_TOKEN       (optional) If set, /mcp requires
//                        `Authorization: Bearer <token>` (constant-time
//                        compared; never logged). This is a static
//                        shared secret, NOT the MCP OAuth 2.1 resource
//                        -server flow — deployments needing per-user
//                        OAuth must terminate that in a gateway in
//                        front and forward only authenticated calls.
//   MCP_ALLOWED_ORIGINS  (optional) Comma-separated exact Origin values
//                        additionally allowed (e.g. a browser MCP
//                        client's origin). By default an Origin header,
//                        when present, must be same-host with Host, or
//                        loopback-to-loopback (local inspector); any
//                        other Origin is refused 403 (DNS-rebinding
//                        guard). Requests with no Origin (typical
//                        server-to-server MCP hosts) are accepted.
//                        No CORS headers are emitted: cross-origin
//                        browser access is not granted by this server.
//   MCP_SESSION_TTL_MS   (optional) Idle session lifetime. Default
//                        1800000 (30 min). Expired/unknown session ids
//                        get 404 so the client re-initializes.
//   MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN / MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID / MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS
//                        As in server.mjs.
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { handleMessage, SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS } from "./server.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../../identity/strict-json.mjs";

// Streamable HTTP exists in 2025-03-26+; 2024-11-05 used the separate
// HTTP+SSE endpoint pair, which this adapter does not implement. A
// client asking for it (or anything unknown) is negotiated to the
// newest version below and may disconnect if it cannot speak it.
const HTTP_PROTOCOL_VERSIONS = SUPPORTED_PROTOCOL_VERSIONS.filter((v) => v >= "2025-03-26");

const HOST = process.env.HOST?.trim() || "127.0.0.1";
const PORT = Number(process.env.PORT ?? 8796);
const AUTH_TOKEN = process.env.MCP_AUTH_TOKEN ?? "";
const ALLOWED_ORIGINS = new Set(
  (process.env.MCP_ALLOWED_ORIGINS ?? "").split(",").map((o) => o.trim()).filter(Boolean),
);
const SESSION_TTL_MS = Number(process.env.MCP_SESSION_TTL_MS ?? 30 * 60 * 1000);
const MAX_BODY_BYTES = 256 * 1024;
const MAX_SESSIONS = 256;

if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) {
  console.error(`[${SERVER_NAME}] PORT must be an integer 0-65535 (got ${process.env.PORT}).`);
  process.exit(1);
}
if (!Number.isFinite(SESSION_TTL_MS) || SESSION_TTL_MS <= 0) {
  console.error(`[${SERVER_NAME}] MCP_SESSION_TTL_MS must be a positive number.`);
  process.exit(1);
}

/** Exact loopback hosts only (cycle 23): localhost, 127.0.0.1, ::1.
 * *.localhost / other 127.0.0.0/8 spellings are not loopback for the
 * DNS-rebinding Origin/Host guard or the no-token bind warning. */
function isLoopbackHost(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function isAuthorized(req) {
  if (!AUTH_TOKEN) return true;
  const presented = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? "")?.[1] ?? "";
  // Hash both sides so timingSafeEqual always compares equal lengths.
  const a = createHash("sha256").update(presented).digest();
  const b = createHash("sha256").update(AUTH_TOKEN).digest();
  return timingSafeEqual(a, b);
}

/**
 * DNS-rebinding guard (MCP Streamable HTTP security requirements):
 * validate the Origin header on every connection. Absent Origin is the
 * normal server-to-server MCP host case. A present Origin must be
 * explicitly allowlisted, same-host with the Host header, or
 * loopback-to-loopback (a local browser inspector on another port).
 * When bound to loopback, the Host header itself must also be
 * loopback, so a rebound public hostname cannot reach the adapter
 * even from a client that sends no Origin.
 */
function originAllowed(req) {
  const hostHeader = String(req.headers.host ?? "");
  let hostHostname = "";
  try {
    hostHostname = new URL(`http://${hostHeader}`).hostname;
  } catch {
    return false;
  }
  if (isLoopbackHost(HOST) && !isLoopbackHost(hostHostname)) return false;

  const origin = req.headers.origin;
  if (origin === undefined) return true;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false; // includes the opaque Origin: null
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.host.toLowerCase() === hostHeader.toLowerCase()) return true;
  return isLoopbackHost(parsed.hostname) && isLoopbackHost(hostHostname);
}

// --- Sessions ---------------------------------------------------------------
// sessionId -> { protocolVersion, createdAt, lastSeenAt }
const sessions = new Map();

function pruneSessions(now = Date.now()) {
  for (const [id, session] of sessions) {
    if (now - session.lastSeenAt > SESSION_TTL_MS) sessions.delete(id);
  }
}

function liveSession(id) {
  if (!id) return undefined;
  const session = sessions.get(id);
  if (!session) return undefined;
  if (Date.now() - session.lastSeenAt > SESSION_TTL_MS) {
    sessions.delete(id);
    return undefined;
  }
  session.lastSeenAt = Date.now();
  return session;
}

// --- HTTP plumbing ----------------------------------------------------------

function sendJson(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function sendRpcError(res, status, id, code, message, headers = {}) {
  return sendJson(res, status, { jsonrpc: "2.0", id: id ?? null, error: { code, message } }, headers);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      const err = new Error(`Request body exceeds ${MAX_BODY_BYTES} bytes.`);
      err.status = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Does an Accept header permit `type` (exact, type/*, or *​/*)? */
function accepts(req, type) {
  const header = req.headers.accept;
  if (!header) return true; // absent Accept means any type is acceptable
  const [wantType] = type.split("/");
  return header.split(",").some((part) => {
    const media = part.split(";")[0].trim().toLowerCase();
    return media === type || media === `${wantType}/*` || media === "*/*";
  });
}

async function handlePost(req, res) {
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return sendRpcError(res, 415, null, -32600, "Content-Type must be application/json.");
  }
  const wantsJson = accepts(req, "application/json");
  const wantsSse = accepts(req, "text/event-stream");
  if (!wantsJson && !wantsSse) {
    return sendRpcError(
      res, 406, null, -32600,
      "Accept must include application/json and/or text/event-stream.",
    );
  }

  let message;
  try {
    message = parseJsonStrict(await readBody(req));
  } catch (err) {
    if (err?.status === 413) return sendRpcError(res, 413, null, -32600, err.message);
    return sendRpcError(res, 400, null, -32700, isDuplicateJsonKeyError(err)
      ? "Parse error: duplicate JSON object keys are rejected (merchant-agent-protocol.validation.duplicate_keys)."
      : "Parse error: expected a JSON-RPC 2.0 message.");
  }
  if (Array.isArray(message)) {
    // JSON-RPC batching was removed from MCP in 2025-06-18 and this
    // transport never implemented it; say so instead of guessing.
    return sendRpcError(res, 400, null, -32600, "Invalid Request: JSON-RPC batching is not supported; send one message per POST.");
  }
  if (!message || typeof message !== "object") {
    return sendRpcError(res, 400, null, -32600, "Invalid Request: expected a JSON-RPC 2.0 object.");
  }

  const sessionId = req.headers["mcp-session-id"];
  const isResponse = message.method === undefined && ("result" in message || "error" in message);
  const isNotification = typeof message.method === "string" && !("id" in message);

  if (isResponse || isNotification) {
    // Client notifications and responses to server requests (this
    // server sends none) are accepted with 202 and no body — but only
    // inside a live session, so stray posts cannot probe the adapter.
    if (!sessionId) return sendRpcError(res, 400, null, -32600, "Missing Mcp-Session-Id header; initialize first.");
    if (!liveSession(sessionId)) return sendRpcError(res, 404, null, -32600, "Unknown or expired Mcp-Session-Id; re-initialize.");
    if (typeof message.method === "string") {
      await handleMessage(message, { supportedVersions: HTTP_PROTOCOL_VERSIONS }).catch(() => null);
    }
    res.writeHead(202);
    return res.end();
  }

  if (typeof message.method !== "string" || message.jsonrpc !== "2.0" || !("id" in message)) {
    return sendRpcError(res, 400, message.id ?? null, -32600, "Invalid Request: expected {jsonrpc:\"2.0\", id, method, params}.");
  }
  if (typeof message.id !== "string" && typeof message.id !== "number") {
    return sendRpcError(res, 400, null, -32600, "Invalid Request: id must be a string or number.");
  }

  const respond = (response, headers = {}) => {
    if (wantsJson) return sendJson(res, 200, response, headers);
    // Client accepts SSE but not JSON: one SSE event carrying the
    // response, then close (no further server messages follow).
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", ...headers });
    return res.end(`event: message\ndata: ${JSON.stringify(response)}\n\n`);
  };

  if (message.method === "initialize") {
    if (sessionId && liveSession(sessionId)) {
      return sendRpcError(res, 400, message.id, -32600, "Already initialized: this Mcp-Session-Id has a live session; DELETE /mcp or omit the header to start a new one.");
    }
    const requested = message.params?.protocolVersion;
    if (typeof requested !== "string" || !message.params?.capabilities || typeof message.params.capabilities !== "object"
        || typeof message.params?.clientInfo?.name !== "string") {
      return sendRpcError(res, 400, message.id, -32602, "Invalid params: initialize requires protocolVersion, capabilities, and clientInfo.name.");
    }
    pruneSessions();
    if (sessions.size >= MAX_SESSIONS) {
      return sendRpcError(res, 503, message.id, -32603, "Too many live MCP sessions; retry after a session expires or is terminated.");
    }
    const response = await handleMessage(message, { supportedVersions: HTTP_PROTOCOL_VERSIONS });
    const newSessionId = randomUUID();
    sessions.set(newSessionId, {
      protocolVersion: response.result.protocolVersion,
      createdAt: Date.now(),
      lastSeenAt: Date.now(),
    });
    return respond(response, { "mcp-session-id": newSessionId });
  }

  // Every non-initialize request rides a session (transport requirement).
  if (!sessionId) {
    return sendRpcError(res, 400, message.id, -32600, "Missing Mcp-Session-Id header; initialize first.");
  }
  const session = liveSession(sessionId);
  if (!session) {
    return sendRpcError(res, 404, message.id, -32600, "Unknown or expired Mcp-Session-Id; re-initialize.");
  }
  // 2025-06-18: clients send MCP-Protocol-Version on every request
  // after initialize. Absent means assume 2025-03-26 (back-compat), so
  // only a present-but-wrong value is refused.
  const versionHeader = req.headers["mcp-protocol-version"];
  if (versionHeader !== undefined
      && (!HTTP_PROTOCOL_VERSIONS.includes(versionHeader) || versionHeader !== session.protocolVersion)) {
    return sendRpcError(
      res, 400, message.id, -32600,
      `Unsupported MCP-Protocol-Version: ${String(versionHeader)} (session negotiated ${session.protocolVersion}).`,
    );
  }

  const response = await handleMessage(message, { supportedVersions: HTTP_PROTOCOL_VERSIONS });
  return respond(response);
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  try {
    if (req.method === "GET" && url.pathname === "/health") {
      // Unauthenticated liveness only: no business/session details.
      return sendJson(res, 200, { ok: true, adapter: SERVER_NAME, version: SERVER_VERSION, transport: "streamable-http" });
    }
    if (url.pathname !== "/mcp") {
      return sendJson(res, 404, { error: `Not found: ${req.method} ${url.pathname}. The MCP endpoint is POST /mcp.` });
    }
    if (!originAllowed(req)) {
      return sendRpcError(res, 403, null, -32600, "Forbidden: Origin/Host validation failed (DNS-rebinding guard).");
    }
    if (!isAuthorized(req)) {
      return sendJson(
        res, 401,
        { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Unauthorized: this MCP adapter requires an Authorization: Bearer <MCP_AUTH_TOKEN> header." } },
        { "www-authenticate": "Bearer" },
      );
    }
    if (req.method === "POST") return await handlePost(req, res);
    if (req.method === "GET") {
      // No server-initiated SSE stream is offered (see header comment).
      return sendRpcError(res, 405, null, -32601, "Method Not Allowed: this server offers no GET SSE stream; POST JSON-RPC to /mcp.", { allow: "POST, DELETE" });
    }
    if (req.method === "DELETE") {
      const sessionId = req.headers["mcp-session-id"];
      if (!sessionId) return sendRpcError(res, 400, null, -32600, "Missing Mcp-Session-Id header.");
      if (!liveSession(sessionId)) return sendRpcError(res, 404, null, -32600, "Unknown or expired Mcp-Session-Id.");
      sessions.delete(sessionId);
      res.writeHead(204);
      return res.end();
    }
    return sendRpcError(res, 405, null, -32601, `Method Not Allowed: ${req.method} /mcp.`, { allow: "POST, DELETE" });
  } catch (err) {
    console.error(`[${SERVER_NAME}] unhandled error:`, err);
    if (!res.headersSent) return sendRpcError(res, 500, null, -32603, `Internal error: ${err?.message ?? String(err)}`);
    return res.end();
  }
});

if (!isLoopbackHost(HOST) && !AUTH_TOKEN) {
  console.error(
    `[${SERVER_NAME}] WARNING: HOST=${HOST} exposes this MCP adapter beyond loopback with no MCP_AUTH_TOKEN set; ` +
      "anyone who can reach it can drive quote/approve/execute for the bridged business. " +
      "Set MCP_AUTH_TOKEN (and put TLS in front) before exposing it.",
  );
}

server.listen(PORT, HOST, () => {
  const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
  const address = server.address();
  console.error(
    `[${SERVER_NAME}] Streamable HTTP MCP server on http://${displayHost}:${address.port}/mcp ` +
      `(protocol ${HTTP_PROTOCOL_VERSIONS.join(", ")}${AUTH_TOKEN ? ", bearer token required" : ""}); ` +
      `bridging Merchant Agent Protocol business at ${process.env.MERCHANT_AGENT_PROTOCOL_BASE_URL || "(MERCHANT_AGENT_PROTOCOL_BASE_URL not set)"}`,
  );
});
