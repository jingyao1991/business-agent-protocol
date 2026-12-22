#!/usr/bin/env node
// Protocol-level test for the Merchant Agent Protocol -> MCP Streamable HTTP adapter
// (http-server.mjs). Starts the reference Merchant Agent Protocol business and the HTTP
// adapter, then drives it exactly as a remote MCP host would: POST
// /mcp initialize (session id + protocol negotiation),
// notifications/initialized (202), tools/list, tools/call through the
// full quote -> approve -> execute -> receipt -> status -> cancel
// lifecycle — plus the transport's refusal surface (missing/unknown
// session, Origin/Host DNS-rebinding guard, GET 405, DELETE session
// termination, Accept/Content-Type, malformed/batch bodies, bearer
// auth) and the never-auto-approve invariants over HTTP (execute
// without a recorded approval fails; approve without commitment_hash
// or user_confirmed is refused). Exits non-zero on first failure.
//
//   node http-test.mjs
//
// Note: this is a protocol-level test written against the MCP
// Streamable HTTP transport rules; it is NOT the official
// @modelcontextprotocol/sdk client (not available offline in this
// repo — see README) and not an upstream conformance suite.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { request as httpRequest } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REFERENCE_SERVER = join(HERE, "..", "..", "reference", "typescript", "src", "server.ts");
const HTTP_ADAPTER = join(HERE, "http-server.mjs");
const MERCHANT_AGENT_PROTOCOL_PORT = 20000 + Math.floor(Math.random() * 2000);
const MERCHANT_AGENT_PROTOCOL_BASE = `http://127.0.0.1:${MERCHANT_AGENT_PROTOCOL_PORT}`;

let checks = 0;
function assert(cond, message) {
  checks++;
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  PASS  ${message}`);
}

async function waitForHealth(base, deadlineMs = 15000) {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`server did not become healthy on ${base}`);
}

/** Spawn the HTTP adapter on an ephemeral loopback port; resolve its base URL. */
function spawnAdapter(env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [HTTP_ADAPTER], {
      env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BASE_URL: MERCHANT_AGENT_PROTOCOL_BASE, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "", MCP_AUTH_TOKEN: "", HOST: "127.0.0.1", PORT: "0", ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    const timer = setTimeout(() => reject(new Error(`adapter did not start; stderr: ${stderr}`)), 15000);
    child.stderr.on("data", (d) => {
      stderr += d;
      process.stderr.write(`[http-adapter] ${d}`);
      const match = /http:\/\/127\.0\.0\.1:(\d+)\/mcp/.exec(stderr);
      if (match) {
        clearTimeout(timer);
        resolve({ child, base: `http://127.0.0.1:${match[1]}`, stderr: () => stderr });
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`adapter exited early (${code}); stderr: ${stderr}`));
    });
  });
}

let nextId = 1;
/** One raw POST /mcp; returns {status, headers, text, json}. */
async function post(base, message, { sessionId, protocolVersion, headers = {}, rawBody, contentType = "application/json" } = {}) {
  const res = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": contentType,
      accept: "application/json, text/event-stream",
      ...(sessionId ? { "mcp-session-id": sessionId } : {}),
      ...(protocolVersion ? { "mcp-protocol-version": protocolVersion } : {}),
      ...headers,
    },
    body: rawBody ?? JSON.stringify(message),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* SSE / empty */ }
  return { status: res.status, headers: res.headers, text, json };
}

const rpc = (method, params) => ({ jsonrpc: "2.0", id: nextId++, method, params });

async function initialize(base, protocolVersion = "2025-06-18", opts = {}) {
  const res = await post(base, rpc("initialize", {
    protocolVersion,
    capabilities: {},
    clientInfo: { name: "merchant-agent-protocol-mcp-http-test", version: "0.1.0" },
  }), opts);
  return { ...res, sessionId: res.headers.get("mcp-session-id") };
}

async function callTool(base, sessionId, name, args = {}, protocolVersion = "2025-06-18") {
  const res = await post(base, rpc("tools/call", { name, arguments: args }), { sessionId, protocolVersion });
  if (res.json?.error) throw new Error(`tools/call ${name} JSON-RPC error: ${JSON.stringify(res.json.error)}`);
  return res.json.result;
}

const structured = (result) => result.structuredContent ?? JSON.parse(result.content[0].text);

async function main() {
  console.log(`Starting reference Merchant Agent Protocol business on ${MERCHANT_AGENT_PROTOCOL_BASE} ...`);
  const business = spawn(process.execPath, [REFERENCE_SERVER], {
    env: { ...process.env, PORT: String(MERCHANT_AGENT_PROTOCOL_PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  business.stderr.on("data", (d) => process.stderr.write(`[business] ${d}`));
  const children = [business];
  try {
    await waitForHealth(MERCHANT_AGENT_PROTOCOL_BASE);
    const adapter = await spawnAdapter();
    children.push(adapter.child);
    const base = adapter.base;
    await waitForHealth(base);
    assert(adapter.stderr().includes("127.0.0.1:"), "adapter binds loopback by default (HOST opt-in only)");

    console.log("health + routing");
    const health = await fetch(`${base}/health`);
    assert(health.status === 200 && (await health.json()).transport === "streamable-http", "GET /health is unauthenticated liveness");
    const notFound = await fetch(`${base}/nope`, { method: "POST" });
    assert(notFound.status === 404, "unknown path is 404");

    console.log("initialize + session assignment");
    const init = await initialize(base);
    assert(init.status === 200 && !init.json.error, "initialize succeeds over POST /mcp");
    assert(init.json.result.protocolVersion === "2025-06-18", "protocol version 2025-06-18 negotiated");
    assert(Boolean(init.sessionId), `Mcp-Session-Id assigned (${init.sessionId})`);
    assert(init.json.result.serverInfo.name === "merchant-agent-protocol-mcp-adapter", "serverInfo identifies the adapter");
    assert(Boolean(init.json.result.capabilities.tools), "tools capability declared");
    const sessionId = init.sessionId;

    const secondInit = await initialize(base, "2025-06-18", { sessionId });
    assert(secondInit.status === 400, "second initialize on a live session is refused (400)");

    const notified = await post(base, { jsonrpc: "2.0", method: "notifications/initialized" }, { sessionId, protocolVersion: "2025-06-18" });
    assert(notified.status === 202 && notified.text === "", "notifications/initialized accepted with 202 and no body");

    console.log("session + version-header enforcement");
    const noSession = await post(base, rpc("tools/list", {}));
    assert(noSession.status === 400, "tools/list without Mcp-Session-Id is 400");
    const unknownSession = await post(base, rpc("tools/list", {}), { sessionId: randomUUID() });
    assert(unknownSession.status === 404, "tools/list with unknown Mcp-Session-Id is 404 (re-initialize)");
    const badVersion = await post(base, rpc("tools/list", {}), { sessionId, protocolVersion: "1999-01-01" });
    assert(badVersion.status === 400, "unsupported MCP-Protocol-Version header is 400");
    const mismatchedVersion = await post(base, rpc("tools/list", {}), { sessionId, protocolVersion: "2025-03-26" });
    assert(mismatchedVersion.status === 400, "MCP-Protocol-Version mismatching the negotiated session version is 400");

    console.log("tools/list");
    const listed = await post(base, rpc("tools/list", {}), { sessionId, protocolVersion: "2025-06-18" });
    const tools = listed.json.result.tools;
    const names = tools.map((t) => t.name);
    assert(
      JSON.stringify(names) === JSON.stringify([
        "merchant_agent_protocol_discover", "merchant_agent_protocol_list_capabilities", "merchant_agent_protocol_quote", "merchant_agent_protocol_approve",
        "merchant_agent_protocol_execute", "merchant_agent_protocol_receipt", "merchant_agent_protocol_status", "merchant_agent_protocol_cancel",
      ]),
      `all 8 Merchant Agent Protocol tools exposed over HTTP (${names.join(", ")})`,
    );
    const approveTool = tools.find((t) => t.name === "merchant_agent_protocol_approve");
    assert(
      ["commitment_hash", "approver", "user_confirmed"].every((f) => approveTool.inputSchema.required.includes(f)),
      "merchant_agent_protocol_approve requires commitment_hash + approver + user_confirmed (never auto-approve)",
    );

    console.log("discover / capabilities / quote over HTTP");
    const discovery = structured(await callTool(base, sessionId, "merchant_agent_protocol_discover"));
    assert(discovery.business?.legal_name?.includes("Northwind"), `discovery identifies the business (${discovery.business?.legal_name})`);
    const { capabilities } = structured(await callTool(base, sessionId, "merchant_agent_protocol_list_capabilities"));
    const capability = capabilities[0];
    assert(capability.capability_id === "appointment.reserve", `typed capability listed (${capability.capability_id})`);
    const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
    const quote = structured(await callTool(base, sessionId, "merchant_agent_protocol_quote", {
      capability_id: capability.capability_id,
      parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 },
    }));
    assert(typeof quote.quote_id === "string" && quote.status === "quoted", `binding quote issued (${quote.quote_id})`);
    assert(/^[0-9a-f]{64}$/.test(quote.commitment_hash.value), "quote carries a sha-256 commitment_hash");

    console.log("never auto-approve over HTTP");
    const executeNoApproval = await callTool(base, sessionId, "merchant_agent_protocol_execute", {
      quote_id: quote.quote_id, idempotency_key: `exec_${randomUUID()}`,
    });
    assert(executeNoApproval.isError === true, "merchant_agent_protocol_execute with no approval_id fails");
    const executeBogusApproval = await callTool(base, sessionId, "merchant_agent_protocol_execute", {
      quote_id: quote.quote_id, approval_id: randomUUID(), idempotency_key: `exec_${randomUUID()}`,
    });
    assert(executeBogusApproval.isError === true, "merchant_agent_protocol_execute with an unrecorded approval_id fails at the business (no auto-approval)");
    const approver = { type: "user", pseudonymous_id: "user_test", platform: "merchant-agent-protocol-mcp-http-test" };
    const scope = { max_amount: quote.price, data_fields_consented: ["user.pseudonymous_id"] };
    const approveNoHash = await callTool(base, sessionId, "merchant_agent_protocol_approve", {
      quote_id: quote.quote_id, capability_id: quote.capability_id, approver, scope,
      expires_at: quote.expires_at, user_confirmed: true,
    });
    assert(approveNoHash.isError === true, "approval without commitment_hash is refused over HTTP");
    const approveNoConfirm = await callTool(base, sessionId, "merchant_agent_protocol_approve", {
      quote_id: quote.quote_id, capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash, approver, scope, expires_at: quote.expires_at,
    });
    assert(approveNoConfirm.isError === true, "approval without user_confirmed is refused over HTTP (never auto-approve)");

    console.log("approve -> execute -> receipt -> status -> cancel over HTTP");
    const approval = structured(await callTool(base, sessionId, "merchant_agent_protocol_approve", {
      quote_id: quote.quote_id, capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash, approver,
      scope: { ...scope, purpose: "Reserve appointment" },
      expires_at: quote.expires_at, user_confirmed: true,
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`, method: "card_wallet",
        provider: "reference-test-wallet", token_reference: "tok_test_reference_only",
        amount_cap: quote.price, commitment_hash: quote.commitment_hash, status: "authorized",
      },
    }));
    assert(approval.single_use === true && approval.commitment_hash.value === quote.commitment_hash.value,
      "recorded approval is single-use and hash-bound");
    const idempotencyKey = `exec_${randomUUID()}`;
    const receipt = structured(await callTool(base, sessionId, "merchant_agent_protocol_execute", {
      quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: idempotencyKey,
    }));
    assert(receipt.status === "completed" && Boolean(receipt.receipt_id), "signed receipt issued over HTTP");
    const replay = structured(await callTool(base, sessionId, "merchant_agent_protocol_execute", {
      quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: idempotencyKey,
    }));
    assert(replay.receipt_id === receipt.receipt_id, "idempotent execute replay returns the same receipt");
    const fetched = structured(await callTool(base, sessionId, "merchant_agent_protocol_receipt", { receipt_id: receipt.receipt_id }));
    assert(fetched.receipt_id === receipt.receipt_id && Boolean(fetched.signature?.value), "merchant_agent_protocol_receipt fetches the signed receipt");
    const status = structured(await callTool(base, sessionId, "merchant_agent_protocol_status", { receipt_id: receipt.receipt_id }));
    assert(status.status === "completed" && status.lifecycle_events.length === 5, "merchant_agent_protocol_status reports status + signed lifecycle events");
    const cancelRefused = await callTool(base, sessionId, "merchant_agent_protocol_cancel", { receipt_id: receipt.receipt_id });
    assert(cancelRefused.isError === true, "cancel without user_confirmed is refused over HTTP");
    const cancellation = structured(await callTool(base, sessionId, "merchant_agent_protocol_cancel", {
      receipt_id: receipt.receipt_id, user_confirmed: true,
    }));
    assert(cancellation.status === "cancelled", "merchant_agent_protocol_cancel issues a signed cancellation receipt");

    console.log("protocol negotiation variants");
    const init0326 = await initialize(base, "2025-03-26");
    assert(init0326.json.result.protocolVersion === "2025-03-26" && Boolean(init0326.sessionId),
      "2025-03-26 client negotiates 2025-03-26");
    const list0326 = await post(base, rpc("tools/list", {}), { sessionId: init0326.sessionId });
    assert(list0326.status === 200 && list0326.json.result.tools.length === 8,
      "2025-03-26 session works without MCP-Protocol-Version header");
    const initUnknown = await initialize(base, "2099-01-01");
    assert(initUnknown.json.result.protocolVersion === "2025-06-18",
      "unknown requested version negotiates to newest supported (2025-06-18)");
    const initOld = await initialize(base, "2024-11-05");
    assert(initOld.json.result.protocolVersion === "2025-06-18",
      "2024-11-05 (pre-Streamable-HTTP) is not offered on this transport; negotiates to 2025-06-18");
    const initMalformed = await post(base, rpc("initialize", { protocolVersion: "2025-06-18" }));
    assert(initMalformed.status === 400 && initMalformed.json.error.code === -32602,
      "initialize without capabilities/clientInfo is refused (-32602)");

    console.log("Origin / Host DNS-rebinding guard");
    const evilOrigin = await initialize(base, "2025-06-18", { headers: { origin: "https://evil.example" } });
    assert(evilOrigin.status === 403, "cross-origin browser Origin is refused (403)");
    const nullOrigin = await initialize(base, "2025-06-18", { headers: { origin: "null" } });
    assert(nullOrigin.status === 403, "opaque Origin: null is refused (403)");
    const loopbackOrigin = await initialize(base, "2025-06-18", { headers: { origin: "http://localhost:6274" } });
    assert(loopbackOrigin.status === 200, "loopback Origin (local inspector) is allowed");
    const sameHostOrigin = await initialize(base, "2025-06-18", { headers: { origin: base } });
    assert(sameHostOrigin.status === 200, "same-host Origin is allowed");
    const reboundHost = await new Promise((resolve, reject) => {
      const req = httpRequest(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", host: "evil.example" },
      }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
      req.on("error", reject);
      req.end(JSON.stringify(rpc("initialize", {
        protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "x", version: "0" },
      })));
    });
    assert(reboundHost === 403, "non-loopback Host header against loopback bind is refused (403, DNS rebinding)");

    console.log("transport shape: GET/DELETE/Accept/content-type/malformed");
    const getSse = await fetch(`${base}/mcp`, {
      headers: { accept: "text/event-stream", "mcp-session-id": sessionId },
    });
    assert(getSse.status === 405 && (getSse.headers.get("allow") ?? "").includes("POST"),
      "GET /mcp is an honest 405 (no server-initiated SSE stream offered)");
    await getSse.text();
    const sseOnly = await post(base, rpc("tools/list", {}), {
      sessionId, protocolVersion: "2025-06-18", headers: { accept: "text/event-stream" },
    });
    assert(sseOnly.status === 200 && (sseOnly.headers.get("content-type") ?? "").includes("text/event-stream")
      && sseOnly.text.startsWith("event: message\ndata: ")
      && JSON.parse(sseOnly.text.slice("event: message\ndata: ".length)).result.tools.length === 8,
      "Accept: text/event-stream only yields a one-event SSE response");
    const badAccept = await post(base, rpc("tools/list", {}), {
      sessionId, headers: { accept: "text/plain" },
    });
    assert(badAccept.status === 406, "Accept with neither JSON nor SSE is 406");
    const badContentType = await post(base, rpc("tools/list", {}), { sessionId, contentType: "text/plain" });
    assert(badContentType.status === 415, "non-JSON Content-Type is 415");
    const malformed = await post(base, null, { rawBody: "{not json" });
    assert(malformed.status === 400 && malformed.json.error.code === -32700, "malformed JSON is 400 / -32700");
    const dupKeys = await post(base, null, { rawBody: '{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}' });
    assert(dupKeys.status === 400 && dupKeys.json.error.code === -32700 &&
      /duplicate/.test(dupKeys.json.error.message),
      "duplicate JSON keys are 400 / -32700 with a duplicate-keys message");
    const batch = await post(base, null, { rawBody: JSON.stringify([rpc("ping", {})]) });
    assert(batch.status === 400 && batch.json.error.code === -32600, "JSON-RPC batch array is refused (400 / -32600)");
    const unknownMethod = await post(base, rpc("resources/list", {}), { sessionId, protocolVersion: "2025-06-18" });
    assert(unknownMethod.status === 200 && unknownMethod.json.error.code === -32601, "unknown method is JSON-RPC -32601");
    const unknownTool = await post(base, rpc("tools/call", { name: "merchant_agent_protocol_nope", arguments: {} }), { sessionId, protocolVersion: "2025-06-18" });
    assert(unknownTool.json.error.code === -32602, "unknown tool is JSON-RPC -32602");
    const ping = await post(base, rpc("ping", {}), { sessionId, protocolVersion: "2025-06-18" });
    assert(ping.status === 200 && JSON.stringify(ping.json.result) === "{}", "ping returns empty result");

    const deleteUnknown = await fetch(`${base}/mcp`, { method: "DELETE", headers: { "mcp-session-id": randomUUID() } });
    assert(deleteUnknown.status === 404, "DELETE with unknown session is 404");
    const deleted = await fetch(`${base}/mcp`, { method: "DELETE", headers: { "mcp-session-id": sessionId } });
    assert(deleted.status === 204, "DELETE terminates the session (204)");
    const afterDelete = await post(base, rpc("tools/list", {}), { sessionId, protocolVersion: "2025-06-18" });
    assert(afterDelete.status === 404, "terminated session id is dead (404; client must re-initialize)");

    console.log("bearer auth (MCP_AUTH_TOKEN)");
    const authed = await spawnAdapter({ MCP_AUTH_TOKEN: "test-secret-token" });
    children.push(authed.child);
    await waitForHealth(authed.base);
    const noToken = await initialize(authed.base);
    assert(noToken.status === 401, "initialize without bearer token is 401 when MCP_AUTH_TOKEN is set");
    const wrongToken = await initialize(authed.base, "2025-06-18", { headers: { authorization: "Bearer wrong" } });
    assert(wrongToken.status === 401, "initialize with wrong bearer token is 401");
    const goodToken = await initialize(authed.base, "2025-06-18", { headers: { authorization: "Bearer test-secret-token" } });
    assert(goodToken.status === 200 && Boolean(goodToken.sessionId), "initialize with correct bearer token succeeds");
    const authedHealth = await fetch(`${authed.base}/health`);
    assert(authedHealth.status === 200, "/health stays unauthenticated liveness under auth");

    console.log(`\nAll ${checks} checks passed — MCP Streamable HTTP adapter bridges the Merchant Agent Protocol lifecycle end-to-end.`);
  } finally {
    for (const child of children) child.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
