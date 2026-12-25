#!/usr/bin/env node
// End-to-end test for the Merchant Agent Protocol -> Poppy (PAP 1.0) live surface.
//
// Starts the independent-seller Merchant Agent Protocol business and the Poppy adapter, plus
// a throwaway personal-agent identity (CIMD metadata + JWKS on loopback,
// hence POPPY_ALLOW_INSECURE_SESSION_ISSUER=1 for the adapter under
// test), then drives the adapter exactly as a Poppy personal agent
// would: real ES256 Poppy-Session JWTs with delegated keys, Poppy-Version
// / Poppy-Extensions headers, conversations, events, tasks, feedback.
//
// Covered: poppy.json generation + Merchant Agent Protocol cross-advertisement, honest
// guest/no-issuer OAuth discovery, session verification failures,
// search, quote -> operations operation (revision = commitment_hash),
// approval refusals (never auto-approve), approve+execute -> signed
// receipt, idempotent re-approval, cancel, handoff, close, Direct
// Conversations, request-ID dedupe/conflict, cursor/wait/SSE, tasks +
// feedback validation, ownership isolation between users.
//
//   node test.mjs        # or: npm test
import { spawn } from "node:child_process";
import { constants as cryptoConstants, createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SELLER = join(HERE, "..", "..", "examples", "independent-seller", "server.mjs");
const ADAPTER = join(HERE, "server.mjs");
const AUDIENCE = "https://marenandoak.example.com"; // seller's Merchant Agent Protocol domain

let checks = 0;
function assert(cond, message) {
  checks++;
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  PASS  ${message}`);
}

function freePort() {
  return 20000 + Math.floor(Math.random() * 20000);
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
  throw new Error(`server did not become healthy at ${base}`);
}

function start(command, args, env, label) {
  const child = spawn(command, args, {
    // Hermetic env: loopback bind, no inherited Merchant Agent Protocol auth / public URL.
    env: {
      ...process.env,
      HOST: "127.0.0.1",
      MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "",
      POPPY_PUBLIC_URL: "",
      POPPY_ALLOW_INSECURE_SESSION_ISSUER: "",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
  return child;
}

// --- Throwaway personal-agent identity (CIMD + JWKS + delegated keys) -------

const b64urlJson = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
const thumbprint = (jwk) =>
  createHash("sha256")
    .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }), "utf8")
    .digest("base64url");

function ecKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  return { privateKey, jwk: { ...jwk, kid: thumbprint(jwk), alg: "ES256", use: "sig" } };
}

function signJwt(header, claims, privateKey) {
  const input = `${b64urlJson(header)}.${b64urlJson(claims)}`;
  const signature = sign("sha256", Buffer.from(input, "utf8"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${input}.${signature}`;
}

async function startIdentity() {
  const issuerKey = ecKey();
  const port = freePort();
  const base = `http://127.0.0.1:${port}`;
  const clientId = `${base}/agent.json`;
  const server = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/agent.json") {
      res.end(JSON.stringify({
        client_id: clientId,
        client_name: "Merchant Agent Protocol Poppy adapter test agent",
        jwks_uri: `${base}/jwks.json`,
        redirect_uris: [`${base}/oauth/callback`],
        token_endpoint_auth_method: "private_key_jwt",
      }));
    } else if (req.url === "/jwks.json") {
      res.end(JSON.stringify({ keys: [issuerKey.jwk] }));
    } else {
      res.writeHead(404);
      res.end("{}");
    }
  });
  await new Promise((resolve) => server.listen(port, "127.0.0.1", resolve));
  return { server, clientId, issuerKey };
}

/** Mint a fresh Poppy-Session JWT (delegated key per user, Poppy 5.2). */
function sessionJwt(identity, { sub, method, url, aud = AUDIENCE, iatOffset = 0, tamper = false }) {
  const delegated = ecKey();
  const now = Math.floor(Date.now() / 1000);
  const delegation = signJwt(
    { alg: "ES256", typ: "poppy-delegation+jwt", kid: identity.issuerKey.jwk.kid },
    {
      iss: identity.clientId,
      cnf: { jwk: { kty: "EC", crv: "P-256", x: delegated.jwk.x, y: delegated.jwk.y } },
      iat: now - 60,
      exp: now + 3600,
      jti: randomBytes(12).toString("base64url"),
    },
    identity.issuerKey.privateKey,
  );
  const jwt = signJwt(
    { typ: "poppy-session+jwt", alg: "ES256", kid: delegated.jwk.kid, poppy_dlg: delegation },
    {
      iss: identity.clientId,
      aud,
      sid: `ses_${randomBytes(9).toString("base64url")}`,
      sub,
      htm: method,
      htu: url,
      iat: now + iatOffset,
      jti: randomBytes(12).toString("base64url"),
    },
    delegated.privateKey,
  );
  return tamper ? `${jwt.slice(0, -4)}AAAA` : jwt;
}

// --- Client helper ------------------------------------------------------------

function makeClient(adapterBase, identity) {
  async function req(method, path, {
    body,
    sub = "usr_test_one",
    session = true,
    version = "1.0",
    extensions,
    headers = {},
    sessionOverrides = {},
  } = {}) {
    const url = `${adapterBase}${path}`;
    const htu = url.split("?")[0];
    const finalHeaders = { "content-type": "application/json", ...headers };
    if (session) {
      finalHeaders["poppy-session"] = sessionJwt(identity, { sub, method, url: htu, ...sessionOverrides });
      if (version !== null) finalHeaders["poppy-version"] = version;
      if (extensions) finalHeaders["poppy-extensions"] = extensions;
    }
    const res = await fetch(url, {
      method,
      headers: finalHeaders,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* 202 empty body etc. */ }
    return { status: res.status, json, text, headers: res.headers };
  }
  return { req };
}

const msgId = () => `msg_${randomBytes(9).toString("base64url")}`;
const agentMsg = (fields) => ({ author: { type: "agent" }, ...fields });
const companyMessages = (eventsBody) =>
  (eventsBody.events ?? []).filter((e) => e.type === "message" && e.message.role === "company").map((e) => e.message);
const lastCompany = (eventsBody) => companyMessages(eventsBody).at(-1);

async function main() {
  const sellerPort = freePort();
  const adapterPort = freePort();
  const sellerBase = `http://127.0.0.1:${sellerPort}`;
  const adapterBase = `http://127.0.0.1:${adapterPort}`;
  const identity = await startIdentity();
  const seller = start(process.execPath, [SELLER], { PORT: String(sellerPort) }, "seller");
  let adapter;
  try {
    await waitForHealth(sellerBase);
    adapter = start(process.execPath, [ADAPTER], {
      PORT: String(adapterPort),
      MERCHANT_AGENT_PROTOCOL_BASE_URL: sellerBase,
      POPPY_ALLOW_INSECURE_SESSION_ISSUER: "1", // loopback CIMD identity above
    }, "pap");
    await waitForHealth(adapterBase);
    const { req } = makeClient(adapterBase, identity);
    const OPS = '"operations";v="3"';

    console.log("\npoppy.json generated from Merchant Agent Protocol discovery");
    const poppyRes = await fetch(`${adapterBase}/.well-known/poppy.json`);
    const poppy = await poppyRes.json();
    assert(poppyRes.status === 200, "poppy.json served");
    assert(poppy.protocol_version === "1.0", "protocol_version is 1.0");
    assert(poppy.organization?.domain === "marenandoak.example.com" && poppy.organization?.name?.includes("Maren & Oak"),
      `organization anchored to Merchant Agent Protocol domain (${poppy.organization?.name} / ${poppy.organization?.domain})`);
    const proto = poppy.agent?.protocols?.[0];
    assert(proto?.type === "poppy" && proto.endpoint === "https://marenandoak.example.com/poppy/conversations" && proto.access === "session",
      "agent.protocols poppy endpoint advertised on the business domain");
    assert(poppy.tasks?.endpoint === "https://marenandoak.example.com/poppy/tasks", "tasks endpoint advertised");
    assert(poppy.auth?.disabled === true && poppy.auth?.issuer === undefined,
      "auth honestly declares sign-in disabled, no issuer");
    assert(Array.isArray(poppy.apis) && poppy.apis.length === 1 && poppy.apis[0].type === "openapi" && poppy.apis[0].description,
      "only the real OpenAPI API is advertised (no fake MCP endpoint)");
    assert(poppy.web === undefined, "no browser-session endpoint advertised (none exists)");
    assert(poppy.extensions?.operations?.[0]?.version === "3", "operations extension v3 advertised");
    const merchantAgentProtocolExt = poppy.extensions?.["jingyao1991.github.io/merchant-agent-protocol"]?.[0];
    assert(merchantAgentProtocolExt?.version === "1" && merchantAgentProtocolExt.discovery_url === "https://marenandoak.example.com/.well-known/merchant-agent-protocol.json",
      "Merchant Agent Protocol cross-advertised via domain-namespaced extension");
    assert(merchantAgentProtocolExt.capabilities?.includes("product.order") && merchantAgentProtocolExt.approval?.binding === "commitment_hash" &&
      merchantAgentProtocolExt.session?.guest_allowed === true && merchantAgentProtocolExt.session?.sign_in === "none",
      "Merchant Agent Protocol extension carries capabilities, hash-bound approval, guest session");

    console.log("\nproxied Merchant Agent Protocol documents + honest OAuth discovery");
    const discovery = await (await fetch(`${adapterBase}/.well-known/merchant-agent-protocol.json`)).json();
    assert(discovery.business?.domain === poppy.organization.domain && discovery.signature?.value,
      "proxied signed Merchant Agent Protocol discovery matches poppy.json identity anchor");
    const caps = await (await fetch(`${adapterBase}/merchant-agent-protocol/capabilities`)).json();
    assert(caps.capabilities?.some((c) => c.capability_id === "product.order"), "proxied capabilities include product.order");
    const openapiRes = await fetch(`${adapterBase}/merchant-agent-protocol/openapi.json`);
    assert(openapiRes.status === 200 && (await openapiRes.json()).openapi?.startsWith("3."),
      "advertised OpenAPI document actually served");
    const prm = await (await fetch(`${adapterBase}/.well-known/oauth-protected-resource`)).json();
    assert(prm.resource === AUDIENCE && Array.isArray(prm.authorization_servers) && prm.authorization_servers.length === 0,
      "protected-resource metadata declares no authorization server (issuerless guest)");
    const asRes = await fetch(`${adapterBase}/.well-known/oauth-authorization-server`);
    const asBody = await asRes.json();
    assert(asRes.status === 501 && asBody.error_description?.includes("no OAuth issuer"),
      "authorization-server metadata is an honest 501, not fake metadata");

    console.log("\ntasks + feedback (Poppy 9)");
    const tasksNoSession = await req("GET", "/poppy/tasks", { session: false });
    assert(tasksNoSession.status === 400 && tasksNoSession.json.error === "invalid_session",
      "tasks without a session header is rejected");
    const tasks = await req("GET", "/poppy/tasks");
    assert(tasks.status === 200 && Array.isArray(tasks.json.excluded_tasks) && tasks.json.excluded_tasks.length >= 1,
      "tasks returns excluded tasks from Merchant Agent Protocol graceful gaps");
    assert(tasks.json.excluded_tasks.some((t) => /custom commissions/i.test(t.task) && t.alternative?.instructions),
      "excluded task carries an alternative");
    assert(tasks.json.feedback?.endpoint === "https://marenandoak.example.com/poppy/feedback",
      "feedback endpoint advertised in tasks response");
    assert(tasks.json.skill_index === undefined, "no skill_index claimed (none published)");
    const feedbackNoSession = await req("POST", "/poppy/feedback", {
      session: false, body: { task: "x", description: "y" },
    });
    assert(feedbackNoSession.status === 400 && feedbackNoSession.json.error === "invalid_session",
      "feedback without a session header is rejected");
    const feedbackOk = await req("POST", "/poppy/feedback", {
      body: { task: "Pay with a gift card", description: "No gift-card path in conversation or API." },
    });
    assert(feedbackOk.status === 202 && feedbackOk.text === "", "valid feedback accepted with 202 and no body");
    const feedbackBad = await req("POST", "/poppy/feedback", {
      body: { task: "x".repeat(201), description: "too long task" },
    });
    assert(feedbackBad.status === 400 && feedbackBad.json.error === "invalid_request",
      "overlong feedback task rejected");

    console.log("\nsession verification failures");
    const badSig = await req("GET", "/poppy/tasks", { sessionOverrides: { tamper: true } });
    assert(badSig.status === 400 && badSig.json.error === "invalid_session", "tampered session signature rejected");
    const badAud = await req("GET", "/poppy/tasks", { sessionOverrides: { aud: "https://other.example.com" } });
    assert(badAud.status === 400 && badAud.json.error === "invalid_session", "wrong audience rejected");
    const stale = await req("GET", "/poppy/tasks", { sessionOverrides: { iatOffset: -3600 } });
    assert(stale.status === 400 && stale.json.error === "invalid_session", "stale iat rejected");
    const noVersion = await req("GET", "/poppy/tasks", { version: null });
    assert(noVersion.status === 400 && noVersion.json.error === "version_unsupported", "missing Poppy-Version rejected");
    const v2 = await req("GET", "/poppy/tasks", { version: "2.0" });
    assert(v2.status === 400 && v2.json.error === "version_unsupported", "incompatible Poppy-Version rejected");
    const bearer = await req("GET", "/poppy/tasks", { headers: { authorization: "Bearer invented-token" } });
    assert(bearer.status === 401 && bearer.json.error === "invalid_token",
      "bearer token rejected on the guest-only surface (no issuer could have minted it)");

    console.log("\nconversation: search");
    const searchStart = await req("POST", "/poppy/conversations?wait=5", {
      body: { id: msgId(), message: agentMsg({ text: "Find a mug", data: { merchant_agent_protocol: { action: "search", parameters: { query: "mug", in_stock_only: true } } } }) },
    });
    assert(searchStart.status === 201 && searchStart.json.conversation_id, "conversation starts with 201 + conversation_id");
    assert(Array.isArray(searchStart.json.events) && searchStart.json.working === false &&
      searchStart.json.handoff === "none" && searchStart.json.responder === "agent" && searchStart.json.closed === false,
      "wait response is an events read with state fields");
    const searchReply = lastCompany(searchStart.json);
    assert(searchReply?.data?.merchant_agent_protocol?.phase === "search_results" && searchReply.data.merchant_agent_protocol.result.result_count >= 1,
      "search results returned in company message data");
    const userEvent = searchStart.json.events.find((e) => e.type === "message" && e.message.role === "user");
    assert(userEvent?.message.text === "Find a mug", "user message recorded as an event");

    console.log("\nconversation: quote -> approval_required operation");
    const quoteRequestId = msgId();
    const quoteBody = {
      id: quoteRequestId,
      message: agentMsg({
        text: "Order one speckled mug",
        data: { merchant_agent_protocol: { action: "quote", capability_id: "product.order", parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" } } },
      }),
    };
    const quoted = await req("POST", "/poppy/conversations?wait=5", { body: quoteBody, extensions: OPS });
    assert(quoted.status === 201, "quote conversation starts");
    const convId = quoted.json.conversation_id;
    const quoteReply = lastCompany(quoted.json);
    const quote = quoteReply?.data?.merchant_agent_protocol?.quote;
    assert(quoteReply?.data?.merchant_agent_protocol?.phase === "approval_required" && quote?.commitment_hash?.value,
      "company reply is approval_required carrying the signed quote");
    assert(quoteReply.data.merchant_agent_protocol.summary?.includes(quote.commitment_hash.value) &&
      quoteReply.text.includes(quote.commitment_hash.value),
      "summary rendered from the quote carries the commitment_hash");
    const operation = quoteReply.extensions?.operations?.operation;
    assert(operation?.revision === quote.commitment_hash.value && operation.operation_id,
      "operations operation revision IS the commitment_hash");
    assert(operation.terms?.merchant_agent_protocol_quote?.quote_id === quote.quote_id && operation.expires_at === quote.expires_at,
      "operation terms embed the full signed quote");
    assert(quoteReply.data.merchant_agent_protocol.receipt === undefined, "nothing executed at quote time");

    console.log("\nrequest-ID dedupe, ownership, cursors");
    const retry = await req("POST", "/poppy/conversations", { body: quoteBody, extensions: OPS });
    assert(retry.status === 201 && retry.json.conversation_id === convId,
      "retried first message returns the same conversation");
    const eventsAfterRetry = await req("GET", `/poppy/conversations/${convId}/events`);
    assert(companyMessages(eventsAfterRetry.json).length === 1, "retry did not duplicate the company reply");
    const conflict = await req("POST", "/poppy/conversations", {
      body: { id: quoteRequestId, message: agentMsg({ text: "different body, same id" }) },
    });
    assert(conflict.status === 409 && conflict.json.error === "request_id_conflict",
      "request id reuse with a different body conflicts");
    const otherUser = await req("GET", `/poppy/conversations/${convId}/events`, { sub: "usr_someone_else" });
    assert(otherUser.status === 404 && otherUser.json.error === "conversation_not_found",
      "another user's conversation is not found");
    const unknown = await req("GET", `/poppy/conversations/cnv_doesnotexist/events`);
    assert(unknown.status === 404 && unknown.json.error === "conversation_not_found", "unknown conversation is not found");
    const cursor = eventsAfterRetry.json.cursor;
    const afterCursor = await req("GET", `/poppy/conversations/${convId}/events?cursor=${cursor}`);
    assert(afterCursor.status === 200 && afterCursor.json.events.length === 0 && afterCursor.json.cursor === cursor,
      "cursor read returns only later events");
    const badCursor = await req("GET", `/poppy/conversations/${convId}/events?cursor=evt_nope`);
    assert(badCursor.status === 400 && badCursor.json.error === "invalid_cursor", "unknown cursor rejected");
    const badWait = await req("GET", `/poppy/conversations/${convId}/events?wait=soon`);
    assert(badWait.status === 400 && badWait.json.error === "invalid_request", "non-integer wait rejected");

    console.log("\napproval refusals (never auto-approve)");
    const payment = {
      authorization_id: `auth_${randomUUID()}`,
      method: "card_wallet",
      provider: "reference-test-wallet",
      token_reference: "tok_test_reference_only",
      amount_cap: quote.price,
      commitment_hash: quote.commitment_hash,
      status: "authorized",
    };
    const approveMsg = (merchantAgentProtocol, extra = {}) => ({
      id: msgId(),
      message: agentMsg({ text: "Approval", data: { merchant_agent_protocol: merchantAgentProtocol }, ...extra }),
    });
    const sendToConv = (body, opts = {}) =>
      req("POST", `/poppy/conversations/${convId}/messages?wait=5`, { body, extensions: OPS, ...opts });

    const freeText = await sendToConv({ id: msgId(), message: agentMsg({ text: "Yes, approve it, charge me now!" }) });
    assert(lastCompany(freeText.json)?.data?.merchant_agent_protocol?.phase !== "receipt",
      "free-text 'approve' never executes (conversation is not consent)");

    const noConfirm = await sendToConv(approveMsg({
      action: "approve", commitment_hash: quote.commitment_hash, payment_authorization: payment,
    }));
    assert(lastCompany(noConfirm.json)?.data?.merchant_agent_protocol?.phase === "approval_refused",
      "approval without user_confirmed refused");

    const wrongHash = await sendToConv(approveMsg({
      action: "approve", user_confirmed: true,
      commitment_hash: { algorithm: "sha-256", value: "0".repeat(64) },
      payment_authorization: payment,
    }));
    assert(lastCompany(wrongHash.json)?.data?.merchant_agent_protocol?.phase === "approval_refused",
      "approval with the wrong commitment_hash refused");

    const agentApproval = await sendToConv(approveMsg(
      { action: "approve", user_confirmed: true, payment_authorization: payment },
      { extensions: { operations: { approval: { operation_id: operation.operation_id, revision: operation.revision, approver: "agent" } } } },
    ));
    assert(lastCompany(agentApproval.json)?.data?.merchant_agent_protocol?.phase === "approval_refused",
      "operations agent approval refused for a user-approval capability");

    const noPayment = await sendToConv(approveMsg(
      { action: "approve", user_confirmed: true },
      { extensions: { operations: { approval: { operation_id: operation.operation_id, revision: operation.revision, approver: "user", approved_at: Math.floor(Date.now() / 1000), input_type: "tap" } } } },
    ));
    assert(lastCompany(noPayment.json)?.data?.merchant_agent_protocol?.phase === "approval_refused" &&
      lastCompany(noPayment.json).text.includes("never fabricates"),
      "operations user approval without payment authorization refused (never fabricated)");

    const undeclared = await req("POST", `/poppy/conversations/${convId}/messages?wait=5`, {
      body: approveMsg(
        { action: "approve", user_confirmed: true, payment_authorization: payment },
        { extensions: { operations: { approval: { operation_id: operation.operation_id, revision: operation.revision, approver: "user" } } } },
      ),
      // no Poppy-Extensions header: extension content must not be acted on
    });
    assert(lastCompany(undeclared.json)?.data?.merchant_agent_protocol?.phase === "approval_refused",
      "operations approval without declaring the extension is not acted on");

    console.log("\napprove + execute -> signed receipt");
    const executed = await sendToConv(approveMsg(
      {
        action: "approve",
        user_confirmed: true,
        payment_authorization: payment,
        idempotency_key: `pap-exec-${randomUUID()}`,
      },
      { extensions: { operations: { approval: { operation_id: operation.operation_id, revision: operation.revision, approver: "user", approved_at: Math.floor(Date.now() / 1000), input_type: "tap" } } } },
    ));
    const receiptReply = lastCompany(executed.json);
    const receipt = receiptReply?.data?.merchant_agent_protocol?.receipt;
    assert(receiptReply?.data?.merchant_agent_protocol?.phase === "receipt" && receipt?.receipt_id,
      "approve+execute returns the signed receipt");
    assert(receipt.commitment_hash?.value === quote.commitment_hash.value,
      "receipt binds to the approved commitment_hash");
    assert(receipt.amount_charged?.amount_minor === quote.price.amount_minor,
      "amount charged equals the quoted price (simulated payment)");

    const reapprove = await sendToConv(approveMsg({
      action: "approve", user_confirmed: true,
      commitment_hash: quote.commitment_hash, payment_authorization: payment,
      idempotency_key: `pap-exec-again-${randomUUID()}`,
    }));
    assert(lastCompany(reapprove.json)?.data?.merchant_agent_protocol?.receipt?.receipt_id === receipt.receipt_id,
      "re-approval returns the same receipt (no double execution)");

    console.log("\ncancel executed order");
    const cancelNoConfirm = await sendToConv({ id: msgId(), message: agentMsg({ data: { merchant_agent_protocol: { action: "cancel" } } }) });
    assert(lastCompany(cancelNoConfirm.json)?.data?.merchant_agent_protocol?.phase === "cancel_refused",
      "cancel without user_confirmed refused");
    const cancelled = await sendToConv({
      id: msgId(),
      message: agentMsg({ data: { merchant_agent_protocol: { action: "cancel", user_confirmed: true, idempotency_key: `pap-cancel-${randomUUID()}` } } }),
    });
    assert(lastCompany(cancelled.json)?.data?.merchant_agent_protocol?.phase === "cancellation" &&
      lastCompany(cancelled.json).data.merchant_agent_protocol.receipt?.receipt_id,
      "cancel returns a signed cancellation receipt");

    console.log("\nhandoff, direct conversation, close");
    const parentStart = await req("POST", "/poppy/conversations?wait=5", {
      body: { id: msgId(), message: agentMsg({ text: "Question about shipping" }) },
    });
    const parentId = parentStart.json.conversation_id;
    assert(parentStart.status === 201 && lastCompany(parentStart.json)?.data?.merchant_agent_protocol?.phase === "support",
      "free text reaches Merchant Agent Protocol support");

    const handoff = await req("POST", `/poppy/conversations/${parentId}/handoff?wait=5`, { body: { id: msgId() } });
    assert(handoff.status === 202 && handoff.json.handoff === "pending" && handoff.json.responder === "agent",
      "handoff request pends without pretending a human joined");
    const handoffCancel = await req("POST", `/poppy/conversations/${parentId}/handoff/cancel?wait=5`, { body: { id: msgId() } });
    assert(handoffCancel.status === 202 && handoffCancel.json.handoff === "none", "handoff cancel withdraws the request");
    const cancelWithout = await req("POST", `/poppy/conversations/${parentId}/handoff/cancel`, { body: { id: msgId() } });
    assert(cancelWithout.status === 202, "handoff cancel with no pending handoff is a no-op 202");

    const direct = await req("POST", "/poppy/conversations?wait=5", {
      body: {
        id: msgId(),
        parent_conversation_id: parentId,
        message: { author: { type: "human" }, text: "Hi, I have a question about my order." },
      },
    });
    assert(direct.status === 201 && direct.json.conversation_id !== parentId, "direct conversation opens linked to parent");
    const parentBlocked = await req("POST", `/poppy/conversations/${parentId}/messages`, {
      body: { id: msgId(), message: agentMsg({ text: "still there?" }) },
    });
    assert(parentBlocked.status === 409 && parentBlocked.json.error === "direct_conversation_open" &&
      parentBlocked.json.conversation_id === direct.json.conversation_id,
      "parent messages blocked while direct conversation is open");
    const directClose = await req("POST", `/poppy/conversations/${direct.json.conversation_id}/close`, { body: { id: msgId() } });
    assert(directClose.status === 202, "direct conversation closes");
    const parentAgain = await req("POST", `/poppy/conversations/${parentId}/messages?wait=5`, {
      body: { id: msgId(), message: agentMsg({ context: { user_available: false } }) },
    });
    assert(parentAgain.status === 202, "parent accepts messages again (context-only update)");

    const unknownParent = await req("POST", "/poppy/conversations", {
      body: { id: msgId(), parent_conversation_id: "cnv_nope", message: agentMsg({ text: "hi" }) },
    });
    assert(unknownParent.status === 404 && unknownParent.json.error === "conversation_not_found",
      "direct conversation with unknown parent rejected");

    const close = await req("POST", `/poppy/conversations/${parentId}/close?wait=5`, { body: { id: msgId() } });
    assert(close.status === 202 && close.json.closed === true && close.json.working === false,
      "close settles state (closed, not working)");
    assert(close.json.events.some((e) => e.type === "state" && e.closed === true), "close emits a state event");
    const closedMsg = await req("POST", `/poppy/conversations/${parentId}/messages`, {
      body: { id: msgId(), message: agentMsg({ text: "anyone?" }) },
    });
    assert(closedMsg.status === 409 && closedMsg.json.error === "conversation_closed",
      "message to a closed conversation rejected");
    const closeAgain = await req("POST", `/poppy/conversations/${parentId}/close`, { body: { id: msgId() } });
    assert(closeAgain.status === 202, "closing an already-closed conversation is a no-op 202");
    const closedParent = await req("POST", "/poppy/conversations", {
      body: { id: msgId(), parent_conversation_id: parentId, message: agentMsg({ text: "hi" }) },
    });
    assert(closedParent.status === 409 && closedParent.json.error === "conversation_closed",
      "direct conversation under a closed parent rejected");

    console.log("\nmessage validation + SSE");
    const empty = await req("POST", "/poppy/conversations", {
      body: { id: msgId(), message: { author: { type: "agent" } } },
    });
    assert(empty.status === 400 && empty.json.error === "invalid_request", "empty message rejected");
    const missingId = await req("POST", "/poppy/conversations", {
      body: { message: agentMsg({ text: "hi" }) },
    });
    assert(missingId.status === 400 && missingId.json.error === "invalid_request", "missing request id rejected");
    const badId = await req("POST", "/poppy/conversations", {
      body: { id: "bad id!", message: agentMsg({ text: "hi" }) },
    });
    assert(badId.status === 400 && badId.json.error === "invalid_request", "invalid request id characters rejected");

    const sseUrl = `${adapterBase}/poppy/conversations/${convId}/events`;
    const sseRes = await fetch(sseUrl, {
      headers: {
        accept: "text/event-stream",
        "poppy-session": sessionJwt(identity, { sub: "usr_test_one", method: "GET", url: sseUrl }),
        "poppy-version": "1.0",
      },
    });
    assert(sseRes.status === 200 && sseRes.headers.get("content-type")?.includes("text/event-stream"),
      "events stream as SSE when asked");
    const reader = sseRes.body.getReader();
    let sseText = "";
    const decoder = new TextDecoder();
    while (!sseText.includes("event: working") && sseText.length < 200000) {
      const { value, done } = await reader.read();
      if (done) break;
      sseText += decoder.decode(value, { stream: true });
    }
    await reader.cancel();
    assert(sseText.includes("data: {\"id\":\"evt_") && sseText.includes("event: working"),
      "SSE backlog carries events with ids plus a working event");

    // Business signature parity: an ES256- or RS256-only Merchant Agent Protocol business
    // bridges through this adapter (discovery verification via the
    // shared strict verifier); an algorithm-mismatched discovery is
    // refused. Stub businesses sign discovery with fresh ES256/RS256
    // keys in the CANONICALIZATION §2.1 SPKI encoding.
    console.log("\nES256/RS256 business discovery parity (stub businesses)");
    const canonicalJson = (v) => Array.isArray(v) ? `[${v.map(canonicalJson).join(",")}]`
      : v && typeof v === "object"
        ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`
        : JSON.stringify(v);
    for (const algorithm of ["ES256", "RS256"]) {
      const { privateKey, publicKey } = algorithm === "ES256"
        ? generateKeyPairSync("ec", { namedCurve: "P-256" })
        : generateKeyPairSync("rsa", { modulusLength: 2048 });
      const domain = `${algorithm.toLowerCase()}-biz.example.com`;
      let stubBase = "";
      let keyAlgorithm = algorithm;
      const stub = createServer((req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        if (req.url.startsWith("/.well-known/")) {
          const unsigned = {
            merchant_agent_protocol_version: "0.1",
            protocol_versions: ["0.1"],
            environment: "test",
            business: { domain, display_name: `${algorithm} Biz`, legal_name: `${algorithm} Biz LLC` },
            endpoints: { capabilities: `${stubBase}/merchant-agent-protocol/capabilities`,
                         actions: `${stubBase}/merchant-agent-protocol/actions` },
            signing_keys: [{ key_id: "biz-1", algorithm: keyAlgorithm,
              public_key: publicKey.export({ format: "der", type: "spki" }).toString("base64url"),
              status: "active" }],
            supported_action_types: ["order"],
          };
          const value = (algorithm === "ES256"
            ? sign("sha256", Buffer.from(canonicalJson(unsigned), "utf8"),
                { key: privateKey, dsaEncoding: "ieee-p1363" })
            : sign("sha256", Buffer.from(canonicalJson(unsigned), "utf8"),
                { key: privateKey, padding: cryptoConstants.RSA_PKCS1_PADDING })
          ).toString("base64url");
          res.end(JSON.stringify({ ...unsigned, signature: {
            algorithm, key_id: "biz-1", value, signed_at: new Date().toISOString() } }));
        } else {
          res.end(JSON.stringify({ capabilities: [
            { capability_id: "product.order", title: "Order" }] }));
        }
      });
      await new Promise((r) => stub.listen(0, "127.0.0.1", r));
      stubBase = `http://127.0.0.1:${stub.address().port}`;
      const parityPort = freePort();
      const parityAdapter = start(process.execPath, [ADAPTER], {
        PORT: String(parityPort), MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase,
      }, `pap-${algorithm.toLowerCase()}`);
      try {
        await waitForHealth(`http://127.0.0.1:${parityPort}`);
        const okRes = await fetch(`http://127.0.0.1:${parityPort}/.well-known/poppy.json`);
        const okJson = await okRes.json();
        assert(okRes.status === 200 && okJson.organization?.domain === domain,
          `${algorithm}-signed discovery bridges to poppy.json (${okJson.organization?.domain})`);
      } finally {
        parityAdapter.kill();
        stub.close();
      }
      // Same signed discovery, signing_keys entry relabeled: refused.
      keyAlgorithm = algorithm === "ES256" ? "Ed25519" : "ES256";
      await new Promise((r) => stub.listen(0, "127.0.0.1", r));
      stubBase = `http://127.0.0.1:${stub.address().port}`;
      const mismatchPort = freePort();
      const mismatchAdapter = start(process.execPath, [ADAPTER], {
        PORT: String(mismatchPort), MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase,
      }, `pap-${algorithm.toLowerCase()}-mismatch`);
      try {
        await waitForHealth(`http://127.0.0.1:${mismatchPort}`);
        const badRes = await fetch(`http://127.0.0.1:${mismatchPort}/.well-known/poppy.json`);
        assert(badRes.status >= 400,
          `${algorithm} discovery with algorithm-mismatched signing key refused (HTTP ${badRes.status})`);
      } finally {
        mismatchAdapter.kill();
        stub.close();
      }
    }

    console.log(`\nAll ${checks} checks passed.`);
  } finally {
    adapter?.kill();
    seller.kill();
    identity.server.close();
  }
}

main().catch((err) => {
  console.error(`\nFAILED after ${checks} checks: ${err.message}`);
  process.exit(1);
});
