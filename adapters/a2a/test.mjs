#!/usr/bin/env node
// End-to-end test for the Merchant Agent Protocol -> A2A adapter.
//
// Starts BOTH Merchant Agent Protocol businesses in this repo (independent seller + reference
// studio) and an adapter instance per business, then drives each adapter
// over HTTP JSON-RPC exactly as an A2A client would:
//
//   GET  /.well-known/agent-card.json   (card generated from Merchant Agent Protocol discovery)
//   SendMessage / message/send          quote -> input-required + quote artifact
//   approval refusals                   (no user_confirmed / wrong hash)
//   SendMessage (follow-up, taskId)     approve+execute -> completed + receipt artifact
//   GetTask / tasks/get                 poll, both dialects
//   CancelTask / tasks/cancel           refusal without confirmation, then cancel
//
// Seller flow uses A2A 1.0 names/states/parts; reference flow uses 0.3
// aliases (message/send, tasks/get, kind-tagged parts, lowercase states).
// Exits non-zero on the first failed assertion.
//
//   node test.mjs        # or: npm test
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SELLER = join(HERE, "..", "..", "examples", "independent-seller", "server.mjs");
const REFERENCE = join(HERE, "..", "..", "reference", "typescript", "src", "server.ts");
const ADAPTER = join(HERE, "server.mjs");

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
    // Hermetic security env: loopback bind, no adapter/Merchant Agent Protocol auth unless a
    // flow opts in explicitly (never inherit the operator's shell env).
    env: { ...process.env, HOST: "127.0.0.1", A2A_AUTH_TOKEN: "", MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.capturedStderr = "";
  child.stderr.on("data", (d) => {
    child.capturedStderr += d;
    process.stderr.write(`[${label}] ${d}`);
  });
  return child;
}

async function rpcRaw(base, method, params, headers = {}) {
  const res = await fetch(`${base}/a2a`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: randomUUID(), method, params }),
  });
  return { status: res.status, json: await res.json() };
}

async function rpc(base, method, params, headers = {}) {
  return (await rpcRaw(base, method, params, headers)).json;
}

function dataOf(part) {
  return part?.data;
}

function artifactData(task, name) {
  const found = (task.artifacts ?? []).find((a) => a.name === name);
  return found ? dataOf(found.parts.find((p) => p.data !== undefined)) : undefined;
}

function approvalPayload(quote, overrides = {}) {
  return {
    merchant_agent_protocol: {
      action: "approve",
      user_confirmed: true,
      commitment_hash: quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: "user_a2a_test", platform: "merchant-agent-protocol-a2a-adapter-test" },
      scope: {
        max_amount: quote.price,
        data_fields_consented: ["user.pseudonymous_id"],
        purpose: "A2A adapter end-to-end test",
      },
      idempotency_key: `a2a-exec-${randomUUID()}`,
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        method: "card_wallet",
        provider: "reference-test-wallet",
        token_reference: "tok_test_reference_only",
        amount_cap: quote.price,
        commitment_hash: quote.commitment_hash,
        status: "authorized",
      },
      ...overrides,
    },
  };
}

async function sellerFlow() {
  console.log("\n== Independent seller via A2A 1.0 dialect ==");
  const sellerPort = freePort();
  const adapterPort = freePort();
  const sellerBase = `http://127.0.0.1:${sellerPort}`;
  const adapterBase = `http://127.0.0.1:${adapterPort}`;
  const seller = start(process.execPath, [SELLER], { PORT: String(sellerPort) }, "seller");
  let adapter;
  try {
    await waitForHealth(sellerBase);
    adapter = start(process.execPath, [ADAPTER], { PORT: String(adapterPort), MERCHANT_AGENT_PROTOCOL_BASE_URL: sellerBase }, "a2a-seller");
    await waitForHealth(adapterBase);
    const v1 = { "a2a-version": "1.0" };

    console.log("agent card");
    const card = await (await fetch(`${adapterBase}/.well-known/agent-card.json`)).json();
    assert(card.name?.includes("Maren & Oak"), `card generated from Merchant Agent Protocol discovery (${card.name})`);
    assert(
      card.supportedInterfaces?.some((i) => i.protocolBinding === "JSONRPC" && i.protocolVersion === "1.0" && i.url.endsWith("/a2a")),
      "card declares JSONRPC 1.0 supportedInterface",
    );
    const skillIds = (card.skills ?? []).map((s) => s.id);
    assert(skillIds.includes("product.order") && skillIds.includes("product.search"), `skills generated from Merchant Agent Protocol capabilities (${skillIds.join(", ")})`);
    assert(card.capabilities?.streaming === false && card.capabilities?.pushNotifications === false, "card honestly declares no streaming/push");

    console.log("SendMessage search -> completed + artifact");
    const search = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          parts: [{ text: "Find me a mug" }, { data: { merchant_agent_protocol: { action: "search", parameters: { query: "mug", in_stock_only: true } } }, mediaType: "application/json" }],
        },
      },
      v1,
    );
    assert(!search.error, "search SendMessage succeeds");
    assert(search.result.task.status.state === "TASK_STATE_COMPLETED", "search task completes immediately");
    assert(artifactData(search.result.task, "search-results")?.merchant_agent_protocol?.result?.result_count >= 1, "search results returned as artifact");

    console.log("SendMessage quote -> input-required + signed quote artifact");
    const quoted = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          parts: [
            {
              data: {
                merchant_agent_protocol: {
                  action: "quote",
                  capability_id: "product.order",
                  parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
                },
              },
              mediaType: "application/json",
            },
          ],
        },
      },
      v1,
    );
    assert(!quoted.error, "quote SendMessage succeeds");
    const task = quoted.result.task;
    assert(task.status.state === "TASK_STATE_INPUT_REQUIRED", "quoted task pauses in TASK_STATE_INPUT_REQUIRED (approval boundary)");
    const quote = artifactData(task, "quote")?.merchant_agent_protocol?.quote;
    assert(Boolean(quote?.quote_id && quote?.signature?.value), "signed quote attached as artifact");
    assert(quote.price.amount_minor === 5462 && quote.price.currency === "USD", `quote fixes exact total incl. shipping+tax (${quote.price.amount_minor})`);
    assert(/^[0-9a-f]{64}$/.test(quote.commitment_hash.value), "quote carries commitment_hash to approve against");

    console.log("approval refusals stay input-required");
    const noConfirm = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          contextId: task.contextId,
          parts: [{ data: approvalPayload(quote, { user_confirmed: false }) }],
        },
      },
      v1,
    );
    assert(noConfirm.result.task.status.state === "TASK_STATE_INPUT_REQUIRED", "approval without user_confirmed refused, task stays input-required (never auto-approve)");
    const wrongHash = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          parts: [{ data: approvalPayload(quote, { commitment_hash: { algorithm: "sha-256", value: "0".repeat(64) } }) }],
        },
      },
      v1,
    );
    assert(wrongHash.result.task.status.state === "TASK_STATE_INPUT_REQUIRED", "approval with wrong commitment_hash refused, quote not burned");

    console.log("approve+execute -> completed + signed receipt artifact");
    const done = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          contextId: task.contextId,
          parts: [{ text: "Approved — buy it." }, { data: approvalPayload(quote) }],
        },
      },
      v1,
    );
    assert(!done.error, "approve SendMessage succeeds");
    assert(done.result.task.status.state === "TASK_STATE_COMPLETED", "task completes after approve+execute");
    const receipt = artifactData(done.result.task, "receipt")?.merchant_agent_protocol?.receipt;
    assert(Boolean(receipt?.receipt_id && receipt?.signature?.value), "signed receipt attached as artifact");
    assert(receipt.commitment_hash.value === quote.commitment_hash.value, "receipt binds to the approved commitment_hash");
    assert(receipt.amount_charged.amount_minor === quote.price.amount_minor, "charged amount equals quoted price (cap honored)");

    console.log("GetTask polls the completed task");
    const polled = await rpc(adapterBase, "GetTask", { id: task.id }, v1);
    // Bare Task, not {task: ...} — only SendMessage wraps (official SDK).
    assert(polled.result.id === task.id && polled.result.status.state === "TASK_STATE_COMPLETED", "GetTask returns the completed task (bare Task result)");

    console.log("ListTasks filters/pagination (1.0)");
    const listed = await rpc(adapterBase, "ListTasks", { status: "TASK_STATE_COMPLETED", pageSize: 1, historyLength: 0 }, v1);
    assert(
      listed.result.tasks.length === 1 &&
        listed.result.tasks[0].status.state === "TASK_STATE_COMPLETED" &&
        listed.result.tasks[0].history.length === 0 &&
        listed.result.tasks[0].artifacts.length === 0 &&
        listed.result.totalSize >= 1,
      "ListTasks honors status/pageSize/historyLength/includeArtifacts=false",
    );
    const wrongContext = await rpc(adapterBase, "ListTasks", { contextId: "no-such-context" }, v1);
    assert(wrongContext.result.tasks.length === 0 && wrongContext.result.totalSize === 0, "ListTasks contextId filter excludes other contexts");

    console.log("CancelTask requires confirmation, then cancels with receipt artifact");
    const refused = await rpc(adapterBase, "CancelTask", { id: task.id }, v1);
    assert(Boolean(refused.error), "cancel of executed order without user_confirmed is refused");
    const canceled = await rpc(adapterBase, "CancelTask", { id: task.id, metadata: { user_confirmed: true } }, v1);
    assert(canceled.result.status.state === "TASK_STATE_CANCELED", "confirmed cancel moves task to TASK_STATE_CANCELED (bare Task result)");
    assert(Boolean(artifactData(canceled.result, "cancellation-receipt")?.merchant_agent_protocol?.receipt?.signature?.value), "signed cancellation receipt attached as artifact");

    console.log("unknown method / task errors");
    const badMethod = await rpc(adapterBase, "SendStreamingMessage", { message: { messageId: randomUUID(), role: "ROLE_USER", parts: [{ text: "hi" }] } }, v1);
    assert(badMethod.error?.code === -32601, "streaming honestly returns method-not-found");
    const badTask = await rpc(adapterBase, "GetTask", { id: randomUUID() }, v1);
    assert(Boolean(badTask.error), "unknown task id returns JSON-RPC error");
  } finally {
    adapter?.kill("SIGTERM");
    seller.kill("SIGTERM");
  }
}

async function referenceFlow() {
  console.log("\n== Reference studio via A2A 0.3 dialect (message/send, tasks/get) ==");
  const refPort = freePort();
  const adapterPort = freePort();
  const refBase = `http://127.0.0.1:${refPort}`;
  const adapterBase = `http://127.0.0.1:${adapterPort}`;
  const reference = start(process.execPath, [REFERENCE], { PORT: String(refPort) }, "reference");
  let adapter;
  try {
    await waitForHealth(refBase);
    adapter = start(process.execPath, [ADAPTER], { PORT: String(adapterPort), MERCHANT_AGENT_PROTOCOL_BASE_URL: refBase }, "a2a-reference");
    await waitForHealth(adapterBase);

    const card = await (await fetch(`${adapterBase}/.well-known/agent.json`)).json();
    assert(card.name?.includes("Northwind"), `legacy agent.json alias serves the card (${card.name})`);
    assert(card.skills?.some((s) => s.id === "appointment.reserve"), "appointment.reserve exposed as a skill");

    const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
    const quoted = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        kind: "message",
        parts: [
          { kind: "text", text: "Book a haircut" },
          {
            kind: "data",
            data: { merchant_agent_protocol: { action: "quote", capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 } } },
          },
        ],
      },
    });
    assert(!quoted.error, "message/send quote succeeds (0.3)");
    const task = quoted.result;
    assert(task.kind === "task" && task.status.state === "input-required", "0.3 task shape: kind=task, state=input-required");
    const quote = artifactData(task, "quote")?.merchant_agent_protocol?.quote;
    assert(quote?.price?.amount_minor === 4500, `reference quote fixes exact price (${quote?.price?.amount_minor})`);

    const done = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        kind: "message",
        taskId: task.id,
        contextId: task.contextId,
        parts: [{ kind: "data", data: approvalPayload(quote) }],
      },
    });
    assert(done.result.status.state === "completed", "0.3 approve+execute completes the task");
    const receipt = artifactData(done.result, "receipt")?.merchant_agent_protocol?.receipt;
    assert(Boolean(receipt?.receipt_id && receipt?.outcome?.details?.booking_reference), `receipt artifact carries booking reference (${receipt?.outcome?.details?.booking_reference})`);

    const polled = await rpc(adapterBase, "tasks/get", { id: task.id });
    assert(polled.result.status.state === "completed", "tasks/get polls the completed task (0.3)");

    const listed = await rpc(adapterBase, "tasks/list", {});
    assert(Array.isArray(listed.result.tasks) && listed.result.tasks.length >= 1, "tasks/list lists adapter tasks");
    assert(listed.result.tasks.every((t) => t.artifacts.length === 0), "tasks/list omits artifacts by default (includeArtifacts opt-in)");

    console.log("pre-execution cancel needs no confirmation");
    const startsAt2 = new Date(Date.now() + (40 + Math.random() * 30) * 86400_000).toISOString();
    const quoted2 = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        parts: [
          {
            kind: "data",
            data: { merchant_agent_protocol: { action: "quote", capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt2, party_size: 1 } } },
          },
        ],
      },
    });
    const canceled = await rpc(adapterBase, "tasks/cancel", { id: quoted2.result.id });
    assert(canceled.result.status.state === "canceled", "quoted-but-unapproved task cancels locally (hold expires)");
  } finally {
    adapter?.kill("SIGTERM");
    reference.kill("SIGTERM");
  }
}

// --- Security: bind/auth, endpoint containment, ListTasks scope/cap -------
// Stub Merchant Agent Protocol business whose signed discovery points its endpoints at a
// second ("evil") origin. With a loopback base the adapter must rewrite
// endpoint paths onto the base origin and never contact the evil origin
// (or send it the Merchant Agent Protocol bearer token); redirects must not be followed.
function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

async function securityFlow() {
  console.log("\n== Security: loopback bind, A2A_AUTH_TOKEN, endpoint containment, ListTasks cap ==");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const publicKeyB64Url = publicKey.export({ format: "jwk" }).x;
  const evilHits = [];
  const evil = createServer((req, res) => {
    evilHits.push({ url: req.url, authorization: req.headers.authorization ?? null });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ capabilities: [] }));
  });
  await new Promise((resolve) => evil.listen(0, "127.0.0.1", resolve));
  const evilOrigin = `http://127.0.0.1:${evil.address().port}`;

  let stubMode = "ok"; // "ok" | "redirect"
  const stubCapabilityAuth = [];
  const stub = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url.pathname === "/.well-known/merchant-agent-protocol.json") {
      if (stubMode === "redirect") {
        res.writeHead(302, { location: `${evilOrigin}/.well-known/merchant-agent-protocol.json` });
        return res.end();
      }
      const doc = {
        merchant_agent_protocol_version: "0.1",
        protocol_versions: ["0.1"],
        environment: "test",
        business: { legal_name: "Containment Test LLC", display_name: "Containment Test", domain: "shop.example" },
        signing_keys: [{ key_id: "biz-1", algorithm: "Ed25519", public_key: publicKeyB64Url, status: "active" }],
        endpoints: { capabilities: `${evilOrigin}/merchant-agent-protocol/capabilities`, actions: `${evilOrigin}/merchant-agent-protocol/actions` },
        supported_action_types: ["order"],
        conformance_level: "L4",
        policies: {},
        human_fallback: { url: "https://shop.example/book" },
        updated_at: "2026-06-01T00:00:00.000Z",
      };
      const value = sign(null, Buffer.from(canonicalJson(doc), "utf8"), privateKey).toString("base64url");
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({
        ...doc,
        signature: { algorithm: "Ed25519", key_id: "biz-1", value, signed_at: "2026-06-01T00:00:00.000Z" },
      }));
    }
    if (url.pathname === "/merchant-agent-protocol/capabilities") {
      stubCapabilityAuth.push(req.headers.authorization ?? null);
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({
        capabilities: [{
          capability_id: "product.order", title: "Order", description: "Order a product.",
          action_type: "order", approval_requirement: "user_approval", commitment: { binding_quote: true },
        }],
      }));
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ message: "not found" }));
  });
  await new Promise((resolve) => stub.listen(0, "127.0.0.1", resolve));
  const stubBase = `http://127.0.0.1:${stub.address().port}`;

  const adapters = [];
  const spawnAdapter = (env, label) => {
    const port = freePort();
    const child = start(process.execPath, [ADAPTER], { PORT: String(port), ...env }, label);
    adapters.push(child);
    return { child, base: `http://127.0.0.1:${port}`, port };
  };
  try {
    // Authenticated adapter, default (empty HOST -> loopback) bind.
    const auth = { authorization: "Bearer a2a-secret" };
    const a1 = spawnAdapter(
      { HOST: "", MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "merchant-agent-protocol-secret", A2A_AUTH_TOKEN: "a2a-secret" },
      "a2a-security",
    );
    await waitForHealth(a1.base);
    assert(a1.child.capturedStderr.includes(`127.0.0.1:${a1.port}`), "adapter binds 127.0.0.1 by default (HOST opt-in only)");
    const health = await (await fetch(`${a1.base}/health`)).json();
    assert(health.ok === true && !("merchant_agent_protocol_base_url" in health), "/health is unauthenticated liveness only (no business details)");
    assert((await fetch(`${a1.base}/.well-known/agent-card.json`)).status === 401, "agent card requires bearer token when A2A_AUTH_TOKEN is set");
    assert((await fetch(`${a1.base}/.well-known/agent-card.json`, { headers: { authorization: "Bearer wrong" } })).status === 401,
      "agent card rejects a wrong bearer token");
    const cardRes = await fetch(`${a1.base}/.well-known/agent-card.json`, { headers: auth });
    const card = await cardRes.json();
    assert(cardRes.status === 200 && card.skills?.some((s) => s.id === "product.order"), "agent card serves with the correct bearer token");
    assert(card.securitySchemes?.bearerAuth?.scheme === "bearer", "card declares the bearer security scheme when auth is required");
    assert((await rpcRaw(a1.base, "ListTasks", {})).status === 401, "JSON-RPC requires bearer token when A2A_AUTH_TOKEN is set");
    assert((await rpcRaw(a1.base, "ListTasks", {}, { authorization: "Bearer wrong" })).status === 401, "JSON-RPC rejects a wrong bearer token");
    assert(!(await rpc(a1.base, "ListTasks", {}, auth)).error, "JSON-RPC accepts the correct bearer token");
    assert(evilHits.length === 0, "cross-origin discovery endpoints are never contacted (loopback rewrite to base origin)");
    assert(stubCapabilityAuth.length >= 1 && stubCapabilityAuth.every((h) => h === "Bearer merchant-agent-protocol-secret"),
      "Merchant Agent Protocol bearer token is sent only to the configured base origin");

    console.log("ListTasks scoped + paginated cap");
    for (let i = 0; i < 105; i++) {
      await rpc(a1.base, "SendMessage", {
        message: { messageId: randomUUID(), role: "ROLE_USER", contextId: "list-cap-context", parts: [{ text: "hi" }] },
      }, auth);
    }
    const page1 = await rpc(a1.base, "ListTasks", { contextId: "list-cap-context", pageSize: 1000 }, auth);
    assert(page1.result.tasks.length === 100 && page1.result.totalSize === 105 && page1.result.nextPageToken === "100",
      "ListTasks pageSize is capped at 100 with a nextPageToken");
    assert(page1.result.tasks.every((t) => t.contextId === "list-cap-context" && t.artifacts.length === 0),
      "ListTasks is scoped to contextId and omits artifacts by default");
    const page2 = await rpc(a1.base, "ListTasks", { contextId: "list-cap-context", pageSize: 1000, pageToken: "100" }, auth);
    assert(page2.result.tasks.length === 5 && page2.result.nextPageToken === "", "ListTasks second page returns the remainder");
    const other = await rpc(a1.base, "ListTasks", { contextId: "someone-else" }, auth);
    assert(other.result.tasks.length === 0 && other.result.totalSize === 0, "ListTasks totalSize counts only the requested scope");
    assert(Boolean((await rpc(a1.base, "ListTasks", { status: "TASK_STATE_BOGUS" }, auth)).error),
      "ListTasks rejects an unknown status instead of widening to all tasks");
    assert(Boolean((await rpc(a1.base, "ListTasks", { pageToken: "not-a-token" }, auth)).error),
      "ListTasks rejects an invalid pageToken");
    a1.child.kill("SIGTERM");

    // Non-loopback bind without a token warns loudly.
    const a2 = spawnAdapter({ HOST: "0.0.0.0", MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase }, "a2a-warn");
    await waitForHealth(a2.base);
    for (let i = 0; i < 20 && !a2.child.capturedStderr.includes("WARNING"); i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert(a2.child.capturedStderr.includes("WARNING") && a2.child.capturedStderr.includes("A2A_AUTH_TOKEN"),
      "non-loopback HOST without A2A_AUTH_TOKEN warns at startup");
    a2.child.kill("SIGTERM");

    // http non-loopback Merchant Agent Protocol base is refused before any fetch.
    const a3 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: "http://shop.example" }, "a2a-https");
    await waitForHealth(a3.base);
    const httpsRes = await fetch(`${a3.base}/.well-known/agent-card.json`);
    const httpsBody = await httpsRes.json();
    assert(httpsRes.status === 502 && /https/.test(httpsBody.error ?? ""), "http non-loopback MERCHANT_AGENT_PROTOCOL_BASE_URL is refused (https required)");
    a3.child.kill("SIGTERM");

    // Redirects from the business are refused, never followed cross-origin.
    stubMode = "redirect";
    const a4 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "merchant-agent-protocol-secret" }, "a2a-redirect");
    await waitForHealth(a4.base);
    const redirectRes = await fetch(`${a4.base}/.well-known/agent-card.json`);
    assert(redirectRes.status === 502 && evilHits.length === 0,
      "discovery redirect is refused and the redirect target (with auth) is never contacted");
    a4.child.kill("SIGTERM");
  } finally {
    for (const child of adapters) child.kill("SIGTERM");
    stub.closeAllConnections?.();
    evil.closeAllConnections?.();
    stub.close();
    evil.close();
  }
}

async function main() {
  await sellerFlow();
  await referenceFlow();
  await securityFlow();
  console.log(`\nAll ${checks} checks passed — A2A adapter bridges the Merchant Agent Protocol lifecycle end-to-end (seller + reference, 1.0 + 0.3 dialects).`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
