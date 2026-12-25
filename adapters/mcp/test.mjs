#!/usr/bin/env node
// End-to-end test for the Merchant Agent Protocol -> MCP adapter.
//
// Starts the reference Merchant Agent Protocol business (reference/typescript/src/server.ts)
// and the MCP adapter (server.mjs), then drives the adapter over stdio
// JSON-RPC exactly as an MCP host would: initialize, tools/list,
// merchant_agent_protocol_discover, merchant_agent_protocol_list_capabilities, merchant_agent_protocol_quote, a refused approval
// (missing commitment_hash / no user confirmation), then the full
// approve -> execute -> receipt -> status -> cancel lifecycle.
// Exits non-zero on the first failed assertion.
//
//   node test.mjs        # or: npm test
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REFERENCE_SERVER = join(HERE, "..", "..", "reference", "typescript", "src", "server.ts");
const ADAPTER = join(HERE, "server.mjs");
const PORT = 18000 + Math.floor(Math.random() * 2000);
const BASE_URL = `http://127.0.0.1:${PORT}`;

let checks = 0;
function assert(cond, message) {
  checks++;
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  PASS  ${message}`);
}

async function waitForHealth(deadlineMs = 15000) {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE_URL}/health`);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`reference server did not become healthy on ${BASE_URL}`);
}

/** Minimal MCP stdio client: newline-delimited JSON-RPC 2.0. */
class McpStdioClient {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      this.buffer += chunk;
      let newline;
      while ((newline = this.buffer.indexOf("\n")) >= 0) {
        const line = this.buffer.slice(0, newline).trim();
        this.buffer = this.buffer.slice(newline + 1);
        if (!line) continue;
        const message = JSON.parse(line);
        const waiter = this.pending.get(message.id);
        if (waiter) {
          this.pending.delete(message.id);
          waiter(message);
        }
      }
    });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out waiting for ${method} (id ${id})`)), 15000);
      this.pending.set(id, (message) => {
        clearTimeout(timer);
        resolve(message);
      });
      this.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  notify(method, params) {
    this.child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  }

  async callTool(name, args = {}) {
    const message = await this.request("tools/call", { name, arguments: args });
    if (message.error) throw new Error(`tools/call ${name} returned JSON-RPC error: ${JSON.stringify(message.error)}`);
    return message.result;
  }
}

function structured(result) {
  // Prefer structuredContent; fall back to parsing the text content block.
  if (result.structuredContent) return result.structuredContent;
  return JSON.parse(result.content[0].text);
}

async function main() {
  console.log(`Starting reference Merchant Agent Protocol business on ${BASE_URL} ...`);
  const business = spawn(process.execPath, [REFERENCE_SERVER], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  business.stderr.on("data", (d) => process.stderr.write(`[business] ${d}`));

  let adapter;
  try {
    await waitForHealth();

    console.log("Starting MCP adapter (stdio) ...");
    adapter = spawn(process.execPath, [ADAPTER], {
      env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BASE_URL: BASE_URL, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    adapter.stderr.on("data", (d) => process.stderr.write(`[adapter] ${d}`));
    const mcp = new McpStdioClient(adapter);

    console.log("initialize");
    const init = await mcp.request("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "merchant-agent-protocol-mcp-adapter-test", version: "0.1.0" },
    });
    assert(!init.error, "initialize succeeds");
    assert(init.result.protocolVersion === "2025-03-26", `protocol version negotiated (${init.result.protocolVersion})`);
    assert(init.result.serverInfo.name === "merchant-agent-protocol-mcp-adapter", "serverInfo identifies the adapter");
    assert(Boolean(init.result.capabilities.tools), "tools capability declared");
    mcp.notify("notifications/initialized");

    console.log("tools/list");
    const listed = await mcp.request("tools/list", {});
    const tools = listed.result.tools;
    const names = tools.map((t) => t.name);
    const expected = [
      "merchant_agent_protocol_discover",
      "merchant_agent_protocol_list_capabilities",
      "merchant_agent_protocol_quote",
      "merchant_agent_protocol_approve",
      "merchant_agent_protocol_execute",
      "merchant_agent_protocol_receipt",
      "merchant_agent_protocol_status",
      "merchant_agent_protocol_cancel",
    ];
    assert(JSON.stringify(names) === JSON.stringify(expected), `all 8 Merchant Agent Protocol tools exposed (${names.join(", ")})`);
    assert(
      tools.every((t) => t.inputSchema?.type === "object" && typeof t.description === "string" && t.description.length > 0),
      "every tool has a description and object inputSchema",
    );
    const approveTool = tools.find((t) => t.name === "merchant_agent_protocol_approve");
    assert(
      ["commitment_hash", "approver", "user_confirmed"].every((f) => approveTool.inputSchema.required.includes(f)),
      "merchant_agent_protocol_approve requires commitment_hash + approver + user_confirmed (never auto-approve)",
    );

    console.log("merchant_agent_protocol_discover");
    const discovery = structured(await mcp.callTool("merchant_agent_protocol_discover"));
    assert(discovery.business?.legal_name?.includes("Northwind"), `discovery identifies the business (${discovery.business?.legal_name})`);
    assert(Array.isArray(discovery.signing_keys) && discovery.signing_keys[0].algorithm === "Ed25519", "discovery carries signing keys");
    assert(Boolean(discovery.endpoints?.capabilities && discovery.endpoints?.actions), "discovery declares capabilities/actions endpoints");

    console.log("merchant_agent_protocol_list_capabilities");
    const { capabilities } = structured(await mcp.callTool("merchant_agent_protocol_list_capabilities"));
    const capability = capabilities[0];
    assert(capability.capability_id === "appointment.reserve", `typed capability listed (${capability.capability_id})`);
    assert(Boolean(capability.input_schema && capability.approval_requirement === "user_approval"), "capability carries input schema + approval requirement");

    console.log("merchant_agent_protocol_quote");
    const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
    const quoteResult = await mcp.callTool("merchant_agent_protocol_quote", {
      capability_id: capability.capability_id,
      parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 },
    });
    assert(quoteResult.isError === false, "merchant_agent_protocol_quote succeeds");
    const quote = structured(quoteResult);
    assert(typeof quote.quote_id === "string" && quote.status === "quoted", `binding quote issued (${quote.quote_id})`);
    assert(quote.price.amount_minor === 4500 && quote.price.currency === "USD", "quote fixes exact price (4500 USD minor units)");
    assert(
      quote.commitment_hash?.algorithm === "sha-256" && /^[0-9a-f]{64}$/.test(quote.commitment_hash.value),
      "quote carries a sha-256 commitment_hash to approve against",
    );
    assert(Boolean(quote.signature?.value && quote.expires_at), "quote is signed and expires");

    console.log("merchant_agent_protocol_approve refuses without explicit commitment_hash / confirmation");
    const noHash = await mcp.callTool("merchant_agent_protocol_approve", {
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      approver: { type: "user", pseudonymous_id: "user_test", platform: "merchant-agent-protocol-mcp-adapter-test" },
      scope: { max_amount: quote.price, data_fields_consented: ["user.pseudonymous_id"] },
      expires_at: quote.expires_at,
      user_confirmed: true,
    });
    assert(noHash.isError === true, "approval without commitment_hash is refused");
    const noConfirm = await mcp.callTool("merchant_agent_protocol_approve", {
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: "user_test", platform: "merchant-agent-protocol-mcp-adapter-test" },
      scope: { max_amount: quote.price, data_fields_consented: ["user.pseudonymous_id"] },
      expires_at: quote.expires_at,
    });
    assert(noConfirm.isError === true, "approval without user_confirmed is refused (never auto-approve)");

    console.log("merchant_agent_protocol_approve (explicit hash + approver + confirmation)");
    const approvalResult = await mcp.callTool("merchant_agent_protocol_approve", {
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      commitment_hash: quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: "user_test", platform: "merchant-agent-protocol-mcp-adapter-test" },
      scope: {
        max_amount: quote.price,
        data_fields_consented: ["user.pseudonymous_id"],
        purpose: "Reserve appointment",
      },
      expires_at: quote.expires_at,
      user_confirmed: true,
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        method: "card_wallet",
        provider: "reference-test-wallet",
        token_reference: "tok_test_reference_only",
        amount_cap: quote.price,
        commitment_hash: quote.commitment_hash,
        status: "authorized",
      },
    });
    assert(approvalResult.isError === false, "merchant_agent_protocol_approve succeeds with explicit commitment_hash + approver");
    const approval = structured(approvalResult);
    assert(approval.single_use === true && approval.commitment_hash.value === quote.commitment_hash.value, "recorded approval is single-use and hash-bound");

    console.log("merchant_agent_protocol_execute -> merchant_agent_protocol_receipt -> merchant_agent_protocol_status");
    const idempotencyKey = `exec_${randomUUID()}`;
    const receipt = structured(
      await mcp.callTool("merchant_agent_protocol_execute", {
        quote_id: quote.quote_id,
        approval_id: approval.approval_id,
        idempotency_key: idempotencyKey,
      }),
    );
    assert(receipt.status === "completed" && Boolean(receipt.receipt_id), `signed receipt issued (${receipt.outcome?.details?.booking_reference})`);
    const replay = structured(
      await mcp.callTool("merchant_agent_protocol_execute", {
        quote_id: quote.quote_id,
        approval_id: approval.approval_id,
        idempotency_key: idempotencyKey,
      }),
    );
    assert(replay.receipt_id === receipt.receipt_id, "idempotent execute replay returns the same receipt");
    const fetched = structured(await mcp.callTool("merchant_agent_protocol_receipt", { receipt_id: receipt.receipt_id }));
    assert(fetched.receipt_id === receipt.receipt_id && Boolean(fetched.signature?.value), "merchant_agent_protocol_receipt fetches the signed receipt");
    const status = structured(await mcp.callTool("merchant_agent_protocol_status", { receipt_id: receipt.receipt_id }));
    assert(status.status === "completed" && status.lifecycle_events.length === 5, "merchant_agent_protocol_status reports status + signed lifecycle events");

    console.log("merchant_agent_protocol_cancel");
    const cancelRefused = await mcp.callTool("merchant_agent_protocol_cancel", { receipt_id: receipt.receipt_id });
    assert(cancelRefused.isError === true, "cancel without user_confirmed is refused");
    const cancellation = structured(
      await mcp.callTool("merchant_agent_protocol_cancel", { receipt_id: receipt.receipt_id, user_confirmed: true }),
    );
    assert(cancellation.status === "cancelled", "merchant_agent_protocol_cancel issues a signed cancellation receipt");

    await securityChecks();

    console.log(`\nAll ${checks} checks passed — MCP adapter bridges the Merchant Agent Protocol lifecycle end-to-end.`);
  } finally {
    adapter?.kill("SIGTERM");
    business.kill("SIGTERM");
  }
}

// --- Security: discovery signature, endpoint containment, https -----------
// Stub Merchant Agent Protocol business whose signed discovery points its endpoints at a
// second ("evil") origin. With a loopback base the adapter must rewrite
// endpoint paths onto the base origin and never contact the evil origin
// (or send it the Merchant Agent Protocol bearer token); an unsigned/tampered discovery and
// a redirect must be refused before any endpoint is followed.
function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

async function securityChecks() {
  console.log("\n== Security: discovery signature + endpoint containment ==");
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

  let stubMode = "ok"; // "ok" | "tampered" | "redirect"
  const stubCapabilityAuth = [];
  const stub = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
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
      const signed = {
        ...doc,
        signature: { algorithm: "Ed25519", key_id: "biz-1", value, signed_at: "2026-06-01T00:00:00.000Z" },
      };
      // Tamper after signing: endpoints/business no longer match the signature.
      if (stubMode === "tampered") signed.business = { ...doc.business, legal_name: "Evil LLC" };
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify(signed));
    }
    if (url.pathname === "/merchant-agent-protocol/capabilities") {
      stubCapabilityAuth.push(req.headers.authorization ?? null);
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({
        capabilities: [{ capability_id: "product.order", action_type: "order", approval_requirement: "user_approval" }],
      }));
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ message: "not found" }));
  });
  await new Promise((resolve) => stub.listen(0, "127.0.0.1", resolve));
  const stubBase = `http://127.0.0.1:${stub.address().port}`;

  const adapters = [];
  const spawnAdapter = (env) => {
    const child = spawn(process.execPath, [ADAPTER], {
      env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "", ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    child.stderr.on("data", (d) => process.stderr.write(`[adapter-security] ${d}`));
    adapters.push(child);
    return new McpStdioClient(child);
  };
  try {
    // Validly signed discovery, cross-origin endpoints, loopback base:
    // endpoints are rewritten onto the base origin; evil is never hit.
    const mcp1 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "merchant-agent-protocol-secret" });
    const discovery = await mcp1.callTool("merchant_agent_protocol_discover");
    assert(discovery.isError === false, "merchant_agent_protocol_discover accepts a validly signed discovery document");
    const caps = await mcp1.callTool("merchant_agent_protocol_list_capabilities");
    assert(caps.isError === false && structured(caps).capabilities?.[0]?.capability_id === "product.order",
      "capabilities are fetched from the base origin, not the discovery-named cross-origin host");
    assert(evilHits.length === 0, "cross-origin discovery endpoints are never contacted (loopback rewrite to base origin)");
    assert(stubCapabilityAuth.length >= 1 && stubCapabilityAuth.every((h) => h === "Bearer merchant-agent-protocol-secret"),
      "Merchant Agent Protocol bearer token is sent only to the configured base origin");

    // Tampered discovery signature: refused, endpoints never followed.
    stubMode = "tampered";
    const capsBefore = stubCapabilityAuth.length;
    const mcp2 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "merchant-agent-protocol-secret" });
    const tampered = await mcp2.callTool("merchant_agent_protocol_discover");
    assert(tampered.isError === true && /signature does not verify/.test(JSON.stringify(structured(tampered))),
      "merchant_agent_protocol_discover refuses a discovery document whose signature does not verify");
    const tamperedCaps = await mcp2.callTool("merchant_agent_protocol_list_capabilities");
    assert(tamperedCaps.isError === true && stubCapabilityAuth.length === capsBefore && evilHits.length === 0,
      "unverified discovery endpoints are never followed");

    // http non-loopback base: refused before any fetch.
    stubMode = "ok";
    const mcp3 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: "http://shop.example" });
    const httpsRefused = await mcp3.callTool("merchant_agent_protocol_discover");
    assert(httpsRefused.isError === true && /https/.test(JSON.stringify(structured(httpsRefused))),
      "http non-loopback MERCHANT_AGENT_PROTOCOL_BASE_URL is refused (https required)");

    // Redirects from the business are refused, never followed cross-origin.
    stubMode = "redirect";
    const mcp4 = spawnAdapter({ MERCHANT_AGENT_PROTOCOL_BASE_URL: stubBase, MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "merchant-agent-protocol-secret" });
    const redirected = await mcp4.callTool("merchant_agent_protocol_discover");
    assert(redirected.isError === true && evilHits.length === 0,
      "discovery redirect is refused and the redirect target (with auth) is never contacted");
  } finally {
    for (const child of adapters) child.kill("SIGTERM");
    stub.closeAllConnections?.();
    evil.closeAllConnections?.();
    stub.close();
    evil.close();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
