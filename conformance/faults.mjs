#!/usr/bin/env node
// Merchant Agent Protocol fault-injection harness.
// Zero dependencies: Node.js builtins only.
//
// adversarial.mjs asks "can an attacker break it?"; this asks "does it
// stay correct when the network and clocks misbehave?" — the failure
// modes of spec/MULTIPARTY-AND-FAILURE.md Part B and the chaos matrix in
// docs/HARDENING-PLAN.md:
//
//   * dropped response after execute/approve/cancel (the server committed,
//     the client never saw it) -> retry with the SAME idempotency key /
//     approval must converge on the one original outcome, never a second
//     charge/order/restock. A real fault proxy sits between client and
//     seller, forwards the request, reads the committed response, then
//     destroys the client socket without delivering it.
//   * duplicate delivery (approve/execute/cancel delivered N times,
//     sequentially and concurrently) -> exactly one effect.
//   * concurrent execute race (same approval, different keys) -> exactly
//     one winner, taxonomy rejection for the rest.
//   * inventory race for the last unit (concurrent quotes) -> exactly one
//     hold; multi-item quote atomicity (no partial hold leak).
//   * clock skew: approval approved_at inside/outside the ±5min tolerance,
//     backdated before quote issuance, expired approval, approval
//     outliving the quote, execute after approval expiry (then re-approve:
//     an expired approval must not burn a still-valid quote), quote expiry
//     releasing its inventory hold.
//   * webhook forgery/replay (gateway order webhooks): genuine signed
//     delivery processed once; exact replay deduplicated by event_id;
//     tampered / attacker-signed / stale deliveries rejected by a
//     reference receiver; duplicate execute emits no second webhook;
//     dead webhook endpoint does not fail the order (retry scheduled with
//     backoff; full retry/DLQ/restart cycle: webhook-retry.mjs).
//   * server restart mid-flow, both modes: without persistence, seller
//     state is in-memory — old quote/approval/receipt unknown after
//     restart (taxonomy 404, never 5xx, never phantom/double order),
//     inventory resets, committed order lost (documented gap); signing
//     keys survive with MERCHANT_AGENT_PROTOCOL_KEY_FILE (docs/KEY-CUSTODY.md). With
//     MERCHANT_AGENT_PROTOCOL_STATE_FILE + MERCHANT_AGENT_PROTOCOL_KEY_FILE, restart mid-flow and after commit
//     must survive fully. Reference persistence: persistence-test.mjs.
//
// Usage: node faults.mjs [--json]   (spawns seller + gateway + short-TTL
// seller on ephemeral ports; this is what CI runs)
// Exit code: 0 if every check passes, else 1 (2 on usage).
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const asJson = process.argv.includes("--json");
if (process.argv.slice(2).some((a) => a !== "--json")) {
  console.error("usage: node faults.mjs [--json]");
  process.exit(2);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const clone = (v) => JSON.parse(JSON.stringify(v));
const results = [];
const notes = [];
const check = (name, pass, detail = "") => {
  results.push({ name, pass: Boolean(pass), detail: String(detail ?? "") });
  return Boolean(pass);
};

// --- independent canonical JSON / signatures (as in adversarial.mjs) -------
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
function verifyDoc(doc, publicKeyB64Url) {
  const sig = doc?.signature;
  if (!sig?.value || sig.algorithm !== "Ed25519" || typeof sig.key_id !== "string") return false;
  const { signature, ...unsigned } = doc;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key, Buffer.from(sig.value, "base64url"));
  } catch { return false; }
}
function makeSigner(keyId) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const public_key = publicKey.export({ format: "jwk" }).x;
  return {
    key_id: keyId, public_key,
    signDoc(doc) {
      const { signature, ...unsigned } = doc;
      return {
        ...unsigned,
        signature: {
          algorithm: "Ed25519", key_id: keyId,
          value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
          signed_at: new Date().toISOString(),
        },
      };
    },
  };
}
const agent = makeSigner("faults-agent-1");
const attacker = makeSigner("faults-attacker-1");

// Approver per approval/receipt, shared across Client instances (one
// agent key): cancel must sign the ownership proof for the approver
// who approved that receipt, even when a different Client cancels it.
const approverByApproval = new Map();
const approverByReceipt = new Map();
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";

// --- generic Merchant Agent Protocol client for seller-shaped endpoints -------------------------
class Client {
  constructor(base) { this.base = base.replace(/\/$/, ""); this.businessKey = ""; }
  async call(method, path, body) {
    const res = await fetch(this.base + path, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { status: res.status, ok: res.ok, json };
  }
  async discover() {
    const r = await this.call("GET", "/.well-known/merchant-agent-protocol.json");
    const key = (r.json?.signing_keys ?? []).find((k) => k.status === "active") ?? r.json?.signing_keys?.[0];
    this.businessKey = key?.public_key ?? "";
    this.discovery = r.json;
    return r;
  }
  quote(items, extra = {}) {
    return this.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: "product.order", parameters: { items, ...extra } });
  }
  buildApproval(quote, mutate) {
    const approver = { type: "user", pseudonymous_id: `faults_${randomUUID().slice(0, 8)}`, platform: "faults-harness" };
    const approval = {
      approval_id: randomUUID(),
      quote_id: quote.quote_id,
      capability_id: quote.capability_id,
      business: clone(quote.business),
      commitment_hash: clone(quote.commitment_hash),
      approver,
      approved_at: new Date().toISOString(),
      expires_at: quote.expires_at,
      single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: clone(quote.payment.amount_cap), data_fields_consented: ["user.pseudonymous_id"], purpose: "fault injection" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        quote_id: quote.quote_id, business: clone(quote.business),
        payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
        purpose: paymentPurpose(quote), valid_until: quote.expires_at,
        method: "card_wallet", provider: "faults-harness",
        token_reference: "tok_test_faults_only",
        amount_cap: clone(quote.payment.amount_cap),
        commitment_hash: clone(quote.commitment_hash),
        status: "authorized",
      },
      extensions: {
        "io.github.jingyao1991.merchant-agent-protocol.reference": {
          agent_signing_key: { key_id: agent.key_id, algorithm: "Ed25519", public_key: agent.public_key, status: "active" },
        },
      },
    };
    if (mutate) mutate(approval);
    approverByApproval.set(approval.approval_id, approval.approver);
    return agent.signDoc(approval);
  }
  approve(approval) { return this.call("POST", "/merchant-agent-protocol/actions/approve", approval); }
  async execute(quote, approval, key = `fault_${randomUUID()}`) {
    const r = await this.call("POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: key });
    if (r.ok && r.json?.receipt_id) {
      approverByReceipt.set(r.json.receipt_id,
        approverByApproval.get(approval.approval_id) ?? approval.approver);
    }
    return r;
  }
  cancel(receiptId, key = `fault_cancel_${randomUUID()}`) {
    const approver = approverByReceipt.get(receiptId);
    if (!approver) throw new Error(`no approver stored for receipt ${receiptId}; cannot sign cancel ownership proof`);
    return this.call("POST", "/merchant-agent-protocol/actions/cancel", agent.signDoc({
      receipt_id: receiptId, idempotency_key: key, action: "cancel",
      requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: agent.key_id, algorithm: "Ed25519", public_key: agent.public_key, status: "active" },
      } },
    }));
  }
  async inventory() {
    const r = await this.call("GET", "/api/products");
    if (!r.ok || !Array.isArray(r.json?.products)) return null;
    return Object.fromEntries(r.json.products.map((p) => [p.sku, p.inventory_available]));
  }
  async buy(items) { // quote+approve+execute, returns {quote, approval, receipt, key}
    const q = await this.quote(items);
    if (!q.ok) throw new Error(`quote failed: ${q.status} ${JSON.stringify(q.json)}`);
    const approval = this.buildApproval(q.json);
    const a = await this.approve(approval);
    if (!a.ok) throw new Error(`approve failed: ${a.status} ${JSON.stringify(a.json)}`);
    const key = `fault_${randomUUID()}`;
    const e = await this.execute(q.json, approval, key);
    if (!e.ok) throw new Error(`execute failed: ${e.status} ${JSON.stringify(e.json)}`);
    return { quote: q.json, approval, receipt: e.json, key };
  }
}
const isTaxonomy = (r) =>
  r.json && typeof r.json.code === "string" && r.json.code.startsWith("merchant-agent-protocol.") &&
  typeof r.json.category === "string" && typeof r.json.retryable === "boolean";
const expectReject = (name, r, category) =>
  check(name, !r.ok && r.status >= 400 && r.status < 500 && isTaxonomy(r) &&
    (category === undefined || r.json.category === category),
    `${r.status} ${r.json?.code ?? ""}`);

// --- spawning ---------------------------------------------------------------
async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createNetServer();
    srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
    srv.on("error", reject);
  });
}
const children = [];
async function spawnServer(script, env = {}, port = null) {
  port = port ?? (await freePort());
  const child = spawn(process.execPath, [script], {
    env: { ...process.env, PORT: String(port), ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  children.push(child);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`${script} exited early: ${stderr}`);
    try { const res = await fetch(`${base}/health`); if (res.ok) return { base, child, port }; }
    catch { /* not up yet */ }
    await sleep(100);
  }
  child.kill();
  throw new Error(`${script} did not become healthy: ${stderr}`);
}
async function killAndWait(child) {
  if (child.exitCode !== null) return;
  const exited = new Promise((r) => child.once("exit", r));
  child.kill("SIGKILL");
  await exited;
}

// --- fault proxy: drops committed responses ---------------------------------
// Forwards to upstream, reads the full upstream response (so the server has
// committed), then destroys the client socket instead of delivering it for
// the next N matching requests. The client sees a network error and cannot
// know whether the operation happened — the unknown-outcome case.
async function startFaultProxy(upstreamBase) {
  const dropQueue = []; // path substrings, one drop each
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    let upstream;
    try {
      upstream = await fetch(upstreamBase + req.url, {
        method: req.method,
        headers: { "content-type": "application/json" },
        body: req.method === "GET" ? undefined : body,
      });
    } catch {
      res.writeHead(502); res.end(); return;
    }
    const text = await upstream.text();
    const dropIdx = dropQueue.findIndex((p) => req.url.includes(p));
    if (dropIdx >= 0) {
      dropQueue.splice(dropIdx, 1);
      req.socket.destroy(); // committed upstream, response never delivered
      return;
    }
    res.writeHead(upstream.status, { "content-type": "application/json" });
    res.end(text);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    base: `http://127.0.0.1:${server.address().port}`,
    dropNext(pathSubstring) { dropQueue.push(pathSubstring); },
    close: () => new Promise((r) => server.close(r)),
  };
}

async function main() {
  const sellerScript = join(ROOT, "examples/independent-seller/server.mjs");
  const gatewayScript = join(ROOT, "gateway/server.mjs");

  // =========================================================================
  // Seller: dropped responses, duplicate delivery, races, clock skew
  // =========================================================================
  const seller = await spawnServer(sellerScript);
  const direct = new Client(seller.base);
  await direct.discover();
  check("setup: seller discovery verifies", verifyDoc(direct.discovery, direct.businessKey));
  const proxy = await startFaultProxy(seller.base);
  const viaProxy = new Client(proxy.base);
  viaProxy.businessKey = direct.businessKey;
  const inv0 = await direct.inventory();

  // ---- dropped response after execute ---------------------------------------
  {
    const q = (await viaProxy.quote([{ sku: "speckled-mug", quantity: 2 }])).json;
    const approval = viaProxy.buildApproval(q);
    check("dropped execute: approval recorded", (await viaProxy.approve(approval)).ok);
    const key = `fault_${randomUUID()}`;
    proxy.dropNext("/merchant-agent-protocol/actions/execute");
    let dropped = false;
    try { await viaProxy.execute(q, approval, key); } catch { dropped = true; }
    check("dropped execute: client sees network failure (outcome unknown)", dropped);
    const invAfterDrop = await direct.inventory();
    check("dropped execute: server had committed (inventory decremented once)",
      invAfterDrop["speckled-mug"] === inv0["speckled-mug"] - 2,
      `${inv0["speckled-mug"]} -> ${invAfterDrop["speckled-mug"]}`);
    const retry = await viaProxy.execute(q, approval, key);
    check("dropped execute: retry with same idempotency key returns the original receipt",
      retry.ok && verifyDoc(retry.json, direct.businessKey) && retry.json.status === "completed",
      retry.json?.receipt_id ?? "");
    const retry2 = await viaProxy.execute(q, approval, key);
    check("dropped execute: second retry still the same receipt (no double charge)",
      retry2.ok && retry2.json?.receipt_id === retry.json?.receipt_id);
    const invAfterRetries = await direct.inventory();
    check("dropped execute: retries did not decrement again",
      invAfterRetries["speckled-mug"] === inv0["speckled-mug"] - 2);
    expectReject("dropped execute: retry with a NEW key is consent-rejected, not a second order",
      await viaProxy.execute(q, approval), "consent");
    // Dropped cancel response: retry converges, restock exactly once.
    proxy.dropNext("/merchant-agent-protocol/actions/cancel");
    let cancelDropped = false;
    try { await viaProxy.cancel(retry.json.receipt_id); } catch { cancelDropped = true; }
    check("dropped cancel: client sees network failure", cancelDropped);
    const cancelRetry = await viaProxy.cancel(retry.json.receipt_id);
    check("dropped cancel: retry returns the one cancellation receipt",
      cancelRetry.ok && cancelRetry.json?.status === "cancelled" && verifyDoc(cancelRetry.json, direct.businessKey));
    const cancelRetry2 = await viaProxy.cancel(retry.json.receipt_id);
    check("dropped cancel: further retry same cancellation (no double refund/restock)",
      cancelRetry2.ok && cancelRetry2.json?.receipt_id === cancelRetry.json?.receipt_id);
    const invRestored = await direct.inventory();
    check("dropped cancel: inventory restored exactly once",
      invRestored["speckled-mug"] === inv0["speckled-mug"],
      `${invRestored["speckled-mug"]} vs ${inv0["speckled-mug"]}`);
  }

  // ---- dropped response after approve ----------------------------------------
  {
    const q = (await viaProxy.quote([{ sku: "oak-trivet", quantity: 1 }])).json;
    const approval = viaProxy.buildApproval(q);
    proxy.dropNext("/merchant-agent-protocol/actions/approve");
    let dropped = false;
    try { await viaProxy.approve(approval); } catch { dropped = true; }
    check("dropped approve: client sees network failure", dropped);
    expectReject("dropped approve: re-delivering same approval is replay-rejected (it WAS recorded)",
      await viaProxy.approve(approval), "consent");
    const e = await viaProxy.execute(q, approval);
    check("dropped approve: execute with the recorded approval succeeds exactly once",
      e.ok && verifyDoc(e.json, direct.businessKey));
    await direct.cancel(e.json.receipt_id);
  }

  // ---- duplicate delivery ------------------------------------------------------
  {
    const q = (await direct.quote([{ sku: "bud-vase", quantity: 1 }])).json;
    const approval = direct.buildApproval(q);
    const approves = await Promise.all(Array.from({ length: 4 }, () => direct.approve(approval)));
    check("duplicate approve x4 concurrent: exactly one recorded, rest consent-rejected",
      approves.filter((r) => r.ok).length === 1 &&
      approves.filter((r) => !r.ok && isTaxonomy(r) && r.json.category === "consent").length === 3,
      approves.map((r) => r.status).join(","));
    const key = `fault_${randomUUID()}`;
    const executes = await Promise.all(Array.from({ length: 5 }, () => direct.execute(q, approval, key)));
    check("duplicate execute x5 same key concurrent: all return the one receipt",
      executes.every((r) => r.ok) &&
      new Set(executes.map((r) => r.json?.receipt_id)).size === 1);
    const inv = await direct.inventory();
    check("duplicate execute: inventory decremented once",
      inv["bud-vase"] === inv0["bud-vase"] - 1, `${inv0["bud-vase"]} -> ${inv["bud-vase"]}`);
    const cancels = await Promise.all(Array.from({ length: 3 }, () => direct.cancel(executes[0].json.receipt_id)));
    check("duplicate cancel x3 concurrent: one cancellation receipt for all",
      cancels.every((r) => r.ok) && new Set(cancels.map((r) => r.json?.receipt_id)).size === 1);
    const inv2 = await direct.inventory();
    check("duplicate cancel: restocked exactly once", inv2["bud-vase"] === inv0["bud-vase"]);
  }

  // ---- concurrent execute race, different keys --------------------------------
  {
    const q = (await direct.quote([{ sku: "espresso-pair", quantity: 1 }])).json;
    const approval = direct.buildApproval(q);
    await direct.approve(approval);
    const races = await Promise.all(Array.from({ length: 8 }, () => direct.execute(q, approval)));
    const winners = races.filter((r) => r.ok);
    check("concurrent execute race x8 different keys: exactly one winner",
      winners.length === 1 &&
      races.filter((r) => !r.ok && isTaxonomy(r) && r.json.category === "consent").length === 7,
      races.map((r) => r.status).join(","));
    const inv = await direct.inventory();
    check("concurrent execute race: inventory decremented once, never negative",
      inv["espresso-pair"] === inv0["espresso-pair"] - 1);
    await direct.cancel(winners[0].json.receipt_id);
  }

  // ---- inventory race: last unit ----------------------------------------------
  {
    check("setup: studio-teapot has exactly one unit", inv0["studio-teapot"] === 1, String(inv0["studio-teapot"]));
    const quotes = await Promise.all(Array.from({ length: 8 }, () =>
      direct.quote([{ sku: "studio-teapot", quantity: 1 }])));
    const winners = quotes.filter((r) => r.ok);
    check("inventory race x8 quotes for last unit: exactly one hold wins",
      winners.length === 1 &&
      quotes.filter((r) => !r.ok && r.status === 409 && r.json?.category === "capacity").length === 7,
      quotes.map((r) => r.status).join(","));
    const invHeld = await direct.inventory();
    check("inventory race: availability 0 while winner holds, mug untouched",
      invHeld["studio-teapot"] === 0 && invHeld["speckled-mug"] === inv0["speckled-mug"]);
    // Multi-item atomicity: mug+teapot must fail whole, leaking no mug hold.
    expectReject("inventory race: multi-item quote including held last unit fails whole",
      await direct.quote([{ sku: "speckled-mug", quantity: 1 }, { sku: "studio-teapot", quantity: 1 }]),
      "capacity");
    const invAfterAtomic = await direct.inventory();
    check("inventory race: failed multi-item quote leaked no partial hold",
      invAfterAtomic["speckled-mug"] === inv0["speckled-mug"]);
    const approval = direct.buildApproval(winners[0].json);
    await direct.approve(approval);
    const e = await direct.execute(winners[0].json, approval);
    check("inventory race: winner executes, last unit sold", e.ok);
    const invSold = await direct.inventory();
    check("inventory race: availability stays 0 after sale (no oversell, no negative)",
      invSold["studio-teapot"] === 0);
    expectReject("inventory race: quote after last unit sold is capacity-rejected",
      await direct.quote([{ sku: "studio-teapot", quantity: 1 }]), "capacity");
    await direct.cancel(e.json.receipt_id);
    const invBack = await direct.inventory();
    check("inventory race: cancel restocks the last unit exactly once", invBack["studio-teapot"] === 1);
  }

  // ---- clock skew ---------------------------------------------------------------
  {
    const skewCase = async (name, mutate, expectOk) => {
      const q = (await direct.quote([{ sku: "oak-trivet", quantity: 1 }])).json;
      const approval = direct.buildApproval(q, mutate);
      const r = await direct.approve(approval);
      if (expectOk) {
        check(name, r.ok, `${r.status} ${r.json?.code ?? ""}`);
        if (r.ok) { const e = await direct.execute(q, approval); if (e.ok) await direct.cancel(e.json.receipt_id); }
      } else {
        expectReject(name, r, "consent");
        // A rejected approval must not burn the quote.
        const good = direct.buildApproval(q);
        const r2 = await direct.approve(good);
        check(`${name} — quote not burned, valid approval then accepted`, r2.ok);
        if (r2.ok) { const e = await direct.execute(q, good); if (e.ok) await direct.cancel(e.json.receipt_id); }
      }
      return q;
    };
    await skewCase("clock skew: approved_at +4min (inside ±5min tolerance) accepted",
      (a) => { a.approved_at = new Date(Date.now() + 4 * 60_000).toISOString(); }, true);
    await skewCase("clock skew: approved_at +10min (outside tolerance) rejected",
      (a) => { a.approved_at = new Date(Date.now() + 10 * 60_000).toISOString(); }, false);
    await skewCase("clock skew: approved_at 4min before quote issuance (slow approver clock) accepted",
      (a) => { a.approved_at = new Date(Date.parse(a.expires_at) - 15 * 60_000 - 4 * 60_000).toISOString(); }, true);
    await skewCase("clock skew: approved_at 10min before quote issuance (backdated) rejected",
      (a) => { a.approved_at = new Date(Date.parse(a.expires_at) - 15 * 60_000 - 10 * 60_000).toISOString(); }, false);
    await skewCase("clock skew: already-expired approval rejected",
      (a) => { a.expires_at = new Date(Date.now() - 1000).toISOString(); }, false);
    await skewCase("clock skew: approval expiring 1s after quote expiry rejected",
      (a) => { a.expires_at = new Date(Date.parse(a.expires_at) + 1000).toISOString(); }, false);

    // Approval expires between approve and execute; re-approval must work.
    const q = (await direct.quote([{ sku: "oak-trivet", quantity: 1 }])).json;
    const shortApproval = direct.buildApproval(q, (a) => {
      a.expires_at = new Date(Date.now() + 1500).toISOString();
      a.payment_authorization.valid_until = a.expires_at;
    });
    check("clock skew: short-lived approval recorded", (await direct.approve(shortApproval)).ok);
    await sleep(1800);
    const invBefore = await direct.inventory();
    expectReject("clock skew: execute after approval expiry rejected, no order",
      await direct.execute(q, shortApproval), "consent");
    const invAfter = await direct.inventory();
    check("clock skew: expired-approval execute changed no inventory",
      invAfter["oak-trivet"] === invBefore["oak-trivet"]);
    const freshApproval = direct.buildApproval(q);
    const reapprove = await direct.approve(freshApproval);
    check("clock skew: expired approval does not burn quote — re-approval accepted", reapprove.ok,
      `${reapprove.status} ${reapprove.json?.code ?? ""}`);
    if (reapprove.ok) {
      const e = await direct.execute(q, freshApproval);
      check("clock skew: re-approved quote executes", e.ok);
      if (e.ok) await direct.cancel(e.json.receipt_id);
    }
  }

  // ---- quote expiry releases hold (short-TTL seller) ---------------------------
  {
    const shortSeller = await spawnServer(sellerScript, { MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "1500" });
    const c = new Client(shortSeller.base);
    await c.discover();
    const q = (await c.quote([{ sku: "studio-teapot", quantity: 1 }])).json;
    const approval = c.buildApproval(q);
    check("quote expiry: approval recorded before expiry", (await c.approve(approval)).ok);
    const held = await c.inventory();
    check("quote expiry: last unit held by live quote", held["studio-teapot"] === 0);
    await sleep(1900);
    expectReject("quote expiry: execute after quote expiry rejected",
      await c.execute(q, approval), "consent");
    const released = await c.inventory();
    check("quote expiry: hold released after expiry (unit available again)",
      released["studio-teapot"] === 1, String(released["studio-teapot"]));
    const q2 = await c.quote([{ sku: "studio-teapot", quantity: 1 }]);
    check("quote expiry: new quote for released unit succeeds", q2.ok);
  }

  // =========================================================================
  // Gateway: webhook forgery / replay / duplicate / dead endpoint
  // =========================================================================
  {
    // Reference webhook receiver: verify signature against the brand's
    // published key, brand-domain match, 5-minute freshness, dedup by
    // event_id. This is the receiver behavior spec/EVENTS-AND-LIFECYCLE.md
    // requires; the harness attacks it with forged/replayed deliveries.
    const receiverState = { processed: [], seen: new Set(), brandKey: "", brandDomain: "" };
    const receiver = createHttpServer(async (req, res) => {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      let payload = null;
      try { payload = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* forged garbage */ }
      const url = new URL(req.url, "http://127.0.0.1");
      const now = url.searchParams.has("now") ? Number(url.searchParams.get("now")) : Date.now();
      const reject = (status, reason) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify({ accepted: false, reason }));
      };
      if (!payload || !verifyDoc(payload, receiverState.brandKey)) return reject(401, "bad_signature");
      if (payload.brand_domain !== receiverState.brandDomain ||
          req.headers["x-merchant-agent-protocol-brand"] !== receiverState.brandDomain) return reject(401, "brand_mismatch");
      if (Math.abs(now - Date.parse(payload.occurred_at)) > 5 * 60_000) return reject(400, "stale");
      if (receiverState.seen.has(payload.event_id)) return reject(200, "duplicate");
      receiverState.seen.add(payload.event_id);
      receiverState.processed.push(payload);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ accepted: true }));
    });
    await new Promise((r) => receiver.listen(0, "127.0.0.1", r));
    const receiverBase = `http://127.0.0.1:${receiver.address().port}`;

    const gateway = await spawnServer(gatewayScript, { GATEWAY_ADMIN_TOKEN: "faults-admin", GATEWAY_DEV_MODE: "1" });
    const admin = { "content-type": "application/json", "x-admin-token": "faults-admin" };
    const domain = "faults-beauty.example.com";
    const onboard = await fetch(`${gateway.base}/admin/brands`, {
      method: "POST", headers: admin,
      body: JSON.stringify({
        domain, name: "Faults Beauty (example)", webhook_url: `${receiverBase}/webhook`,
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 10, tags: ["serum"] }],
      }),
    });
    check("webhook: brand onboarded with webhook endpoint", onboard.ok, String(onboard.status));
    const tenant = new Client(`${gateway.base}/brands/${domain}`);
    await tenant.discover();
    receiverState.brandKey = tenant.businessKey;
    receiverState.brandDomain = domain;

    const { quote, approval, receipt, key } = await tenant.buy([{ sku: "serum", quantity: 1 }]);
    for (let i = 0; i < 50 && receiverState.processed.length === 0; i++) await sleep(100);
    check("webhook: genuine order.created delivered and processed once",
      receiverState.processed.length === 1 &&
      receiverState.processed[0].type === "order.created" &&
      receiverState.processed[0].data.receipt_id === receipt.receipt_id);
    const genuine = receiverState.processed[0];

    const deliver = async (payload, { now = null, brand = domain } = {}) => {
      const res = await fetch(`${receiverBase}/webhook${now ? `?now=${now}` : ""}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-merchant-agent-protocol-event": payload?.type ?? "order.created", "x-merchant-agent-protocol-brand": brand },
        body: JSON.stringify(payload),
      });
      let json = null;
      try { json = await res.json(); } catch { /* ignore */ }
      return { status: res.status, json };
    };
    const replay = await deliver(genuine);
    check("webhook replay: exact redelivery deduplicated by event_id, not reprocessed",
      replay.json?.reason === "duplicate" && receiverState.processed.length === 1);
    const tampered = clone(genuine);
    tampered.data.amount_charged = { amount_minor: 1, currency: "USD" };
    tampered.event_id = randomUUID();
    const forged1 = await deliver(tampered);
    check("webhook forgery: tampered amount rejected (bad signature)",
      forged1.status === 401 && receiverState.processed.length === 1);
    const { signature: _s, ...unsignedGenuine } = clone(genuine);
    const attackerSigned = attacker.signDoc({ ...unsignedGenuine, event_id: randomUUID() });
    const forged2 = await deliver(attackerSigned);
    check("webhook forgery: attacker-signed payload rejected",
      forged2.status === 401 && receiverState.processed.length === 1);
    const stale = await deliver(genuine, { now: Date.now() + 10 * 60_000 });
    check("webhook replay: stale redelivery (receiver clock +10min) rejected on freshness",
      stale.json?.reason === "stale" && receiverState.processed.length === 1);
    const wrongBrand = await deliver(genuine, { brand: "other-brand.example.com" });
    check("webhook forgery: brand header/payload mismatch rejected",
      wrongBrand.status === 401 && receiverState.processed.length === 1);

    // Duplicate execute must not emit a second webhook.
    const dupExec = await tenant.execute(quote, approval, key);
    check("webhook: duplicate execute returns same receipt", dupExec.ok && dupExec.json?.receipt_id === receipt.receipt_id);
    await sleep(400);
    const logRes = await fetch(`${gateway.base}/admin/brands/${domain}/webhooks`, { headers: admin });
    const log = await logRes.json();
    check("webhook: duplicate execute emitted no second order.created (log + receiver agree)",
      log.webhooks.filter((w) => w.type === "order.created").length === 1 &&
      receiverState.processed.length === 1,
      `log=${log.webhooks.length} processed=${receiverState.processed.length}`);
    await tenant.cancel(receipt.receipt_id);
    for (let i = 0; i < 50 && receiverState.processed.length < 2; i++) await sleep(100);
    check("webhook: order.cancelled delivered and processed",
      receiverState.processed.length === 2 && receiverState.processed[1].type === "order.cancelled");

    // Dead webhook endpoint: order still succeeds, retry is scheduled.
    const deadPort = await freePort();
    const domain2 = "faults-dead-webhook.example.com";
    await fetch(`${gateway.base}/admin/brands`, {
      method: "POST", headers: admin,
      body: JSON.stringify({
        domain: domain2, name: "Dead Webhook Beauty (example)",
        webhook_url: `http://127.0.0.1:${deadPort}/webhook`,
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 10, tags: ["serum"] }],
      }),
    });
    const tenant2 = new Client(`${gateway.base}/brands/${domain2}`);
    await tenant2.discover();
    const order2 = await tenant2.buy([{ sku: "serum", quantity: 1 }]);
    check("webhook: dead endpoint does not fail the order", Boolean(order2.receipt?.receipt_id));
    let deadLog = null;
    for (let i = 0; i < 50; i++) {
      const r = await fetch(`${gateway.base}/admin/brands/${domain2}/webhooks`, { headers: admin });
      deadLog = await r.json();
      if (deadLog.webhooks[0]?.attempts >= 1) break;
      await sleep(100);
    }
    check("webhook: dead endpoint recorded as pending retry (attempts + error + next_attempt_at), not silent",
      deadLog?.webhooks[0]?.status === "pending" && deadLog.webhooks[0].attempts >= 1 &&
      typeof deadLog.webhooks[0].error === "string" &&
      Date.parse(deadLog.webhooks[0].next_attempt_at) > Date.now(),
      JSON.stringify(deadLog?.webhooks[0] ?? {}).slice(0, 120));
    notes.push("webhook retry/backoff/DLQ/redrive/restart-redelivery covered by conformance/webhook-retry.mjs (compressed schedule); PA subscription registration/challenge/delivery covered by conformance/event-subscriptions.mjs");
    receiver.close();
  }

  // =========================================================================
  // Server restart mid-flow (no persistence yet — documented gap)
  // =========================================================================
  {
    notes.push("restart: without MERCHANT_AGENT_PROTOCOL_STATE_FILE seller state is in-memory and lost on restart (integrity boundary asserted, not survival); with MERCHANT_AGENT_PROTOCOL_STATE_FILE+MERCHANT_AGENT_PROTOCOL_KEY_FILE survival is asserted. Reference persistence: conformance/persistence-test.mjs.");
    const port = await freePort();
    let inst = await spawnServer(sellerScript, {}, port);
    let c = new Client(inst.base);
    await c.discover();
    const keyBefore = c.businessKey;
    const q = (await c.quote([{ sku: "speckled-mug", quantity: 1 }])).json;
    const approval = c.buildApproval(q);
    check("restart: approval recorded pre-restart", (await c.approve(approval)).ok);
    await killAndWait(inst.child);
    inst = await spawnServer(sellerScript, {}, port);
    c = new Client(inst.base);
    await c.discover();
    check("restart (gap): discovery signing key changed across restart (ephemeral keys)",
      c.businessKey !== keyBefore);
    expectReject("restart: execute of pre-restart quote/approval is taxonomy-rejected, no phantom order",
      await c.execute(q, approval), "validation");
    const inv = await c.inventory();
    check("restart: new process inventory is pristine (pre-restart hold/order gone)",
      inv["speckled-mug"] === inv0["speckled-mug"] && inv["studio-teapot"] === 1);
    // Committed order, then restart: receipt must not be double-chargeable.
    const { quote: q2, approval: a2, receipt, key } = await c.buy([{ sku: "speckled-mug", quantity: 1 }]);
    await killAndWait(inst.child);
    inst = await spawnServer(sellerScript, {}, port);
    c = new Client(inst.base);
    await c.discover();
    const statusAfter = await c.call("GET", `/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
    expectReject("restart (gap): committed receipt unknown after restart (order lost, not duplicated)",
      statusAfter, "validation");
    expectReject("restart: retrying execute with original idempotency key creates no second order",
      await c.execute(q2, a2, key), "validation");
    const inv2 = await c.inventory();
    check("restart: retry after restart decremented nothing in new process",
      inv2["speckled-mug"] === inv0["speckled-mug"]);
    const health = await c.call("GET", "/health");
    check("restart: server healthy and transactable after restart", health.ok);
    const again = await c.buy([{ sku: "oak-trivet", quantity: 1 }]);
    check("restart: fresh order succeeds in new process", Boolean(again.receipt?.receipt_id));

    // With MERCHANT_AGENT_PROTOCOL_KEY_FILE the signing identity survives restart (state does not).
    const keyDir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-faults-keys-"));
    try {
      const keyFile = join(keyDir, "seller-keys.json");
      let kin = await spawnServer(sellerScript, { MERCHANT_AGENT_PROTOCOL_KEY_FILE: keyFile });
      let kc = new Client(kin.base);
      await kc.discover();
      const persistedKey = kc.businessKey;
      const kOrder = await kc.buy([{ sku: "speckled-mug", quantity: 1 }]);
      await killAndWait(kin.child);
      kin = await spawnServer(sellerScript, { MERCHANT_AGENT_PROTOCOL_KEY_FILE: keyFile });
      kc = new Client(kin.base);
      await kc.discover();
      check("restart: discovery signing key survives restart with MERCHANT_AGENT_PROTOCOL_KEY_FILE",
        kc.businessKey === persistedKey && verifyDoc(kc.discovery, kc.businessKey));
      check("restart: pre-restart receipt still verifies against the persisted key",
        verifyDoc(kOrder.receipt, kc.businessKey));
      const kStatus = await kc.call("GET", `/merchant-agent-protocol/actions/status/${kOrder.receipt.receipt_id}`);
      expectReject("restart (gap): order state still lost with persisted keys (key persistence != state persistence)",
        kStatus, "validation");
    } finally {
      rmSync(keyDir, { recursive: true, force: true });
    }

    // With MERCHANT_AGENT_PROTOCOL_STATE_FILE + MERCHANT_AGENT_PROTOCOL_KEY_FILE, restart mid-flow and after a
    // committed order must SURVIVE: same key, quote/approval executable,
    // receipt retrievable, idempotent retry returns the original.
    const stateDir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-faults-state-"));
    try {
      const env = {
        MERCHANT_AGENT_PROTOCOL_STATE_FILE: join(stateDir, "state.jsonl"),
        MERCHANT_AGENT_PROTOCOL_KEY_FILE: join(stateDir, "keys.json"),
      };
      let sin = await spawnServer(sellerScript, env);
      let sc = new Client(sin.base);
      await sc.discover();
      const stateKey = sc.businessKey;
      const sq = (await sc.quote([{ sku: "speckled-mug", quantity: 1 }])).json;
      const sApproval = sc.buildApproval(sq);
      check("restart+persistence: approval recorded pre-restart", (await sc.approve(sApproval)).ok);
      await killAndWait(sin.child);
      sin = await spawnServer(sellerScript, env);
      sc = new Client(sin.base);
      await sc.discover();
      check("restart+persistence: signing key survives", sc.businessKey === stateKey);
      const sKey = `fault_${randomUUID()}`;
      const sExec = await sc.execute(sq, sApproval, sKey);
      check("restart+persistence: pre-restart quote/approval executes after restart",
        sExec.ok && verifyDoc(sExec.json, sc.businessKey), `${sExec.status} ${sExec.json?.code ?? ""}`);
      await killAndWait(sin.child);
      sin = await spawnServer(sellerScript, env);
      sc = new Client(sin.base);
      await sc.discover();
      const sStatus = await sc.call("GET", `/merchant-agent-protocol/actions/status/${sExec.json?.receipt_id}`);
      check("restart+persistence: committed receipt/status survives second restart",
        sStatus.ok && sStatus.json?.status === "completed");
      const sRetry = await sc.execute(sq, sApproval, sKey);
      check("restart+persistence: idempotent retry after restart returns original receipt (no double charge)",
        sRetry.ok && sRetry.json?.receipt_id === sExec.json?.receipt_id);
      const sInv = await sc.inventory();
      check("restart+persistence: inventory reflects exactly one sale across restarts",
        sInv["speckled-mug"] === inv0["speckled-mug"] - 1,
        `${inv0["speckled-mug"]} -> ${sInv["speckled-mug"]}`);
    } finally {
      rmSync(stateDir, { recursive: true, force: true });
    }
  }

  await proxy.close();
}

main()
  .catch((err) => {
    check(`harness completed without crashing (${err.message})`, false, err.stack ?? "");
  })
  .finally(async () => {
    for (const child of children) { try { child.kill("SIGKILL"); } catch { /* already dead */ } }
    const passed = results.filter((r) => r.pass).length;
    const failed = results.filter((r) => !r.pass).length;
    if (asJson) {
      console.log(JSON.stringify({ passed, failed, notes, results }, null, 2));
    } else {
      console.log("\nMerchant Agent Protocol fault-injection harness\n");
      for (const r of results) {
        console.log(`  ${r.pass ? "PASS" : "FAIL"}  ${r.name}${r.detail ? `  (${r.detail})` : ""}`);
      }
      for (const n of notes) console.log(`\n  NOTE  ${n}`);
      console.log(`\nTotal: ${passed} passed, ${failed} failed`);
    }
    process.exit(failed === 0 ? 0 : 1);
  });
