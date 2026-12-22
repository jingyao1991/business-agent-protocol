#!/usr/bin/env node
// Webhook delivery hardening harness (gateway order webhooks).
// Zero dependencies: Node.js builtins only.
//
// Proves spec/EVENTS-AND-LIFECYCLE.md §5 delivery semantics in the hosted
// gateway: at-least-once retry with backoff, 429/Retry-After honoured,
// dead-letter after max attempts (inspectable + redrivable), and pending
// deliveries redelivered after a SIGKILL restart from MERCHANT_AGENT_PROTOCOL_STATE_FILE —
// while dead-lettered entries stay parked across restart.
// Retry schedule is compressed via GATEWAY_WEBHOOK_* env (production
// default is the spec schedule: 1m, 5m, 30m, 2h, 6h, 24h, daily, daily).
//
// Usage: node webhook-retry.mjs   (exit 0 = green; this is what CI runs)
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const GATEWAY = join(HERE, "..", "gateway", "server.mjs");
const ADMIN = { "content-type": "application/json", "x-admin-token": "webhook-retry-admin" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}

// --- personal-agent approval signer (same shape as gateway/test.mjs) -------
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const agentKey = {
  key_id: "webhook-retry-agent-1", algorithm: "Ed25519",
  public_key: publicKey.export({ format: "jwk" }).x, status: "active",
};
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
function makeApproval(quote) {
  const unsigned = {
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: "product.order",
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_webhook_retry", platform: "webhook-retry-harness" },
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: ["user.pseudonymous_id", "shipping.address"], purpose: "webhook retry test" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_webhook_retry", platform: "webhook-retry-harness" },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet",
      token_reference: "tok_test_only", amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  return {
    ...unsigned,
    signature: {
      algorithm: "Ed25519", key_id: agentKey.key_id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString(),
    },
  };
}

// --- process / receiver helpers ---------------------------------------------
async function freePort() {
  const srv = createNetServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}
function spawnGateway(env) {
  const child = spawn(process.execPath, [GATEWAY], {
    env: { ...process.env, PORT: "0", GATEWAY_ADMIN_TOKEN: "webhook-retry-admin", GATEWAY_DEV_MODE: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (d) => process.stderr.write(`[gateway] ${d}`));
  const ready = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    child.on("exit", (code) => reject(new Error(`gateway exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error("gateway did not start in time")), 10000).unref();
  });
  return { child, ready };
}
// Receiver whose behaviour the test flips between attempts. Records every hit.
function makeReceiver(handler) {
  const hits = [];
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    const raw = Buffer.concat(chunks).toString("utf8");
    hits.push({ at: Date.now(), headers: req.headers, raw, body: JSON.parse(raw) });
    handler(hits.length, req, res);
  });
  return { server, hits };
}
const listen = (server, port = 0) =>
  new Promise((r) => server.listen(port, "127.0.0.1", () => r(`http://127.0.0.1:${server.address().port}`)));

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-webhook-retry-"));
const children = [];
const servers = [];
try {
  // =======================================================================
  // Instance 1: retry-to-success, Retry-After, dead-letter + redrive
  // =======================================================================
  console.log("Retry with backoff: flaky endpoint eventually succeeds");
  const flaky = makeReceiver((n, req, res) => {
    res.writeHead(n <= 2 ? 500 : 200, { "content-type": "application/json" });
    res.end("{}");
  });
  servers.push(flaky.server);
  const flakyUrl = `${await listen(flaky.server)}/orders`;

  const throttled = makeReceiver((n, req, res) => {
    if (n === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "1" });
    } else {
      res.writeHead(200, { "content-type": "application/json" });
    }
    res.end("{}");
  });
  servers.push(throttled.server);
  const throttledUrl = `${await listen(throttled.server)}/orders`;

  const deadPort = await freePort(); // nothing listening: connection refused

  const gw1 = spawnGateway({
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: join(tmp, "gw1.jsonl"),
    GATEWAY_WEBHOOK_RETRY_DELAYS_MS: "60,120,240",
    GATEWAY_WEBHOOK_MAX_ATTEMPTS: "4",
    GATEWAY_WEBHOOK_JITTER_RATIO: "0",
    GATEWAY_WEBHOOK_TIMEOUT_MS: "2000",
  });
  children.push(gw1.child);
  let base = await gw1.ready;

  async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method, headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { ok: res.ok, status: res.status, json };
  }
  async function onboard(domain, webhookUrl) {
    const r = await call("POST", "/admin/brands", {
      domain, name: `${domain} (example)`, webhook_url: webhookUrl,
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 10, tags: ["serum"] }],
    }, ADMIN);
    if (!r.ok) throw new Error(`onboard ${domain} failed: ${r.status} ${JSON.stringify(r.json)}`);
  }
  async function buy(domain) {
    const quote = (await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/quote`,
      { capability_id: "product.order", parameters: { items: [{ sku: "serum", quantity: 1 }] } })).json;
    const approval = makeApproval(quote);
    await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/approve`, approval);
    const exec = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/execute`,
      { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` });
    if (!exec.ok) throw new Error(`execute ${domain} failed: ${exec.status} ${JSON.stringify(exec.json)}`);
    return exec.json;
  }
  async function webhookLog(domain) {
    return (await call("GET", `/admin/brands/${domain}/webhooks`, undefined, ADMIN)).json;
  }
  async function waitFor(domain, predicate, label, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    let log;
    while (Date.now() < deadline) {
      log = await webhookLog(domain);
      if (predicate(log)) return log;
      await sleep(25);
    }
    throw new Error(`FAIL: webhook log never satisfied: ${label}; last=${JSON.stringify(log?.webhooks?.[0] ?? log).slice(0, 300)}`);
  }

  await onboard("flaky.example.com", flakyUrl);
  const receipt1 = await buy("flaky.example.com");
  const log1 = await waitFor("flaky.example.com", (l) => l.webhooks[0]?.status === "delivered", "flaky delivered");
  const entry1 = log1.webhooks[0];
  check("flaky endpoint: delivered on 3rd attempt after two 500s",
    entry1.attempts === 3 && flaky.hits.length === 3 && entry1.delivered_at,
    `attempts=${entry1.attempts}`);
  check("retry payload byte-identical, same event_id (receiver dedup key)",
    flaky.hits.every((h) => h.raw === flaky.hits[0].raw && h.body.event_id === entry1.event_id));
  check("spec §5 headers on every attempt (Merchant-Agent-Protocol-Event-Id/Type/Signature + attempt)",
    flaky.hits.every((h, i) =>
      h.headers["merchant-agent-protocol-event-id"] === entry1.event_id &&
      h.headers["merchant-agent-protocol-event-type"] === "order.created" &&
      h.headers["merchant-agent-protocol-signature"] === entry1.payload.signature.value &&
      h.headers["x-merchant-agent-protocol-attempt"] === String(i + 1)));
  check("backoff delays recorded and increasing (60ms then 120ms, jitter off)",
    entry1.attempt_history.length === 3 &&
    entry1.attempt_history[0].next_delay_ms === 60 &&
    entry1.attempt_history[1].next_delay_ms === 120 &&
    entry1.attempt_history[2].next_delay_ms === undefined,
    JSON.stringify(entry1.attempt_history.map((h) => h.next_delay_ms)));
  check("attempt timestamps respect backoff (gaps >= scheduled delays)",
    flaky.hits[1].at - flaky.hits[0].at >= 50 && flaky.hits[2].at - flaky.hits[1].at >= 110,
    `${flaky.hits[1].at - flaky.hits[0].at}ms/${flaky.hits[2].at - flaky.hits[1].at}ms`);
  check("delivered entry: next_attempt_at cleared, receipt matches order",
    entry1.next_attempt_at === null && entry1.payload.data.receipt_id === receipt1.receipt_id);

  console.log("429 + Retry-After honoured as a floor");
  await onboard("throttled.example.com", throttledUrl);
  await buy("throttled.example.com");
  const log2 = await waitFor("throttled.example.com", (l) => l.webhooks[0]?.status === "delivered", "throttled delivered");
  const entry2 = log2.webhooks[0];
  check("429 retried after Retry-After (1s), not the 60ms schedule",
    entry2.attempts === 2 && entry2.attempt_history[0].response_status === 429 &&
    entry2.attempt_history[0].next_delay_ms >= 1000 &&
    throttled.hits[1].at - throttled.hits[0].at >= 950,
    `delay=${entry2.attempt_history[0].next_delay_ms}ms gap=${throttled.hits[1].at - throttled.hits[0].at}ms`);

  console.log("Dead endpoint: retries exhausted -> dead-letter -> redrive");
  await onboard("dead.example.com", `http://127.0.0.1:${deadPort}/orders`);
  const receipt3 = await buy("dead.example.com");
  check("dead endpoint does not fail the order", Boolean(receipt3.receipt_id));
  const log3 = await waitFor("dead.example.com", (l) => l.webhooks[0]?.status === "dead_letter", "dead-lettered");
  const entry3 = log3.webhooks[0];
  check("dead-letter after max attempts with full history + reason",
    entry3.attempts === 4 && entry3.attempt_history.length === 4 &&
    entry3.dead_lettered_at && /max_attempts_exceeded/.test(entry3.dead_letter_reason) &&
    entry3.next_attempt_at === null && typeof entry3.error === "string",
    entry3.dead_letter_reason);
  check("log summary counts pending/dead-letter",
    log3.dead_letter_count === 1 && log3.pending_count === 0);
  const dlq = (await call("GET", "/admin/brands/dead.example.com/webhooks/dead-letter", undefined, ADMIN)).json;
  check("dead-letter view lists the parked entry",
    dlq.count === 1 && dlq.dead_letters[0].event_id === entry3.event_id);

  // Endpoint comes back; operator redrives.
  const revived = makeReceiver((n, req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  servers.push(revived.server);
  await listen(revived.server, deadPort);
  const redrive = await call("POST", `/admin/brands/dead.example.com/webhooks/${entry3.event_id}/redrive`, {}, ADMIN);
  check("redrive accepted (202, pending, fresh budget, history kept)",
    redrive.status === 202 && redrive.json.webhook.status === "pending" &&
    redrive.json.webhook.attempts === 0 && redrive.json.webhook.attempt_history.length === 4 &&
    redrive.json.webhook.redriven_at);
  const log3b = await waitFor("dead.example.com", (l) => l.webhooks[0]?.status === "delivered", "redriven delivered");
  check("redriven entry delivered, same event_id, history appended",
    log3b.webhooks[0].attempts === 1 && log3b.webhooks[0].attempt_history.length === 5 &&
    revived.hits.length === 1 && revived.hits[0].body.event_id === entry3.event_id);
  const redriveAgain = await call("POST", `/admin/brands/dead.example.com/webhooks/${entry3.event_id}/redrive`, {}, ADMIN);
  check("redrive of delivered entry refused (409)", redriveAgain.status === 409, redriveAgain.json?.code);
  const redriveUnknown = await call("POST", `/admin/brands/dead.example.com/webhooks/${randomUUID()}/redrive`, {}, ADMIN);
  check("redrive of unknown event 404", redriveUnknown.status === 404, redriveUnknown.json?.code);

  // =======================================================================
  // Instance 2: restart redelivers pending; dead-letter stays parked
  // =======================================================================
  console.log("Restart: pending redelivered from state file, DLQ stays parked");
  let restartMode = "fail";
  const restartReceiver = makeReceiver((n, req, res) => {
    res.writeHead(restartMode === "fail" ? 500 : 200, { "content-type": "application/json" });
    res.end("{}");
  });
  servers.push(restartReceiver.server);
  const restartUrl = `${await listen(restartReceiver.server)}/orders`;
  const deadPort2 = await freePort();
  const stateFile = join(tmp, "gw2.jsonl");
  const gw2Env = {
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
    GATEWAY_WEBHOOK_RETRY_DELAYS_MS: "300,300",
    GATEWAY_WEBHOOK_MAX_ATTEMPTS: "3",
    GATEWAY_WEBHOOK_JITTER_RATIO: "0",
    GATEWAY_WEBHOOK_TIMEOUT_MS: "2000",
  };
  let gw2 = spawnGateway(gw2Env);
  children.push(gw2.child);
  base = await gw2.ready;
  await onboard("restart-dead.example.com", `http://127.0.0.1:${deadPort2}/orders`);
  await buy("restart-dead.example.com");
  await waitFor("restart-dead.example.com", (l) => l.webhooks[0]?.status === "dead_letter", "pre-restart dead-letter");
  await onboard("restart-flaky.example.com", restartUrl);
  await buy("restart-flaky.example.com");
  const preKill = await waitFor("restart-flaky.example.com",
    (l) => l.webhooks[0]?.attempts >= 1 && l.webhooks[0]?.status === "pending", "pre-kill pending retry");
  check("pre-kill: one failed attempt, retry scheduled in future",
    preKill.webhooks[0].attempts === 1 && Date.parse(preKill.webhooks[0].next_attempt_at) > Date.now() - 300);
  const pendingEventId = preKill.webhooks[0].event_id;

  gw2.child.kill("SIGKILL");
  await new Promise((r) => gw2.child.on("exit", r));
  restartMode = "succeed"; // endpoint recovers while gateway is down
  gw2 = spawnGateway(gw2Env);
  children.push(gw2.child);
  base = await gw2.ready;

  const logAfter = await waitFor("restart-flaky.example.com",
    (l) => l.webhooks[0]?.status === "delivered", "post-restart redelivery");
  check("restart redelivers pending webhook (same event_id, attempts continue)",
    logAfter.webhooks[0].event_id === pendingEventId && logAfter.webhooks[0].attempts === 2 &&
    restartReceiver.hits.length === 2 &&
    restartReceiver.hits[1].body.event_id === pendingEventId,
    `attempts=${logAfter.webhooks[0].attempts}`);
  await sleep(700); // > one retry delay: a wrongly-resumed DLQ entry would fire
  const deadAfter = await webhookLog("restart-dead.example.com");
  check("dead-letter survives restart parked (not redelivered, attempts unchanged)",
    deadAfter.webhooks[0].status === "dead_letter" && deadAfter.webhooks[0].attempts === 3 &&
    deadAfter.dead_letter_count === 1);

  console.log(`\nAll ${passed} webhook-retry checks passed — backoff, Retry-After, DLQ/redrive, restart redelivery.`);
} finally {
  for (const child of children) { try { child.kill("SIGKILL"); } catch { /* already dead */ } }
  for (const server of servers) { try { server.close(); } catch { /* already closed */ } }
  rmSync(tmp, { recursive: true, force: true });
}
