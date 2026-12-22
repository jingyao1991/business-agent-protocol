#!/usr/bin/env node
// Merchant Agent Protocol load / soak harness.
// Zero dependencies: Node.js builtins only.
//
// faults.mjs asks "does it stay correct when the network misbehaves?";
// this asks "does it stay correct under concurrent load, and how fast
// is it on this machine?" It spawns the independent-seller example and
// the hosted gateway (one tenant) on ephemeral ports and drives:
//
//   1. contention: N concurrent quotes for a 1-unit SKU -> exactly one
//      hold wins, the rest get taxonomy capacity rejections (no 5xx),
//      winner executes; availability never negative (no oversell).
//   2. load: `flows` full quote -> approve -> execute purchases at
//      `concurrency` workers; every 4th execute is replayed with the
//      same idempotency key and must return the same receipt
//      (no double charge).
//   3. integrity: unique receipt_ids, sum(amount_charged) ==
//      sum(quoted price), inventory decrement == successful orders,
//      zero 5xx, health endpoint still OK afterwards.
//
// Latency/throughput numbers are localhost, single-process,
// in-memory-state measurements on whatever machine runs this — a
// regression smoke signal, NOT a production capacity claim.
//
// Usage: node load.mjs [--concurrency 8] [--flows 16] [--json]
//        (defaults are the small CI smoke; raise both for a soak,
//         e.g. --concurrency 32 --flows 500. Seller flows are capped
//         by its fixed example inventory and noted when capped.)
// Exit code: 0 if every integrity check passes, else 1 (2 on usage).
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createNetServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");

const args = process.argv.slice(2);
const asJson = args.includes("--json");
function intArg(name, dflt, min, max) {
  const i = args.indexOf(name);
  if (i === -1) return dflt;
  const v = Number(args[i + 1]);
  if (!Number.isInteger(v) || v < min || v > max) {
    console.error(`usage: ${name} must be an integer ${min}..${max}`);
    process.exit(2);
  }
  return v;
}
const known = new Set(["--json", "--concurrency", "--flows"]);
for (let i = 0; i < args.length; i++) {
  if (!known.has(args[i])) { console.error("usage: node load.mjs [--concurrency N] [--flows N] [--json]"); process.exit(2); }
  if (args[i] !== "--json") i++;
}
const CONCURRENCY = intArg("--concurrency", 8, 1, 256);
const FLOWS = intArg("--flows", 16, 1, 100000);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const clone = (v) => JSON.parse(JSON.stringify(v));
const results = [];
const notes = [];
const check = (name, pass, detail = "") => {
  results.push({ name, pass: Boolean(pass), detail: String(detail ?? "") });
  return Boolean(pass);
};

// --- canonical JSON / agent signer (as in faults.mjs) -----------------------
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const agent = (() => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const keyId = "load-agent-1";
  return {
    key_id: keyId, public_key: publicKey.export({ format: "jwk" }).x,
    signDoc(doc) {
      const { signature, ...unsigned } = doc;
      return { ...unsigned, signature: {
        algorithm: "Ed25519", key_id: keyId,
        value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
        signed_at: new Date().toISOString(),
      } };
    },
  };
})();

// --- stats ------------------------------------------------------------------
class Stats {
  constructor() { this.lat = new Map(); this.errors = new Map(); this.ops = 0; }
  record(op, ms, status, code) {
    this.ops++;
    if (!this.lat.has(op)) this.lat.set(op, []);
    this.lat.get(op).push(ms);
    if (status >= 400) {
      const k = `${op}:${status}:${code ?? "?"}`;
      this.errors.set(k, (this.errors.get(k) ?? 0) + 1);
    }
  }
  summary() {
    const pct = (arr, p) => arr.length
      ? arr[Math.min(arr.length - 1, Math.floor(p / 100 * arr.length))] : 0;
    const ops = {};
    for (const [op, arr] of this.lat) {
      const s = [...arr].sort((a, b) => a - b);
      const r = (x) => Math.round(x * 10) / 10;
      ops[op] = { n: s.length, p50_ms: r(pct(s, 50)), p95_ms: r(pct(s, 95)),
        p99_ms: r(pct(s, 99)), max_ms: r(s[s.length - 1]) };
    }
    return { ops, errors: Object.fromEntries(this.errors) };
  }
}

// --- client -----------------------------------------------------------------
class Client {
  constructor(base, stats) { this.base = base.replace(/\/$/, ""); this.stats = stats; }
  async call(op, method, path, body) {
    const t0 = performance.now();
    let status = 0, json = null;
    try {
      const res = await fetch(this.base + path, {
        method, headers: { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      status = res.status;
      try { json = await res.json(); } catch { /* non-JSON */ }
    } catch (e) {
      json = { code: "client.fetch_error", message: String(e?.cause ?? e) };
      status = 599;
    }
    this.stats.record(op, performance.now() - t0, status, json?.code);
    return { status, ok: status >= 200 && status < 300, json };
  }
  quote(sku) {
    return this.call("quote", "POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: "product.order", parameters: { items: [{ sku, quantity: 1 }] } });
  }
  buildApproval(quote) {
    const approver = { type: "user", pseudonymous_id: `load_${randomUUID().slice(0, 8)}`, platform: "load-harness" };
    return agent.signDoc({
      approval_id: randomUUID(), quote_id: quote.quote_id,
      capability_id: quote.capability_id, business: clone(quote.business),
      commitment_hash: clone(quote.commitment_hash),
      approver,
      approved_at: new Date().toISOString(), expires_at: quote.expires_at,
      single_use: true, nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: clone(quote.payment.amount_cap), data_fields_consented: ["user.pseudonymous_id"], purpose: "load test" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        quote_id: quote.quote_id, business: clone(quote.business),
        payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
        purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment",
        valid_until: quote.expires_at,
        method: "card_wallet", provider: "load-harness", token_reference: "tok_test_load_only",
        amount_cap: clone(quote.payment.amount_cap), commitment_hash: clone(quote.commitment_hash),
        status: "authorized",
      },
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: agent.key_id, algorithm: "Ed25519", public_key: agent.public_key, status: "active" },
      } },
    });
  }
  approve(approval) { return this.call("approve", "POST", "/merchant-agent-protocol/actions/approve", approval); }
  execute(quote, approval, key) {
    return this.call("execute", "POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: key });
  }
  async inventory() {
    const r = await this.call("inventory", "GET", "/api/products");
    if (!r.ok || !Array.isArray(r.json?.products)) return null;
    return Object.fromEntries(r.json.products.map((p) => [p.sku, p.inventory_available]));
  }
  async buy(sku, { replay = false } = {}) {
    const t0 = performance.now();
    const q = await this.quote(sku);
    if (!q.ok) return { ok: false, stage: "quote", r: q };
    const approval = this.buildApproval(q.json);
    const a = await this.approve(approval);
    if (!a.ok) return { ok: false, stage: "approve", r: a };
    const key = `load_${randomUUID()}`;
    const e = await this.execute(q.json, approval, key);
    if (!e.ok) return { ok: false, stage: "execute", r: e };
    let replayOk = null;
    if (replay) {
      const again = await this.execute(q.json, approval, key);
      replayOk = again.ok && again.json?.receipt_id === e.json?.receipt_id;
    }
    this.stats.record("flow", performance.now() - t0, 200);
    return { ok: true, quote: q.json, receipt: e.json, replayOk };
  }
}

// --- spawning ---------------------------------------------------------------
async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createNetServer();
    srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
    srv.on("error", reject);
  });
}
const children = [];
async function spawnServer(script, env = {}) {
  const port = await freePort();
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
    try { const res = await fetch(`${base}/health`); if (res.ok) return { base, child }; }
    catch { /* not up yet */ }
    await sleep(100);
  }
  throw new Error(`${script} did not become healthy: ${stderr}`);
}

// --- one target -------------------------------------------------------------
async function runTarget(label, base, { loadSku, scarceSku, flows }) {
  const stats = new Stats();
  const client = new Client(base, stats);
  const inv0 = await client.inventory();
  check(`${label}: inventory readable before load`, inv0 !== null && inv0[scarceSku] === 1,
    JSON.stringify(inv0));

  // 1. contention for the last unit
  const contended = await Promise.all(
    Array.from({ length: CONCURRENCY }, () => client.quote(scarceSku)));
  const winners = contended.filter((r) => r.ok);
  const losers = contended.filter((r) => !r.ok);
  check(`${label}: contention x${CONCURRENCY} for last unit -> exactly one quote hold`,
    winners.length === 1, `${winners.length} winners`);
  check(`${label}: contention losers are taxonomy capacity rejections, no 5xx`,
    losers.every((r) => r.status >= 400 && r.status < 500 &&
      r.json?.category === "capacity" && String(r.json?.code ?? "").startsWith("merchant-agent-protocol.")),
    losers.map((r) => `${r.status}:${r.json?.code}`).join(","));
  let scarceReceipt = null;
  if (winners.length === 1) {
    const approval = client.buildApproval(winners[0].json);
    const a = await client.approve(approval);
    const e = a.ok ? await client.execute(winners[0].json, approval, `load_scarce_${randomUUID()}`) : a;
    check(`${label}: contention winner executes`, e.ok, `${e.status} ${e.json?.code ?? ""}`);
    if (e.ok) scarceReceipt = { quote: winners[0].json, receipt: e.json };
  }

  // 2. concurrent load flows
  const t0 = performance.now();
  const outcomes = new Array(flows);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, flows) }, async () => {
    while (next < flows) {
      const i = next++;
      outcomes[i] = await client.buy(loadSku, { replay: i % 4 === 0 });
    }
  }));
  const wallMs = performance.now() - t0;
  const succeeded = outcomes.filter((o) => o?.ok);
  const failed = outcomes.filter((o) => !o?.ok);
  check(`${label}: all ${flows} load flows succeed at concurrency ${CONCURRENCY}`,
    succeeded.length === flows,
    failed.map((f) => `${f.stage}:${f.r.status}:${f.r.json?.code}`).slice(0, 5).join(","));
  check(`${label}: idempotent execute replays return same receipt (no double charge)`,
    succeeded.filter((o) => o.replayOk !== null).every((o) => o.replayOk === true),
    `${succeeded.filter((o) => o.replayOk === true).length} replays ok`);

  // 3. integrity
  const all = scarceReceipt ? [...succeeded, scarceReceipt] : succeeded;
  const receiptIds = all.map((o) => o.receipt.receipt_id);
  check(`${label}: receipt_ids unique across ${all.length} orders`,
    new Set(receiptIds).size === receiptIds.length);
  const quoted = all.reduce((s, o) => s + o.quote.price.amount_minor, 0);
  const charged = all.reduce((s, o) => s + (o.receipt.amount_charged?.amount_minor ?? -1), 0);
  check(`${label}: sum charged == sum quoted`, charged === quoted, `${charged} vs ${quoted}`);
  const inv1 = await client.inventory();
  check(`${label}: load SKU inventory decrement == successful orders, never negative`,
    inv1 !== null && inv0[loadSku] - inv1[loadSku] === succeeded.length && inv1[loadSku] >= 0,
    `${inv0?.[loadSku]} -> ${inv1?.[loadSku]}, orders ${succeeded.length}`);
  check(`${label}: scarce SKU sold out exactly once (no oversell)`,
    inv1 !== null && inv1[scarceSku] === 0, `${inv1?.[scarceSku]}`);
  const fivexx = [...stats.errors.keys()].filter((k) => /:5\d\d:/.test(k));
  check(`${label}: zero 5xx under load`, fivexx.length === 0, fivexx.join(","));
  const health = await client.call("health", "GET", "/health");
  check(`${label}: healthy after load`, health.ok, String(health.status));

  return {
    target: label, flows, concurrency: CONCURRENCY,
    wall_ms: Math.round(wallMs),
    flows_per_sec: Math.round(flows / (wallMs / 1000) * 10) / 10,
    ...stats.summary(),
  };
}

const report = { config: { concurrency: CONCURRENCY, flows: FLOWS }, targets: [], notes };
try {
  const seller = await spawnServer(join(ROOT, "examples/independent-seller/server.mjs"));
  // Seller example inventory is fixed (oak-trivet 31); cap and say so.
  const sellerFlows = Math.min(FLOWS, 30);
  if (sellerFlows < FLOWS) notes.push(
    `seller flows capped at ${sellerFlows} (fixed example inventory); gateway ran full ${FLOWS}`);
  report.targets.push(await runTarget("seller", seller.base,
    { loadSku: "oak-trivet", scarceSku: "studio-teapot", flows: sellerFlows }));

  const gateway = await spawnServer(join(ROOT, "gateway/server.mjs"),
    { GATEWAY_ADMIN_TOKEN: "load-admin", GATEWAY_DEV_MODE: "1" });
  const domain = "load-beauty.example.com";
  const onboard = await fetch(`${gateway.base}/admin/brands`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-admin-token": "load-admin" },
    body: JSON.stringify({
      domain, name: "Load Beauty (example)",
      catalog: [
        { sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: FLOWS + 10, tags: ["serum"] },
        { sku: "rare-oil", name: "Rare Oil", description: "One bottle.", price_minor: 9900, inventory: 1, tags: ["oil"] },
      ],
    }),
  });
  check("gateway: tenant onboarded for load", onboard.ok, String(onboard.status));
  report.targets.push(await runTarget("gateway", `${gateway.base}/brands/${domain}`,
    { loadSku: "serum", scarceSku: "rare-oil", flows: FLOWS }));
} catch (e) {
  check("harness completed without exception", false, String(e?.stack ?? e));
} finally {
  for (const c of children) { try { c.kill("SIGKILL"); } catch { /* gone */ } }
}

const failed = results.filter((r) => !r.pass);
report.checks = { passed: results.length - failed.length, failed: failed.length, total: results.length };
report.notes.push("localhost single-process in-memory numbers: regression smoke, not production capacity");
if (asJson) {
  console.log(JSON.stringify({ ...report, results }, null, 2));
} else {
  for (const t of report.targets) {
    console.log(`\n${t.target}: ${t.flows} flows @ concurrency ${t.concurrency} ` +
      `in ${t.wall_ms}ms = ${t.flows_per_sec} flows/sec`);
    for (const [op, s] of Object.entries(t.ops))
      console.log(`  ${op.padEnd(10)} n=${String(s.n).padEnd(5)} p50=${s.p50_ms}ms p95=${s.p95_ms}ms p99=${s.p99_ms}ms max=${s.max_ms}ms`);
    const errs = Object.entries(t.errors);
    console.log(`  errors: ${errs.length ? errs.map(([k, v]) => `${k} x${v}`).join(", ") : "none"}`);
  }
  for (const n of report.notes) console.log(`NOTE  ${n}`);
  for (const r of results) if (!r.pass) console.log(`FAIL  ${r.name} ${r.detail}`);
  console.log(`\n${report.checks.passed}/${report.checks.total} load checks passed` +
    (failed.length ? ` — ${failed.length} FAILED` : " — integrity holds under load."));
}
process.exit(failed.length ? 1 : 0);
