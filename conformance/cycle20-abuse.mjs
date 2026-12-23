#!/usr/bin/env node
// Cycle-20 track B (KNOWN-ISSUES #14): the two holes left in the
// cycle-18 abuse brakes.
//   1. Signed reserve / hold budgets counted quotes, so one heavy hold
//      (quantity 20, party of 4, long slot, high price) spent the same
//      budget as one light hold. Budgets are now resource-weighted
//      units (identity/rate-limit.mjs quoteHoldWeight), declared as
//      abuse_policy.hold_weighting:"resource"; a 429 names hold_weight.
//   2. Per-IP brakes keyed the full IPv6 address, so rotating host
//      addresses inside one /64 minted fresh buckets. Per-IP keys are
//      now IPv4-exact / IPv6-/64 everywhere (inbound buckets, signed-
//      write buckets, live-hold owner caps, kit limiter, registry).
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged. Distributed sources are simulated
// with MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY=1 +
// X-Forwarded-For (last entry = proxy-observed client, as cycle-17/18);
// the registry uses its trusted-proxy config the same way.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { quoteHoldWeight, rateLimitBucketKey } from "../identity/rate-limit.mjs";
import { createRateLimiter } from "../kit/core.mjs";
import { clientIpFor, createRegistry } from "../registry/server.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object"
    ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
    : JSON.stringify(v);
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const signDoc = (doc) => {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  };
  return { key, signDoc };
}
function signedQuoteFields(agent, capabilityId, parameters, audience) {
  const nonce = `qr-${randomUUID()}`;
  const requested_at = new Date().toISOString();
  const signed = agent.signDoc({ capability_id: capabilityId, parameters,
    nonce, requested_at, audience });
  return { agent_signing_key: agent.key,
    quote_request: { nonce, requested_at, audience, signature: signed.signature } };
}

// ------------------------------------------------------------------ units
function exerciseUnits() {
  check("unit: IPv6 /64 rotation shares one bucket, other /64 distinct",
    rateLimitBucketKey("2001:db8:1:2::1") === rateLimitBucketKey("2001:db8:1:2:dead:beef::99") &&
    rateLimitBucketKey("2001:db8:1:2::1") !== rateLimitBucketKey("2001:db8:1:3::1"));
  check("unit: IPv4 exact, mapped-v6 unwraps, junk shares unknown bucket",
    rateLimitBucketKey("198.51.100.7") === "198.51.100.7" &&
    rateLimitBucketKey("::ffff:198.51.100.7") === "198.51.100.7" &&
    rateLimitBucketKey("junk") === "unknown" && rateLimitBucketKey("") === "unknown");
  check("unit: weight = max(quantity, party x duration/45, price/100), light = 1",
    quoteHoldWeight({ units: 1, amountMinor: 4200 }) === 1 &&
    quoteHoldWeight({ units: 20, amountMinor: 84_000 }) === 20 &&
    quoteHoldWeight({ units: 4, durationMinutes: 60, amountMinor: 36_000 }) === 6 &&
    quoteHoldWeight({ units: 1, amountMinor: 12_800 }) === 2 &&
    quoteHoldWeight({ units: 4, amountMinor: 40_000 }) === 4);

  // Kit limiter: rotating inside a /64 cannot reset the allowance;
  // a different /64 and non-IP keys keep their own buckets.
  let t = 0;
  const limited = createRateLimiter({ limit: 2, windowMs: 60000, now: () => t });
  const a = limited("2001:db8:9:9::1"), b = limited("2001:db8:9:9::2"),
    c = limited("2001:db8:9:9::3"), d = limited("2001:db8:9:10::1"),
    e = limited("agent-key-hash-1"), f = limited("agent-key-hash-2");
  check("kit: limiter buckets IPv6 by /64, non-IP keys verbatim",
    a === false && b === false && c === true && d === false && e === false && f === false);

  // Registry bucket key: trusted-proxy XFF last entry, then /64.
  const req = (xffValue) => ({ socket: { remoteAddress: "127.0.0.1" },
    headers: { "x-forwarded-for": xffValue } });
  const proxies = [{ version: 4, prefix: 32, network: 0x7f000001n }];
  check("registry: clientIpFor buckets proxied IPv6 by /64",
    clientIpFor(req("203.0.113.1, 2001:db8:5:5::1"), proxies) ===
      clientIpFor(req("2001:db8:5:5::2"), proxies) &&
    clientIpFor(req("2001:db8:5:6::1"), proxies) !==
      clientIpFor(req("2001:db8:5:5::1"), proxies));
}

// ---------------------------------------------------------------- servers
const children = [];
async function start(script, env) {
  const proc = spawn("node", [script], {
    cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (code) => reject(new Error(`exit ${code}: ${buf}`)));
  });
  return { proc, base };
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { status: res.status, ok: res.ok, json, headers: res.headers };
}
const xff = (ip) => ({ "x-forwarded-for": `203.0.113.99, ${ip}` });

// Per-server quote shapes. light weighs 1, heavy weighs 4 (quantity 4 /
// party of 4 x 45m), two weighs 2 (price 128.00 teapot / 150.00 gateway
// sku / 60m consultation), reserve weighs 2.
const slotDay = (seq, hourUtc) => new Date(Date.UTC(2033, 0, 1 + seq, hourUtc)).toISOString();
const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    light: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 10), party_size: 1 }),
    heavy: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 10), party_size: 4 }),
    two: (seq) => ({ service_id: "consultation", starts_at: slotDay(seq, 10), party_size: 1 }),
    reserve: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 10), party_size: 2 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order", audience: "marenandoak.example.com",
    light: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }),
    heavy: () => ({ items: [{ sku: "speckled-mug", quantity: 4 }], shipping_region: "CA" }),
    two: () => ({ items: [{ sku: "studio-teapot", quantity: 1 }], shipping_region: "CA" }),
    reserve: () => ({ items: [{ sku: "speckled-mug", quantity: 2 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order", audience: null,
    light: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }),
    heavy: () => ({ items: [{ sku: "serum", quantity: 4 }], shipping_region: "CA" }),
    two: () => ({ items: [{ sku: "deluxe-set", quantity: 1 }], shipping_region: "CA" }),
    reserve: () => ({ items: [{ sku: "serum", quantity: 2 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    light: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 18),
      party_size: 1, payment_plan: "full" }),
    heavy: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 18),
      party_size: 4, payment_plan: "full" }),
    two: (seq) => ({ service_id: "consultation", starts_at: slotDay(seq, 18),
      party_size: 1, payment_plan: "full" }),
    reserve: (seq) => ({ service_id: "haircut", starts_at: slotDay(seq, 18),
      party_size: 2, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg, env) {
  const domain = `cycle20-${cfg.label}-${instanceSeq++}.example.com`;
  const fullEnv = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    ...env,
  };
  if (cfg.label === "gateway") {
    fullEnv.GATEWAY_ADMIN_TOKEN = "cycle20-admin";
    fullEnv.GATEWAY_DEV_MODE = "1";
  }
  const { proc, base } = await start(cfg.script, fullEnv);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle20-admin" },
      body: JSON.stringify({ domain, name: "Cycle20 Example",
        catalog: [
          { sku: "serum", name: "Serum", description: "30ml.",
            price_minor: 6800, inventory: 500, tags: ["serum"] },
          { sku: "deluxe-set", name: "Deluxe Set", description: "Gift set.",
            price_minor: 15000, inventory: 10, tags: ["deluxe"] },
        ] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  }
  let seq = 0;
  const audience = cfg.audience ?? domain;
  const api = {
    proc, base, prefix, domain, audience,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    quote: (ip, agent = null, shape = "light") => {
      const parameters = cfg[shape](seq++);
      const body = { capability_id: cfg.capabilityId, parameters,
        ...(agent ? signedQuoteFields(agent, cfg.capabilityId, parameters, audience) : {}) };
      return api.call("POST", "/merchant-agent-protocol/actions/quote", body, xff(ip));
    },
  };
  return api;
}

async function exerciseServer(cfg) {
  const { label } = cfg;

  // --- IPv6 /64 rotation vs the unsigned live-hold cap + declaration
  let api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "2",
  });
  const discovery = (await api.call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label}: discovery declares hold_weighting resource`,
    discovery.policies?.abuse_policy?.hold_weighting === "resource" &&
    discovery.policies?.abuse_policy?.unsigned_live_holds_per_ip === 2,
    JSON.stringify(discovery.policies?.abuse_policy));
  const r1 = await api.quote("2001:db8:1:2::1");
  const r2 = await api.quote("2001:db8:1:2:ffff::2");
  const r3 = await api.quote("2001:db8:1:2::3");
  const r4 = await api.quote("2001:db8:1:3::1"); // different /64
  check(`${label}: IPv6 rotation inside one /64 shares the unsigned cap (2 ok, 429, other /64 ok)`,
    r1.ok && r2.ok && r3.status === 429 &&
    r3.json?.details?.resource === "live_unsigned_quotes_per_ip" && r4.ok,
    `${r1.status}/${r2.status}/${r3.status}/${r4.status}`);

  // --- IPv6 /64 rotation vs the inbound quote token bucket
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "1",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "2",
  });
  const b1 = await api.quote("2001:db8:2:2::1");
  const b2 = await api.quote("2001:db8:2:2::2");
  const b3 = await api.quote("2001:db8:2:2::3");
  const b4 = await api.quote("2001:db8:2:3::1");
  check(`${label}: inbound quote bucket is /64-keyed (burst 2, rotated 3rd 429 rate_limited)`,
    b1.ok && b2.ok && b3.status === 429 &&
    b3.json?.code === "merchant-agent-protocol.policy.rate_limited" &&
    b3.json?.details?.limit_scope === "quote_per_ip" && b4.ok,
    `${b1.status}/${b2.status}/${b3.status}/${b4.status} ${b3.json?.details?.limit_scope}`);

  // --- Weighted per-agent (signed) and per-IP (unsigned) budgets:
  // cap 4 units; one heavy hold (weight 4) fills it, a light hold
  // after it is refused -- quote-counting would have allowed 3 more.
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "4",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT: "4",
  });
  const agent = makeAgent(`cycle20-${label}`);
  const sHeavy = await api.quote("198.51.100.10", agent, "heavy");
  const sLight = await api.quote("198.51.100.10", agent, "light");
  check(`${label}: signed budget is weighted (heavy 4 fills cap 4, light refused, hold_weight named)`,
    sHeavy.ok && sLight.status === 429 &&
    sLight.json?.details?.resource === "live_signed_quotes_per_agent" &&
    sLight.json?.details?.limit === 4 && sLight.json?.details?.hold_weight === 1,
    `${sHeavy.status}/${sLight.status} ${JSON.stringify(sLight.json?.details)}`);
  const uHeavy = await api.quote("198.51.100.11", null, "heavy");
  const uLight = await api.quote("198.51.100.11", null, "light");
  check(`${label}: unsigned per-IP budget is weighted (heavy 4 fills cap 4, light refused)`,
    uHeavy.ok && uLight.status === 429 &&
    uLight.json?.details?.resource === "live_unsigned_quotes_per_ip",
    `${uHeavy.status}/${uLight.status}`);

  // --- Price/duration floor: a weight-2 hold cannot enter a 1-unit
  // signed budget at all (denial names hold_weight 2).
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT: "1",
  });
  const pricey = await api.quote("198.51.100.12", makeAgent(`cycle20-price-${label}`), "two");
  check(`${label}: price/duration-weighted hold (weight 2) refused by 1-unit signed budget`,
    pricey.status === 429 &&
    pricey.json?.details?.resource === "live_signed_quotes_per_agent" &&
    pricey.json?.details?.hold_weight === 2,
    `${pricey.status} ${JSON.stringify(pricey.json?.details)}`);

  // --- Weighted reserve: global 10 units, unsigned sub-budget 80% =
  // 8 units. Two unsigned heavy holds (4+4) exhaust the sub-budget
  // (quote-counting: 2 of 8), a signed weight-2 hold still enters the
  // reserve, then the global weighted cap binds.
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES: "10",
    MERCHANT_AGENT_PROTOCOL_UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT: "80",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT: "64",
  });
  const f1 = await api.quote("198.51.100.20", null, "heavy");
  const f2 = await api.quote("198.51.100.21", null, "heavy");
  const f3 = await api.quote("198.51.100.22", null, "light");
  check(`${label}: unsigned sub-budget is weighted (4+4 fills 8, light refused)`,
    f1.ok && f2.ok && f3.status === 429 &&
    f3.json?.details?.resource === "live_unsigned_quotes",
    `${f1.status}/${f2.status}/${f3.status} ${f3.json?.details?.resource}`);
  const legit = makeAgent(`cycle20-legit-${label}`);
  const g1 = await api.quote("198.51.100.200", legit, "reserve"); // weight 2 -> total 10
  const g2 = await api.quote("198.51.100.200", legit, "light");
  check(`${label}: signed weight-2 hold enters reserve, global weighted cap then binds`,
    g1.ok && g2.status === 429 && g2.json?.details?.resource === "live_quotes",
    `${g1.status}/${g2.status} ${g2.json?.details?.resource}`);
}

// ---------------------------------------------------------------- registry
async function exerciseRegistry() {
  const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle20-registry-"));
  const fakeValidator = join(tmp, "validator.mjs");
  writeFileSync(fakeValidator,
    `console.log(JSON.stringify({ achieved: "L1", passed: 1, total: 1, results: [] }));\n`);
  const keyPair = generateKeyPairSync("ed25519");
  const reg = createRegistry({ registryDomain: "registry.test",
    allowLocalBaseUrls: true, validatorPath: fakeValidator, keyPair,
    trustedProxies: ["127.0.0.1"] });
  const port = await new Promise((r) => reg.server.listen(0, "127.0.0.1",
    () => r(reg.server.address().port)));
  const base = `http://127.0.0.1:${port}`;
  const submit = (domain, ip) => call(base, "POST", "/listings",
    { domain, base_url: "http://127.0.0.1:1" }, xff(ip));
  await submit("a.example.com", "2001:db8:7:7::1");
  await submit("b.example.com", "2001:db8:7:7::2"); // same /64, rotated host
  await submit("c.example.com", "2001:db8:7:8::1"); // different /64
  const sizes = reg.rateLimitBucketSizes();
  check("registry: IPv6 rotation inside one /64 shares the per-IP verification bucket",
    sizes.ip === 2, JSON.stringify(sizes));
  const info = await call(base, "GET", "/registry.json");
  check("registry: registry.json declares the /64 bucket rule",
    info.json?.limits?.rate_limit_ip_bucket === "ipv4-exact/ipv6-/64",
    info.json?.limits?.rate_limit_ip_bucket);
  await new Promise((r) => reg.server.close(r));
  rmSync(tmp, { recursive: true, force: true });
}

try {
  exerciseUnits();
  for (const cfg of SERVERS) await exerciseServer(cfg);
  await exerciseRegistry();
} finally {
  for (const proc of children) proc.kill();
}
console.log(`\n${pass}/${pass + fail} checks passed — cycle-20 abuse (weighted holds, IPv6 /64) ${fail ? "FAILED" : "green"}.`);
process.exit(fail ? 1 : 0);
