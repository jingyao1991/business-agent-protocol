#!/usr/bin/env node
// Cycle-4 track A (docs/reviews/cycle-4-track-a.md): inbound rate
// limiting, bounded state / TTL eviction, subscription-challenge SSRF.
// Per server (reference, seller, gateway) with tight env-tuned limits:
//   * quote farming capped per IP (429 merchant-agent-protocol.policy.rate_limited +
//     Retry-After + retry_after_seconds; discovery declares the limit)
//   * signed-write agent bucket (unsigned spam cannot burn it)
//   * live-quote hold cap per IP; executing frees a hold slot
//   * expired quote evicted past retention; live commitment never evicted
//   * receipts cap refuses new execution, prior receipt + idempotent
//     replay still served, approval not consumed by the refusal
//   * subscription tombstone evicted past retention, active sub retained
//   * SSRF: loopback/private/metadata/obfuscated/port/suffix/single-label
//     and DNS answers (private, mixed) refused, victim never contacted
//   * challenge rate limit per endpoint and per agent (victim hit count)
//   * JSONL byte cap: state file stops growing, 429 taxonomy, reads live
// Plus a unit check that the shared token-bucket map itself is bounded.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createEndpointRateLimiter } from "../gateway/outbound.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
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
  return { key, privateKey, signDoc };
}
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });
function buildApproval(agent, approver, quote, capabilityId) {
  const cap = quote.payment.amount_cap;
  return agent.signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle4" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle4-wallet",
      token_reference: "tok_test_cycle4_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  });
}
function buildSubscription(agent, subscriber, endpoint) {
  return agent.signDoc({
    endpoint, scopes: ["events.read"], event_types: ["cancellation.*"],
    subscriber, nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(), extensions: ext(agent),
  });
}

// Victim/receiver: echoes challenge nonces, counts every hit.
const victimHits = [];
const victim = createServer(async (req, res) => {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  let body = null;
  try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
  victimHits.push({ path: req.url, body });
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(body?.event_type === "business.subscription_challenge"
    ? { challenge_nonce: body.payload.challenge_nonce } : {}));
});
await new Promise((r) => victim.listen(0, "127.0.0.1", r));
const victimBase = `http://127.0.0.1:${victim.address().port}`;
const challengeHits = () =>
  victimHits.filter((h) => h.body?.event_type === "business.subscription_challenge").length;

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle4-"));
const dnsMockFile = join(tmp, "dns-mock.json");
const domainMockFile = join(tmp, "domain-mock.json");
writeFileSync(domainMockFile, JSON.stringify({ dns_txt: {}, well_known: {} }));
writeFileSync(dnsMockFile, JSON.stringify({
  "hooks.example.com": ["10.0.0.5"],
  "mixed.example.com": ["93.184.216.34", "127.0.0.1"],
}));
const children = [];
async function start(script, env) {
  const proc = spawn("node", [script], {
    cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
  let buf = "";
  const base = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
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

const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts", prefix: "",
    capabilityId: "appointment.reserve",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2033, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs", prefix: "",
    capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs", prefix: null, // set per instance
    capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
];
let instanceSeq = 0;
async function startInstance(cfg, env, { gatewayDev = true, stateFile = null } = {}) {
  const domain = `cycle4-${cfg.label}-${instanceSeq++}.example.com`;
  const fullEnv = { ...env };
  if (stateFile) fullEnv.MERCHANT_AGENT_PROTOCOL_STATE_FILE = stateFile;
  if (cfg.label === "gateway") {
    fullEnv.GATEWAY_ADMIN_TOKEN = "cycle4-admin";
    if (gatewayDev) fullEnv.GATEWAY_DEV_MODE = "1";
  }
  const { proc, base } = await start(cfg.script, fullEnv);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const adminHeaders = { "content-type": "application/json", "x-admin-token": "cycle4-admin" };
    const brandBody = { domain, name: "Cycle4 Example",
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
        price_minor: 6800, inventory: 500, tags: ["serum"] }] };
    if (!gatewayDev) {
      // Production mode: prove domain control via the mock DNS resolver.
      const challenge = await (await fetch(`${base}/admin/domain-challenges`, {
        method: "POST", headers: adminHeaders,
        body: JSON.stringify({ domain, method: "dns_txt" }) })).json();
      const mockFile = join(tmp, `domain-mock-${domain}.json`);
      writeFileSync(mockFile, JSON.stringify({
        dns_txt: { [challenge.instructions.record_name]:
          [[challenge.instructions.record_value]] },
        well_known: {},
      }));
      // The mock file path is fixed at spawn; rewrite the shared file the
      // SSRF instance was started with (see exerciseSsrf env).
      writeFileSync(domainMockFile, JSON.stringify({
        dns_txt: { [challenge.instructions.record_name]:
          [[challenge.instructions.record_value]] },
        well_known: {},
      }));
      const verify = await fetch(
        `${base}/admin/domain-challenges/${challenge.challenge_id}/verify`,
        { method: "POST", headers: adminHeaders, body: "{}" });
      if (!verify.ok) throw new Error(`domain verify failed: ${verify.status} ${await verify.text()}`);
      brandBody.domain_challenge_id = challenge.challenge_id;
    }
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: adminHeaders, body: JSON.stringify(brandBody) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  }
  let seq = 0;
  const api = {
    proc, base, prefix, domain,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    quote: () => api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: cfg.capabilityId, parameters: cfg.quoteParams(seq++) }),
    async buy(agent, approver) {
      const quote = (await api.quote()).json;
      const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
      const approved = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
      const idempotencyKey = `cycle4_${randomUUID()}`;
      const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
        { quote_id: quote.quote_id, approval_id: approval.approval_id,
          idempotency_key: idempotencyKey });
      return { quote, approval, approved, exec, idempotencyKey };
    },
    subscribe: (agent, subscriber, endpoint) =>
      api.call("POST", "/merchant-agent-protocol/events/subscriptions",
        buildSubscription(agent, subscriber, endpoint)),
  };
  return api;
}
const approverFor = (label, who = "user") =>
  ({ type: "user", pseudonymous_id: `${who}_cycle4_${label}`, platform: "cycle4-harness" });
const subscriberFor = (label, who = "user") =>
  ({ pseudonymous_id: `${who}_cycle4_${label}`, platform: "cycle4-harness" });

async function exerciseRateLimits(cfg) {
  const { label } = cfg;
  // Quote farming per IP.
  let api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "3", MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "3",
  });
  const discovery = (await api.call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label}: discovery declares enforced quote rate limit`,
    discovery.policies?.rate_limits?.requests_per_minute === 3 &&
    discovery.policies?.rate_limits?.burst === 3,
    JSON.stringify(discovery.policies?.rate_limits));
  const quotes = [];
  for (let i = 0; i < 5; i++) quotes.push(await api.quote());
  check(`${label}: quote farming capped at burst (3 ok, then 429)`,
    quotes.slice(0, 3).every((q) => q.ok) && quotes.slice(3).every((q) => q.status === 429),
    quotes.map((q) => q.status).join(","));
  const denied = quotes[3];
  check(`${label}: 429 is taxonomy rate_limited with retry hints`,
    denied.json?.code === "merchant-agent-protocol.policy.rate_limited" &&
    denied.json?.retryable === true &&
    Number.isInteger(denied.json?.retry_after_seconds) &&
    denied.headers.get("retry-after") === String(denied.json.retry_after_seconds) &&
    denied.json?.details?.limit_scope === "quote_per_ip",
    denied.json?.code ?? "");
  const read = await api.call("GET", "/.well-known/merchant-agent-protocol.json");
  check(`${label}: read bucket unaffected by exhausted quote bucket`, read.ok);

  // Agent bucket: unsigned spam must not burn it; valid signed writes cap.
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_PER_MINUTE: "2", MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_BURST: "2",
  });
  const agent = makeAgent(`cycle4-${label}`);
  const approver = approverFor(label);
  const attacker = makeAgent(`cycle4-attacker-${label}`);
  for (let i = 0; i < 3; i++) {
    const q = (await api.quote()).json;
    const forged = buildApproval(attacker, approver, q, cfg.capabilityId);
    forged.extensions = ext(agent); // claim victim key, signed by attacker
    await api.call("POST", "/merchant-agent-protocol/actions/approve", forged);
  }
  const approvals = [];
  for (let i = 0; i < 3; i++) {
    const q = (await api.quote()).json;
    approvals.push(await api.call("POST", "/merchant-agent-protocol/actions/approve",
      buildApproval(agent, approver, q, cfg.capabilityId)));
  }
  check(`${label}: agent bucket caps signed writes, unsigned spam did not burn it`,
    approvals[0].ok && approvals[1].ok && approvals[2].status === 429 &&
    approvals[2].json?.details?.limit_scope === "signed_write_per_agent",
    approvals.map((a) => a.status).join(","));

  // Live-quote hold cap per IP; executing frees a slot.
  api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP: "2" });
  const q1 = await api.quote();
  const q2 = await api.quote();
  const q3 = await api.quote();
  check(`${label}: live-quote hold cap per IP refuses farming`,
    q1.ok && q2.ok && q3.status === 429 &&
    q3.json?.code === "merchant-agent-protocol.capacity.state_capacity_exceeded" &&
    q3.json?.details?.resource === "live_unsigned_quotes_per_ip",
    q3.json?.code ?? "");
  const approval = buildApproval(agent, approver, q1.json, cfg.capabilityId);
  await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
  const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: q1.json.quote_id, approval_id: approval.approval_id,
      idempotency_key: `cycle4_${randomUUID()}` });
  const q4 = await api.quote();
  check(`${label}: executing frees a live-hold slot`, exec.ok && q4.ok,
    `exec=${exec.status} quote=${q4.status}`);
}

async function exerciseEviction(cfg) {
  const { label } = cfg;
  const agent = makeAgent(`cycle4-evict-${label}`);
  const approver = approverFor(label, "evict");
  // Expired quote evicted past retention; subscription tombstone evicted,
  // active subscription retained.
  let api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "300", MERCHANT_AGENT_PROTOCOL_QUOTE_RETENTION_MS: "0",
    MERCHANT_AGENT_PROTOCOL_APPROVAL_RETENTION_MS: "0", MERCHANT_AGENT_PROTOCOL_SUBSCRIPTION_RETENTION_MS: "0",
    MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS: "50", MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
  });
  const stale = (await api.quote()).json;
  await sleep(700);
  const lateApprove = await api.call("POST", "/merchant-agent-protocol/actions/approve",
    buildApproval(agent, approver, stale, cfg.capabilityId));
  check(`${label}: expired quote evicted past retention (unknown_quote)`,
    lateApprove.status === 404 && lateApprove.json?.code === "merchant-agent-protocol.validation.unknown_quote",
    lateApprove.json?.code ?? String(lateApprove.status));
  const subscriber = subscriberFor(label, "evict");
  const activeSub = await api.subscribe(agent, subscriber, `${victimBase}/evict-active`);
  const doomedSub = await api.subscribe(agent, subscriber, `${victimBase}/evict-doomed`);
  check(`${label}: loopback subscriptions work under explicit dev opt-in`,
    activeSub.status === 201 && doomedSub.status === 201,
    `${activeSub.status},${doomedSub.status} ${doomedSub.json?.code ?? ""}`);
  const deleted = await api.call("DELETE",
    `/merchant-agent-protocol/events/subscriptions/${doomedSub.json.subscription_id}`, undefined,
    { authorization: `Bearer ${doomedSub.json.management_token}` });
  await sleep(300);
  const list = await api.call("GET",
    `/merchant-agent-protocol/events/subscriptions?subscriber_id=${subscriber.pseudonymous_id}&platform=${subscriber.platform}`,
    undefined, { authorization: `Bearer ${activeSub.json.management_token}` });
  const listed = (list.json?.subscriptions ?? []).map((s) => s.subscription_id);
  check(`${label}: tombstone evicted past retention, active subscription retained`,
    deleted.ok && listed.includes(activeSub.json.subscription_id) &&
    !listed.includes(doomedSub.json.subscription_id),
    listed.join(","));

  // Receipts cap: live commitment/receipt never evicted to make room.
  api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_MAX_RECEIPTS: "1" });
  const first = await api.buy(agent, approver);
  const second = await api.buy(agent, approver);
  check(`${label}: receipts cap refuses second execution with 429 capacity`,
    first.exec.ok && second.exec.status === 429 &&
    second.exec.json?.code === "merchant-agent-protocol.capacity.state_capacity_exceeded" &&
    second.exec.json?.details?.resource === "receipts",
    `first=${first.exec.status} second=${second.exec.status} ${second.exec.json?.code ?? ""}`);
  const receiptRead = await api.call("GET",
    `/merchant-agent-protocol/actions/receipts/${first.exec.json.receipt_id}`);
  const replay = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: first.quote.quote_id, approval_id: first.approval.approval_id,
      idempotency_key: first.idempotencyKey });
  const retrySecond = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: second.quote.quote_id, approval_id: second.approval.approval_id,
      idempotency_key: second.idempotencyKey });
  check(`${label}: prior receipt + idempotent replay served at cap; refused approval unconsumed`,
    receiptRead.ok && replay.ok &&
    replay.json?.receipt_id === first.exec.json.receipt_id &&
    retrySecond.status === 429,
    `read=${receiptRead.status} replay=${replay.status} retry=${retrySecond.status}`);
}

async function exerciseSsrf(cfg) {
  const { label } = cfg;
  const agent = makeAgent(`cycle4-ssrf-${label}`);
  const subscriber = subscriberFor(label, "ssrf");
  const env = {
    MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK: "1", MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK_FILE: dnsMockFile,
    GATEWAY_OUTBOUND_DNS_MOCK: "1", GATEWAY_OUTBOUND_DNS_MOCK_FILE: dnsMockFile,
  };
  // Gateway runs in production mode here (verified tenant via mock DNS
  // proof, no dev loopback relaxation).
  let api = await startInstance(cfg, {
    ...env,
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: domainMockFile,
  }, { gatewayDev: false });
  const hitsBefore = victimHits.length;
  const endpoints = [
    `${victimBase}/victim`, // loopback http, no dev opt-in
    "https://127.0.0.1:9/events",
    `http://2130706433:${victim.address().port}/victim`, // obfuscated loopback
    "https://10.0.0.5/events",
    "https://169.254.169.254/latest/meta-data",
    "https://[::1]/events",
    "https://example.com:8443/events", // non-443 port
    "https://foo.local/events",
    "https://intranet/events", // single label
    "http://example.com/events", // plaintext non-loopback
    "https://hooks.example.com/events", // DNS -> private (mock)
    "https://mixed.example.com/events", // DNS -> public + loopback (mock)
  ];
  const results = [];
  for (const endpoint of endpoints) {
    results.push(await api.subscribe(agent, subscriber, endpoint));
  }
  check(`${label}: SSRF endpoints all refused invalid_endpoint`,
    results.every((r) => r.status === 400 &&
      r.json?.code === "merchant-agent-protocol.validation.invalid_endpoint"),
    results.map((r) => `${r.status}:${r.json?.code}`).join(" "));
  check(`${label}: victim receiver never contacted by challenge`,
    victimHits.length === hitsBefore, `hits=${victimHits.length - hitsBefore}`);

  // Challenge rate limits per endpoint and per agent (dev loopback on).
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_CHALLENGE_PER_MINUTE: "2", MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_CHALLENGE_BURST: "2",
  });
  const hitsBeforeChallenge = challengeHits();
  const perEndpoint = [];
  for (let i = 0; i < 3; i++) {
    perEndpoint.push(await api.subscribe(
      makeAgent(`cycle4-chal-${label}-${i}`), subscriber, `${victimBase}/challenge-cap`));
  }
  check(`${label}: challenge capped per endpoint (2 sent, 3rd 429, no POST)`,
    perEndpoint[0].status === 201 && perEndpoint[1].status === 201 &&
    perEndpoint[2].status === 429 &&
    perEndpoint[2].json?.details?.limit_scope === "challenge_per_endpoint" &&
    challengeHits() - hitsBeforeChallenge === 2,
    `${perEndpoint.map((r) => r.status).join(",")} hits=${challengeHits() - hitsBeforeChallenge}`);
  const perAgent = [];
  const chalAgent = makeAgent(`cycle4-chal-agent-${label}`);
  for (const path of ["/chal-a", "/chal-b", "/chal-c"]) {
    perAgent.push(await api.subscribe(chalAgent, subscriber, `${victimBase}${path}`));
  }
  check(`${label}: challenge capped per agent across endpoints`,
    perAgent[0].status === 201 && perAgent[1].status === 201 &&
    perAgent[2].status === 429 &&
    perAgent[2].json?.details?.limit_scope === "challenge_per_agent" &&
    challengeHits() - hitsBeforeChallenge === 4,
    `${perAgent.map((r) => r.status).join(",")} hits=${challengeHits() - hitsBeforeChallenge}`);
}

async function exerciseJsonlCap(cfg) {
  const { label } = cfg;
  const stateFile = join(tmp, `${label}-cap.jsonl`);
  const api = await startInstance(cfg,
    { MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES: "16384",
      MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
      MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP: "64" }, { stateFile });
  let capped = null;
  for (let i = 0; i < 40 && !capped; i++) {
    const q = await api.quote();
    if (q.status === 429) capped = q;
    else if (!q.ok) break;
  }
  const size = statSync(stateFile).size;
  check(`${label}: JSONL byte cap stops growth with 429 state_capacity_exceeded`,
    capped?.json?.code === "merchant-agent-protocol.capacity.state_capacity_exceeded" &&
    capped?.json?.details?.resource === "state_file_bytes" && size <= 16384,
    `code=${capped?.json?.code} size=${size}`);
  const read = await api.call("GET", "/.well-known/merchant-agent-protocol.json");
  check(`${label}: reads still served when state log is at cap`, read.ok);
}

try {
  // Unit: bucket map bound (rotating attacker keys cannot grow memory).
  let now = 1_000_000;
  const limiter = createEndpointRateLimiter({
    limit: 60, windowMs: 60_000, burst: 2, maxConcurrent: 100,
    maxBuckets: 2, now: () => now,
  });
  const g1 = limiter.acquire("a"); g1.release?.();
  const g2 = limiter.acquire("b"); g2.release?.();
  const g3 = limiter.acquire("c");
  check("outbound limiter: new key at bucket capacity fails closed",
    g1.allowed && g2.allowed && !g3.allowed && g3.reason === "capacity" &&
    limiter.snapshot("a").buckets <= 2,
    `reason=${g3.reason}`);
  now += 120_000; // buckets refill to full => evictable
  const g4 = limiter.acquire("c");
  check("outbound limiter: full buckets evict, new key admitted after refill",
    g4.allowed === true);
  g4.release?.();

  for (const cfg of SERVERS) {
    await exerciseRateLimits(cfg);
    await exerciseEviction(cfg);
    await exerciseSsrf(cfg);
    await exerciseJsonlCap(cfg);
  }
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* gone */ }
  victim.close();
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
