#!/usr/bin/env node
// Outbound callback SSRF + rate-limit tests (gateway/outbound.mjs).
// Unit: URL/IP/DNS policy with an injected mock resolver, token-bucket
// limiter with a fake clock. Integration: production gateway onboarding
// rejects http / metadata-IP / private-DNS / mixed-DNS webhook URLs
// without burning the domain-control challenge; a webhook host that
// rebinds to the metadata address after onboarding is blocked at
// delivery and never connected to; dev-mode delivery refuses redirects
// and per-endpoint rate limiting defers (not drops) excess deliveries.
// Zero dependencies. Exit 0 = green.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  OutboundUrlError, createEndpointRateLimiter, isPublicIp,
  parseOutboundUrl, postOutboundJson, validateOutboundUrl,
} from "./outbound.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}
async function rejects(name, promise, code) {
  try {
    await promise;
  } catch (err) {
    check(name, err instanceof OutboundUrlError && err.code === code,
      `${err.code ?? err.message}`);
    return;
  }
  check(name, false, "did not reject");
}
function rejectsSync(name, fn, code) {
  try {
    fn();
  } catch (err) {
    check(name, err instanceof OutboundUrlError && err.code === code,
      `${err.code ?? err.message}`);
    return;
  }
  check(name, false, "did not reject");
}

// ------------------------------------------------------------ unit: IPs
console.log("IP policy");
for (const ip of ["93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"]) {
  check(`public: ${ip}`, isPublicIp(ip));
}
for (const ip of [
  "127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
  "169.254.169.254", "100.64.0.1", "0.0.0.0", "192.0.2.1", "198.51.100.1",
  "203.0.113.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
  "::1", "::", "fe80::1", "fd00::1", "fc00::1", "ff02::1", "2001:db8::1",
  "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2001:2::1",
  "not-an-ip", "",
]) {
  check(`non-public: ${ip || "(empty)"}`, !isPublicIp(ip));
}

// ------------------------------------------------------------ unit: URLs
console.log("URL policy (production)");
check("https public hostname accepted",
  parseOutboundUrl("https://hooks.example.com/orders").href === "https://hooks.example.com/orders");
check("trailing-dot host normalized",
  parseOutboundUrl("https://hooks.example.com./orders").hostname === "hooks.example.com");
check("explicit :443 accepted", parseOutboundUrl("https://hooks.example.com:443/x").port === "");
rejectsSync("http rejected in production",
  () => parseOutboundUrl("http://hooks.example.com/x"), "https_required");
rejectsSync("metadata IP literal rejected",
  () => parseOutboundUrl("https://169.254.169.254/latest/meta-data/"), "non_public_address");
rejectsSync("obfuscated IPv4 (hex) rejected",
  () => parseOutboundUrl("https://0x7f000001/x"), "non_public_address");
rejectsSync("obfuscated IPv4 (decimal) rejected",
  () => parseOutboundUrl("https://2130706433/x"), "non_public_address");
rejectsSync("obfuscated IPv4 (octal/short) rejected",
  () => parseOutboundUrl("https://0177.1/x"), "non_public_address");
rejectsSync("v4-mapped IPv6 loopback rejected",
  () => parseOutboundUrl("https://[::ffff:127.0.0.1]/x"), "non_public_address");
rejectsSync("localhost rejected",
  () => parseOutboundUrl("https://localhost/x"), "non_public_host");
rejectsSync("*.localhost rejected",
  () => parseOutboundUrl("https://hooks.localhost/x"), "non_public_host");
rejectsSync("*.local rejected",
  () => parseOutboundUrl("https://hooks.local/x"), "non_public_host");
rejectsSync("single-label host rejected",
  () => parseOutboundUrl("https://intranet/x"), "non_public_host");
rejectsSync("non-443 port rejected in production",
  () => parseOutboundUrl("https://hooks.example.com:8443/x"), "port_forbidden");
rejectsSync("embedded credentials rejected",
  () => parseOutboundUrl("https://user:pass@hooks.example.com/x"), "url_credentials_forbidden");
rejectsSync("fragment rejected",
  () => parseOutboundUrl("https://hooks.example.com/x#frag"), "url_fragment_forbidden");
rejectsSync("non-http scheme rejected",
  () => parseOutboundUrl("gopher://hooks.example.com/x"), "https_required");
check("dev mode allows http loopback fixture",
  parseOutboundUrl("http://127.0.0.1:9999/orders",
    { allowInsecureHttp: true, allowPrivateAddresses: true }).port === "9999");

// ------------------------------------------------------------ unit: DNS
console.log("DNS policy (mock resolver)");
const resolverFrom = (map) => async (host) => {
  if (!(host in map)) { const e = new Error("NXDOMAIN"); e.code = "ENOTFOUND"; throw e; }
  return map[host];
};
{
  const ok = await validateOutboundUrl("https://hooks.example.com/x", {
    resolver: resolverFrom({ "hooks.example.com": ["93.184.216.34", "2606:4700:4700::1111"] }),
  });
  check("public A+AAAA accepted", ok.addresses.length === 2);
}
await rejects("private DNS answer rejected",
  validateOutboundUrl("https://hooks.example.com/x", {
    resolver: resolverFrom({ "hooks.example.com": ["10.0.0.5"] }),
  }), "non_public_address");
await rejects("mixed public+private answers poison the set",
  validateOutboundUrl("https://hooks.example.com/x", {
    resolver: resolverFrom({ "hooks.example.com": ["93.184.216.34", "169.254.169.254"] }),
  }), "non_public_address");
await rejects("metadata IPv6 answer rejected",
  validateOutboundUrl("https://hooks.example.com/x", {
    resolver: resolverFrom({ "hooks.example.com": ["fd00:ec2::254"] }),
  }), "non_public_address");
await rejects("unresolvable host rejected",
  validateOutboundUrl("https://hooks.example.com/x", { resolver: resolverFrom({}) }),
  "dns_resolution_failed");
await rejects("empty answer set rejected",
  validateOutboundUrl("https://hooks.example.com/x", {
    resolver: resolverFrom({ "hooks.example.com": [] }),
  }), "dns_no_records");
{
  // Rebinding: first resolution public, second private. Validation is
  // per-call, so the delivery-time check sees the flipped answer.
  let calls = 0;
  const rebinding = async () => (++calls === 1 ? ["93.184.216.34"] : ["127.0.0.1"]);
  await validateOutboundUrl("https://hooks.example.com/x", { resolver: rebinding });
  await rejects("rebound DNS answer rejected on re-validation",
    validateOutboundUrl("https://hooks.example.com/x", { resolver: rebinding }),
    "non_public_address");
}

// ------------------------------------------------------------ unit: limiter
console.log("Per-endpoint rate limiter (fake clock)");
{
  let now = 0;
  const limiter = createEndpointRateLimiter({
    limit: 2, windowMs: 1000, burst: 2, maxConcurrent: 2, now: () => now,
  });
  const a1 = limiter.acquire("https://a.example/hook");
  const a2 = limiter.acquire("https://a.example/hook");
  check("burst grants allowed", a1.allowed && a2.allowed);
  a1.release(); a2.release(); // isolate rate limit from concurrency cap
  const a3 = limiter.acquire("https://a.example/hook");
  check("over-burst deferred with retryAfter", !a3.allowed && a3.retryAfterMs === 500,
    `retryAfterMs=${a3.retryAfterMs}`);
  const b1 = limiter.acquire("https://b.example/hook");
  check("other endpoint unaffected", b1.allowed);
  b1.release();
  now += 500; // one token refills (2 per 1000ms)
  check("refill grants again", limiter.acquire("https://a.example/hook").allowed);
  const conc = createEndpointRateLimiter({
    limit: 100, windowMs: 1000, burst: 100, maxConcurrent: 1, now: () => now,
  });
  const c1 = conc.acquire("k");
  const c2 = conc.acquire("k");
  check("concurrency cap defers", c1.allowed && !c2.allowed && c2.reason === "concurrency");
  c1.release();
  check("release frees concurrency slot", conc.acquire("k").allowed);
}

// ------------------------------------------------------------ integration
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-outbound-"));
const children = [];
const servers = [];
function gatewayEnv(env = {}) {
  const merged = { ...process.env, PORT: "0", ...env };
  for (const name of ["NODE_ENV", "GATEWAY_DEV_MODE", "GATEWAY_DOMAIN_VERIFICATION_MOCK",
    "GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE", "GATEWAY_OUTBOUND_DNS_MOCK",
    "GATEWAY_OUTBOUND_DNS_MOCK_FILE", "MERCHANT_AGENT_PROTOCOL_STATE_FILE", "GATEWAY_KEY_FILE",
    "GATEWAY_WEBHOOK_RATE_LIMIT", "GATEWAY_WEBHOOK_RATE_WINDOW_MS",
    "GATEWAY_WEBHOOK_RATE_BURST", "GATEWAY_WEBHOOK_MAX_CONCURRENT_PER_ENDPOINT"]) {
    if (!(name in env)) delete merged[name];
  }
  return merged;
}
async function startGateway(env = {}) {
  const child = spawn(process.execPath, [join(here, "server.mjs")], {
    env: gatewayEnv(env), stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  const base = await new Promise((resolvePromise, rejectPromise) => {
    let buf = "";
    const timer = setTimeout(
      () => rejectPromise(new Error(`gateway did not start: ${buf} ${stderr}`)), 10000);
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(timer); resolvePromise(m[1]); }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      rejectPromise(new Error(`gateway exited early (${code}): ${buf} ${stderr}`));
    });
  });
  return { base, child };
}
function client(base) {
  return async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method, headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { ok: res.ok, status: res.status, json };
  };
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const agentKey = {
  key_id: "outbound-test-agent-1", algorithm: "Ed25519",
  public_key: publicKey.export({ format: "jwk" }).x, status: "active",
};
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
function makeApproval(quote) {
  const unsigned = {
    approval_id: randomUUID(), quote_id: quote.quote_id,
    capability_id: "product.order", business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_outbound", platform: "outbound-test" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: ["user.pseudonymous_id", "shipping.address"], purpose: "outbound test" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_outbound", platform: "outbound-test" },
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
async function buy(call, domain) {
  const quote = (await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/quote`,
    { capability_id: "product.order", parameters: { items: [{ sku: "serum", quantity: 1 }] } })).json;
  const approval = makeApproval(quote);
  await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/approve`, approval);
  const exec = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` });
  if (!exec.ok) throw new Error(`execute ${domain} failed: ${exec.status} ${JSON.stringify(exec.json)}`);
  return exec.json;
}
async function waitForLog(call, admin, domain, predicate, label, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  let log;
  while (Date.now() < deadline) {
    log = (await call("GET", `/admin/brands/${domain}/webhooks`, undefined, admin)).json;
    if (predicate(log)) return log;
    await sleep(25);
  }
  throw new Error(`FAIL: webhook log never satisfied: ${label}; last=${JSON.stringify(log?.webhooks?.[0] ?? log).slice(0, 300)}`);
}
const catalog = [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 10 }];

try {
  // ---- production: registration guard + delivery-time rebinding block
  console.log("Production gateway: onboarding SSRF guard (mock DNS)");
  const domainMockFile = join(tmp, "domain-mock.json");
  const outboundMockFile = join(tmp, "outbound-mock.json");
  writeFileSync(domainMockFile, JSON.stringify({ dns_txt: {}, well_known: {} }));
  const writeOutboundMock = (map) => writeFileSync(outboundMockFile, JSON.stringify(map));
  writeOutboundMock({ "hooks.example.com": ["93.184.216.34"] });
  const prodAdmin = { "x-admin-token": "outbound-prod-admin" };
  const prod = await startGateway({
    GATEWAY_ADMIN_TOKEN: "outbound-prod-admin",
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: domainMockFile,
    GATEWAY_OUTBOUND_DNS_MOCK: "1",
    GATEWAY_OUTBOUND_DNS_MOCK_FILE: outboundMockFile,
    GATEWAY_WEBHOOK_RETRY_DELAYS_MS: "50,50",
    GATEWAY_WEBHOOK_MAX_ATTEMPTS: "3",
    GATEWAY_WEBHOOK_JITTER_RATIO: "0",
    GATEWAY_WEBHOOK_TIMEOUT_MS: "1000",
  });
  const pcall = client(prod.base);
  const domain = "ssrf-brand.example.com";
  const challenge = await pcall("POST", "/admin/domain-challenges", { domain, method: "dns_txt" }, prodAdmin);
  writeFileSync(domainMockFile, JSON.stringify({
    dns_txt: {
      [`_merchant-agent-protocol-challenge.${domain}`]:
        [[`merchant-agent-protocol-domain-verification=${challenge.json.token}`]],
    },
    well_known: {},
  }));
  const verified = await pcall("POST",
    `/admin/domain-challenges/${challenge.json.challenge_id}/verify`, {}, prodAdmin);
  check("domain challenge verified", verified.ok, String(verified.status));
  const onboardBody = (webhookUrl) => ({
    domain, name: "SSRF Brand", catalog, webhook_url: webhookUrl,
    domain_challenge_id: challenge.json.challenge_id,
  });
  const badUrls = [
    ["http webhook rejected", "http://hooks.example.com/orders", "https_required"],
    ["metadata IP webhook rejected", "https://169.254.169.254/latest/meta-data/", "non_public_address"],
    ["private IP webhook rejected", "https://10.0.0.5/orders", "non_public_address"],
    ["localhost webhook rejected", "https://localhost/orders", "non_public_host"],
    ["non-443 webhook rejected", "https://hooks.example.com:8443/orders", "port_forbidden"],
    ["credentialed webhook rejected", "https://user:pass@hooks.example.com/orders", "url_credentials_forbidden"],
  ];
  for (const [name, url, code] of badUrls) {
    const r = await pcall("POST", "/admin/brands", onboardBody(url), prodAdmin);
    check(name, r.status === 400 && r.json.code === "merchant-agent-protocol.validation.invalid_webhook_url" &&
      r.json.field_errors?.[0]?.code === code, `${r.status} ${JSON.stringify(r.json.field_errors ?? r.json)}`);
  }
  writeOutboundMock({ "hooks.example.com": ["93.184.216.34", "10.0.0.5"] });
  const mixed = await pcall("POST", "/admin/brands",
    onboardBody("https://hooks.example.com/orders"), prodAdmin);
  check("mixed public+private DNS webhook rejected",
    mixed.status === 400 && mixed.json.field_errors?.[0]?.code === "non_public_address",
    JSON.stringify(mixed.json.field_errors ?? mixed.json));
  writeOutboundMock({ "hooks.example.com": ["93.184.216.34"] });
  const onboarded = await pcall("POST", "/admin/brands",
    onboardBody("https://hooks.example.com/orders"), prodAdmin);
  check("public https webhook onboarded; challenge survived rejections",
    onboarded.ok, `${onboarded.status} ${JSON.stringify(onboarded.json).slice(0, 200)}`);

  console.log("Production gateway: DNS rebinding blocked at delivery");
  writeOutboundMock({ "hooks.example.com": ["169.254.169.254"] }); // rebind after onboarding
  await buy(pcall, domain);
  const reboundLog = await waitForLog(pcall, prodAdmin, domain,
    (l) => l.webhooks[0]?.status === "dead_letter", "rebound webhook dead-letters");
  const rebound = reboundLog.webhooks[0];
  check("rebound delivery blocked as ssrf_blocked, never delivered",
    rebound.attempts === 3 && rebound.delivered_at === null &&
    rebound.error.startsWith("ssrf_blocked: non_public_address"),
    rebound.error);
  prod.child.kill("SIGKILL");

  // ---- dev: redirect refusal + per-endpoint rate limiting
  console.log("Dev gateway: redirect refusal");
  let secretHits = 0;
  const receiverHits = [];
  const receiver = createHttpServer(async (req, res) => {
    for await (const _chunk of req) { /* drain */ }
    if (req.url === "/secret") { secretHits++; res.writeHead(200); return res.end("{}"); }
    if (req.url === "/big") {
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(Buffer.alloc(1024 * 1024, 120));
    }
    if (req.url === "/redirect") {
      res.writeHead(302, { location: `http://127.0.0.1:${receiver.address().port}/secret` });
      return res.end();
    }
    receiverHits.push(Date.now());
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  servers.push(receiver);
  await new Promise((r) => receiver.listen(0, "127.0.0.1", r));
  const receiverBase = `http://127.0.0.1:${receiver.address().port}`;

  // Direct module check: postOutboundJson surfaces 3xx, never follows.
  const direct = await postOutboundJson(`${receiverBase}/redirect`, {
    allowInsecureHttp: true, allowPrivateAddresses: true, body: "{}",
    headers: { "content-type": "application/json" },
  });
  check("postOutboundJson returns redirect, does not follow",
    direct.status === 302 && direct.redirect && secretHits === 0);
  const big = await postOutboundJson(`${receiverBase}/big`, {
    allowInsecureHttp: true, allowPrivateAddresses: true, body: "{}",
    headers: { "content-type": "application/json" },
  });
  check("oversized response body capped, status still reported", big.status === 200);

  const devAdmin = { "x-admin-token": "outbound-dev-admin" };
  const dev = await startGateway({
    GATEWAY_ADMIN_TOKEN: "outbound-dev-admin",
    GATEWAY_DEV_MODE: "1",
    GATEWAY_WEBHOOK_RETRY_DELAYS_MS: "60000",
    GATEWAY_WEBHOOK_MAX_ATTEMPTS: "2",
    GATEWAY_WEBHOOK_JITTER_RATIO: "0",
    GATEWAY_WEBHOOK_TIMEOUT_MS: "2000",
    GATEWAY_WEBHOOK_RATE_LIMIT: "1",
    GATEWAY_WEBHOOK_RATE_WINDOW_MS: "900",
    GATEWAY_WEBHOOK_RATE_BURST: "1",
  });
  const dcall = client(dev.base);
  const redirectOnboard = await dcall("POST", "/admin/brands", {
    domain: "redirect.example.com", name: "Redirect Brand", catalog,
    webhook_url: `${receiverBase}/redirect`,
  }, devAdmin);
  check("dev onboarding allows local fixture webhook", redirectOnboard.ok, String(redirectOnboard.status));
  await buy(dcall, "redirect.example.com");
  const redirectLog = await waitForLog(dcall, devAdmin, "redirect.example.com",
    (l) => l.webhooks[0]?.attempts >= 1, "redirect attempt recorded");
  check("gateway delivery refuses redirect (target never hit)",
    redirectLog.webhooks[0].error.includes("redirect rejected") && secretHits === 0,
    redirectLog.webhooks[0].error);

  console.log("Dev gateway: per-endpoint rate limiting defers, not drops");
  const rateOnboard = await dcall("POST", "/admin/brands", {
    domain: "rate.example.com", name: "Rate Brand", catalog,
    webhook_url: `${receiverBase}/orders`,
  }, devAdmin);
  check("rate brand onboarded", rateOnboard.ok, String(rateOnboard.status));
  await buy(dcall, "rate.example.com");
  await buy(dcall, "rate.example.com");
  await buy(dcall, "rate.example.com");
  await sleep(350);
  check("only burst delivery sent immediately", receiverHits.length === 1,
    `hits=${receiverHits.length}`);
  const deferredLog = (await dcall("GET", "/admin/brands/rate.example.com/webhooks", undefined, devAdmin)).json;
  const deferred = deferredLog.webhooks.filter((w) => w.status === "pending");
  check("excess deliveries deferred without consuming attempts",
    deferred.length === 2 && deferred.every((w) => w.attempts === 0 && w.deferrals >= 1),
    JSON.stringify(deferred.map((w) => [w.attempts, w.deferrals])));
  const deliveredLog = await waitForLog(dcall, devAdmin, "rate.example.com",
    (l) => l.webhooks.every((w) => w.status === "delivered"), "all rate-limited deliveries land", 6000);
  check("all deferred deliveries eventually delivered",
    deliveredLog.webhooks.length === 3 && receiverHits.length === 3);
  check("deliveries spaced by rate window",
    receiverHits[2] - receiverHits[0] >= 1200,
    `span=${receiverHits[2] - receiverHits[0]}ms`);
  dev.child.kill("SIGKILL");

  console.log(`\nAll ${passed} outbound SSRF/rate-limit checks passed.`);
} finally {
  for (const child of children) if (child.exitCode === null) child.kill("SIGKILL");
  for (const server of servers) server.close();
  rmSync(tmp, { recursive: true, force: true });
}
