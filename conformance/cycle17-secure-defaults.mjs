#!/usr/bin/env node
// Cycle-17 track B: secure defaults (security review R3/R6/R7/R8/R10).
//   R3  sandbox-token enforcement by environment: test accepts only
//       tok_test_*/tok_sandbox_*, production refuses them (arbitrary
//       provider tokens are the production shape).
//   R6  production implies authenticated reads + signer authority; an
//       explicit =0 refuses startup instead of weakening either.
//   R7  Sybil buckets: per-(IP+agent-key) pair, per-agent, and per-IP
//       across all verified keys (rotating free keypairs cannot multiply
//       the signed-write allowance); appointments enforces its declared
//       inbound limits too.
//   R8  production requires persistent state/key custody (appointments,
//       which has neither persistent state nor authenticated reads nor
//       signer authority, refuses production outright).
//   R10 loopback bind by default; HOST is the explicit opt-in.
// Servers: reference, seller, gateway, appointments. Registry posture
// (production key/state, aggregate verification buckets) is covered in
// registry/test.mjs.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`);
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
  return { key, privateKey, signDoc,
    signValue: (doc) => sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") };
}
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle17-"));
const children = [];
function cleanEnv(env) {
  const merged = { ...process.env, PORT: "0" };
  for (const name of Object.keys(merged)) {
    if (name.startsWith("MERCHANT_AGENT_PROTOCOL_") || name.startsWith("GATEWAY_") ||
        name.startsWith("REGISTRY_") || name === "HOST" || name === "NODE_ENV") {
      delete merged[name];
    }
  }
  return { ...merged, ...env };
}
async function start(script, env = {}) {
  const proc = spawn("node", [script], { cwd: root, env: cleanEnv(env),
    stdio: ["ignore", "pipe", "pipe"] });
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
    proc.on("exit", (c) => { clearTimeout(t); reject(new Error(`exit ${c}: ${buf}`)); });
  });
  return { proc, base };
}
async function stop(proc) {
  if (!proc || proc.exitCode !== null) return;
  proc.kill("SIGKILL");
  await new Promise((r) => proc.once("exit", r));
}
async function expectStartupFailure(script, env, pattern, name) {
  const proc = spawn("node", [script], { cwd: root, env: cleanEnv(env),
    stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let out = "";
  proc.stdout.on("data", (d) => { out += d; });
  proc.stderr.on("data", (d) => { out += d; });
  const code = await new Promise((resolve) => {
    const t = setTimeout(() => { proc.kill("SIGKILL"); resolve("timeout"); }, 10000);
    proc.once("exit", (c) => { clearTimeout(t); resolve(c); });
  });
  check(name, code !== 0 && code !== "timeout" && pattern.test(out),
    `exit=${code} ${out.split("\n").filter(Boolean).at(-1) ?? ""}`.slice(0, 220));
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { status: res.status, ok: res.ok, json, headers: res.headers };
}

let seq = 0;
const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts", capabilityId: "appointment.reserve",
    quoteParams: () => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 0, 1 + seq++, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs", capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs", capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs", capabilityId: "appointment.reserve",
    quoteParams: () => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 2, 1 + seq++, 18)).toISOString(), party_size: 1,
      payment_plan: "full" }) },
];

function buildApproval(agent, approver, quote, capabilityId, { token = "tok_test_cycle17_only", signer } = {}) {
  const cap = quote.payment.amount_cap;
  return agent.signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle17" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle17-wallet",
      token_reference: token, amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    ...(signer ? { signer } : {}),
    extensions: ext(agent),
  });
}

async function onboardGatewayDev(base, domain) {
  const res = await fetch(`${base}/admin/brands`, { method: "POST",
    headers: { "content-type": "application/json", "x-admin-token": "cycle17-admin" },
    body: JSON.stringify({ domain, name: "Cycle17 Example",
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
        price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
  if (!res.ok) throw new Error(`gateway onboard failed: ${res.status} ${await res.text()}`);
  return `/brands/${domain}`;
}

async function exerciseTestTokens(cfg) {
  const { label } = cfg;
  const env = cfg.label === "gateway"
    ? { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle17-admin" } : {};
  const { base } = await start(cfg.script, env);
  const prefix = cfg.label === "gateway"
    ? await onboardGatewayDev(base, `cycle17-${label}.example.com`) : "";
  const api = (m, p, b, h) => call(base, m, `${prefix}${p}`, b, h);
  const agent = makeAgent(`cycle17-${label}`);
  const approver = { type: "user", pseudonymous_id: `user_cycle17_${label}`, platform: "cycle17-harness" };
  const quote = async () => (await api("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: cfg.capabilityId, parameters: cfg.quoteParams() })).json;
  const approve = (q, opts) => api("POST", "/merchant-agent-protocol/actions/approve",
    buildApproval(agent, approver, q, cfg.capabilityId, opts));

  const arbitrary = await approve(await quote(), { token: "tok_live_opaque_123" });
  check(`${label}: test env refuses arbitrary (non-sandbox) token`,
    arbitrary.status === 402 &&
    arbitrary.json?.code === "merchant-agent-protocol.payment.payment_authorization_invalid",
    `${arbitrary.status} ${arbitrary.json?.code ?? ""}`);
  const almostSandbox = await approve(await quote(), { token: "tok_testing_only" });
  check(`${label}: test env refuses lookalike tok_testing_* token`,
    almostSandbox.status === 402, `${almostSandbox.status}`);
  const sandbox = await approve(await quote(), { token: "tok_sandbox_cycle17" });
  check(`${label}: test env accepts tok_sandbox_* token`, sandbox.ok,
    `${sandbox.status} ${sandbox.json?.code ?? ""}`);
}

async function exerciseSybil(cfg) {
  const { label } = cfg;
  const gwEnv = cfg.label === "gateway"
    ? { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle17-admin" } : {};
  const approver = { type: "user", pseudonymous_id: `user_cycle17_sybil_${label}`, platform: "cycle17-harness" };

  // Pair bucket: same IP + same key, tight AGENT_IP, loose everything else.
  let inst = await start(cfg.script, { ...gwEnv,
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_PER_MINUTE: "2",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_BURST: "2",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_PER_MINUTE: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_BURST: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_SIGNED_IP_PER_MINUTE: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_SIGNED_IP_BURST: "100",
  });
  let prefix = cfg.label === "gateway"
    ? await onboardGatewayDev(inst.base, `cycle17-pair-${label}.example.com`) : "";
  let api = (m, p, b, h) => call(inst.base, m, `${prefix}${p}`, b, h);
  const agent = makeAgent(`cycle17-pair-${label}`);
  const pairResults = [];
  for (let i = 0; i < 3; i++) {
    const q = (await api("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: cfg.capabilityId, parameters: cfg.quoteParams() })).json;
    pairResults.push(await api("POST", "/merchant-agent-protocol/actions/approve",
      buildApproval(agent, approver, q, cfg.capabilityId)));
  }
  check(`${label}: per-(IP+key) pair bucket caps signed writes`,
    pairResults[0].ok && pairResults[1].ok && pairResults[2].status === 429 &&
    pairResults[2].json?.details?.limit_scope === "signed_write_per_ip_agent",
    pairResults.map((r) => r.status).join(","));
  await stop(inst.proc);

  // Per-IP across keys: rotating free keypairs from one address.
  inst = await start(cfg.script, { ...gwEnv,
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_SIGNED_IP_PER_MINUTE: "2",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_SIGNED_IP_BURST: "2",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_PER_MINUTE: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_BURST: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_PER_MINUTE: "100",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_BURST: "100",
  });
  prefix = cfg.label === "gateway"
    ? await onboardGatewayDev(inst.base, `cycle17-sybil-${label}.example.com`) : "";
  api = (m, p, b, h) => call(inst.base, m, `${prefix}${p}`, b, h);
  const sybilResults = [];
  for (let i = 0; i < 3; i++) {
    const rotating = makeAgent(`cycle17-sybil-${label}-${i}`);
    const q = (await api("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: cfg.capabilityId, parameters: cfg.quoteParams() })).json;
    sybilResults.push(await api("POST", "/merchant-agent-protocol/actions/approve",
      buildApproval(rotating, approver, q, cfg.capabilityId)));
  }
  check(`${label}: rotating keypairs from one IP capped by signed_write_per_ip`,
    sybilResults[0].ok && sybilResults[1].ok && sybilResults[2].status === 429 &&
    sybilResults[2].json?.details?.limit_scope === "signed_write_per_ip",
    sybilResults.map((r) => r.status).join(","));
  await stop(inst.proc);
}

async function exerciseStartupRefusals() {
  for (const cfg of SERVERS) {
    await expectStartupFailure(cfg.script,
      { MERCHANT_AGENT_PROTOCOL_ENVIRONMENT: "production",
        ...(cfg.label === "gateway" ? { GATEWAY_ADMIN_TOKEN: "cycle17-admin" } : {}) },
      cfg.label === "appointments"
        ? /production is refused by the appointments example/
        : /ENVIRONMENT=production requires:.*MERCHANT_AGENT_PROTOCOL_STATE_FILE/,
      `${cfg.label}: production without persistent state/key custody refuses startup`);
  }
  // Explicitly disabling a production protection is a startup error,
  // never a silent weakening (reference stands in for the shared flag).
  await expectStartupFailure("reference/typescript/src/server.ts",
    { MERCHANT_AGENT_PROTOCOL_ENVIRONMENT: "production",
      MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS: "0" },
    /REQUIRE_AUTHENTICATED_READS=0 must not disable/,
    "reference: REQUIRE_AUTHENTICATED_READS=0 in production refuses startup");
  await expectStartupFailure("examples/independent-seller/server.mjs",
    { MERCHANT_AGENT_PROTOCOL_ENVIRONMENT: "production",
      MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY: "0" },
    /REQUIRE_SIGNER_AUTHORITY=0 must not disable/,
    "seller: REQUIRE_SIGNER_AUTHORITY=0 in production refuses startup");
  await expectStartupFailure("gateway/server.mjs",
    { MERCHANT_AGENT_PROTOCOL_ENVIRONMENT: "production", GATEWAY_DEV_MODE: "1",
      GATEWAY_ADMIN_TOKEN: "cycle17-admin" },
    /GATEWAY_DEV_MODE unset/,
    "gateway: dev mode in production environment refuses startup");
  // NODE_ENV=production alone defaults the environment to production,
  // so the same refusal applies (fail-safe, never inherit test posture).
  await expectStartupFailure("examples/appointments/server.mjs",
    { NODE_ENV: "production" },
    /production is refused by the appointments example/,
    "appointments: NODE_ENV=production defaults to production and refuses");
  // Spelling variants must not fail open into test posture.
  await expectStartupFailure("examples/appointments/server.mjs",
    { NODE_ENV: "prod" },
    /production is refused by the appointments example/,
    "appointments: NODE_ENV=prod defaults to production and refuses");
  await expectStartupFailure("reference/typescript/src/server.ts",
    { NODE_ENV: " Production " },
    /ENVIRONMENT=production requires:/,
    "reference: NODE_ENV=' Production ' defaults to production posture");
}

async function exerciseProduction(cfg) {
  const { label } = cfg;
  const platformDomain = "agents.example.com";
  const agent = makeAgent(`cycle17-prod-${label}`);
  const trustedFile = join(tmp, `trusted-${label}.json`);
  writeFileSync(trustedFile, JSON.stringify({ platforms: [{
    platform_domain: platformDomain,
    client_id: `https://${platformDomain}/.well-known/oauth-client.json`,
    keys: [{ key_id: agent.key.key_id, algorithm: "Ed25519",
      public_key: agent.key.public_key, status: "active",
      valid_from: new Date(Date.now() - 86400_000).toISOString() }],
  }] }));
  const stateFile = join(tmp, `state-${label}.jsonl`);
  const prodEnv = {
    MERCHANT_AGENT_PROTOCOL_ENVIRONMENT: "production",
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
    MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: trustedFile,
    MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN: "cycle17-events-token",
  };
  let prefix = "";
  if (cfg.label === "gateway") {
    // Onboard a domain-verified tenant in test env (mock resolver), then
    // restart the same state/key files under production posture.
    const mockFile = join(tmp, "gateway-mock.json");
    writeFileSync(mockFile, JSON.stringify({ dns_txt: {}, well_known: {} }));
    const keyFile = join(tmp, "gateway-keys.json");
    const phase1 = await start(cfg.script, {
      GATEWAY_ADMIN_TOKEN: "cycle17-admin",
      GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
      GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
      MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
      GATEWAY_KEY_FILE: keyFile,
    });
    const admin = { "x-admin-token": "cycle17-admin" };
    const domain = "cycle17-prod.example.com";
    const challenge = (await call(phase1.base, "POST", "/admin/domain-challenges",
      { domain, method: "dns_txt" }, admin)).json;
    writeFileSync(mockFile, JSON.stringify({
      dns_txt: { [challenge.instructions.record_name]: [[challenge.instructions.record_value]] },
      well_known: {},
    }));
    const verify = await call(phase1.base, "POST",
      `/admin/domain-challenges/${challenge.challenge_id}/verify`, {}, admin);
    if (!verify.ok) throw new Error(`gateway domain verify failed: ${verify.status}`);
    const onboard = await call(phase1.base, "POST", "/admin/brands",
      { domain, name: "Cycle17 Prod",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }],
        domain_challenge_id: challenge.challenge_id }, admin);
    if (!onboard.ok) throw new Error(`gateway prod onboard failed: ${onboard.status} ${JSON.stringify(onboard.json)}`);
    prefix = `/brands/${domain}`;
    await stop(phase1.proc);
    prodEnv.GATEWAY_ADMIN_TOKEN = "cycle17-admin";
    prodEnv.GATEWAY_KEY_FILE = keyFile;
  }
  const { base } = await start(cfg.script, prodEnv);
  const api = (m, p, b, h) => call(base, m, `${prefix}${p}`, b, h);
  const approver = { type: "user", pseudonymous_id: `user_cycle17_prod_${label}`, platform: platformDomain };
  const signer = { authority: "platform_cimd", platform_domain: platformDomain,
    client_id: `https://${platformDomain}/.well-known/oauth-client.json`,
    key_id: agent.key.key_id, algorithm: "Ed25519", public_key: agent.key.public_key };
  const discovery = (await api("GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label}: production discovery declares environment + secure policies`,
    discovery.environment === "production" &&
    discovery.policies?.authenticated_reads === true &&
    discovery.policies?.signer_authority_required === true,
    JSON.stringify(discovery.policies ?? {}).slice(0, 160));
  const quote = async () => (await api("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: cfg.capabilityId, parameters: cfg.quoteParams() })).json;
  const approve = (q, opts) => api("POST", "/merchant-agent-protocol/actions/approve",
    buildApproval(agent, approver, q, cfg.capabilityId, opts));

  const noSigner = await approve(await quote(), { token: "tok_live_opaque_123" });
  check(`${label}: production approval without signer authority refused`,
    noSigner.json?.code === "merchant-agent-protocol.consent.signer_authority_required",
    noSigner.json?.code ?? String(noSigner.status));
  const sandbox = await approve(await quote(), { token: "tok_test_cycle17_only", signer });
  check(`${label}: production refuses sandbox token`,
    sandbox.status === 402 &&
    sandbox.json?.code === "merchant-agent-protocol.payment.payment_authorization_invalid",
    `${sandbox.status} ${sandbox.json?.code ?? ""}`);
  const q = await quote();
  const approval = buildApproval(agent, approver, q, cfg.capabilityId,
    { token: "tok_live_opaque_123", signer });
  const approved = await api("POST", "/merchant-agent-protocol/actions/approve", approval);
  check(`${label}: production platform-bound approval with provider token accepted`,
    approved.ok, `${approved.status} ${approved.json?.code ?? ""}`);
  const execBody = { quote_id: q.quote_id, approval_id: approval.approval_id,
    idempotency_key: `cycle17_${randomUUID()}` };
  // Cycle 21: production (authenticated reads forced) requires the
  // signed execute owner proof.
  const execNonce = `nonce-${randomUUID()}`;
  const execRequestedAt = new Date().toISOString();
  const execDoc = { action: "execute", ...execBody,
    requester: { type: approver.type, pseudonymous_id: approver.pseudonymous_id,
      platform: approver.platform },
    nonce: execNonce, requested_at: execRequestedAt };
  const exec = await api("POST", "/merchant-agent-protocol/actions/execute", execBody, {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": execNonce,
    "merchant-agent-protocol-read-requested-at": execRequestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": agent.signValue(execDoc),
  });
  check(`${label}: production execute succeeds`, exec.ok && !!exec.json?.receipt_id,
    exec.json?.code ?? "");
  const receiptId = exec.json.receipt_id;
  const unauth = await api("GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`);
  check(`${label}: production receipt read by id alone refused 401`,
    unauth.status === 401 &&
    unauth.json?.code === "merchant-agent-protocol.consent.authenticated_read_required",
    unauth.json?.code ?? String(unauth.status));
  const nonce = `readnonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const readDoc = { action: "receipt.read", receipt_id: receiptId,
    requester: { type: approver.type, pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    nonce, requested_at: requestedAt };
  const signedRead = await api("GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`,
    undefined, {
      "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
      "merchant-agent-protocol-read-platform": approver.platform,
      "merchant-agent-protocol-read-nonce": nonce,
      "merchant-agent-protocol-read-requested-at": requestedAt,
      "merchant-agent-protocol-read-key-id": agent.key.key_id,
      "merchant-agent-protocol-read-signature": agent.signValue(readDoc),
    });
  check(`${label}: production signed receipt read accepted`,
    signedRead.ok && signedRead.json?.receipt_id === receiptId,
    signedRead.json?.code ?? "");
  const eventsUnauth = await api("GET",
    `/merchant-agent-protocol/events?subject=receipt:${receiptId}`);
  check(`${label}: production event replay without token refused`,
    eventsUnauth.status === 401, `${eventsUnauth.status} ${eventsUnauth.json?.code ?? ""}`);
}

async function exerciseHost() {
  // Default bind is loopback (every start() above matched a 127.0.0.1
  // listening line); HOST=0.0.0.0 is the explicit network opt-in.
  const proc = spawn("node", ["reference/typescript/src/server.ts"],
    { cwd: root, env: cleanEnv({ HOST: "0.0.0.0" }), stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let buf = "";
  const port = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("host start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on http:\/\/0\.0\.0\.0:(\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => { clearTimeout(t); reject(new Error(`exit ${c}: ${buf}`)); });
  });
  const health = await call(`http://127.0.0.1:${port}`, "GET", "/health");
  check("HOST=0.0.0.0 explicitly opts into all-interfaces bind",
    health.ok && buf.includes("http://0.0.0.0:"));
  await stop(proc);
}

async function exerciseProxyXff() {
  // TRUST_PROXY: the LAST X-Forwarded-For entry is the proxy-observed
  // address; rotating spoofed earlier entries must not mint fresh
  // per-IP quote buckets.
  const { base, proc } = await start("reference/typescript/src/server.ts", {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "2",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "2",
  });
  const cfg = SERVERS[0];
  const results = [];
  for (let i = 0; i < 3; i++) {
    results.push(await call(base, "POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: cfg.capabilityId, parameters: cfg.quoteParams() },
      { "x-forwarded-for": `10.0.0.${i + 1}, 203.0.113.7` }));
  }
  check("reference: spoofed XFF prefixes do not mint fresh quote buckets (last entry trusted)",
    results[0].ok && results[1].ok && results[2].status === 429,
    results.map((r) => r.status).join(","));
  await stop(proc);
}

try {
  await exerciseHost();
  await exerciseProxyXff();
  for (const cfg of SERVERS) await exerciseTestTokens(cfg);
  for (const cfg of SERVERS) await exerciseSybil(cfg);
  await exerciseStartupRefusals();
  for (const cfg of SERVERS.filter((c) => c.label !== "appointments")) {
    await exerciseProduction(cfg);
  }
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* gone */ }
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
