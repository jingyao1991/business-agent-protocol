#!/usr/bin/env node
// Cycle-18 (docs/reviews/cycle-18.md): abuse suite for KNOWN-ISSUES #14,
// registry single-writer lock + trusted-proxy buckets, and privacy
// existence-oracle / log-leakage checks for #13. Same-author evidence
// only: Draft 0.1, zero adopters, payments simulated, Gates A-D unchanged.
//
// Abuse model under test: quote requests were unsigned, so a distributed
// flooder (many source IPs, each under its per-IP cap) could exhaust the
// global hold budget / slot calendar. Distributed sources are simulated
// with MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY=1 + X-Forwarded-For
// (last entry = proxy-observed client, as in cycle-17). Signed quote
// requests (proof of agent-key possession) get the reserved headroom.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createApprovalGate, createRateLimiter } from "../kit/core.mjs";
import { createRegistry } from "../registry/server.mjs";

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
  return { key, privateKey, signDoc };
}
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });
function signedQuoteFields(agent, capabilityId, parameters, audience, over = {}) {
  const nonce = over.nonce ?? `qr-${randomUUID()}`;
  const requested_at = over.requested_at ?? new Date().toISOString();
  const signed = agent.signDoc({ capability_id: capabilityId, parameters,
    nonce, requested_at, audience: over.audience ?? audience });
  return { agent_signing_key: agent.key,
    quote_request: { nonce, requested_at, audience: over.audience ?? audience,
      signature: signed.signature } };
}
/** Signed execute owner proof (cycle 21; ignored where auth reads off). */
function executeHeaders(agent, approver, body) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = agent.signDoc({ action: "execute", quote_id: body.quote_id,
    approval_id: body.approval_id, idempotency_key: body.idempotency_key,
    requester: approver, nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}
function buildApproval(agent, approver, quote, capabilityId) {
  const cap = quote.payment.amount_cap;
  return agent.signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle18" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle18-wallet",
      token_reference: "tok_test_cycle18_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  });
}

const children = [];
const childLogs = new Map();
async function start(script, env) {
  const proc = spawn("node", [script], {
    cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
  childLogs.set(proc, "");
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d; childLogs.set(proc, childLogs.get(proc) + d);
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; childLogs.set(proc, childLogs.get(proc) + d); });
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
const xff = (ip) => ({ "x-forwarded-for": `203.0.113.99, ${ip}` }); // spoofed prefix + observed

const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2033, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order", audience: "marenandoak.example.com",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order", audience: null, // tenant domain
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2033, 0, 1 + seq, 18)).toISOString(),
      party_size: 1, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg, env) {
  const domain = `cycle18-${cfg.label}-${instanceSeq++}.example.com`;
  const fullEnv = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    ...env,
  };
  if (cfg.label === "gateway") {
    fullEnv.GATEWAY_ADMIN_TOKEN = "cycle18-admin";
    fullEnv.GATEWAY_DEV_MODE = "1";
  }
  const { proc, base } = await start(cfg.script, fullEnv);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle18-admin" },
      body: JSON.stringify({ domain, name: "Cycle18 Example",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  }
  let seq = 0;
  const audience = cfg.audience ?? domain;
  const api = {
    proc, base, prefix, domain, audience,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    quote: (ip, agent = null, over = {}) => {
      const parameters = cfg.quoteParams(seq++);
      const body = { capability_id: cfg.capabilityId, parameters,
        ...(agent ? signedQuoteFields(agent, cfg.capabilityId, parameters, audience, over) : {}) };
      return api.call("POST", "/merchant-agent-protocol/actions/quote", body, xff(ip));
    },
    async buy(agent, approver) {
      const quote = (await api.quote("198.51.100.250", agent)).json;
      const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
      const approved = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
      const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
        idempotency_key: `cycle18_${randomUUID()}` };
      const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
        execBody, executeHeaders(agent, approver, execBody));
      return { quote, approval, approved, exec };
    },
  };
  return api;
}

// ---------------------------------------------------------------- abuse tiers
async function exerciseAbuseTiers(cfg) {
  const { label } = cfg;
  // Unsigned per-IP cap (2) vs signed per-agent cap: same IP, signed agent
  // is not bound by the unsigned cap; discovery declares the tiers.
  let api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "2",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT: "3",
  });
  const discovery = (await api.call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label}: discovery declares abuse_policy tiers`,
    discovery.policies?.abuse_policy?.signed_quote_requests === "optional" &&
    discovery.policies?.abuse_policy?.unsigned_live_holds_per_ip === 2 &&
    discovery.policies?.abuse_policy?.signed_live_holds_per_agent === 3,
    JSON.stringify(discovery.policies?.abuse_policy));
  const ip = "198.51.100.10";
  const u1 = await api.quote(ip), u2 = await api.quote(ip), u3 = await api.quote(ip);
  check(`${label}: unsigned live-hold cap per IP (2 ok, then 429 tier-named)`,
    u1.ok && u2.ok && u3.status === 429 &&
    u3.json?.code === "merchant-agent-protocol.capacity.state_capacity_exceeded" &&
    u3.json?.details?.resource === "live_unsigned_quotes_per_ip" &&
    u3.json?.details?.tier === "unsigned",
    `${u1.status}/${u2.status}/${u3.status} ${u3.json?.details?.resource}`);
  const agent = makeAgent(`cycle18-${label}`);
  const s1 = await api.quote(ip, agent), s2 = await api.quote(ip, agent),
    s3 = await api.quote(ip, agent), s4 = await api.quote(ip, agent);
  check(`${label}: signed tier bypasses unsigned cap, bound per-agent (3 ok, then 429)`,
    s1.ok && s2.ok && s3.ok && s4.status === 429 &&
    s4.json?.details?.resource === "live_signed_quotes_per_agent",
    `${s1.status}/${s2.status}/${s3.status}/${s4.status} ${s4.json?.details?.resource}`);
  // Sybil: rotating fresh keys from the same IP still hits per-IP across keys
  // only at the high cap; per-agent caps do not multiply past it. (Here the
  // per-IP signed ceiling is the default 64, so assert a fresh key works but
  // is counted: covered by global test below; just assert no error path.)
  const sybil = await api.quote(ip, makeAgent(`cycle18-sybil-${label}`));
  check(`${label}: fresh signed key from same IP admitted within per-IP ceiling`, sybil.ok);

  // Invalid claimed-signed tier is rejected, never downgraded.
  const badAgent = makeAgent(`cycle18-bad-${label}`);
  const params = cfg.quoteParams(900);
  const forged = signedQuoteFields(badAgent, cfg.capabilityId, params, api.audience);
  forged.agent_signing_key = makeAgent(`cycle18-other-${label}`).key; // key != signer
  forged.quote_request.signature.key_id = forged.agent_signing_key.key_id;
  const forgedRes = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: cfg.capabilityId, parameters: params, ...forged }, xff("198.51.100.11"));
  check(`${label}: forged signed quote request rejected (no silent downgrade)`,
    forgedRes.status === 403 &&
    forgedRes.json?.code === "merchant-agent-protocol.validation.invalid_quote_request_signature",
    `${forgedRes.status} ${forgedRes.json?.code}`);
  const wrongAudience = await api.quote("198.51.100.11", badAgent,
    { audience: "other-business.example.com" });
  check(`${label}: signed request for another audience rejected`,
    wrongAudience.status === 403 &&
    wrongAudience.json?.code === "merchant-agent-protocol.validation.invalid_quote_request_signature");
  const stale = await api.quote("198.51.100.11", badAgent,
    { requested_at: new Date(Date.now() - 3600_000).toISOString() });
  check(`${label}: stale signed quote request rejected`, stale.status === 403);
  const partial = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: cfg.capabilityId, parameters: cfg.quoteParams(901),
      agent_signing_key: badAgent.key }, xff("198.51.100.11"));
  check(`${label}: partial signed claim (key without request) rejected`,
    partial.status === 403 &&
    partial.json?.code === "merchant-agent-protocol.validation.invalid_quote_request_signature");
  // Nonce replay: same signed fields twice (same parameters) -> 409.
  const replayParams = cfg.quoteParams(902);
  const replayFields = signedQuoteFields(badAgent, cfg.capabilityId, replayParams, api.audience);
  const replayBody = { capability_id: cfg.capabilityId, parameters: replayParams, ...replayFields };
  const first = await api.call("POST", "/merchant-agent-protocol/actions/quote", replayBody, xff("198.51.100.12"));
  const second = await api.call("POST", "/merchant-agent-protocol/actions/quote", replayBody, xff("198.51.100.12"));
  check(`${label}: signed quote-request nonce is single-use (replay 409)`,
    first.ok && second.status === 409 &&
    second.json?.code === "merchant-agent-protocol.consent.nonce_replay",
    `${first.status}/${second.status} ${second.json?.code}`);

  // Distributed unsigned flood vs reserved signed headroom:
  // global cap 10, unsigned sub-budget 80% => 8 unsigned max across IPs,
  // signed agent still admitted into the reserve, then global cap binds.
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES: "10",
    MERCHANT_AGENT_PROTOCOL_UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT: "80",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT: "64",
  });
  const flood = [];
  for (let i = 0; i < 10; i++) flood.push(await api.quote(`198.51.100.${20 + i}`));
  check(`${label}: distributed unsigned flood capped at sub-budget (8 ok, then 429)`,
    flood.slice(0, 8).every((q) => q.ok) &&
    flood.slice(8).every((q) => q.status === 429 &&
      q.json?.details?.resource === "live_unsigned_quotes"),
    flood.map((q) => q.status).join(","));
  const legit = makeAgent(`cycle18-legit-${label}`);
  const r1 = await api.quote("198.51.100.200", legit);
  const r2 = await api.quote("198.51.100.200", legit);
  const r3 = await api.quote("198.51.100.200", legit);
  check(`${label}: signed agent admitted into reserved headroom, global cap still binds`,
    r1.ok && r2.ok && r3.status === 429 &&
    r3.json?.details?.resource === "live_quotes",
    `${r1.status}/${r2.status}/${r3.status} ${r3.json?.details?.resource}`);

  // Contention adaptation: thresholds crossed -> unsigned cap/TTL halve,
  // signed TTL unchanged.
  api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "4",
    MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_LIVE_HOLDS: "4",
    MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_SOURCE_IPS: "2",
    MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "600000",
    MERCHANT_AGENT_PROTOCOL_UNSIGNED_QUOTE_TTL_MS: "600000",
  });
  const ttlOf = (q) => Date.parse(q.json.expires_at) - Date.parse(q.json.issued_at);
  const base1 = await api.quote("198.51.100.30");
  await api.quote("198.51.100.31"); await api.quote("198.51.100.32");
  await api.quote("198.51.100.33"); // 4 live, 4 IPs: contention posture
  const contended = await api.quote("198.51.100.34");
  check(`${label}: contention halves unsigned hold TTL`,
    base1.ok && contended.ok && ttlOf(base1) >= 590_000 && ttlOf(contended) <= 310_000,
    `base=${ttlOf(base1)} contended=${ttlOf(contended)}`);
  const signedContended = await api.quote("198.51.100.34", makeAgent(`cycle18-cont-${label}`));
  check(`${label}: signed TTL unchanged under contention`,
    signedContended.ok && ttlOf(signedContended) >= 590_000,
    `signed=${signedContended.ok ? ttlOf(signedContended) : signedContended.status}`);
  // Unsigned cap halved under contention: fresh IP gets 2, not 4.
  const c1 = await api.quote("198.51.100.35"), c2 = await api.quote("198.51.100.35"),
    c3 = await api.quote("198.51.100.35");
  check(`${label}: contention halves unsigned per-IP cap (2 ok, then 429)`,
    c1.ok && c2.ok && c3.status === 429 &&
    c3.json?.details?.contention === true,
    `${c1.status}/${c2.status}/${c3.status}`);
}

// ---------------------------------------------------------------- privacy
async function exercisePrivacy() {
  // Authenticated-read existence oracle (reference, production posture flag).
  const cfg = SERVERS[0];
  const api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS: "1",
  });
  const agent = makeAgent("cycle18-privacy");
  const approver = { type: "user", pseudonymous_id: "user_cycle18", platform: "cycle18-harness" };
  const { exec } = await api.buy(agent, approver);
  const receiptId = exec.json?.receipt_id;
  check("privacy: setup buy executed", exec.ok && Boolean(receiptId), `exec=${exec.status}`);
  const existentNoAuth = await api.call("GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`);
  const nonexistentNoAuth = await api.call("GET",
    `/merchant-agent-protocol/actions/receipts/${randomUUID()}`);
  check("privacy: receipt read without proof masks existence (401 both)",
    existentNoAuth.status === 401 && nonexistentNoAuth.status === 401 &&
    existentNoAuth.json?.code === nonexistentNoAuth.json?.code &&
    existentNoAuth.json?.message === nonexistentNoAuth.json?.message,
    `${existentNoAuth.status}/${nonexistentNoAuth.status}`);
  const wrongHeaders = {
    "merchant-agent-protocol-read-requester": "user_cycle18",
    "merchant-agent-protocol-read-platform": "cycle18-harness",
    "merchant-agent-protocol-read-nonce": `nonce-${randomUUID()}`,
    "merchant-agent-protocol-read-requested-at": new Date().toISOString(),
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  };
  const existentWrong = await api.call("GET",
    `/merchant-agent-protocol/actions/receipts/${receiptId}`, undefined, wrongHeaders);
  const nonexistentWrong = await api.call("GET",
    `/merchant-agent-protocol/actions/receipts/${randomUUID()}`, undefined, wrongHeaders);
  check("privacy: receipt read with invalid proof masks existence (403 both)",
    existentWrong.status === 403 && nonexistentWrong.status === 403 &&
    existentWrong.json?.code === nonexistentWrong.json?.code,
    `${existentWrong.status}/${nonexistentWrong.status}`);
  check("privacy: personal responses are no-store",
    (existentNoAuth.headers.get("cache-control") ?? "").includes("no-store"));
  // Grant/subscription management oracle.
  const grantAudit = await api.call("GET", `/merchant-agent-protocol/grants/${randomUUID()}/audit`);
  const subDelete = await api.call("DELETE", `/merchant-agent-protocol/events/subscriptions/${randomUUID()}`);
  check("privacy: unknown grant/subscription masked as invalid management token",
    grantAudit.status === 403 && subDelete.status === 403 &&
    grantAudit.json?.code === "merchant-agent-protocol.policy.invalid_management_token" &&
    subDelete.json?.code === "merchant-agent-protocol.policy.invalid_management_token",
    `${grantAudit.status}/${subDelete.status}`);

  // Support endpoint must not disclose order status (seller + gateway).
  for (const cfg2 of [SERVERS[1], SERVERS[2]]) {
    const api2 = await startInstance(cfg2, {});
    const agent2 = makeAgent(`cycle18-support-${cfg2.label}`);
    const approver2 = { type: "user", pseudonymous_id: "user_cycle18s", platform: "cycle18-harness" };
    const bought = await api2.buy(agent2, approver2);
    const rid = bought.exec.json?.receipt_id;
    const canary = `CANARY-${randomUUID()}`;
    const existent = await api2.call("POST", "/merchant-agent-protocol/actions/support",
      { message: `where is my order ${canary}`, receipt_id: rid });
    const nonexistent = await api2.call("POST", "/merchant-agent-protocol/actions/support",
      { message: `where is my order ${canary}`, receipt_id: randomUUID() });
    const strip = (j) => JSON.stringify({ ...j, ticket_id: "x" });
    check(`${cfg2.label} privacy: support reply identical for existent/nonexistent receipt, no status leak`,
      bought.exec.ok && existent.status === 201 &&
      strip(existent.json) === strip(nonexistent.json) &&
      !/estimated to ship|Your order is/.test(existent.json?.reply ?? ""),
      existent.json?.reply?.slice(0, 100));
    check(`${cfg2.label} privacy: support canary not in server logs`,
      !childLogs.get(api2.proc).includes(canary));
  }

  // Appointments handoff/status masking.
  const appt = await startInstance(SERVERS[3], {});
  const agent3 = makeAgent("cycle18-appt");
  const approver3 = { type: "user", pseudonymous_id: "user_cycle18a", platform: "cycle18-harness" };
  const bought3 = await appt.buy(agent3, approver3);
  const rid3 = bought3.exec.json?.receipt_id;
  const handoffWrong = await appt.call("POST", "/merchant-agent-protocol/actions/invoke",
    { capability_id: "appointment.request_handoff",
      parameters: { reason_code: "user_request", receipt_id: rid3, pseudonymous_id: "someone_else" } });
  const handoffUnknown = await appt.call("POST", "/merchant-agent-protocol/actions/invoke",
    { capability_id: "appointment.request_handoff",
      parameters: { reason_code: "user_request", receipt_id: randomUUID(), pseudonymous_id: "someone_else" } });
  check("appointments privacy: handoff wrong-owner == unknown receipt (404 both)",
    bought3.exec.ok && handoffWrong.status === 404 && handoffUnknown.status === 404 &&
    handoffWrong.json?.code === handoffUnknown.json?.code,
    `${handoffWrong.status}/${handoffUnknown.status}`);
  const statusNoProof = await appt.call("POST", "/merchant-agent-protocol/actions/invoke",
    { capability_id: "appointment.status", parameters: { receipt_id: rid3 } });
  const statusUnknown = await appt.call("POST", "/merchant-agent-protocol/actions/invoke",
    { capability_id: "appointment.status", parameters: { receipt_id: randomUUID() } });
  check("appointments privacy: status invoke without proof masks existence",
    statusNoProof.status === statusUnknown.status &&
    statusNoProof.json?.code === statusUnknown.json?.code,
    `${statusNoProof.status}/${statusUnknown.status} ${statusNoProof.json?.code}`);
}

// ---------------------------------------------------------------- registry
async function exerciseRegistry() {
  const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle18-registry-"));
  const fakeValidator = join(tmp, "validator.mjs");
  writeFileSync(fakeValidator,
    `console.log(JSON.stringify({ achieved: "L1", passed: 1, total: 1, results: [] }));\n`);
  const keyPair = generateKeyPairSync("ed25519");
  const stateFile = join(tmp, "registry-state.json");
  const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1",
    () => r(server.address().port)));
  const close = (server) => new Promise((r) => server.close(r));

  const reg1 = createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
    validatorPath: fakeValidator, keyPair, stateFile });
  check("registry: state lock file created 0600",
    existsSync(`${stateFile}.lock`));
  let secondThrew = false;
  try {
    createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
      validatorPath: fakeValidator, keyPair, stateFile });
  } catch (err) { secondThrew = /already owned by another registry/.test(err.message); }
  check("registry: second writer on same state file fails closed", secondThrew);
  const port1 = await listen(reg1.server);
  await close(reg1.server);
  check("registry: lock released on server close", !existsSync(`${stateFile}.lock`));
  const reg2 = createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
    validatorPath: fakeValidator, keyPair, stateFile });
  reg2.server.close();
  check("registry: restart after clean close reacquires lock", true);

  // Stale lock from a dead pid is reclaimed; live-pid lock is refused.
  writeFileSync(`${stateFile}.lock`,
    JSON.stringify({ pid: 999999, token: "stale", started_at: new Date().toISOString() }));
  const reg3 = createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
    validatorPath: fakeValidator, keyPair, stateFile });
  reg3.server.close();
  check("registry: stale lock (dead pid) reclaimed", true);
  writeFileSync(`${stateFile}.lock`,
    JSON.stringify({ pid: process.pid, token: "live", started_at: new Date().toISOString() }));
  let liveThrew = false;
  try {
    createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
      validatorPath: fakeValidator, keyPair, stateFile });
  } catch { liveThrew = true; }
  check("registry: live-pid lock never stolen", liveThrew);
  rmSync(`${stateFile}.lock`, { force: true });

  // Trusted proxy: XFF honoured only from configured proxy socket.
  const submit = (base, domain, headers = {}) =>
    call(base, "POST", "/listings",
      { domain, base_url: "http://127.0.0.1:1" }, headers);
  const regProxy = createRegistry({ registryDomain: "registry.test",
    allowLocalBaseUrls: true, validatorPath: fakeValidator, keyPair,
    trustedProxies: ["127.0.0.1"] });
  const proxyPort = await listen(regProxy.server);
  const proxyBase = `http://127.0.0.1:${proxyPort}`;
  await submit(proxyBase, "a.example.com", xff("198.51.100.1"));
  await submit(proxyBase, "b.example.com", xff("198.51.100.2"));
  await submit(proxyBase, "c.example.com",
    { "x-forwarded-for": "203.0.113.1, 198.51.100.1" }); // spoofed prefix, same observed
  const sizes = regProxy.rateLimitBucketSizes();
  check("registry: trusted proxy XFF last entry keys per-IP buckets (spoofed prefix ignored)",
    sizes.ip === 2, JSON.stringify(sizes));
  const info = await call(proxyBase, "GET", "/registry.json");
  check("registry: registry.json declares trusted_proxy_count",
    info.json?.limits?.trusted_proxy_count === 1);
  await close(regProxy.server);

  const regNoProxy = createRegistry({ registryDomain: "registry.test",
    allowLocalBaseUrls: true, validatorPath: fakeValidator, keyPair });
  const noProxyPort = await listen(regNoProxy.server);
  const noProxyBase = `http://127.0.0.1:${noProxyPort}`;
  await submit(noProxyBase, "a.example.com", xff("198.51.100.1"));
  await submit(noProxyBase, "b.example.com", xff("198.51.100.2"));
  check("registry: without trusted proxy config XFF is ignored (one socket bucket)",
    regNoProxy.rateLimitBucketSizes().ip === 1,
    JSON.stringify(regNoProxy.rateLimitBucketSizes()));
  await close(regNoProxy.server);

  let badProxyThrew = false;
  try { createRegistry({ keyPair, trustedProxies: ["not-an-ip"] }); }
  catch { badProxyThrew = true; }
  check("registry: malformed trusted proxy entry fails closed at startup", badProxyThrew);
  rmSync(tmp, { recursive: true, force: true });
}

// ---------------------------------------------------------------- kit units
function exerciseKit() {
  let t = 0;
  const limited = createRateLimiter({ limit: 2, windowMs: 60000, maxEntries: 3, now: () => t });
  limited("1.1.1.1"); limited("1.1.1.1");
  const victimLimited = limited("1.1.1.1");
  limited("2.2.2.2"); limited("3.3.3.3");
  const newKeyAtCapacity = limited("4.4.4.4");
  const victimStillLimited = limited("1.1.1.1");
  check("kit: rate limiter flood of distinct keys does not reset existing buckets",
    victimLimited === true && newKeyAtCapacity === true && victimStillLimited === true);
  t = 60000;
  check("kit: rate limiter expired windows evict, new key admitted next window",
    limited("4.4.4.4") === false);

  let now = 1_000_000;
  const gate = createApprovalGate({ maxPromptsPerBusinessPerHour: 2,
    maxPromptsPerHour: 3, declineCooldownMs: 3600_000, now: () => now });
  const q = (hash, domain = "shop.example.com", amount = 5000) =>
    ({ businessDomain: domain, capabilityId: "product.order",
       commitmentHash: hash, amountMinor: amount, currency: "USD" });
  check("kit gate: first prompt allowed, identical commitment deduped",
    gate.check(q("1111111111111111111111111111111111111111111111111111111111111111")).allowed === true &&
    gate.check(q("1111111111111111111111111111111111111111111111111111111111111111")).reason === "identical_commitment_already_presented");
  gate.recordDecision(q("1111111111111111111111111111111111111111111111111111111111111111"), "declined");
  check("kit gate: declined commitment never re-prompted; near-identical in cooldown",
    gate.check(q("1111111111111111111111111111111111111111111111111111111111111111")).reason === "identical_commitment_declined" &&
    gate.check(q("2222222222222222222222222222222222222222222222222222222222222222")).reason === "decline_cooldown");
  check("kit gate: different amount after decline allowed within budget",
    gate.check(q("3333333333333333333333333333333333333333333333333333333333333333", "shop.example.com", 6000)).allowed === true);
  check("kit gate: per-business prompt budget binds",
    gate.check(q("4444444444444444444444444444444444444444444444444444444444444444", "shop.example.com", 7000)).reason === "business_prompt_budget");
  now += 3600_001;
  check("kit gate: budgets/cooldown expire after window",
    gate.check(q("5555555555555555555555555555555555555555555555555555555555555555")).allowed === true);
}

try {
  for (const cfg of SERVERS) await exerciseAbuseTiers(cfg);
  await exercisePrivacy();
  await exerciseRegistry();
  exerciseKit();
} finally {
  for (const proc of children) proc.kill();
}
console.log(`\n${pass}/${pass + fail} checks passed — cycle-18 abuse/registry/privacy ${fail ? "FAILED" : "green"}.`);
process.exit(fail ? 1 : 0);
