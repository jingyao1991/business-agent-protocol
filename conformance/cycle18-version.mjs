#!/usr/bin/env node
// Cycle-18 version-negotiation skew drill (KNOWN-ISSUES #11): a simulated
// 0.2 peer against reference/seller/gateway/appointments + kit. Unknown
// fields in signed/commitment objects must never become ignore-and-approve
// unrendered terms; present-but-unsupported protocol_version (header or
// body) must refuse with unsupported_version before state changes.
// Same-author evidence only: Draft 0.1, zero adopters, simulated payments.
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyApproval } from "../kit/core.mjs";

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
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: { ...agent.key } } });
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
function buildApproval(agent, approver, quote, capabilityId, mutate) {
  const cap = quote.payment.amount_cap;
  const doc = {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle18-version" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: "full_payment", valid_until: quote.expires_at, method: "card_wallet",
      provider: "cycle18-wallet", token_reference: "tok_test_cycle18_only",
      amount_cap: cap, commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  };
  if (mutate) mutate(doc);
  return agent.signDoc(doc);
}

const children = [];
async function start(script, env) {
  const proc = spawn("node", [script], { cwd: root,
    env: { ...process.env, PORT: "0", ...env }, stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); } });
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
  { label: "reference", script: "reference/typescript/src/server.ts",
    capabilityId: "appointment.reserve",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order",
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 0, 1 + seq, 18)).toISOString(),
      party_size: 1, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg) {
  const domain = `cycle18v-${cfg.label}-${instanceSeq++}.example.com`;
  const env = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
    MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP: "64",
  };
  if (cfg.label === "gateway") { env.GATEWAY_ADMIN_TOKEN = "cycle18-admin"; env.GATEWAY_DEV_MODE = "1"; }
  const { proc, base } = await start(cfg.script, env);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle18-admin" },
      body: JSON.stringify({ domain, name: "Cycle18 Example",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status}`);
  }
  let seq = 0;
  const api = { proc, base, prefix,
    call: (m, p, b, h) => call(base, m, `${prefix}${p}`, b, h),
    quote: () => api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: cfg.capabilityId, parameters: cfg.quoteParams(seq++) }),
  };
  return api;
}

const UNSUPPORTED = "merchant-agent-protocol.validation.unsupported_version";
const UNKNOWN = "merchant-agent-protocol.validation.unknown_critical_field";

async function exercise(cfg) {
  const { label } = cfg;
  const api = await startInstance(cfg);
  const agent = makeAgent(`cycle18v-${label}`);
  const approver = { type: "user", pseudonymous_id: `user-${label}`, platform: "cycle18" };

  // Header negotiation: present unsupported version refuses, never downgrades.
  const h02 = await api.call("GET", "/.well-known/merchant-agent-protocol.json", undefined,
    { "merchant-agent-protocol-protocol-version": "0.2" });
  check(`${label}: version header 0.2 refused unsupported_version`,
    h02.status === 400 && h02.json?.code === UNSUPPORTED, `${h02.status} ${h02.json?.code}`);
  const h01 = await api.call("GET", "/.well-known/merchant-agent-protocol.json", undefined,
    { "merchant-agent-protocol-protocol-version": "0.1" });
  check(`${label}: version header 0.1 accepted`, h01.ok, `${h01.status}`);

  // Extension version params.
  const refExt = "io.github.jingyao1991.merchant-agent-protocol.reference";
  const v99req = await api.call("GET", "/.well-known/merchant-agent-protocol.json", undefined,
    { "merchant-agent-protocol-extensions": `${refExt};v=99;required` });
  check(`${label}: known extension at v=99;required refused`,
    v99req.status === 400 &&
    v99req.json?.code === "merchant-agent-protocol.validation.unsupported_extension",
    `${v99req.status} ${v99req.json?.code}`);
  const v99opt = await api.call("GET", "/.well-known/merchant-agent-protocol.json", undefined,
    { "merchant-agent-protocol-extensions": `${refExt};v=99` });
  check(`${label}: known extension at v=99 optional ignored, not accepted`,
    v99opt.ok && !(v99opt.headers.get("merchant-agent-protocol-extensions-accepted") ?? "").includes(refExt));
  const v1 = await api.call("GET", "/.well-known/merchant-agent-protocol.json", undefined,
    { "merchant-agent-protocol-extensions": `${refExt};v=1` });
  check(`${label}: known extension at v=1 accepted`,
    v1.ok && (v1.headers.get("merchant-agent-protocol-extensions-accepted") ?? "").includes(refExt));

  // Body version on quote.
  const q02 = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: cfg.capabilityId, parameters: cfg.quoteParams(500), protocol_version: "0.2" });
  check(`${label}: quote body protocol_version 0.2 refused`,
    q02.status === 400 && q02.json?.code === UNSUPPORTED, `${q02.status} ${q02.json?.code}`);

  // Approval skew: 0.2 version + new field -> unsupported_version (signal),
  // unknown nested terms at 0.1 -> unknown_critical_field, quote unburned.
  const mutations = [
    ["scope.consent_record", (d) => { d.scope.consent_record = { fee_minor: 100 }; }],
    ["business.other_entity", (d) => { d.business = { ...d.business, other_entity: "x" }; }],
    ["commitment_hash.fee_schedule", (d) => { d.commitment_hash = { ...d.commitment_hash, fee_schedule: "x" }; }],
    ["scope.max_amount.fee", (d) => { d.scope.max_amount = { ...d.scope.max_amount, fee: 1 }; }],
    ["payment_authorization.extra_charge", (d) => { d.payment_authorization.extra_charge = { amount_minor: 1, currency: "USD" }; }],
    ["top-level signed_at (0.2 field)", (d) => { d.signed_at = new Date().toISOString(); }],
  ];
  for (const [name, mutate] of mutations) {
    const quote = (await api.quote()).json;
    const approval = buildApproval(agent, approver, quote, cfg.capabilityId, mutate);
    const res = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    check(`${label}: approval unknown ${name} refused unknown_critical_field`,
      res.status === 400 && res.json?.code === UNKNOWN, `${res.status} ${res.json?.code}`);
  }
  {
    const quote = (await api.quote()).json;
    const approval = buildApproval(agent, approver, quote, cfg.capabilityId,
      (d) => { d.protocol_version = "0.2"; d.signed_at = new Date().toISOString(); });
    const res = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    check(`${label}: 0.2 approval learns unsupported_version, not unknown field`,
      res.status === 400 && res.json?.code === UNSUPPORTED, `${res.status} ${res.json?.code}`);
  }
  {
    // signature.* extras are unsigned/mutable: appended post-signing, refused.
    const quote = (await api.quote()).json;
    const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
    approval.signature = { ...approval.signature, fee_terms: "pay more" };
    const res = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    check(`${label}: post-signing signature.fee_terms refused`,
      res.status === 400 && res.json?.code === UNKNOWN, `${res.status} ${res.json?.code}`);
    // Quote unburned: a clean approval for the same quote still records.
    const clean = buildApproval(agent, approver, quote, cfg.capabilityId);
    const okRes = await api.call("POST", "/merchant-agent-protocol/actions/approve", clean);
    check(`${label}: refused approvals do not burn the quote`, okRes.ok, `${okRes.status}`);
  }

  // Execute envelope is commitment-class.
  {
    const quote = (await api.quote()).json;
    const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
    const approved = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    const key = `cycle18v_${randomUUID()}`;
    const tip = await api.call("POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: quote.quote_id, approval_id: approval.approval_id,
        idempotency_key: key, tip_minor: 500 });
    check(`${label}: execute unknown tip_minor refused, not dropped`,
      approved.ok && tip.status === 400 && tip.json?.code === UNKNOWN,
      `${tip.status} ${tip.json?.code}`);
    const v02 = await api.call("POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: quote.quote_id, approval_id: approval.approval_id,
        idempotency_key: key, protocol_version: "0.2" });
    check(`${label}: execute protocol_version 0.2 refused`,
      v02.status === 400 && v02.json?.code === UNSUPPORTED, `${v02.status} ${v02.json?.code}`);
    const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: key };
    const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute",
      execBody, executeHeaders(agent, approver, execBody));
    check(`${label}: refused executes consume neither approval nor idempotency key`,
      exec.ok, `${exec.status}`);
    if (label === "seller" || label === "gateway" || label === "appointments") {
      check(`${label}: quote payment carries core amount_due_on_execute`,
        quote.payment?.amount_due_on_execute?.amount_minor ===
          quote.price.amount_minor &&
        quote.payment?.balance_due_on_fulfillment?.amount_minor === 0,
        JSON.stringify(quote.payment));
    }
  }

  // Support/search body version.
  if (label !== "appointments") {
    const sup = await api.call("POST", "/merchant-agent-protocol/actions/support",
      { message: "hello", protocol_version: "0.2" });
    check(`${label}: support protocol_version 0.2 refused`,
      sup.status === 400 && sup.json?.code === UNSUPPORTED, `${sup.status} ${sup.json?.code}`);
  }
  if (label === "seller" || label === "gateway") {
    const search = await api.call("POST", "/merchant-agent-protocol/actions/search",
      { capability_id: "product.search", protocol_version: "0.2", parameters: { query: "mug" } });
    check(`${label}: search protocol_version 0.2 refused`,
      search.status === 400 && search.json?.code === UNSUPPORTED,
      `${search.status} ${search.json?.code}`);
  }

  // Grant/subscription extensions validated (not appointments: 501 profile).
  if (label !== "appointments") {
    for (const path of ["/merchant-agent-protocol/grants", "/merchant-agent-protocol/events/subscriptions"]) {
      const res = await api.call("POST", path, { extensions: { fee: {} } });
      check(`${label}: ${path.split("/").pop()} non-namespaced extension refused`,
        res.status === 400 && res.json?.code === UNKNOWN, `${res.status} ${res.json?.code}`);
      const sig = await api.call("POST", path,
        { signature: { algorithm: "Ed25519", key_id: "k", value: "x",
            signed_at: new Date().toISOString(), fee_terms: "x" } });
      check(`${label}: ${path.split("/").pop()} signature extra refused`,
        sig.status === 400 && sig.json?.code === UNKNOWN, `${sig.status} ${sig.json?.code}`);
    }
  } else {
    // Appointments verdict matrix: known core grant field -> consent code.
    const quote = (await api.quote()).json;
    const approval = buildApproval(agent, approver, quote, cfg.capabilityId,
      (d) => { d.grant_id = randomUUID(); });
    const res = await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
    check("appointments: grant_id approval refused as delegated, not unknown field",
      res.status === 403 &&
      res.json?.code === "merchant-agent-protocol.consent.delegated_approval_not_supported",
      `${res.status} ${res.json?.code}`);
  }
}

// Kit closed matrix (unit): nested unknowns never ignore-and-approve.
function exerciseKit() {
  const agent = makeAgent("cycle18v-kit");
  const approver = { type: "user", pseudonymous_id: "user-kit", platform: "cycle18" };
  const cap = { amount_minor: 5000, currency: "USD" };
  const quote = {
    quote_id: randomUUID(), capability_id: "product.order",
    business: { domain: "kit.example.com" },
    commitment_hash: { algorithm: "sha-256", value: "a".repeat(64) },
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
    approval_requirement: "user_approval",
    payment: { required: true, amount_cap: cap, methods: ["card_wallet"] },
    data_required: [{ field: "pseudonymous_id", required: true }],
  };
  const freshState = () => ({ approvals: new Map(), seenNonces: new Set(), usedAuthIds: new Set() });
  const mutations = [
    ["scope.consent_record", (d) => { d.scope.consent_record = { fee_minor: 1 }; }],
    ["scope.max_amount.fee", (d) => { d.scope.max_amount = { ...cap, fee: 1 }; }],
    ["business.other_entity", (d) => { d.business = { ...d.business, other_entity: "x" }; }],
    ["commitment_hash.fee", (d) => { d.commitment_hash = { ...d.commitment_hash, fee: 1 }; }],
    ["payment_authorization.extra_charge", (d) => { d.payment_authorization.extra_charge = cap; }],
    ["payment_authorization.payer.email", (d) => { d.payment_authorization.payer.email = "a@b.example"; }],
    ["signer.extra", (d) => { d.signer = { authority: "self_asserted", extra: 1 }; }],
    ["reference extension extra", (d) => {
      d.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].fee = 1; }],
    ["agent_signing_key extra", (d) => {
      d.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]
        .agent_signing_key.fee = 1; }],
  ];
  for (const [name, mutate] of mutations) {
    const approval = buildApproval(agent, approver, quote, "product.order", mutate);
    const res = verifyApproval(approval, quote, freshState());
    check(`kit: approval unknown ${name} refused unknown_critical_field`,
      res.ok === false && res.code === UNKNOWN, `${res.status} ${res.code}`);
  }
  {
    const approval = buildApproval(agent, approver, quote, "product.order");
    approval.signature = { ...approval.signature, fee_terms: "x" };
    const res = verifyApproval(approval, quote, freshState());
    check("kit: post-signing signature.fee_terms refused",
      res.ok === false && res.code === UNKNOWN, `${res.status} ${res.code}`);
  }
  {
    const approval = buildApproval(agent, approver, quote, "product.order",
      (d) => { d.protocol_version = "0.2"; d.signed_at = new Date().toISOString(); });
    const res = verifyApproval(approval, quote, freshState());
    check("kit: 0.2 approval learns unsupported_version",
      res.ok === false && res.code === UNSUPPORTED, `${res.status} ${res.code}`);
  }
  {
    const approval = buildApproval(agent, approver, quote, "product.order");
    const res = verifyApproval(approval, quote, freshState());
    check("kit: clean approval still verifies", res.ok === true, JSON.stringify(res));
  }
}

try {
  for (const cfg of SERVERS) await exercise(cfg);
  exerciseKit();
} finally {
  for (const proc of children) proc.kill("SIGTERM");
}
console.log(`\n${pass}/${pass + fail} checks passed — cycle-18 version skew drill ${fail ? "FAILED" : "green"}.`);
process.exit(fail ? 1 : 0);
