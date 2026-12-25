#!/usr/bin/env node
// Cycle-20 privacy (KNOWN-ISSUES #13 narrowed): receipt-UUID bypasses,
// idempotency-key scoping, and existence-before-proof masking.
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged.
//
// Findings fixed:
//  1. Appointments: GET receipts/:id, GET status/:id and receipt-subject
//     event replay were bearer-UUID reads bypassing the authenticated
//     appointment.status capability; appointment.cancel/reschedule
//     quotes disclosed booking_reference/times/refund (and the already-
//     cancelled receipt) to anyone holding a receipt_id. Now reads
//     require signed read headers and cancel/reschedule quotes require
//     a signed quote request from the booking owner's agent key, both
//     checked before existence disclosure.
//  2. Execute idempotency keys were global: a low-entropy key
//     ("order-01") collided across agents (409 reuse oracle) and replay
//     was resolved before quote/approval binding was checked. Keys are
//     now stored scoped per agent+capability (hash, never raw), replay
//     only after the presented quote+approval are known and bound, and
//     appointments quote idempotency is scoped per agent+capability
//     (unsigned: per source bucket+capability).
//  3. Cancel/dispute returned 404 unknown_receipt before the ownership
//     proof on reference/seller/gateway/appointments, an existence
//     oracle. Proof now runs against a dummy record first.
//  4. With authenticated reads required, receipt-subject event replay
//     on reference/seller/gateway still accepted the receipt UUID when
//     no events token was configured; it now requires the signed read
//     proof (action "events.read").
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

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
const ext = (agent) => ({
  "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });
function signedQuoteFields(agent, capabilityId, parameters, audience) {
  const nonce = `qr-${randomUUID()}`;
  const requested_at = new Date().toISOString();
  const signed = agent.signDoc({ capability_id: capabilityId, parameters, nonce, requested_at, audience });
  return { agent_signing_key: agent.key,
    quote_request: { nonce, requested_at, audience, signature: signed.signature } };
}
function buildApproval(agent, approver, quote, capabilityId) {
  const cap = quote.payment.amount_cap;
  return agent.signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap,
      data_fields_consented: (quote.data_required ?? []).filter((d) => d.required).map((d) => d.field),
      purpose: "cycle20" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle20-wallet",
      token_reference: "tok_test_cycle20_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  });
}
const receiptAction = (agent, approver, action, receiptId, extra = {}) => agent.signDoc({
  receipt_id: receiptId, idempotency_key: `${action}_${randomUUID()}`, action,
  requester: approver, nonce: `nonce-${randomUUID()}`,
  requested_at: new Date().toISOString(), ...extra, extensions: ext(agent),
});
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
function readHeaders(agent, approver, action, receiptId) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = agent.signDoc({ action, receipt_id: receiptId, requester: approver,
    nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}

const children = [];
async function start(script, env) {
  const proc = spawn("node", [script], {
    cwd: root, env: { ...process.env, PORT: "0", ...env }, stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
  const base = await new Promise((resolve, reject) => {
    let buf = "";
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
const sameError = (a, b) => a.status === b.status &&
  a.json?.code === b.json?.code && a.json?.message === b.json?.message;

const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order", audience: "marenandoak.example.com",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order", audience: null,
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2034, 0, 1 + seq, 18)).toISOString(),
      party_size: 1, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg, env = {}) {
  const domain = `cycle20-${cfg.label}-${instanceSeq++}.example.com`;
  const fullEnv = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_BURST: "10000",
    // Authenticated reads on for the core servers (appointments always
    // requires them since cycle 20); no events token, so event replay
    // must fall back to the signed read proof, not the receipt UUID.
    ...(cfg.label === "appointments"
      ? { MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1" }
      : { MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS: "1" }),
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
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status}`);
  }
  let seq = 0;
  const audience = cfg.audience ?? domain;
  const api = {
    proc, base, prefix, audience, cfg,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    async buy(agent, approver, idempotencyKey) {
      const parameters = cfg.quoteParams(seq++);
      const quote = (await api.call("POST", "/merchant-agent-protocol/actions/quote",
        { capability_id: cfg.capabilityId, parameters,
          ...signedQuoteFields(agent, cfg.capabilityId, parameters, audience) })).json;
      const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
      await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
      const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
        idempotency_key: idempotencyKey };
      const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
        executeHeaders(agent, approver, execBody));
      return { quote, approval, execBody, exec, agent, approver };
    },
  };
  return api;
}

async function exerciseServer(cfg) {
  const { label } = cfg;
  const api = await startInstance(cfg);
  const agentA = makeAgent(`cycle20-a-${label}`);
  const agentB = makeAgent(`cycle20-b-${label}`);
  const approverA = { type: "user", pseudonymous_id: "user_cycle20_a", platform: "cycle20-harness" };
  const approverB = { type: "user", pseudonymous_id: "user_cycle20_b", platform: "cycle20-harness" };
  const LOW = "order-01"; // low-entropy client key, shared across agents

  const first = await api.buy(agentA, approverA, LOW);
  const receiptId = first.exec.json?.receipt_id;
  check(`${label}: setup buy with low-entropy key executed`, first.exec.ok && Boolean(receiptId),
    `exec=${first.exec.status}`);
  const replay = await api.call("POST", "/merchant-agent-protocol/actions/execute", first.execBody,
    executeHeaders(agentA, approverA, first.execBody));
  check(`${label}: same agent+capability+key+payload replays original receipt`,
    replay.ok && replay.json?.receipt_id === receiptId);

  const other = await api.buy(agentB, approverB, LOW);
  check(`${label}: different agent, same low-entropy key executes independently (no global oracle)`,
    other.exec.ok && other.exec.json?.receipt_id && other.exec.json.receipt_id !== receiptId,
    `exec=${other.exec.status} ${other.exec.json?.code ?? ""}`);

  const reuse = await api.buy(agentA, approverA, LOW);
  check(`${label}: same agent+capability+key, different payload is 409 reuse`,
    reuse.exec.status === 409 &&
    reuse.exec.json?.code === "merchant-agent-protocol.validation.idempotency_key_reuse",
    `${reuse.exec.status} ${reuse.exec.json?.code}`);

  const probeUnknown = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: randomUUID(), approval_id: randomUUID(), idempotency_key: LOW });
  check(`${label}: guessed key + unknown ids reveals no reuse/receipt (cycle 21: proof masks existence)`,
    probeUnknown.status === 401 &&
    probeUnknown.json?.code === "merchant-agent-protocol.consent.authenticated_read_required" &&
    !probeUnknown.json?.receipt_id, `${probeUnknown.status} ${probeUnknown.json?.code}`);
  const probeMismatch = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: first.quote.quote_id, approval_id: randomUUID(), idempotency_key: LOW });
  check(`${label}: guessed key + mismatched approval reveals no reuse/receipt`,
    probeMismatch.json?.code !== "merchant-agent-protocol.validation.idempotency_key_reuse" &&
    !probeMismatch.json?.receipt_id, `${probeMismatch.status} ${probeMismatch.json?.code}`);

  // Cancel/dispute existence masking (proof before existence).
  for (const action of ["cancel", "dispute"]) {
    const noProofExist = await api.call("POST", `/merchant-agent-protocol/actions/${action}`,
      { receipt_id: receiptId });
    const noProofUnknown = await api.call("POST", `/merchant-agent-protocol/actions/${action}`,
      { receipt_id: randomUUID() });
    check(`${label}: ${action} without proof masks existence`,
      sameError(noProofExist, noProofUnknown) && noProofExist.status === 403,
      `${noProofExist.status}/${noProofUnknown.status} ${noProofExist.json?.code}`);
    const wrongExist = await api.call("POST", `/merchant-agent-protocol/actions/${action}`,
      receiptAction(agentB, approverB, action, receiptId));
    const wrongUnknown = await api.call("POST", `/merchant-agent-protocol/actions/${action}`,
      receiptAction(agentB, approverB, action, randomUUID()));
    check(`${label}: ${action} with wrong-owner proof masks existence`,
      sameError(wrongExist, wrongUnknown) && wrongExist.status === 403,
      `${wrongExist.status}/${wrongUnknown.status} ${wrongExist.json?.code}`);
  }
  const dispute = await api.call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction(agentA, approverA, "dispute", receiptId, { reason: "charged_incorrectly" }));
  check(`${label}: owner dispute still opens with evidence`,
    dispute.ok && dispute.json?.status === "opened", `${dispute.status}`);

  // Event replay under authenticated reads (no events token configured).
  const eventsPath = (id) => `/merchant-agent-protocol/events?subject=receipt:${id}`;
  const evNoProof = await api.call("GET", eventsPath(receiptId));
  const evNoProofUnknown = await api.call("GET", eventsPath(randomUUID()));
  check(`${label}: receipt event replay without proof masks existence (401 both)`,
    sameError(evNoProof, evNoProofUnknown) && evNoProof.status === 401,
    `${evNoProof.status}/${evNoProofUnknown.status} ${evNoProof.json?.code}`);
  const evWrong = await api.call("GET", eventsPath(receiptId), undefined,
    readHeaders(agentB, approverB, "events.read", receiptId));
  const evWrongUnknown = await api.call("GET", eventsPath(randomUUID()), undefined,
    readHeaders(agentB, approverB, "events.read", randomUUID()));
  check(`${label}: receipt event replay with wrong proof masks existence (403 both)`,
    evWrong.status === 403 && evWrongUnknown.status === 403 &&
    evWrong.json?.code === evWrongUnknown.json?.code,
    `${evWrong.status}/${evWrongUnknown.status}`);
  const evOwner = await api.call("GET", eventsPath(receiptId), undefined,
    readHeaders(agentA, approverA, "events.read", receiptId));
  check(`${label}: owner signed events.read replay succeeds`,
    evOwner.ok && (evOwner.json?.events?.length ?? evOwner.json?.count ?? 0) > 0,
    `${evOwner.status}`);

  if (label === "appointments") await exerciseAppointments(api, agentA, agentB, approverA, approverB, receiptId);

  const cancel = await api.call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction(agentA, approverA, "cancel", receiptId));
  check(`${label}: owner cancel still succeeds`, cancel.ok && cancel.json?.status === "cancelled",
    `${cancel.status} ${cancel.json?.code ?? ""}`);

  if (label === "appointments") {
    // Already-cancelled booking: unsigned cancel quote must not return
    // the cancellation receipt; owner-signed quote returns it.
    const unsigned = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: "appointment.cancel", parameters: { receipt_id: receiptId } });
    check("appointments: already-cancelled receipt not disclosed to unsigned cancel quote",
      unsigned.status === 403 && !unsigned.json?.receipt_id &&
      unsigned.json?.code === "merchant-agent-protocol.consent.receipt_ownership_required",
      `${unsigned.status} ${unsigned.json?.code}`);
    const params = { receipt_id: receiptId };
    const ownerQuote = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: "appointment.cancel", parameters: params,
        ...signedQuoteFields(agentA, "appointment.cancel", params, api.audience) });
    check("appointments: owner-signed cancel quote returns original cancellation receipt",
      ownerQuote.ok && ownerQuote.json?.receipt_id === cancel.json?.receipt_id,
      `${ownerQuote.status}`);
  }
  return api;
}

async function exerciseAppointments(api, agentA, agentB, approverA, approverB, receiptId) {
  const discovery = (await api.call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  check("appointments: discovery advertises authenticated_reads",
    discovery.policies?.authenticated_reads === true);

  for (const [route, action] of [["receipts", "receipt.read"], ["status", "status.read"]]) {
    const noProof = await api.call("GET", `/merchant-agent-protocol/actions/${route}/${receiptId}`);
    const noProofUnknown = await api.call("GET",
      `/merchant-agent-protocol/actions/${route}/${randomUUID()}`);
    check(`appointments: GET ${route} without proof masks existence (401 both, no bypass)`,
      sameError(noProof, noProofUnknown) && noProof.status === 401,
      `${noProof.status}/${noProofUnknown.status} ${noProof.json?.code}`);
    const wrong = await api.call("GET", `/merchant-agent-protocol/actions/${route}/${receiptId}`,
      undefined, readHeaders(agentB, approverB, action, receiptId));
    const wrongUnknownId = randomUUID();
    const wrongUnknown = await api.call("GET",
      `/merchant-agent-protocol/actions/${route}/${wrongUnknownId}`,
      undefined, readHeaders(agentB, approverB, action, wrongUnknownId));
    check(`appointments: GET ${route} with wrong proof masks existence (403 both)`,
      wrong.status === 403 && wrongUnknown.status === 403 &&
      wrong.json?.code === wrongUnknown.json?.code, `${wrong.status}/${wrongUnknown.status}`);
    const owner = await api.call("GET", `/merchant-agent-protocol/actions/${route}/${receiptId}`,
      undefined, readHeaders(agentA, approverA, action, receiptId));
    check(`appointments: GET ${route} with owner proof succeeds`, owner.ok, `${owner.status}`);
  }

  // Cancel/reschedule quote disclosure.
  const future = new Date(Date.UTC(2034, 5, 1, 18)).toISOString();
  for (const [capabilityId, parameters] of [
    ["appointment.cancel", { receipt_id: receiptId }],
    ["appointment.reschedule", { receipt_id: receiptId, new_starts_at: future }],
  ]) {
    const unsigned = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: capabilityId, parameters });
    const unsignedUnknown = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: capabilityId,
        parameters: { ...parameters, receipt_id: randomUUID() } });
    check(`appointments: unsigned ${capabilityId} quote masks existence, discloses nothing`,
      sameError(unsigned, unsignedUnknown) && unsigned.status === 403 &&
      !JSON.stringify(unsigned.json).includes("booking_reference"),
      `${unsigned.status}/${unsignedUnknown.status} ${unsigned.json?.code}`);
    const wrong = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: capabilityId, parameters,
        ...signedQuoteFields(agentB, capabilityId, parameters, api.audience) });
    const unknownParams = { ...parameters, receipt_id: randomUUID() };
    const wrongUnknown = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: capabilityId, parameters: unknownParams,
        ...signedQuoteFields(agentB, capabilityId, unknownParams, api.audience) });
    check(`appointments: wrong-owner signed ${capabilityId} quote masks existence`,
      sameError(wrong, wrongUnknown) && wrong.status === 403 &&
      wrong.json?.code === "merchant-agent-protocol.policy.receipt_not_owned" &&
      !JSON.stringify(wrong.json).includes("booking_reference"),
      `${wrong.status}/${wrongUnknown.status} ${wrong.json?.code}`);
    const owner = await api.call("POST", "/merchant-agent-protocol/actions/quote",
      { capability_id: capabilityId, parameters,
        ...signedQuoteFields(agentA, capabilityId, parameters, api.audience) });
    check(`appointments: owner-signed ${capabilityId} quote succeeds`,
      owner.ok && Boolean(owner.json?.quote_id), `${owner.status} ${owner.json?.code ?? ""}`);
  }

  // Quote idempotency scoping (signed per agent; unsigned per source).
  const params = { service_id: "haircut",
    starts_at: new Date(Date.UTC(2034, 6, 1, 18)).toISOString(), party_size: 1, payment_plan: "full" };
  const qA = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params, idempotency_key: "quote-01",
      ...signedQuoteFields(agentA, "appointment.reserve", params, api.audience) });
  const qAReplay = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params, idempotency_key: "quote-01",
      ...signedQuoteFields(agentA, "appointment.reserve", params, api.audience) });
  check("appointments: signed quote idempotency replay returns same quote for same agent",
    qA.ok && qAReplay.json?.quote_id === qA.json?.quote_id);
  const qB = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params, idempotency_key: "quote-01",
      ...signedQuoteFields(agentB, "appointment.reserve", params, api.audience) });
  check("appointments: other agent same quote key gets no replay disclosure / no reuse oracle",
    qB.json?.quote_id !== qA.json?.quote_id &&
    qB.json?.code !== "merchant-agent-protocol.validation.idempotency_key_reuse",
    `${qB.status} ${qB.json?.code ?? ""}`);
  const params2 = { ...params, starts_at: new Date(Date.UTC(2034, 6, 2, 18)).toISOString() };
  const qReuse = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params2, idempotency_key: "quote-01",
      ...signedQuoteFields(agentA, "appointment.reserve", params2, api.audience) });
  check("appointments: same agent quote key + different payload is 409 reuse",
    qReuse.status === 409 &&
    qReuse.json?.code === "merchant-agent-protocol.validation.idempotency_key_reuse");
  const unsignedParams = { service_id: "haircut",
    starts_at: new Date(Date.UTC(2034, 6, 3, 18)).toISOString(), party_size: 1, payment_plan: "full" };
  const u1 = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: unsignedParams, idempotency_key: "quote-02" },
    { "x-forwarded-for": "198.51.100.1" });
  const uReplay = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: unsignedParams, idempotency_key: "quote-02" },
    { "x-forwarded-for": "198.51.100.1" });
  const uOtherSource = await api.call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: unsignedParams, idempotency_key: "quote-02" },
    { "x-forwarded-for": "198.51.100.2" });
  check("appointments: unsigned quote idempotency scoped per source bucket",
    u1.ok && uReplay.json?.quote_id === u1.json?.quote_id &&
    uOtherSource.json?.quote_id !== u1.json?.quote_id &&
    uOtherSource.json?.code !== "merchant-agent-protocol.validation.idempotency_key_reuse",
    `${u1.status}/${uReplay.status}/${uOtherSource.status} ${uOtherSource.json?.code ?? ""}`);
}

// Persistence: scoped keys survive restart; legacy raw keys migrate.
async function exercisePersistence() {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle20-"));
  const stateFile = join(dir, "state.jsonl");
  const cfg = SERVERS[1]; // seller
  try {
    let api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
    const agent = makeAgent("cycle20-persist");
    const approver = { type: "user", pseudonymous_id: "user_cycle20_p", platform: "cycle20-harness" };
    const bought = await api.buy(agent, approver, "order-01");
    const receiptId = bought.exec.json?.receipt_id;
    check("persistence: setup buy executed", bought.exec.ok && Boolean(receiptId));
    api.proc.kill("SIGKILL");
    await new Promise((r) => api.proc.on("exit", r));

    api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
    const replay = await api.call("POST", "/merchant-agent-protocol/actions/execute", bought.execBody,
      executeHeaders(agent, approver, bought.execBody));
    check("persistence: scoped idempotency replay survives restart",
      replay.ok && replay.json?.receipt_id === receiptId, `${replay.status}`);
    api.proc.kill("SIGKILL");
    await new Promise((r) => api.proc.on("exit", r));

    // Rewrite the persisted scoped key back to the legacy raw form.
    const raw = readFileSync(stateFile, "utf8");
    check("persistence: stored execute key is scoped hash, not raw client key",
      raw.includes('"idem1:') && !raw.includes('"key":"order-01"'));
    writeFileSync(stateFile, raw.replace(/"key":"idem1:[0-9a-f]{64}"/, '"key":"order-01"'));
    api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
    const legacyReplay = await api.call("POST", "/merchant-agent-protocol/actions/execute", bought.execBody,
      executeHeaders(agent, approver, bought.execBody));
    check("persistence: legacy raw idempotency key migrates to scoped form on load",
      legacyReplay.ok && legacyReplay.json?.receipt_id === receiptId, `${legacyReplay.status}`);
    api.proc.kill("SIGKILL");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

try {
  for (const cfg of SERVERS) await exerciseServer(cfg);
  await exercisePersistence();
} finally {
  for (const proc of children) { try { proc.kill("SIGKILL"); } catch { /* already gone */ } }
}
console.log(`\ncycle20-privacy: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
