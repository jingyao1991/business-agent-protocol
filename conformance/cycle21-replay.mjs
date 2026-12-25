#!/usr/bin/env node
// Cycle-21 replay hardening (KNOWN-ISSUES #13 residuals): quote-subject
// event replay by quote UUID, bearer-UUID receipt reads when
// authenticated reads are off (core servers), and execute replay
// resting on quote+approval UUID possession.
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged.
//
// Findings fixed:
//  1. Quote-subject replay (subject=quote:<id>) accepted the quote UUID
//     as a capability even under authenticated reads (and always on
//     appointments). It now requires the signed owner proof
//     (action "events.read", fields {quote_id}): the approval owner, or
//     — for a quote nobody approved — the signed-quote-request agent
//     key, presented via Merchant-Agent-Protocol-Read-Public-Key /
//     -Read-Algorithm and matched against the persisted
//     sha256(public_key) owner binding. An unsigned, unapproved quote
//     has no owner and is not replayable by UUID in this posture (a
//     configured events token still authorizes). Missing proof is 401,
//     invalid/wrong/unknown is the same 403: existence is masked.
//  2. Execute — fresh and idempotent replay alike — rested on
//     quote+approval UUID possession even under authenticated reads:
//     a UUID holder could trigger the commitment or read back the
//     replayed receipt. It now requires the signed owner proof
//     (action "execute", fields {quote_id, approval_id,
//     idempotency_key}) whenever authenticated reads are required
//     (always on appointments; production forces the flag on core
//     servers). An exact retry of the identical signed request (same
//     nonce + same fingerprint) still resolves idempotently; the same
//     nonce under a different idempotency key is refused. Validator
//     and both SDKs sign the proof; businesses not requiring
//     authenticated reads ignore the headers.
//  3. Bearer-UUID receipt/quote/execute access remains ONLY in the
//     test posture (authenticated reads off, discovery advertises
//     policies.authenticated_reads: false). Production startup forces
//     authenticated reads + signer authority + events token (cycle
//     17), so the bearer model cannot be deployed by accident; this
//     suite pins both postures so the residual is explicit, not
//     accidental. Closing the test-posture bearer model entirely is a
//     0.2 decision (it is the Core Profile status-polling floor).
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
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
      purpose: "cycle21" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle21-wallet",
      token_reference: "tok_test_cycle21_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  });
}
/** Signed owner-proof headers (TRUST-AND-IDENTITY §4.5 shape, cycle 21
 *  actions/fields). presentKey adds the signed-quote owner presentation. */
function proofHeaders(agent, approver, action, fields, { presentKey = false, nonce = null } = {}) {
  const n = nonce ?? `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = agent.signDoc({ action, ...fields, requester: approver,
    nonce: n, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": n,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
    ...(presentKey ? {
      "merchant-agent-protocol-read-public-key": agent.key.public_key,
      "merchant-agent-protocol-read-algorithm": agent.key.algorithm,
    } : {}),
  };
}
const quoteProof = (agent, approver, quoteId, opts) =>
  proofHeaders(agent, approver, "events.read", { quote_id: quoteId }, opts);
const executeProof = (agent, approver, body, opts) =>
  proofHeaders(agent, approver, "execute",
    { quote_id: body.quote_id, approval_id: body.approval_id,
      idempotency_key: body.idempotency_key }, opts);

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
      starts_at: new Date(Date.UTC(2035, 0, 1 + seq, 10)).toISOString(), party_size: 1 }) },
  { label: "seller", script: "examples/independent-seller/server.mjs",
    capabilityId: "product.order", audience: "marenandoak.example.com",
    quoteParams: () => ({ items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }) },
  { label: "gateway", script: "gateway/server.mjs",
    capabilityId: "product.order", audience: null,
    quoteParams: () => ({ items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }) },
  { label: "appointments", script: "examples/appointments/server.mjs",
    capabilityId: "appointment.reserve", audience: "northwind-studio.example.com",
    quoteParams: (seq) => ({ service_id: "haircut",
      starts_at: new Date(Date.UTC(2035, 0, 1 + seq, 18)).toISOString(),
      party_size: 1, payment_plan: "full" }) },
];
let instanceSeq = 0;
async function startInstance(cfg, env = {}, { authReads = true } = {}) {
  const domain = `cycle21-${cfg.label}-${instanceSeq++}.example.com`;
  const fullEnv = {
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_PER_MINUTE: "10000",
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_BURST: "10000",
    ...(cfg.label === "appointments"
      ? { MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY: "1" }
      : authReads ? { MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS: "1" } : {}),
    ...env,
  };
  if (cfg.label === "gateway") {
    fullEnv.GATEWAY_ADMIN_TOKEN = "cycle21-admin";
    fullEnv.GATEWAY_DEV_MODE = "1";
  }
  const { proc, base } = await start(cfg.script, fullEnv);
  const prefix = cfg.label === "gateway" ? `/brands/${domain}` : "";
  if (cfg.label === "gateway") {
    const onboard = await fetch(`${base}/admin/brands`, { method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle21-admin" },
      body: JSON.stringify({ domain, name: "Cycle21 Example",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }) });
    if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status}`);
  }
  let seq = 0;
  const audience = cfg.audience ?? domain;
  const api = {
    proc, base, prefix, audience, cfg,
    call: (method, path, body, headers) => call(base, method, `${prefix}${path}`, body, headers),
    async quote(agent, { signed = true } = {}) {
      const parameters = cfg.quoteParams(seq++);
      const res = await api.call("POST", "/merchant-agent-protocol/actions/quote",
        { capability_id: cfg.capabilityId, parameters,
          ...(signed && agent
            ? signedQuoteFields(agent, cfg.capabilityId, parameters, audience) : {}) });
      return res.json;
    },
    async approve(agent, approver, quote) {
      const approval = buildApproval(agent, approver, quote, cfg.capabilityId);
      await api.call("POST", "/merchant-agent-protocol/actions/approve", approval);
      return approval;
    },
  };
  return api;
}

async function exerciseServer(cfg) {
  const { label } = cfg;
  const api = await startInstance(cfg);
  const agentA = makeAgent(`cycle21-a-${label}`);
  const agentB = makeAgent(`cycle21-b-${label}`);
  const approverA = { type: "user", pseudonymous_id: "user_cycle21_a", platform: "cycle21-harness" };
  const approverB = { type: "user", pseudonymous_id: "user_cycle21_b", platform: "cycle21-harness" };
  const eventsPath = (id) => `/merchant-agent-protocol/events?subject=quote:${id}`;

  // --- quote-subject replay: signed, unapproved quote -----------------
  const signedQuote = await api.quote(agentA);
  check(`${label}: setup signed quote issued`, Boolean(signedQuote?.quote_id));
  const noProof = await api.call("GET", eventsPath(signedQuote.quote_id));
  const noProofUnknown = await api.call("GET", eventsPath(randomUUID()));
  check(`${label}: quote replay without proof masks existence (401 both)`,
    sameError(noProof, noProofUnknown) && noProof.status === 401 &&
    noProof.json?.code === "merchant-agent-protocol.consent.authenticated_read_required",
    `${noProof.status}/${noProofUnknown.status} ${noProof.json?.code}`);
  const wrongProof = await api.call("GET", eventsPath(signedQuote.quote_id), undefined,
    quoteProof(agentB, approverB, signedQuote.quote_id, { presentKey: true }));
  const wrongUnknownId = randomUUID();
  const wrongUnknown = await api.call("GET", eventsPath(wrongUnknownId), undefined,
    quoteProof(agentB, approverB, wrongUnknownId, { presentKey: true }));
  check(`${label}: quote replay with wrong-owner proof masks existence (403 both)`,
    sameError(wrongProof, wrongUnknown) && wrongProof.status === 403 &&
    !wrongProof.json?.events,
    `${wrongProof.status}/${wrongUnknown.status} ${wrongProof.json?.code}`);
  const ownerNoKey = await api.call("GET", eventsPath(signedQuote.quote_id), undefined,
    quoteProof(agentA, approverA, signedQuote.quote_id));
  check(`${label}: unapproved signed quote replay without presented key is refused`,
    ownerNoKey.status === 403, `${ownerNoKey.status}`);
  const ownerProof = await api.call("GET", eventsPath(signedQuote.quote_id), undefined,
    quoteProof(agentA, approverA, signedQuote.quote_id, { presentKey: true }));
  check(`${label}: signed-quote owner proof replays quote subject`,
    ownerProof.ok && Array.isArray(ownerProof.json?.events), `${ownerProof.status}`);

  // --- quote-subject replay: unsigned, unapproved quote has no owner --
  const unsignedQuote = await api.quote(null, { signed: false });
  const unsignedReplay = await api.call("GET", eventsPath(unsignedQuote.quote_id), undefined,
    quoteProof(agentA, approverA, unsignedQuote.quote_id, { presentKey: true }));
  check(`${label}: unsigned unapproved quote is not replayable by UUID under auth reads`,
    unsignedReplay.status === 403 && !unsignedReplay.json?.events,
    `${unsignedReplay.status}`);

  // --- execute: fresh + replay require owner proof --------------------
  const quote = await api.quote(agentA);
  const approval = await api.approve(agentA, approverA, quote);
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
    idempotency_key: `cycle21-${label}-exec-1` };
  const execNoProof = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody);
  const execNoProofUnknown = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: randomUUID(), approval_id: randomUUID(), idempotency_key: "cycle21-unknown-1" });
  check(`${label}: fresh execute without proof masks existence, does not execute (401 both)`,
    sameError(execNoProof, execNoProofUnknown) && execNoProof.status === 401 &&
    !execNoProof.json?.receipt_id,
    `${execNoProof.status}/${execNoProofUnknown.status} ${execNoProof.json?.code}`);
  const execWrong = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    executeProof(agentB, approverB, execBody));
  const execWrongUnknownBody = { quote_id: randomUUID(), approval_id: randomUUID(),
    idempotency_key: "cycle21-unknown-2" };
  const execWrongUnknown = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    execWrongUnknownBody, executeProof(agentB, approverB, execWrongUnknownBody));
  check(`${label}: fresh execute with wrong-owner proof masks existence (403 both)`,
    sameError(execWrong, execWrongUnknown) && execWrong.status === 403 &&
    !execWrong.json?.receipt_id,
    `${execWrong.status}/${execWrongUnknown.status} ${execWrong.json?.code}`);
  // Approved-quote replay via approval-owner branch (no presented key).
  const approvedReplay = await api.call("GET", eventsPath(quote.quote_id), undefined,
    quoteProof(agentA, approverA, quote.quote_id));
  check(`${label}: approved quote replay succeeds via approval owner proof`,
    approvedReplay.ok && Array.isArray(approvedReplay.json?.events),
    `${approvedReplay.status}`);

  const ownerHeaders = executeProof(agentA, approverA, execBody);
  const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody, ownerHeaders);
  const receiptId = exec.json?.receipt_id;
  check(`${label}: owner-proof execute succeeds (prior refused attempts consumed nothing)`,
    exec.ok && Boolean(receiptId), `${exec.status} ${exec.json?.code ?? ""}`);

  const replayNoProof = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody);
  check(`${label}: execute replay without proof discloses no receipt (401)`,
    replayNoProof.status === 401 && !replayNoProof.json?.receipt_id,
    `${replayNoProof.status}`);
  const replayWrong = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    executeProof(agentB, approverB, execBody));
  check(`${label}: execute replay with wrong-owner proof discloses no receipt (403)`,
    replayWrong.status === 403 && !replayWrong.json?.receipt_id,
    `${replayWrong.status}`);
  const replayOwner = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    executeProof(agentA, approverA, execBody));
  check(`${label}: owner-proof execute replay returns original receipt`,
    replayOwner.ok && replayOwner.json?.receipt_id === receiptId);
  const replayExact = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    ownerHeaders);
  check(`${label}: exact signed-request retry (same nonce) still resolves idempotently`,
    replayExact.ok && replayExact.json?.receipt_id === receiptId,
    `${replayExact.status} ${replayExact.json?.code ?? ""}`);
  const nonceReuseBody = { ...execBody, idempotency_key: `cycle21-${label}-exec-2` };
  const nonceReuse = await api.call("POST", "/merchant-agent-protocol/actions/execute",
    nonceReuseBody,
    executeProof(agentA, approverA, nonceReuseBody,
      { nonce: ownerHeaders["merchant-agent-protocol-read-nonce"] }));
  check(`${label}: same proof nonce under a different idempotency key is refused`,
    nonceReuse.status === 403 && !nonceReuse.json?.receipt_id,
    `${nonceReuse.status} ${nonceReuse.json?.code ?? ""}`);
  return api;
}

// Events token still authorizes quote replay under auth reads, and a
// lapsed signed quote's quote.expired is owner-replayable (reference,
// short TTL).
async function exerciseEventsTokenAndExpiry() {
  const cfg = SERVERS[0];
  const api = await startInstance(cfg, {
    MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN: "cycle21-events-token",
    MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "1200",
  });
  const agent = makeAgent("cycle21-token");
  const approver = { type: "user", pseudonymous_id: "user_cycle21_t", platform: "cycle21-harness" };
  const quote = await api.quote(agent);
  const path = `/merchant-agent-protocol/events?subject=quote:${quote.quote_id}`;
  const noToken = await api.call("GET", path);
  check("reference+token: quote replay without events token is refused",
    noToken.status === 401, `${noToken.status}`);
  const withToken = await api.call("GET", path, undefined, {
    authorization: "Bearer cycle21-events-token",
    "merchant-agent-protocol-scopes": "events.read",
  });
  check("reference+token: events token + scope authorizes quote replay",
    withToken.ok && Array.isArray(withToken.json?.events), `${withToken.status}`);
  // Lapse, then touch via owner-proof execute (410, emits quote.expired).
  const approval = await api.approve(agent, approver, quote);
  await new Promise((r) => setTimeout(r, 1400));
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
    idempotency_key: "cycle21-expiry-1" };
  const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
    executeProof(agent, approver, execBody));
  check("reference+token: lapsed quote execute is 410 quote_expired",
    exec.status === 410, `${exec.status} ${exec.json?.code ?? ""}`);
  const replay = await api.call("GET", path, undefined, {
    authorization: "Bearer cycle21-events-token",
    "merchant-agent-protocol-scopes": "events.read",
  });
  check("reference+token: quote.expired is replayable by quote subject",
    replay.ok && replay.json.events.some((e) => e.event_type === "quote.expired"),
    `${replay.status} count=${replay.json?.events?.length}`);
}

// Test posture pin: auth reads OFF (core servers) keeps the bearer-UUID
// model, and discovery says so. Production cannot run this way
// (cycle 17 secure defaults); this is the documented 0.1 residual.
async function exerciseTestPosture() {
  for (const cfg of SERVERS.slice(0, 3)) {
    const api = await startInstance(cfg, {}, { authReads: false });
    const agent = makeAgent(`cycle21-open-${cfg.label}`);
    const approver = { type: "user", pseudonymous_id: "user_cycle21_o", platform: "cycle21-harness" };
    const discovery = (await api.call("GET", "/.well-known/merchant-agent-protocol.json")).json;
    check(`${cfg.label} test posture: discovery advertises authenticated_reads false`,
      discovery.policies?.authenticated_reads === false);
    const quote = await api.quote(agent);
    const approval = await api.approve(agent, approver, quote);
    const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `cycle21-open-${cfg.label}` };
    const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody);
    check(`${cfg.label} test posture: bearer execute still works (documented residual)`,
      exec.ok && Boolean(exec.json?.receipt_id), `${exec.status}`);
    const receipt = await api.call("GET",
      `/merchant-agent-protocol/actions/receipts/${exec.json.receipt_id}`);
    check(`${cfg.label} test posture: bearer receipt read still works (documented residual)`,
      receipt.ok && receipt.json?.receipt_id === exec.json.receipt_id,
      `${receipt.status}`);
    const replay = await api.call("GET",
      `/merchant-agent-protocol/events?subject=quote:${quote.quote_id}`);
    check(`${cfg.label} test posture: bearer quote replay still works (documented residual)`,
      replay.ok && Array.isArray(replay.json?.events), `${replay.status}`);
  }
}

// Persistence: the signed-quote owner binding and execute proof survive
// a restart (seller, state file, auth reads on).
async function exercisePersistence() {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle21-"));
  const stateFile = join(dir, "state.jsonl");
  const cfg = SERVERS[1]; // seller
  try {
    let api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
    const agent = makeAgent("cycle21-persist");
    const approver = { type: "user", pseudonymous_id: "user_cycle21_p", platform: "cycle21-harness" };
    const signedQuote = await api.quote(agent);
    const quote = await api.quote(agent);
    const approval = await api.approve(agent, approver, quote);
    const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: "cycle21-persist-1" };
    const exec = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
      executeProof(agent, approver, execBody));
    check("persistence: setup owner-proof execute executed",
      exec.ok && Boolean(exec.json?.receipt_id), `${exec.status}`);
    const receiptId = exec.json.receipt_id;
    api.proc.kill("SIGKILL");
    await new Promise((r) => api.proc.on("exit", r));

    api = await startInstance(cfg, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
    const quoteReplay = await api.call("GET",
      `/merchant-agent-protocol/events?subject=quote:${signedQuote.quote_id}`, undefined,
      quoteProof(agent, approver, signedQuote.quote_id, { presentKey: true }));
    check("persistence: signed-quote owner binding survives restart",
      quoteReplay.ok && Array.isArray(quoteReplay.json?.events),
      `${quoteReplay.status} ${quoteReplay.json?.code ?? ""}`);
    const replayNoProof = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody);
    check("persistence: execute replay after restart still requires proof",
      replayNoProof.status === 401 && !replayNoProof.json?.receipt_id,
      `${replayNoProof.status}`);
    const replayOwner = await api.call("POST", "/merchant-agent-protocol/actions/execute", execBody,
      executeProof(agent, approver, execBody));
    check("persistence: owner-proof execute replay after restart returns receipt",
      replayOwner.ok && replayOwner.json?.receipt_id === receiptId,
      `${replayOwner.status}`);
    api.proc.kill("SIGKILL");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

try {
  for (const cfg of SERVERS) await exerciseServer(cfg);
  await exerciseEventsTokenAndExpiry();
  await exerciseTestPosture();
  await exercisePersistence();
} finally {
  for (const proc of children) { try { proc.kill("SIGKILL"); } catch { /* already gone */ } }
}
console.log(`\ncycle21-replay: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
