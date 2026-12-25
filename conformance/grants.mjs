#!/usr/bin/env node
// Grants + revocation-cascade harness (spec/GRANTS-AND-REVOCATION.md).
// Zero dependencies: Node.js builtins only.
//
// Proves, against the reference server, the independent seller, and a
// hosted-gateway tenant: signed grant issuance (scope/capability/cap
// validation, nonce replay, forged signature), list/audit management-token
// auth, binding enforcement on approval + payment authorization + event
// subscription (scope exceed, data-field exceed, spending-cap exceed with
// reservations, expired grant, wrong grantor/key), usage accounting, and
// the revocation cascade end to end: bound subscriptions stopped, pending
// deliveries cancelled, pending approvals invalidated (quote not burned),
// uncaptured payment authorizations voided and permanently refused,
// signed grant events replayable, audit log complete, idempotent
// re-revoke, and persistence across SIGKILL restart.
//
// Usage: node grants.mjs   (exit 0 = green; CI runs this)
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
function check(label, name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL [${label}] ${name} ${detail}`);
  passed++;
  console.log(`  PASS  [${label}] ${name}${detail ? `  (${detail})` : ""}`);
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
async function waitFor(fn, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await sleep(40);
  }
  throw new Error(`timeout waiting for ${what}`);
}

function makeIdentity(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pseudonymous_id: id, platform: "grants-harness", privateKey,
    agentKey: {
      key_id: `${id}-key-1`, algorithm: "Ed25519",
      public_key: publicKey.export({ format: "jwk" }).x, status: "active",
    },
  };
}
const alice = makeIdentity("user_alice_grants");
const bob = makeIdentity("user_bob_grants");
const signWith = (identity, unsigned) => ({
  ...unsigned,
  signature: {
    algorithm: "Ed25519", key_id: identity.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), identity.privateKey).toString("base64url"),
    signed_at: new Date().toISOString(),
  },
});
const ext = (identity) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } });

let currentBusiness = { domain: "unknown.example.com" };
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
function makeGrantRequest(identity, fields) {
  const grantor = { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform };
  const terms = {
    business: currentBusiness, grantor,
    scopes: fields.scopes ?? [], capability_ids: fields.capability_ids ?? [],
    data_fields: fields.data_fields ?? [], spending_cap: fields.spending_cap ?? null,
    purpose: fields.purpose ?? "grants harness",
    expires_at: fields.expires_at ?? new Date(Date.now() + 30 * 86400_000).toISOString(),
  };
  const { capability_ids: _omitEmpty, ...bodyTerms } = terms;
  return signWith(identity, {
    ...bodyTerms,
    ...(terms.capability_ids.length ? { capability_ids: terms.capability_ids } : {}),
    consent: { method: "explicit_confirmation",
      consented_at: new Date().toISOString(), terms_hash: sha256Hash(terms) },
    nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(identity),
  });
}
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
// Signed cancel/dispute ownership proof (same identity key + approver as approval).
const receiptAction = (identity, action, receiptId, key, extra = {}) => signWith(identity, {
  receipt_id: receiptId, idempotency_key: key, action,
  requester: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
  extensions: ext(identity),
});
function makeApproval(identity, quote, capabilityId, { grantId, authorizationId } = {}) {
  return signWith(identity, {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    ...(grantId ? { grant_id: grantId } : {}),
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "grants harness",
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: authorizationId ?? `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet",
      token_reference: "tok_test_only", amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
      ...(grantId ? { grant_id: grantId } : {}),
    },
    extensions: ext(identity),
  });
}
function verifyBusinessSig(doc, discovery) {
  const key = (discovery.signing_keys ?? []).find((k) => k.key_id === doc.signature?.key_id);
  if (!key) return false;
  const { signature, ...unsigned } = doc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}

function makeReceiver() {
  const hits = [];
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    let body = null;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
    hits.push({ path: req.url, headers: req.headers, body });
    const json = (status, obj) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    if (body?.event_type === "business.subscription_challenge") {
      return json(200, { challenge_nonce: body.payload.challenge_nonce });
    }
    if (req.url === "/always500") return json(500, {});
    return json(200, {});
  });
  return { server, hits };
}
const eventsAt = (hits, path) =>
  hits.filter((h) => h.path === path && h.body?.event_type !== "business.subscription_challenge");

function spawnServer(label, script, env) {
  const child = spawn(process.execPath, [script], {
    env: {
      ...process.env, PORT: "0",
      // Long retry delay: a failed delivery stays pending until revoked.
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "60000,60000",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      // Local receiver fixtures are loopback: explicit dev opt-in
      // (cycle-4 SSRF guard refuses loopback callbacks by default).
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
      // Raw unsigned harness holds many live quotes from one IP; the
      // cycle-18 unsigned tier cap (default 8) is exercised in
      // cycle18-abuse.mjs, signed quote requests are the SDK path.
      MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
  const ready = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    child.on("exit", (code) => reject(new Error(`${label} exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error(`${label} did not start in time`)), 10000).unref();
  });
  return { child, ready };
}

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-grants-"));
const children = [];
const receivers = [];
let slotDay = 1;

async function runSuite(cfg) {
  const { label } = cfg;
  console.log(`\n== ${label} ==`);
  const receiver = makeReceiver();
  receivers.push(receiver.server);
  const recvBase = await new Promise((r) =>
    receiver.server.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${receiver.server.address().port}`)));
  const stateFile = join(tmp, `${label}.jsonl`);
  let srv = spawnServer(label, cfg.script, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env });
  children.push(srv.child);
  let base = await srv.ready;
  const prefix = cfg.prefix ?? "";

  async function call(method, path, body, headers = {}) {
    const res = await fetch(base + prefix + path, {
      method, headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { ok: res.ok, status: res.status, json };
  }
  const bearer = (token) => ({ authorization: `Bearer ${token}` });
  if (cfg.onboard) await cfg.onboard(base);
  const discovery = (await call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  currentBusiness = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
  check(label, "discovery advertises grants endpoint + payments.authorize scope",
    typeof discovery?.endpoints?.grants === "string" &&
    discovery.endpoints.grants.endsWith("/merchant-agent-protocol/grants") &&
    (discovery.scopes_supported ?? []).some((s) => s.id === "payments.authorize"),
    discovery?.endpoints?.grants);

  const quote = async () => {
    const q = (await call("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
    if (!q?.quote_id) throw new Error(`${label} quote failed: ${JSON.stringify(q)}`);
    return q;
  };
  const approve = (identity, q, opts) =>
    call("POST", "/merchant-agent-protocol/actions/approve", makeApproval(identity, q, cfg.capabilityId, opts));
  const execute = (q, approvalId) => call("POST", "/merchant-agent-protocol/actions/execute", {
    quote_id: q.quote_id, approval_id: approvalId, idempotency_key: `exec_${randomUUID()}`,
  });
  const issue = (identity, fields) => call("POST", "/merchant-agent-protocol/grants", makeGrantRequest(identity, fields));

  const q0 = await quote();
  const price = q0.price.amount_minor;
  const currency = q0.price.currency;
  const dataFields = (q0.data_required ?? []).map((d) => d.field);
  const cap2 = { amount_minor: price * 2, currency };

  // --- issuance negatives ---------------------------------------------------
  let r = await issue(alice, { scopes: ["account.delete"], data_fields: dataFields });
  check(label, "unsupported scope refused at issuance",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.grant_scope_exceeded", JSON.stringify(r.json));
  r = await issue(alice, { scopes: [cfg.createScope, "payments.authorize"], data_fields: dataFields });
  check(label, "payments.authorize without spending cap refused",
    r.status >= 400 && r.status < 500, JSON.stringify(r.json));
  const forged = makeGrantRequest(alice, {
    scopes: [cfg.createScope], data_fields: dataFields, spending_cap: cap2,
  });
  forged.purpose = "tampered after signing";
  r = await call("POST", "/merchant-agent-protocol/grants", forged);
  check(label, "forged grant signature rejected", r.status === 403, JSON.stringify(r.json));

  // --- main grant -------------------------------------------------------------
  const mainReq = makeGrantRequest(alice, {
    scopes: [cfg.createScope, "events.read", "receipts.read", "payments.authorize"],
    capability_ids: [cfg.capabilityId], data_fields: dataFields, spending_cap: cap2,
    purpose: "two purchases + event delivery",
  });
  r = await call("POST", "/merchant-agent-protocol/grants", mainReq);
  check(label, "grant issued (201, signed, usage = full cap)",
    r.status === 201 && r.json?.grant?.status === "active" &&
    typeof r.json?.management_token === "string" &&
    r.json.grant.usage.remaining_minor === price * 2 &&
    verifyBusinessSig(r.json.grant, discovery), JSON.stringify(r.json));
  const grantId = r.json.grant.grant_id;
  const grantToken = r.json.management_token;
  r = await call("POST", "/merchant-agent-protocol/grants", mainReq);
  check(label, "grant nonce replay rejected", r.status === 409, JSON.stringify(r.json));

  const listPath = `/merchant-agent-protocol/grants?grantor_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
  r = await call("GET", listPath, undefined, bearer("wrong-token-wrong-token-wrong"));
  check(label, "list with wrong management token rejected", r.status === 403);
  r = await call("GET", listPath, undefined, bearer(grantToken));
  check(label, "list returns grantor's grants, no token leakage",
    r.ok && r.json.grants.some((g) => g.grant_id === grantId) &&
    !JSON.stringify(r.json).includes(grantToken));

  // --- binding negatives --------------------------------------------------------
  const narrow = await issue(alice, { scopes: ["events.read"], data_fields: dataFields });
  const narrowId = narrow.json.grant.grant_id;
  const qN = await quote();
  r = await approve(alice, qN, { grantId: narrowId });
  check(label, "approval exceeding grant scopes rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.grant_scope_exceeded", JSON.stringify(r.json));

  const noData = await issue(alice, {
    scopes: [cfg.createScope, "payments.authorize"], data_fields: [], spending_cap: cap2,
  });
  r = await approve(alice, await quote(), { grantId: noData.json.grant.grant_id });
  check(label, "approval consented data beyond grant rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.grant_scope_exceeded", JSON.stringify(r.json));

  const tinyCap = await issue(alice, {
    scopes: [cfg.createScope, "payments.authorize"], data_fields: dataFields,
    spending_cap: { amount_minor: price - 1, currency },
  });
  r = await approve(alice, await quote(), { grantId: tinyCap.json.grant.grant_id });
  check(label, "approval exceeding spending cap rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.grant_spending_cap_exceeded",
    JSON.stringify(r.json));

  r = await approve(bob, await quote(), { grantId });
  check(label, "other grantor cannot spend the grant", r.status === 403, JSON.stringify(r.json));
  const aliceOtherKey = makeIdentity(alice.pseudonymous_id);
  r = await approve(aliceOtherKey, await quote(), { grantId });
  check(label, "right pseudonymous id but wrong agent key rejected",
    r.status === 403, JSON.stringify(r.json));
  r = await approve(alice, await quote(), { grantId: `grant_${randomUUID()}` });
  check(label, "unknown grant rejected, not downgraded to guest",
    r.status >= 400 && r.status < 500, JSON.stringify(r.json));

  const shortLived = await issue(alice, {
    scopes: [cfg.createScope, "payments.authorize"], data_fields: dataFields,
    spending_cap: cap2, expires_at: new Date(Date.now() + 700).toISOString(),
  });
  await sleep(900);
  r = await approve(alice, await quote(), { grantId: shortLived.json.grant.grant_id });
  check(label, "expired grant approval rejected",
    r.status === 410 && r.json?.code === "merchant-agent-protocol.consent.grant_expired", JSON.stringify(r.json));
  r = await call("GET", listPath, undefined, bearer(shortLived.json.management_token));
  check(label, "expired grant reported expired in list",
    r.json.grants.find((g) => g.grant_id === shortLived.json.grant.grant_id)?.status === "expired");

  // --- bound subscriptions -------------------------------------------------------
  const subscribe = (identity, fields) => call("POST", "/merchant-agent-protocol/events/subscriptions", signWith(identity, {
    scopes: ["events.read"], event_types: ["cancellation.*"],
    subscriber: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(), extensions: ext(identity), ...fields,
  }));
  r = await subscribe(alice, {
    endpoint: `${recvBase}/good`, grant_id: narrowId, scopes: ["events.read", "receipts.read"],
  });
  check(label, "subscription scopes beyond grant rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.grant_scope_exceeded", JSON.stringify(r.json));
  const goodSub = await subscribe(alice, { endpoint: `${recvBase}/good`, grant_id: grantId });
  const deadSub = await subscribe(alice, { endpoint: `${recvBase}/always500`, grant_id: grantId });
  check(label, "grant-bound subscriptions activate",
    goodSub.status === 201 && deadSub.status === 201 &&
    goodSub.json.grant_id === grantId, JSON.stringify(goodSub.json));

  // --- bound execute + reservation accounting --------------------------------------
  const q1 = await quote();
  const a1 = makeApproval(alice, q1, cfg.capabilityId, { grantId });
  r = await call("POST", "/merchant-agent-protocol/actions/approve", a1);
  check(label, "bound approval recorded", r.ok, JSON.stringify(r.json));
  r = await execute(q1, a1.approval_id);
  check(label, "bound execute succeeds", r.ok && r.json?.receipt_id, JSON.stringify(r.json));
  const receipt1 = r.json.receipt_id;
  r = await call("GET", listPath, undefined, bearer(grantToken));
  let view = r.json.grants.find((g) => g.grant_id === grantId);
  check(label, "usage: spent = price, remaining = price",
    view.usage.spent_minor === price && view.usage.remaining_minor === price,
    JSON.stringify(view.usage));

  const q2 = await quote();
  const a2 = makeApproval(alice, q2, cfg.capabilityId, { grantId });
  r = await call("POST", "/merchant-agent-protocol/actions/approve", a2);
  check(label, "second bound approval recorded (reserves cap)", r.ok, JSON.stringify(r.json));
  r = await approve(alice, await quote(), { grantId });
  check(label, "reservation counts against cap (third approval refused)",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.grant_spending_cap_exceeded",
    JSON.stringify(r.json));

  // Create a pending delivery for the dead bound subscription.
  r = await call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction(alice, "cancel", receipt1, `cancel_${randomUUID()}`));
  check(label, "cancel executed order", r.ok, JSON.stringify(r.json));
  await waitFor(() => eventsAt(receiver.hits, "/good").length >= 1, `${label} bound delivery`);
  await waitFor(() => eventsAt(receiver.hits, "/always500").length >= 1, `${label} dead attempt`);
  await sleep(200);
  check(label, "bound subscription received cancellation event",
    eventsAt(receiver.hits, "/good")[0].body.event_type === "cancellation.completed");

  // --- revocation cascade ------------------------------------------------------------
  r = await call("POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
    { reason: "user withdrew consent" }, bearer("wrong-token-wrong-token"));
  check(label, "revoke with wrong token rejected", r.status === 403);
  r = await call("POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
    { reason: "user withdrew consent" }, bearer(grantToken));
  const cascade = r.json?.cascade ?? {};
  check(label, "revoke returns signed revoked grant + complete cascade",
    r.ok && r.json.grant.status === "revoked" && verifyBusinessSig(r.json.grant, discovery) &&
    cascade.subscriptions_stopped?.includes(goodSub.json.subscription_id) &&
    cascade.subscriptions_stopped?.includes(deadSub.json.subscription_id) &&
    cascade.pending_deliveries_cancelled?.length >= 1 &&
    cascade.approvals_invalidated?.includes(a2.approval_id) &&
    cascade.payment_authorizations_voided?.includes(a2.payment_authorization.authorization_id) &&
    cascade.events?.length === 2, JSON.stringify(r.json));

  r = await execute(q2, a2.approval_id);
  check(label, "invalidated approval cannot execute",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.approval_invalidated", JSON.stringify(r.json));
  r = await approve(alice, q2, { authorizationId: a2.payment_authorization.authorization_id });
  check(label, "voided payment authorization id permanently refused",
    r.status === 402 && r.json?.code === "merchant-agent-protocol.payment.payment_authorization_voided",
    JSON.stringify(r.json));
  const a2fresh = makeApproval(alice, q2, cfg.capabilityId, {});
  r = await call("POST", "/merchant-agent-protocol/actions/approve", a2fresh);
  check(label, "quote not burned: fresh guest approval supersedes invalidated", r.ok,
    JSON.stringify(r.json));
  r = await execute(q2, a2fresh.approval_id);
  check(label, "fresh approval executes after cascade", r.ok && r.json?.receipt_id,
    JSON.stringify(r.json));
  const receipt2 = r.json.receipt_id;

  r = await approve(alice, await quote(), { grantId });
  check(label, "approval under revoked grant rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.grant_revoked", JSON.stringify(r.json));
  r = await subscribe(alice, { endpoint: `${recvBase}/good`, grant_id: grantId });
  check(label, "subscription under revoked grant rejected", r.status === 403, JSON.stringify(r.json));

  const subListPath =
    `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
  r = await call("GET", subListPath, undefined, bearer(goodSub.json.management_token));
  check(label, "bound subscriptions stopped (absent or deleted in list)",
    r.ok && r.json.subscriptions.every((s) =>
      ![goodSub.json.subscription_id, deadSub.json.subscription_id].includes(s.subscription_id) ||
      s.status === "deleted"), JSON.stringify(r.json));

  const goodBefore = eventsAt(receiver.hits, "/good").length;
  await call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction(alice, "cancel", receipt2, `cancel_${randomUUID()}`));
  await sleep(600);
  check(label, "no delivery after revocation", eventsAt(receiver.hits, "/good").length === goodBefore);

  r = await call("GET", `/merchant-agent-protocol/grants/${grantId}/audit`, undefined, bearer(grantToken));
  const actions = (r.json?.audit ?? []).map((e) => e.action);
  check(label, "audit log records issue, cascade effects, completion",
    r.ok && ["grant.issued", "grant.revoked", "subscription.stopped",
      "approval.invalidated", "payment_authorization.voided", "cascade.completed"]
      .every((a) => actions.includes(a)), actions.join(","));

  r = await call("GET", `/merchant-agent-protocol/events?subject=grant:${grantId}`, undefined, bearer(grantToken));
  const grantEvents = r.json?.events ?? r.json?.items ?? [];
  check(label, "grant events replayable, signed, sequenced",
    r.ok && grantEvents.map((e) => e.event_type).join(",") ===
      "business.grant_issued,business.grant_revoked,business.grant_cascade_completed" &&
    grantEvents.every((e) => verifyBusinessSig(e, discovery)) &&
    grantEvents.every((e, i) => i === 0 || e.sequence > grantEvents[i - 1].sequence),
    JSON.stringify(r.json).slice(0, 400));

  r = await call("DELETE", `/merchant-agent-protocol/grants/${grantId}`, undefined, bearer(grantToken));
  check(label, "re-revoke idempotent with same cascade",
    r.ok && r.json.grant.status === "revoked" &&
    r.json.cascade.approvals_invalidated.includes(a2.approval_id), JSON.stringify(r.json));

  // --- persistence across restart ------------------------------------------------------
  srv.child.kill("SIGKILL");
  await sleep(200);
  srv = spawnServer(label, cfg.script, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env });
  children.push(srv.child);
  base = await srv.ready;
  if (cfg.onboard) { /* tenant restored from state; do not re-onboard */ }
  r = await call("GET", listPath, undefined, bearer(grantToken));
  view = r.json?.grants?.find((g) => g.grant_id === grantId);
  check(label, "revoked grant + token survive SIGKILL restart",
    r.ok && view?.status === "revoked" && view.usage.spent_minor === price,
    JSON.stringify(r.json).slice(0, 300));
  r = await execute(q2, a2.approval_id);
  check(label, "approval invalidation survives restart",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.approval_invalidated", JSON.stringify(r.json));
  r = await approve(alice, await quote(), { authorizationId: a2.payment_authorization.authorization_id });
  check(label, "payment void survives restart",
    r.status === 402 && r.json?.code === "merchant-agent-protocol.payment.payment_authorization_voided",
    JSON.stringify(r.json));
  r = await call("GET", `/merchant-agent-protocol/grants/${grantId}/audit`, undefined, bearer(grantToken));
  check(label, "audit log survives restart", r.ok && r.json.audit.length >= 6);
  srv.child.kill("SIGKILL");
}

try {
  await runSuite({
    label: "reference",
    script: join(HERE, "..", "reference", "typescript", "src", "server.ts"),
    env: {}, capabilityId: "appointment.reserve", createScope: "bookings.create",
    quoteBody: () => ({
      capability_id: "appointment.reserve",
      parameters: {
        service_id: "haircut",
        starts_at: new Date(Date.UTC(2031, 0, slotDay++, 10)).toISOString(),
        party_size: 1,
      },
    }),
  });
  await runSuite({
    label: "seller",
    script: join(HERE, "..", "examples", "independent-seller", "server.mjs"),
    env: {}, capabilityId: "product.order", createScope: "orders.create",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" },
    }),
  });
  await runSuite({
    label: "gateway",
    script: join(HERE, "..", "gateway", "server.mjs"),
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "grants-admin" },
    prefix: "/brands/grants.example.com", capabilityId: "product.order",
    createScope: "orders.create",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" },
    }),
    onboard: async (base) => {
      const res = await fetch(`${base}/admin/brands`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-token": "grants-admin" },
        body: JSON.stringify({
          domain: "grants.example.com", name: "Grants Example",
          catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 50, tags: ["serum"] }],
        }),
      });
      if (!res.ok) throw new Error(`gateway onboard failed: ${res.status} ${await res.text()}`);
    },
  });
  console.log(`\nAll ${passed} grant checks passed — reference + seller + gateway.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* already dead */ }
  for (const s of receivers) try { s.close(); } catch { /* already closed */ }
  rmSync(tmp, { recursive: true, force: true });
}
