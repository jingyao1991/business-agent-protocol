#!/usr/bin/env node
// Cycle-5 reserved-event-types harness (spec/EVENTS-AND-LIFECYCLE.md §3).
// Zero dependencies: Node.js builtins only.
//
// Proves, against the reference server, the independent seller, and a
// hosted-gateway tenant, that the formerly-reserved types with a real
// transition are now emitted like every other lifecycle event — signed,
// globally sequenced, hash-chained per subject, persisted with the
// transition, delivered to matching subscriptions, and replayable:
//   * payment.captured on execute (amount actually charged, payment_ref),
//     ordered between execution.completed and receipt.issued, in status;
//   * quote.expired exactly once when a quote lapses unexecuted (sweep
//     emission, delivered to the approver's subscription, replayable by
//     quote subject, no re-emit on execute-touch or across restarts —
//     including a quote that lapses while the server is down);
//   * subscription.cancelled on subscriber delete and on grant-revocation
//     cascade stop (effective_at/cancelled_by), delivered to the owner's
//     OTHER live subscriptions, never to the ended one, replayable with
//     the ended subscription's management token;
//   * business.key_rotated on the gateway's real key-rotation transition
//     (and honestly absent on reference/seller, which rotate by operator
//     key change across restart);
//   * no receipt.status_changed double-emit alongside
//     cancellation.completed, and no fake emission of the still-reserved
//     types (quote.expiring, receipt.delayed/shipped/delivered/
//     price_changed/modified, payment.failed, subscription.renewing,
//     business.policy_changed);
//   * payment.*/subscription.*/refund.* are subscribable namespaces;
//     other namespaces stay refused.
// Short quote TTL + fast sweep via MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS /
// MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS test hooks.
//
// Usage: node cycle5-events.mjs   (exit 0 = green; CI runs this)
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
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
async function waitFor(fn, what, timeoutMs = 9000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await sleep(40);
  }
  throw new Error(`timeout waiting for ${what}`);
}

const RESERVED_ABSENT = [
  "quote.expiring", "receipt.status_changed", "receipt.delayed",
  "receipt.shipped", "receipt.delivered", "receipt.price_changed",
  "receipt.modified", "payment.failed", "subscription.renewing",
  "business.policy_changed",
];

function makeIdentity(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pseudonymous_id: id, platform: "cycle5-events-harness", privateKey,
    agentKey: {
      key_id: `${id}-key-1`, algorithm: "Ed25519",
      public_key: publicKey.export({ format: "jwk" }).x, status: "active",
    },
  };
}
const alice = makeIdentity("user_alice_cycle5");
const bob = makeIdentity("user_bob_cycle5");
const signWith = (identity, unsigned) => ({
  ...unsigned,
  signature: {
    algorithm: "Ed25519", key_id: identity.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), identity.privateKey).toString("base64url"),
    signed_at: new Date().toISOString(),
  },
});
const ext = (identity) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } });
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
const receiptAction = (identity, action, receiptId, key) => signWith(identity, {
  receipt_id: receiptId, idempotency_key: key, action,
  requester: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
  extensions: ext(identity),
});
function makeApproval(identity, quote, capabilityId) {
  return signWith(identity, {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle5 events test",
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet",
      token_reference: "tok_test_only", amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(identity),
  });
}
function makeSubscription(identity, fields) {
  return signWith(identity, {
    scopes: ["events.read"],
    event_types: ["payment.*", "quote.*", "subscription.*", "business.*",
      "cancellation.*", "receipt.*", "refund.*"],
    subscriber: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(identity),
    ...fields,
  });
}
function makeGrantRequest(identity, business) {
  const grantor = { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform };
  const terms = {
    business, grantor, scopes: ["events.read"], capability_ids: [],
    data_fields: [], spending_cap: null, purpose: "cycle5 events harness",
    expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  };
  const { capability_ids: _omit, ...bodyTerms } = terms;
  return signWith(identity, {
    ...bodyTerms,
    consent: { method: "explicit_confirmation",
      consented_at: new Date().toISOString(),
      terms_hash: { algorithm: "sha-256", value: sha256Hex(terms) } },
    nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(identity),
  });
}
function verifyBusinessSig(doc, discovery) {
  const key = (discovery.signing_keys ?? []).find((k) => k.key_id === doc.signature?.key_id);
  if (!key) return false;
  const { signature, ...unsigned } = doc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub,
      Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
function eventHashOk(event) {
  const core = { ...event };
  delete core.event_hash;
  delete core.signature;
  return event.event_hash?.algorithm === "sha-256" && event.event_hash.value === sha256Hex(core);
}
const subjectKey = (e) => e.subject?.receipt_id ? `receipt:${e.subject.receipt_id}`
  : e.subject?.subscription_id ? `subscription:${e.subject.subscription_id}`
  : e.subject?.grant_id ? `grant:${e.subject.grant_id}`
  : e.subject?.quote_id ? `quote:${e.subject.quote_id}` : "business";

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
    return json(200, {});
  });
  return { server, hits };
}
const eventsAt = (hits, path, type) => hits.filter((h) =>
  h.path === path && h.body?.event_type !== "business.subscription_challenge" &&
  (type === undefined || h.body?.event_type === type));

function spawnServer(label, script, env) {
  const child = spawn(process.execPath, [script], {
    env: {
      ...process.env, PORT: "0",
      MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "2500",
      MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS: "100",
      MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN: "cycle5-events-token",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "40,80",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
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

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle5-events-"));
const children = [];
const receivers = [];
let slotDay = 1;
const EVENTS_AUTH = {
  authorization: "Bearer cycle5-events-token", "merchant-agent-protocol-scopes": "events.read",
};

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
  const startedAt = new Date(Date.now() - 60_000).toISOString();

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
  let discovery = (await call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  const business = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
  const subscribe = (identity, fields) =>
    call("POST", "/merchant-agent-protocol/events/subscriptions", makeSubscription(identity, fields));
  const replay = (subject, headers = EVENTS_AUTH) =>
    call("GET", `/merchant-agent-protocol/events?subject=${encodeURIComponent(subject)}&limit=500`, undefined, headers);

  // --- namespaces: payment/subscription/refund subscribable, others not ---
  let r = await subscribe(alice, { endpoint: `${recvBase}/a`, event_types: ["travel.*"] });
  check(label, "ungranted namespace still refused",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subscription_scope_exceeded",
    JSON.stringify(r.json));
  const subA = await subscribe(alice, { endpoint: `${recvBase}/a` });
  const subB = await subscribe(alice, { endpoint: `${recvBase}/b` });
  const subBob = await subscribe(bob, { endpoint: `${recvBase}/bob`, event_types: ["*"] });
  check(label, "payment.*/subscription.*/refund.* namespaces accepted",
    subA.status === 201 && subB.status === 201 && subBob.status === 201,
    JSON.stringify(subA.json).slice(0, 200));

  // --- payment.captured on execute -----------------------------------------
  const quote1 = (await call("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
  const approval1 = makeApproval(alice, quote1, cfg.capabilityId);
  r = await call("POST", "/merchant-agent-protocol/actions/approve", approval1);
  if (!r.ok) throw new Error(`${label} approve failed: ${JSON.stringify(r.json)}`);
  r = await call("POST", "/merchant-agent-protocol/actions/execute", {
    quote_id: quote1.quote_id, approval_id: approval1.approval_id,
    idempotency_key: `exec_${randomUUID()}`,
  });
  if (!r.ok) throw new Error(`${label} execute failed: ${JSON.stringify(r.json)}`);
  const receipt1 = r.json;
  await waitFor(() => eventsAt(receiver.hits, "/a", "payment.captured").length >= 1,
    `${label} payment.captured delivery`);
  const captured = eventsAt(receiver.hits, "/a", "payment.captured")[0].body;
  check(label, "payment.captured delivered signed, amount = charged, payment_ref = authorization",
    verifyBusinessSig(captured, discovery) && eventHashOk(captured) &&
    captured.payload.amount.amount_minor === receipt1.amount_charged.amount_minor &&
    captured.payload.amount.currency === receipt1.amount_charged.currency &&
    captured.payload.payment_ref === approval1.payment_authorization.authorization_id &&
    captured.subject.receipt_id === receipt1.receipt_id &&
    captured.subject.quote_id === quote1.quote_id,
    JSON.stringify(captured.payload));
  check(label, "payment.captured not delivered to another subscriber",
    eventsAt(receiver.hits, "/bob", "payment.captured").length === 0);
  r = await call("GET", `/merchant-agent-protocol/actions/status/${receipt1.receipt_id}`);
  const statusEvents = r.json.lifecycle_events ?? [];
  check(label, "status lifecycle order incl. payment.captured, chain + sequence",
    statusEvents.map((e) => e.event_type).join(",") ===
      "quote.issued,approval.recorded,execution.completed,payment.captured,receipt.issued" &&
    statusEvents.every((e, i) => i === 0 ||
      (e.sequence === statusEvents[i - 1].sequence + 1 &&
       e.previous_event_hash?.value === statusEvents[i - 1].event_hash?.value)) &&
    r.json.last_sequence === statusEvents.at(-1).sequence,
    statusEvents.map((e) => `${e.event_type}@${e.sequence}`).join(" "));

  // --- cancellation: no receipt.status_changed double-emit ------------------
  r = await call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction(alice, "cancel", receipt1.receipt_id, `cancel_${randomUUID()}`));
  if (!r.ok) throw new Error(`${label} cancel failed: ${JSON.stringify(r.json)}`);
  r = await call("GET", `/merchant-agent-protocol/actions/status/${receipt1.receipt_id}`);
  const afterCancel = r.json.lifecycle_events ?? [];
  check(label, "cancellation.completed without receipt.status_changed double-emit",
    afterCancel.some((e) => e.event_type === "cancellation.completed") &&
    !afterCancel.some((e) => e.event_type === "receipt.status_changed"),
    afterCancel.map((e) => e.event_type).join(","));

  // --- quote.expired: sweep emission, delivery, exactly once ----------------
  const quote2 = (await call("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
  const approval2 = makeApproval(alice, quote2, cfg.capabilityId);
  r = await call("POST", "/merchant-agent-protocol/actions/approve", approval2);
  if (!r.ok) throw new Error(`${label} approve2 failed: ${JSON.stringify(r.json)}`);
  await waitFor(() => eventsAt(receiver.hits, "/a", "quote.expired")
    .some((h) => h.body.subject.quote_id === quote2.quote_id),
    `${label} quote.expired delivery`);
  const expired = eventsAt(receiver.hits, "/a", "quote.expired")
    .find((h) => h.body.subject.quote_id === quote2.quote_id).body;
  check(label, "quote.expired delivered signed, quote subject, expired_at = lapse",
    verifyBusinessSig(expired, discovery) && eventHashOk(expired) &&
    expired.payload.expired_at === quote2.expires_at &&
    expired.payload.quote_id === quote2.quote_id &&
    expired.occurred_at === quote2.expires_at &&
    !("receipt_id" in expired.subject) && expired.previous_event_hash === null,
    JSON.stringify(expired.payload));
  r = await replay(`quote:${quote2.quote_id}`);
  check(label, "quote.expired replayable by quote subject, exactly once",
    r.ok && r.json.events.length === 1 && r.json.events[0].event_id === expired.event_id,
    JSON.stringify(r.json).slice(0, 300));
  r = await call("POST", "/merchant-agent-protocol/actions/execute", {
    quote_id: quote2.quote_id, approval_id: approval2.approval_id,
    idempotency_key: `exec_${randomUUID()}`,
  });
  check(label, "execute after lapse refused quote_expired",
    r.status === 410 && r.json?.code === "merchant-agent-protocol.consent.quote_expired", JSON.stringify(r.json));
  r = await replay(`quote:${quote2.quote_id}`);
  check(label, "execute-touch does not re-emit quote.expired",
    r.ok && r.json.events.length === 1 && r.json.events[0].event_id === expired.event_id);

  // --- subscription.cancelled on delete --------------------------------------
  const subBId = subB.json.subscription_id;
  r = await call("DELETE", `/merchant-agent-protocol/events/subscriptions/${subBId}`,
    undefined, bearer(subB.json.management_token));
  if (!r.ok) throw new Error(`${label} delete subB failed: ${JSON.stringify(r.json)}`);
  await waitFor(() => eventsAt(receiver.hits, "/a", "subscription.cancelled")
    .some((h) => h.body.subject.subscription_id === subBId),
    `${label} subscription.cancelled delivery to other subscription`);
  const cancelledB = eventsAt(receiver.hits, "/a", "subscription.cancelled")
    .find((h) => h.body.subject.subscription_id === subBId).body;
  await sleep(300);
  check(label, "subscription.cancelled (delete) payload + never to the ended subscription",
    verifyBusinessSig(cancelledB, discovery) && eventHashOk(cancelledB) &&
    cancelledB.payload.subscription_id === subBId &&
    cancelledB.payload.cancelled_by === "subscriber" &&
    typeof cancelledB.payload.effective_at === "string" &&
    eventsAt(receiver.hits, "/b", "subscription.cancelled").length === 0,
    JSON.stringify(cancelledB.payload));
  r = await replay(`subscription:${subBId}`, bearer(subB.json.management_token));
  check(label, "subscription.cancelled replayable with ended subscription's token",
    r.ok && r.json.events.length === 1 && r.json.events[0].event_id === cancelledB.event_id,
    JSON.stringify(r.json).slice(0, 300));
  r = await replay(`subscription:${subBId}`, bearer("wrong-token-wrong-token-wrong"));
  // Wrong management token falls through to events auth (401 here,
  // since an events token is configured; 403 without one) — refused.
  check(label, "subscription replay with wrong token refused",
    r.status === 401 || r.status === 403,
    JSON.stringify(r.json).slice(0, 200));
  await call("DELETE", `/merchant-agent-protocol/events/subscriptions/${subBId}`,
    undefined, bearer(subB.json.management_token));
  r = await replay(`subscription:${subBId}`, bearer(subB.json.management_token));
  check(label, "repeat delete does not re-emit subscription.cancelled",
    r.ok && r.json.events.length === 1);

  // --- subscription.cancelled on grant-revocation cascade --------------------
  r = await call("POST", "/merchant-agent-protocol/grants", makeGrantRequest(alice, business));
  if (!r.ok) throw new Error(`${label} grant failed: ${JSON.stringify(r.json)}`);
  const grantId = r.json.grant.grant_id;
  const grantToken = r.json.management_token;
  const bound = await subscribe(alice, {
    endpoint: `${recvBase}/bound`, grant_id: grantId,
    event_types: ["subscription.*", "cancellation.*"],
  });
  if (bound.status !== 201) throw new Error(`${label} bound sub failed: ${JSON.stringify(bound.json)}`);
  const boundId = bound.json.subscription_id;
  r = await call("POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
    { reason: "cycle5 events" }, bearer(grantToken));
  if (!r.ok) throw new Error(`${label} revoke failed: ${JSON.stringify(r.json)}`);
  await waitFor(() => eventsAt(receiver.hits, "/a", "subscription.cancelled")
    .some((h) => h.body.subject.subscription_id === boundId),
    `${label} cascade subscription.cancelled delivery`);
  const cancelledBound = eventsAt(receiver.hits, "/a", "subscription.cancelled")
    .find((h) => h.body.subject.subscription_id === boundId).body;
  await sleep(300);
  check(label, "subscription.cancelled (cascade) payload + never to stopped subscription",
    verifyBusinessSig(cancelledBound, discovery) && eventHashOk(cancelledBound) &&
    cancelledBound.payload.cancelled_by === "grant_revocation" &&
    cancelledBound.payload.grant_id === grantId &&
    typeof cancelledBound.payload.effective_at === "string" &&
    cancelledBound.sequence > cancelledB.sequence &&
    eventsAt(receiver.hits, "/bound", "subscription.cancelled").length === 0,
    JSON.stringify(cancelledBound.payload));
  r = await replay(`subscription:${boundId}`, bearer(bound.json.management_token));
  check(label, "cascade subscription.cancelled replayable, exactly once",
    r.ok && r.json.events.length === 1 &&
    r.json.events[0].event_id === cancelledBound.event_id);
  r = await call("POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
    { reason: "again" }, bearer(grantToken));
  await sleep(300);
  r = await replay(`subscription:${boundId}`, bearer(bound.json.management_token));
  check(label, "idempotent re-revoke does not re-emit subscription.cancelled",
    r.ok && r.json.events.length === 1 &&
    eventsAt(receiver.hits, "/a", "subscription.cancelled")
      .filter((h) => h.body.subject.subscription_id === boundId).length === 1);

  // --- business.key_rotated (gateway) / honestly absent (reference/seller) ---
  if (cfg.rotateKey) {
    const oldKeyId = discovery.signing_keys.find((k) => k.status === "active")?.key_id ??
      discovery.signing_keys[0].key_id;
    const rotated = await cfg.rotateKey(base);
    discovery = (await call("GET", "/.well-known/merchant-agent-protocol.json")).json;
    await waitFor(() => eventsAt(receiver.hits, "/a", "business.key_rotated").length >= 1,
      `${label} business.key_rotated delivery`);
    const keyRotated = eventsAt(receiver.hits, "/a", "business.key_rotated")[0].body;
    check(label, "business.key_rotated delivered signed by new key, payload complete",
      verifyBusinessSig(keyRotated, discovery) && eventHashOk(keyRotated) &&
      keyRotated.payload.old_key_id === oldKeyId &&
      keyRotated.payload.new_key_id === rotated.active_key.key_id &&
      keyRotated.signature.key_id === rotated.active_key.key_id &&
      typeof keyRotated.payload.valid_from === "string" &&
      keyRotated.subject.business.domain === business.domain &&
      !keyRotated.subject.receipt_id && !keyRotated.subject.quote_id,
      JSON.stringify(keyRotated.payload));
    r = await replay("business");
    check(label, "business.key_rotated replayable by business subject",
      r.ok && r.json.events.length === 1 &&
      r.json.events[0].event_id === keyRotated.event_id,
      JSON.stringify(r.json).slice(0, 300));
  } else {
    r = await replay("business");
    check(label, "no business.key_rotated without a runtime rotation transition",
      r.ok && r.json.events.length === 0, JSON.stringify(r.json).slice(0, 200));
  }

  // --- global sequence / hash chain / no fake reserved emission --------------
  r = await call("GET",
    `/merchant-agent-protocol/events?since=${encodeURIComponent(startedAt)}&limit=500`,
    undefined, EVENTS_AUTH);
  const all = r.json?.events ?? [];
  const bySubject = new Map();
  for (const e of all) {
    const k = subjectKey(e);
    bySubject.set(k, [...(bySubject.get(k) ?? []), e]);
  }
  check(label, "since replay: global sequence unique + ordered, per-subject chains linked",
    r.ok && all.length >= 8 &&
    all.every((e, i) => i === 0 || e.sequence > all[i - 1].sequence) &&
    new Set(all.map((e) => e.event_id)).size === all.length &&
    [...bySubject.values()].every((events) => events.every((e, i) =>
      i === 0 ? e.previous_event_hash === null
        : e.previous_event_hash?.value === events[i - 1].event_hash?.value)) &&
    all.every((e) => verifyBusinessSig(e, discovery) && eventHashOk(e)),
    all.map((e) => `${e.event_type}@${e.sequence}`).join(" "));
  check(label, "no fake emission of still-reserved types",
    all.every((e) => !RESERVED_ABSENT.includes(e.event_type)),
    [...new Set(all.map((e) => e.event_type))].join(","));

  // --- quote lapsing while down: emitted once on startup, never twice -------
  const quote3 = (await call("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
  srv.child.kill("SIGKILL");
  await sleep(2900); // quote3 (2.5s TTL) lapses while the server is down
  srv = spawnServer(label, cfg.script, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env });
  children.push(srv.child);
  base = await srv.ready;
  if (cfg.onboard) { /* tenant restored from state; do not re-onboard */ }
  discovery = (await call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  r = await replay(`quote:${quote3.quote_id}`);
  check(label, "quote lapsed while down emitted exactly once after restart",
    r.ok && r.json.events.length === 1 &&
    r.json.events[0].event_type === "quote.expired" &&
    r.json.events[0].payload.expired_at === quote3.expires_at &&
    verifyBusinessSig(r.json.events[0], discovery),
    JSON.stringify(r.json).slice(0, 300));
  const quote3EventId = r.json.events[0].event_id;
  r = await replay(`quote:${quote2.quote_id}`);
  const quote2After = r.json.events;
  r = await replay(`subscription:${subBId}`, bearer(subB.json.management_token));
  const subBAfter = r.json.events;
  r = await call("GET", `/merchant-agent-protocol/actions/status/${receipt1.receipt_id}`);
  check(label, "prior new-type events survive restart byte-identical",
    quote2After.length === 1 && quote2After[0].event_id === expired.event_id &&
    subBAfter.length === 1 && subBAfter[0].event_id === cancelledB.event_id &&
    (r.json.lifecycle_events ?? []).some((e) =>
      e.event_type === "payment.captured" && e.event_id === captured.event_id));
  srv.child.kill("SIGKILL");
  await sleep(250);
  // Force snapshot compaction on this restart: the new subject-event
  // maps must be captured in the snapshot, not just the tail log.
  srv = spawnServer(label, cfg.script, {
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env,
    MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES: "1", MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS: "0",
  });
  children.push(srv.child);
  base = await srv.ready;
  r = await replay(`quote:${quote3.quote_id}`);
  check(label, "second restart does not re-emit quote.expired",
    r.ok && r.json.events.length === 1 && r.json.events[0].event_id === quote3EventId,
    JSON.stringify(r.json).slice(0, 300));
  srv.child.kill("SIGKILL");
  await sleep(250);
  srv = spawnServer(label, cfg.script, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env });
  children.push(srv.child);
  base = await srv.ready;
  r = await replay(`quote:${quote3.quote_id}`);
  const quote3Snap = r.json.events;
  r = await replay(`subscription:${subBId}`, bearer(subB.json.management_token));
  check(label, "new-type events survive snapshot compaction + restart",
    quote3Snap.length === 1 && quote3Snap[0].event_id === quote3EventId &&
    r.json.events.length === 1 && r.json.events[0].event_id === cancelledB.event_id,
    JSON.stringify(quote3Snap).slice(0, 200));
  srv.child.kill("SIGKILL");
}

try {
  await runSuite({
    label: "reference",
    script: join(HERE, "..", "reference", "typescript", "src", "server.ts"),
    env: {}, capabilityId: "appointment.reserve",
    quoteBody: () => ({
      capability_id: "appointment.reserve",
      parameters: {
        service_id: "haircut",
        starts_at: new Date(Date.UTC(2032, 0, slotDay++, 10)).toISOString(),
        party_size: 1,
      },
    }),
  });
  await runSuite({
    label: "seller",
    script: join(HERE, "..", "examples", "independent-seller", "server.mjs"),
    env: {}, capabilityId: "product.order",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" },
    }),
  });
  await runSuite({
    label: "gateway",
    script: join(HERE, "..", "gateway", "server.mjs"),
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle5-events-admin" },
    prefix: "/brands/cycle5.example.com", capabilityId: "product.order",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" },
    }),
    onboard: async (base) => {
      const res = await fetch(`${base}/admin/brands`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-token": "cycle5-events-admin" },
        body: JSON.stringify({
          domain: "cycle5.example.com", name: "Cycle5 Example",
          catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
            price_minor: 6800, inventory: 50, tags: ["serum"] }],
        }),
      });
      if (!res.ok) throw new Error(`gateway onboard failed: ${res.status} ${await res.text()}`);
    },
    rotateKey: async (base) => {
      const res = await fetch(`${base}/admin/brands/cycle5.example.com/rotate-key`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-token": "cycle5-events-admin" },
        body: JSON.stringify({}),
      });
      if (!res.ok) throw new Error(`gateway rotate-key failed: ${res.status} ${await res.text()}`);
      return res.json();
    },
  });
  console.log(`\nAll ${passed} cycle-5 event checks passed — reference + seller + gateway.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* already dead */ }
  for (const s of receivers) try { s.close(); } catch { /* already closed */ }
  rmSync(tmp, { recursive: true, force: true });
}
