#!/usr/bin/env node
// PA event-subscription harness (spec/EVENTS-AND-LIFECYCLE.md §4).
// Zero dependencies: Node.js builtins only.
//
// Proves, against the reference server, the independent seller, and a
// hosted-gateway tenant: signed registration bound to the approval's
// pseudonymous identity + agent key, scope/event-type/subject enforcement
// (wrong scope, forged signature, other user's receipt), endpoint
// ownership challenge (signed challenge, exact nonce echo; wrong echo
// never activates and never receives events), signed delivery with
// headers + subscription secret, type/subject filtering, no backfill,
// retry-then-deliver, dead-letter, expiry + renewal (re-challenge),
// unsubscribe, management-token auth, and persistence across SIGKILL
// restart (subscription + token + delivery resume from MERCHANT_AGENT_PROTOCOL_STATE_FILE).
// Retry schedule compressed via MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS.
//
// Usage: node event-subscriptions.mjs   (exit 0 = green; CI runs this)
import { spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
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

// --- personal-agent identities ----------------------------------------------
function makeIdentity(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pseudonymous_id: id, platform: "event-subscriptions-harness", privateKey,
    agentKey: {
      key_id: `${id}-key-1`, algorithm: "Ed25519",
      public_key: publicKey.export({ format: "jwk" }).x, status: "active",
    },
  };
}
const alice = makeIdentity("user_alice_events");
const bob = makeIdentity("user_bob_events");
const signWith = (identity, unsigned) => ({
  ...unsigned,
  signature: {
    algorithm: "Ed25519", key_id: identity.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), identity.privateKey).toString("base64url"),
    signed_at: new Date().toISOString(),
  },
});
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
// Signed cancel/dispute ownership proof (same identity key + approver as approval).
const receiptAction = (identity, action, receiptId, key, extra = {}) => signWith(identity, {
  receipt_id: receiptId, idempotency_key: key, action,
  requester: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
  extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } },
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
      purpose: "event subscription test",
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
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } },
  });
}
function makeSubscription(identity, fields) {
  return signWith(identity, {
    scopes: ["events.read"], event_types: ["cancellation.*"],
    subscriber: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } },
    ...fields,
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

// --- receiver: behaviour keyed by path ---------------------------------------
function makeReceiver() {
  const hits = [];
  const flakySeen = new Set();
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    let body = null;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
    const hit = { path: req.url, headers: req.headers, body };
    hits.push(hit);
    const json = (status, obj) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    if (body?.event_type === "business.subscription_challenge") {
      if (req.url === "/wrong") return json(200, { challenge_nonce: "forged-nonce-value" });
      return json(200, { challenge_nonce: body.payload.challenge_nonce });
    }
    if (req.url === "/always500") return json(500, {});
    if (req.url === "/flaky" && !flakySeen.has(body?.event_id)) {
      flakySeen.add(body?.event_id);
      return json(500, {});
    }
    return json(200, {});
  });
  return { server, hits };
}
const eventsAt = (hits, path) =>
  hits.filter((h) => h.path === path && h.body?.event_type !== "business.subscription_challenge");
const challengesAt = (hits, path) =>
  hits.filter((h) => h.path === path && h.body?.event_type === "business.subscription_challenge");

// --- server spawning ----------------------------------------------------------
function spawnServer(label, script, env) {
  const child = spawn(process.execPath, [script], {
    env: {
      ...process.env, PORT: "0",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "40,80",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      // Local receiver fixtures are loopback: explicit dev opt-in
      // (cycle-4 SSRF guard refuses loopback callbacks by default).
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

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-event-subs-"));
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
  check(label, "discovery advertises events endpoint",
    typeof discovery?.endpoints?.webhooks === "string" &&
    discovery.endpoints.webhooks.endsWith("/merchant-agent-protocol/events/subscriptions"),
    discovery?.endpoints?.webhooks);

  async function buy() {
    const quote = (await call("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
    if (!quote?.quote_id) throw new Error(`${label} quote failed: ${JSON.stringify(quote)}`);
    const approval = makeApproval(alice, quote, cfg.capabilityId);
    const ap = await call("POST", "/merchant-agent-protocol/actions/approve", approval);
    if (!ap.ok) throw new Error(`${label} approve failed: ${JSON.stringify(ap.json)}`);
    const exec = await call("POST", "/merchant-agent-protocol/actions/execute", {
      quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `exec_${randomUUID()}`,
    });
    if (!exec.ok) throw new Error(`${label} execute failed: ${JSON.stringify(exec.json)}`);
    return exec.json;
  }
  const cancel = async (receiptId) => {
    const r = await call("POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction(alice, "cancel", receiptId, `cancel_${randomUUID()}`));
    if (!r.ok) throw new Error(`${label} cancel failed: ${JSON.stringify(r.json)}`);
    return r.json;
  };
  const subscribe = (identity, fields) =>
    call("POST", "/merchant-agent-protocol/events/subscriptions", makeSubscription(identity, fields));

  const receipt1 = await buy();

  // --- negative: scope / event-type / signature / subject -------------------
  let r = await subscribe(alice, { endpoint: `${recvBase}/good`, scopes: ["receipts.read"] });
  check(label, "missing events.read scope rejected (wrong scope)",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subscription_scope_exceeded", JSON.stringify(r.json));
  r = await subscribe(alice, { endpoint: `${recvBase}/good`, scopes: ["events.read", "payments.write"] });
  check(label, "extra scope rejected (wrong scope)",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subscription_scope_exceeded");
  r = await subscribe(alice, { endpoint: `${recvBase}/good`, event_types: ["travel.*"] });
  check(label, "ungranted event namespace rejected (wrong scope)",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subscription_scope_exceeded");
  const forged = makeSubscription(alice, { endpoint: `${recvBase}/good` });
  forged.endpoint = `${recvBase}/wrong`; // tamper after signing
  r = await call("POST", "/merchant-agent-protocol/events/subscriptions", forged);
  check(label, "forged/tampered registration signature rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature", JSON.stringify(r.json));
  r = await subscribe(bob, {
    endpoint: `${recvBase}/good`, subject_filter: { receipt_ids: [receipt1.receipt_id] },
  });
  check(label, "other user's receipt subject rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subject_not_in_scope");
  const aliceOtherKey = makeIdentity(alice.pseudonymous_id);
  r = await subscribe(aliceOtherKey, {
    endpoint: `${recvBase}/good`, subject_filter: { receipt_ids: [receipt1.receipt_id] },
  });
  check(label, "right pseudonymous id but wrong agent key rejected",
    r.status === 403 && r.json?.code === "merchant-agent-protocol.policy.subject_not_in_scope");
  r = await subscribe(alice, { endpoint: "http://example.com/events" });
  check(label, "non-HTTPS non-loopback endpoint rejected",
    r.status === 400 && r.json?.code === "merchant-agent-protocol.validation.invalid_endpoint");
  r = await subscribe(alice, { endpoint: "https://127.0.0.1:9/events" });
  check(label, "private-IP endpoint rejected (SSRF guard)",
    r.status === 400 && r.json?.code === "merchant-agent-protocol.validation.invalid_endpoint");

  // --- challenge: wrong echo never activates --------------------------------
  r = await subscribe(alice, { endpoint: `${recvBase}/wrong` });
  check(label, "wrong challenge echo rejected, not activated",
    r.status === 422 && r.json?.code === "merchant-agent-protocol.policy.subscription_challenge_failed", JSON.stringify(r.json));
  check(label, "challenge was signed by the business",
    challengesAt(receiver.hits, "/wrong").length === 1 &&
    verifyBusinessSig(challengesAt(receiver.hits, "/wrong")[0].body, discovery));

  // --- happy path subscriptions ----------------------------------------------
  const secret = "sub-secret-for-tests-0123456789";
  const main = await subscribe(alice, {
    endpoint: `${recvBase}/good`, subscription_secret: secret,
    expires_at: new Date(Date.now() + 5 * 86400_000).toISOString(),
  });
  check(label, "challenge echo activates subscription (201 + token + kid)",
    main.status === 201 && main.json?.status === "active" &&
    typeof main.json?.management_token === "string" && main.json.management_token.length >= 32 &&
    typeof main.json?.signing_kid === "string", JSON.stringify(main.json));
  const mainId = main.json.subscription_id;
  const mainToken = main.json.management_token;
  const challengeHit = challengesAt(receiver.hits, "/good").at(-1);
  check(label, "challenge headers + secret + signature",
    challengeHit.headers["merchant-agent-protocol-event-type"] === "business.subscription_challenge" &&
    challengeHit.headers["merchant-agent-protocol-subscription-id"] === mainId &&
    challengeHit.headers["merchant-agent-protocol-subscription-secret"] === secret &&
    challengeHit.headers["merchant-agent-protocol-signature"] === challengeHit.body.signature.value &&
    verifyBusinessSig(challengeHit.body, discovery));

  const flaky = await subscribe(alice, { endpoint: `${recvBase}/flaky` });
  const dead = await subscribe(alice, { endpoint: `${recvBase}/always500` });
  const filtered = await subscribe(alice, {
    endpoint: `${recvBase}/filtered`,
    subject_filter: { receipt_ids: [receipt1.receipt_id] },
    expires_at: new Date(Date.now() + 900).toISOString(),
  });
  check(label, "flaky/dead/filtered subscriptions activate",
    flaky.status === 201 && dead.status === 201 && filtered.status === 201);

  // --- list / renew auth -------------------------------------------------------
  const listPath = `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
  r = await call("GET", listPath, undefined, bearer(mainToken));
  check(label, "list returns subscriber's subscriptions without secrets",
    r.ok && r.json.subscriptions.some((s) => s.subscription_id === mainId) &&
    !JSON.stringify(r.json).includes(secret) && !JSON.stringify(r.json).includes(mainToken));
  r = await call("GET", listPath, undefined, bearer("wrong-token-wrong-token-wrong"));
  check(label, "list with wrong management token rejected", r.status === 403);
  const newExpiry = new Date(Date.now() + 10 * 86400_000).toISOString();
  r = await call("POST", `/merchant-agent-protocol/events/subscriptions/${mainId}/renew`, { expires_at: newExpiry }, bearer(mainToken));
  check(label, "renew extends expiry", r.ok && r.json.expires_at === newExpiry, JSON.stringify(r.json));
  r = await call("POST", `/merchant-agent-protocol/events/subscriptions/${mainId}/renew`,
    { expires_at: new Date(Date.now() + 200 * 86400_000).toISOString() }, bearer(mainToken));
  check(label, "renew beyond 90 days rejected", r.status === 400);

  // --- expiry, then delivery on cancel -----------------------------------------
  await sleep(1100);
  r = await call("GET", listPath, undefined, bearer(mainToken));
  const filteredView = r.json.subscriptions.find((s) => s.subscription_id === filtered.json.subscription_id);
  check(label, "expired subscription reported expired", filteredView?.status === "expired");

  await cancel(receipt1.receipt_id);
  await waitFor(() => eventsAt(receiver.hits, "/good").length >= 1, `${label} main delivery`);
  const delivered = eventsAt(receiver.hits, "/good")[0];
  check(label, "cancellation event delivered signed with headers + secret",
    delivered.body.event_type === "cancellation.completed" &&
    delivered.body.subject.receipt_id === receipt1.receipt_id &&
    delivered.headers["merchant-agent-protocol-event-id"] === delivered.body.event_id &&
    delivered.headers["merchant-agent-protocol-subscription-secret"] === secret &&
    verifyBusinessSig(delivered.body, discovery));
  check(label, "no backfill of pre-activation events, type filter honoured",
    eventsAt(receiver.hits, "/good").every((h) => h.body.event_type === "cancellation.completed"));
  await waitFor(() => eventsAt(receiver.hits, "/flaky").length >= 2, `${label} flaky retry`);
  check(label, "failed delivery retried with same event_id, then delivered",
    eventsAt(receiver.hits, "/flaky")[0].body.event_id === eventsAt(receiver.hits, "/flaky")[1].body.event_id);
  await waitFor(() => eventsAt(receiver.hits, "/always500").length >= 3, `${label} dead-letter attempts`);
  await sleep(300);
  r = await call("GET", listPath, undefined, bearer(mainToken));
  const deadView = r.json.subscriptions.find((s) => s.subscription_id === dead.json.subscription_id);
  check(label, "exhausted delivery dead-lettered (visible in list)",
    (deadView?.deliveries ?? deadView?.delivery_counts)?.dead_letter >= 1, JSON.stringify(deadView));
  check(label, "expired + challenge-failed endpoints received no events",
    eventsAt(receiver.hits, "/filtered").length === 0 && eventsAt(receiver.hits, "/wrong").length === 0);

  // --- renewal of expired re-challenges; subject filter -------------------------
  const challengesBefore = challengesAt(receiver.hits, "/filtered").length;
  r = await call("POST", `/merchant-agent-protocol/events/subscriptions/${filtered.json.subscription_id}/renew`,
    { expires_at: new Date(Date.now() + 86400_000).toISOString() }, bearer(filtered.json.management_token));
  check(label, "renewing expired subscription re-challenges and reactivates",
    r.ok && r.json.status === "active" &&
    challengesAt(receiver.hits, "/filtered").length === challengesBefore + 1, JSON.stringify(r.json));
  const receipt2 = await buy();
  await cancel(receipt2.receipt_id);
  await waitFor(() => eventsAt(receiver.hits, "/good").length >= 2, `${label} second delivery`);
  await sleep(300);
  check(label, "subject filter excludes other receipts",
    eventsAt(receiver.hits, "/filtered").length === 0);

  // --- unsubscribe + persistence across restart ----------------------------------
  for (const sub of [filtered, flaky, dead]) {
    const d = await call("DELETE", `/merchant-agent-protocol/events/subscriptions/${sub.json.subscription_id}`,
      undefined, bearer(sub.json.management_token));
    if (!d.ok) throw new Error(`${label} delete failed: ${JSON.stringify(d.json)}`);
  }
  r = await call("DELETE", `/merchant-agent-protocol/events/subscriptions/${mainId}`, undefined, bearer("wrong-token-wrong-token"));
  check(label, "delete with wrong token rejected", r.status === 403);

  srv.child.kill("SIGKILL");
  await sleep(200);
  srv = spawnServer(label, cfg.script, { MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...cfg.env });
  children.push(srv.child);
  base = await srv.ready;
  r = await call("GET", listPath, undefined, bearer(mainToken));
  check(label, "subscription + management token survive SIGKILL restart",
    r.ok && r.json.subscriptions.some((s) => s.subscription_id === mainId && s.status === "active"),
    JSON.stringify(r.json));
  const receipt3 = await buy();
  await cancel(receipt3.receipt_id);
  await waitFor(() => eventsAt(receiver.hits, "/good").length >= 3, `${label} post-restart delivery`);
  check(label, "delivery resumes after restart", true);

  r = await call("DELETE", `/merchant-agent-protocol/events/subscriptions/${mainId}`, undefined, bearer(mainToken));
  check(label, "unsubscribe succeeds", r.ok && r.json.status === "deleted");
  const receipt4 = await buy();
  await cancel(receipt4.receipt_id);
  await sleep(500);
  check(label, "no delivery after unsubscribe", eventsAt(receiver.hits, "/good").length === 3);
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
        starts_at: new Date(Date.UTC(2031, 0, slotDay++, 10)).toISOString(),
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
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "event-subs-admin" },
    prefix: "/brands/events.example.com", capabilityId: "product.order",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" },
    }),
    onboard: async (base) => {
      const res = await fetch(`${base}/admin/brands`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-token": "event-subs-admin" },
        body: JSON.stringify({
          domain: "events.example.com", name: "Events Example",
          catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 50, tags: ["serum"] }],
        }),
      });
      if (!res.ok) throw new Error(`gateway onboard failed: ${res.status} ${await res.text()}`);
    },
  });
  console.log(`\nAll ${passed} event-subscription checks passed — reference + seller + gateway.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* already dead */ }
  for (const s of receivers) try { s.close(); } catch { /* already closed */ }
  rmSync(tmp, { recursive: true, force: true });
}
