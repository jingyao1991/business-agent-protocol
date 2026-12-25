#!/usr/bin/env node
// Cycle-22 track B (gateway/registry/webhooks/subscriptions/grants):
// adversarial audit of revocation, tenant isolation, SSRF, replay and
// persistence. Same-author evidence only: Draft 0.1, zero adopters,
// payments simulated, Gates A-D unchanged, nothing published/contacted.
//
// Findings fixed and pinned here:
//  1. Cross-tenant subscription replay: a signed registration body has
//     no audience/business binding, and its nonce was burned only in
//     the tenant it registered with, so the captured body replayed
//     verbatim at another gateway tenant created a subscription there
//     and returned its management token to the replayer. Nonces are
//     now burned gateway-wide (persisted via the subscription records,
//     so the burn survives restart). Residual: replay at a DIFFERENT
//     business/gateway still needs a wire-level audience field in all
//     servers + SDKs (protocol change, not gateway-local).
//  2. Revocation availability: a suspended tenant (or lapsed domain
//     proof) 410/403'd every brand route, including grant revoke and
//     subscription delete, while deliveries kept running. Token-
//     authenticated revocation management (grant revoke/list/audit,
//     subscription delete/list) now bypasses tenant status; create/
//     renew/transact stay blocked.
//  3. Subscription delete left pending deliveries "pending" forever
//     (timers cancelled, entries never transitioned; only a restart
//     dead-lettered them). Delete now cancels pending deliveries in
//     the same atomic record as the tombstone (grant-cascade parity),
//     and re-reads the subscription after draining the request body
//     so a concurrent double-delete cannot emit two cancellations.
//  4. Concurrent onboarding of one domain raced the webhook_url DNS
//     validation await: both requests passed the not-onboarded check,
//     both persisted tenant_onboarded records (restart then failed on
//     the duplicate), and the second silently overwrote the first
//     tenant. The existence check is repeated after the await.
//  5. Rate-limit deferrals persisted a state record per deferral, and
//     delivery-outcome records are cap-exempt "safety" records, so a
//     saturated endpoint appended+fsynced unboundedly (disk-fill past
//     MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES). Deferrals are now
//     in-memory only (like the limiter buckets); attempts/outcomes
//     still persist.
//  6. Restart redelivery: terminal subscription deliveries swept past
//     event retention were recreated by the startup scan (event still
//     retained with its receipt) and redelivered, defeating both the
//     retention sweep and dead-letter parking. The scan now skips
//     events older than the retention window.
//  7. Domain-control well-known proof fetched with check-then-fetch
//     (assert public DNS, then fetch() re-resolved): a rebinding
//     domain could steer the fetch to a private address. It now uses
//     identity/guarded-fetch.mjs (validated-IP pinning, SNI/cert
//     against the claimed domain, redirects refused, byte/time caps),
//     and DNS TXT evidence is time-bounded. (Source pin below: the
//     rebinding case needs attacker DNS, which a local suite cannot
//     stage; guarded-fetch itself is unit-tested in identity/.)
//  8. Outbound callback DNS had no timeout: a hanging resolver held a
//     webhook attempt (and its rate-limiter concurrency slot) forever,
//     past WEBHOOK_TIMEOUT_MS which only started after validation.
//     validateOutboundUrl/postOutboundJson now bound DNS by timeout.
//  9. Registry submit bypassed reverify policy for an already-listed
//     domain: it ignored the transient-failure backoff (validator
//     churn) and a material failure (broken signature) left the
//     listing verified with badge standing. Submit against the listed
//     base now shares reverify's backoff gate and failure transitions
//     (degraded-in-grace / suspend-on-material), keeping its 422.
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { postOutboundJson, validateOutboundUrl } from "../gateway/outbound.mjs";
import { createRegistry } from "../registry/server.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object"
    ? `{${Object.keys(v).sort().filter((k) => v[k] !== undefined)
        .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
    : JSON.stringify(v);
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });

// --- identities -------------------------------------------------------------
function makeIdentity(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pseudonymous_id: id, platform: "cycle22-harness", privateKey,
    agentKey: { key_id: `${id}-key-1`, algorithm: "Ed25519",
      public_key: publicKey.export({ format: "jwk" }).x, status: "active" },
  };
}
const alice = makeIdentity("user_alice_cycle22");
const signWith = (identity, unsigned) => ({
  ...unsigned,
  signature: { algorithm: "Ed25519", key_id: identity.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), identity.privateKey).toString("base64url"),
    signed_at: new Date().toISOString() },
});
const ext = (identity) => ({
  "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: identity.agentKey } });
function makeSubscription(identity, fields) {
  return signWith(identity, {
    scopes: ["events.read"], event_types: ["execution.*", "receipt.*"],
    subscriber: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(identity), ...fields,
  });
}
function makeGrant(identity, domain, fields = {}) {
  const grantor = { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform };
  const terms = {
    business: { domain }, grantor,
    scopes: fields.scopes ?? ["events.read", "receipts.read"],
    capability_ids: [], data_fields: [], spending_cap: null,
    purpose: "cycle22 grant",
    expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  };
  return signWith(identity, {
    business: terms.business, grantor, scopes: terms.scopes,
    data_fields: [], spending_cap: null, purpose: terms.purpose,
    expires_at: terms.expires_at,
    consent: { method: "explicit_confirmation",
      consented_at: new Date().toISOString(), terms_hash: sha256Hash(terms) },
    nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(identity),
  });
}
function makeApproval(identity, quote) {
  return signWith(identity, {
    approval_id: randomUUID(), quote_id: quote.quote_id,
    capability_id: "product.order", business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).filter((d) => d.required).map((d) => d.field),
      purpose: "cycle22" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: identity.pseudonymous_id, platform: identity.platform },
      purpose: "full_payment", valid_until: quote.expires_at,
      method: "card_wallet", provider: "cycle22-wallet",
      token_reference: "tok_test_cycle22_only", amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(identity),
  });
}

// --- receiver ---------------------------------------------------------------
const hits = [];
const receiver = createHttpServer(async (req, res) => {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  let body = null;
  try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
  hits.push({ path: req.url, body });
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
const recvBase = await new Promise((r) =>
  receiver.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${receiver.address().port}`)));
const challengesAt = (path) =>
  hits.filter((h) => h.path === path && h.body?.event_type === "business.subscription_challenge").length;
const eventsAt = (path) =>
  hits.filter((h) => h.path === path && h.body?.event_type !== "business.subscription_challenge").length;

// --- gateway spawning ---------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle22-"));
const children = [];
async function startGateway(env) {
  const proc = spawn(process.execPath, ["gateway/server.mjs"], {
    cwd: root,
    env: { ...process.env, PORT: "0",
      GATEWAY_ADMIN_TOKEN: "cycle22-admin", GATEWAY_DEV_MODE: "1",
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "60000,60000",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_PER_MINUTE: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_QUOTE_BURST: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_PER_MINUTE: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_WRITE_BURST: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_PER_MINUTE: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_BURST: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_CHALLENGE_PER_MINUTE: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_CHALLENGE_BURST: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_ADMIN_PER_MINUTE: "10000",
      MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_ADMIN_BURST: "10000",
      MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
      ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error("gateway start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(t); resolve(m[1]); }
    });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`gateway exit ${c}: ${buf}`)));
  });
  return { proc, base };
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(base + path, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { status: res.status, ok: res.ok, json };
}
const admin = { "x-admin-token": "cycle22-admin" };
const bearer = (token) => ({ authorization: `Bearer ${token}` });
async function onboard(base, domain, extra = {}) {
  return call(base, "POST", "/admin/brands", {
    domain, name: `Cycle22 ${domain}`,
    catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
      price_minor: 6800, inventory: 500, tags: ["serum"] }],
    ...extra,
  }, admin);
}
async function executeOrder(base, domain) {
  const prefix = `/brands/${domain}/merchant-agent-protocol`;
  const quote = (await call(base, "POST", `${prefix}/actions/quote`,
    { capability_id: "product.order",
      parameters: { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" } })).json;
  const approval = makeApproval(alice, quote);
  await call(base, "POST", `${prefix}/actions/approve`, approval);
  const exec = await call(base, "POST", `${prefix}/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `cycle22-${randomUUID()}` });
  return exec;
}
const listSubs = (base, domain, token) => call(base, "GET",
  `/brands/${domain}/merchant-agent-protocol/events/subscriptions` +
  `?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`,
  undefined, bearer(token));

try {
  // ---------------------------------------------------------- outbound DNS
  console.log("Outbound DNS timeout (unit)");
  {
    const hanging = () => new Promise(() => {}); // resolver never answers
    const raced = await Promise.race([
      validateOutboundUrl("https://hooks.example.com/cb",
        { resolver: hanging, timeoutMs: 100 })
        .then(() => "resolved", (err) => err.code ?? err.message),
      sleep(2000).then(() => "still-hanging"),
    ]);
    check("validateOutboundUrl bounds hanging DNS by timeoutMs",
      raced === "dns_resolution_failed", raced);
    const racedPost = await Promise.race([
      postOutboundJson("https://hooks.example.com/cb",
        { resolver: hanging, timeoutMs: 100, body: "{}" })
        .then(() => "resolved", (err) => err.code ?? err.message),
      sleep(2000).then(() => "still-hanging"),
    ]);
    check("postOutboundJson bounds hanging DNS by timeoutMs",
      racedPost === "dns_resolution_failed", racedPost);
  }
  {
    // Source pin for the well-known TOCTOU fix (see header #7).
    const src = readFileSync(join(root, "gateway/server.mjs"), "utf8");
    const wellKnown = src.slice(src.indexOf("async function wellKnownEvidence"),
      src.indexOf("function evidenceContainsToken"));
    check("well-known proof uses pinned guardedFetch, no check-then-fetch",
      wellKnown.includes("guardedFetch(") && !wellKnown.includes("await fetch("));
  }

  // ---------------------------------------------------------- gateway main
  console.log("Gateway: cross-tenant replay, revocation, delete cascade");
  const stateFile = join(tmp, "gateway.jsonl");
  let gw = await startGateway({ MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
  const A = "cycle22-a.example.com";
  const B = "cycle22-b.example.com";
  check("onboard A+B", (await onboard(gw.base, A)).status === 201 &&
    (await onboard(gw.base, B)).status === 201);

  // 1. Cross-tenant subscription replay.
  const subBody = makeSubscription(alice, { endpoint: `${recvBase}/hook` });
  const subA = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`, subBody);
  check("subscription registers at tenant A", subA.status === 201, `${subA.status}`);
  const challengesBefore = challengesAt("/hook");
  const replayB = await call(gw.base, "POST",
    `/brands/${B}/merchant-agent-protocol/events/subscriptions`, subBody);
  check("captured registration replayed at tenant B is refused (409, no token)",
    replayB.status === 409 && !replayB.json?.management_token,
    `${replayB.status} ${replayB.json?.code ?? ""}`);
  check("replay sent no challenge to the endpoint",
    challengesAt("/hook") === challengesBefore);
  const subB = await call(gw.base, "POST",
    `/brands/${B}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/hook` }));
  check("fresh-nonce registration at tenant B still works", subB.status === 201);

  // 3. Delete cancels pending deliveries atomically.
  const subFail = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/always500` }));
  check("failing-endpoint subscription registers", subFail.status === 201);
  const exec1 = await executeOrder(gw.base, A);
  check("order executes (delivery will fail + stay pending)", exec1.ok, `${exec1.status}`);
  await sleep(500);
  const beforeDelete = (await listSubs(gw.base, A, subFail.json.management_token)).json
    ?.subscriptions?.find((s) => s.subscription_id === subFail.json.subscription_id);
  check("failed delivery is pending before delete",
    (beforeDelete?.deliveries?.pending ?? 0) >= 1, JSON.stringify(beforeDelete?.deliveries));
  const del = await call(gw.base, "DELETE",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions/${subFail.json.subscription_id}`,
    undefined, bearer(subFail.json.management_token));
  check("subscription delete succeeds", del.status === 200, `${del.status}`);
  const afterDelete = (await listSubs(gw.base, A, subFail.json.management_token)).json
    ?.subscriptions?.find((s) => s.subscription_id === subFail.json.subscription_id);
  check("delete cancels pending deliveries (none left pending)",
    afterDelete?.status === "deleted" &&
    afterDelete?.deliveries?.pending === 0 &&
    (afterDelete?.deliveries?.cancelled ?? 0) >= 1,
    JSON.stringify(afterDelete?.deliveries));

  // 3b. Concurrent double-delete: one 200, one 403, one cancellation.
  const subRace = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/hook` }));
  const racePath = `/brands/${A}/merchant-agent-protocol/events/subscriptions/${subRace.json.subscription_id}`;
  const slowDelete = new Promise((resolve) => {
    const url = new URL(gw.base + racePath);
    const req = httpRequest({ hostname: url.hostname, port: url.port, path: url.pathname,
      method: "DELETE",
      headers: { "content-type": "application/json", "content-length": "2",
        authorization: `Bearer ${subRace.json.management_token}` } },
      (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
    req.write("{"); // partial body: handler is parked in readJson
    setTimeout(() => req.end("}"), 400);
  });
  await sleep(150);
  const fastDelete = await call(gw.base, "DELETE", racePath, undefined,
    bearer(subRace.json.management_token));
  const slowStatus = await slowDelete;
  check("concurrent double-delete: exactly one succeeds",
    [fastDelete.status, slowStatus].sort().join(",") === "200,403",
    `fast=${fastDelete.status} slow=${slowStatus}`);

  // 2. Revocation while tenant suspended.
  const grant = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/grants`, makeGrant(alice, A));
  check("grant issues", grant.status === 201, `${grant.status} ${grant.json?.code ?? ""}`);
  const grantId = grant.json.grant.grant_id;
  const boundSub = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/hook`, grant_id: grantId }));
  check("grant-bound subscription registers", boundSub.status === 201, `${boundSub.status}`);
  const unboundSub = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/hook` }));
  await call(gw.base, "POST", `/admin/brands/${A}/suspend`, {}, admin);
  const discSuspended = await call(gw.base, "GET",
    `/brands/${A}/.well-known/merchant-agent-protocol.json`);
  check("suspended tenant discovery still 410", discSuspended.status === 410);
  const revoke = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/grants/${grantId}/revoke`,
    { reason: "cycle22" }, bearer(grant.json.management_token));
  check("grant revoke succeeds while tenant suspended (cascade runs)",
    revoke.status === 200 &&
    revoke.json.cascade?.subscriptions_stopped?.includes(boundSub.json.subscription_id),
    `${revoke.status} ${revoke.json?.code ?? ""}`);
  const delSuspended = await call(gw.base, "DELETE",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions/${unboundSub.json.subscription_id}`,
    undefined, bearer(unboundSub.json.management_token));
  check("subscription delete succeeds while tenant suspended",
    delSuspended.status === 200, `${delSuspended.status}`);
  const listGrants = await call(gw.base, "GET",
    `/brands/${A}/merchant-agent-protocol/grants` +
    `?grantor_id=${alice.pseudonymous_id}&platform=${alice.platform}`,
    undefined, bearer(grant.json.management_token));
  check("grant list readable while suspended, shows revoked",
    listGrants.status === 200 &&
    listGrants.json.grants?.some((g) => g.grant_id === grantId && g.status === "revoked"));
  const createSuspended = await call(gw.base, "POST",
    `/brands/${A}/merchant-agent-protocol/events/subscriptions`,
    makeSubscription(alice, { endpoint: `${recvBase}/hook` }));
  check("new subscription still blocked while suspended",
    createSuspended.status === 410, `${createSuspended.status}`);
  await call(gw.base, "POST", `/admin/brands/${A}/activate`, {}, admin);

  // 4. Concurrent onboarding of one domain.
  const C = "cycle22-c.example.com";
  const onboards = await Promise.all(Array.from({ length: 8 }, () =>
    // Hostname (not IP literal) webhook: DNS validation is a real
    // macrotask await, widening the check-then-register race window.
    onboard(gw.base, C, { webhook_url: `${recvBase.replace("127.0.0.1", "localhost")}/hook` })));
  const created = onboards.filter((r) => r.status === 201).length;
  const conflicts = onboards.filter((r) => r.status === 409).length;
  check("concurrent onboard: exactly one 201, rest 409",
    created === 1 && conflicts === 7,
    onboards.map((r) => r.status).join(","));

  // Persistence: restart; nonce burn + cancelled deliveries survive,
  // and the state file replays (no duplicate tenant records).
  gw.proc.kill("SIGKILL");
  await new Promise((r) => gw.proc.on("exit", r));
  gw = await startGateway({ MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile });
  const replayAfterRestart = await call(gw.base, "POST",
    `/brands/${B}/merchant-agent-protocol/events/subscriptions`, subBody);
  check("cross-tenant replay still refused after restart (nonce burn persisted)",
    replayAfterRestart.status === 409, `${replayAfterRestart.status}`);
  const afterRestart = (await listSubs(gw.base, A, subFail.json.management_token)).json
    ?.subscriptions?.find((s) => s.subscription_id === subFail.json.subscription_id);
  check("cancelled deliveries stay cancelled after restart",
    afterRestart?.deliveries?.pending === 0 &&
    (afterRestart?.deliveries?.cancelled ?? 0) >= 1,
    JSON.stringify(afterRestart?.deliveries));
  gw.proc.kill("SIGKILL");

  // ------------------------------------------------- deferral persistence
  console.log("Gateway: rate-limit deferrals do not append state records");
  {
    const deferState = join(tmp, "defer.jsonl");
    const gw2 = await startGateway({
      MERCHANT_AGENT_PROTOCOL_STATE_FILE: deferState,
      GATEWAY_WEBHOOK_RATE_LIMIT: "600", // 1 token / 100ms
      GATEWAY_WEBHOOK_RATE_WINDOW_MS: "60000",
      GATEWAY_WEBHOOK_RATE_BURST: "1",
      GATEWAY_WEBHOOK_RETRY_DELAYS_MS: "60000",
    });
    const D = "cycle22-d.example.com";
    await onboard(gw2.base, D, { webhook_url: `${recvBase}/hook` });
    for (let i = 0; i < 8; i++) await executeOrder(gw2.base, D);
    // Wait for all 8 webhooks to deliver through the 100ms/token bucket.
    let log = null;
    for (let i = 0; i < 60; i++) {
      log = (await call(gw2.base, "GET", `/admin/brands/${D}/webhooks`, undefined, admin)).json;
      if (log.webhooks.every((w) => w.status === "delivered")) break;
      await sleep(150);
    }
    check("all deferred webhooks eventually delivered",
      log.webhooks.length === 8 && log.webhooks.every((w) => w.status === "delivered"),
      log.webhooks.map((w) => w.status).join(","));
    const deferrals = log.webhooks.reduce((n, w) => n + (w.deferrals ?? 0), 0);
    check("deferrals actually happened (limiter engaged)", deferrals >= 3, `deferrals=${deferrals}`);
    const outcomeRecords = readFileSync(deferState, "utf8").trim().split("\n")
      .map((l) => JSON.parse(l)).filter((r) => r.type === "webhook_delivery").length;
    check("state records == delivery attempts, deferrals appended none",
      outcomeRecords === 8, `webhook_delivery records=${outcomeRecords} deferrals=${deferrals}`);
    gw2.proc.kill("SIGKILL");
  }

  // ------------------------------------------------- retention redelivery
  console.log("Gateway: swept terminal deliveries are not redelivered on restart");
  {
    const retentionState = join(tmp, "retention.jsonl");
    const env = {
      MERCHANT_AGENT_PROTOCOL_STATE_FILE: retentionState,
      MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS: "1200",
      MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS: "200",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "40,80",
    };
    let gw3 = await startGateway(env);
    const E = "cycle22-e.example.com";
    await onboard(gw3.base, E);
    const sub = await call(gw3.base, "POST",
      `/brands/${E}/merchant-agent-protocol/events/subscriptions`,
      makeSubscription(alice, { endpoint: `${recvBase}/retention` }));
    check("retention subscription registers", sub.status === 201);
    await executeOrder(gw3.base, E);
    await sleep(600);
    const deliveredCount = eventsAt("/retention");
    check("events delivered before retention sweep", deliveredCount >= 1, `hits=${deliveredCount}`);
    await sleep(1800); // terminal deliveries swept past 1.2s retention
    gw3.proc.kill("SIGKILL");
    await new Promise((r) => gw3.proc.on("exit", r));
    // A post-sweep compaction snapshot omits the swept delivery
    // records while retaining the receipt events + active
    // subscription; simulate that snapshot by dropping the delivery
    // records from the log. The startup scan must not recreate and
    // redeliver retention-expired events from that state.
    const kept = readFileSync(retentionState, "utf8").trim().split("\n")
      .filter((l) => !/"type":"event_subscription_delivery_(created|outcome)"/.test(l));
    writeFileSync(retentionState, kept.join("\n") + "\n");
    gw3 = await startGateway(env);
    await sleep(800);
    check("restart does not redeliver retention-swept events",
      eventsAt("/retention") === deliveredCount,
      `before=${deliveredCount} after=${eventsAt("/retention")}`);
    gw3.proc.kill("SIGKILL");
  }

  // ---------------------------------------------------------- registry
  console.log("Registry: submit shares reverify backoff + failure transitions");
  {
    const modeFile = join(tmp, "validator-mode");
    writeFileSync(modeFile, "pass");
    const fakeValidator = join(tmp, "validator.mjs");
    writeFileSync(fakeValidator, `
console.log(JSON.stringify({ achieved: "L1", passed: 1, total: 1,
  environment: "test", mutating_probes: "refused", quote_probes: "refused",
  results: [{ level: "L1", name: "fake", pass: true }] }));
`);
    const domain = "cycle22-reg.example.com";
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const discoveryDoc = (legalName) => {
      const doc = { merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
        environment: "test",
        business: { legal_name: legalName, display_name: "Fake", domain },
        signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active",
          public_key: publicKey.export({ format: "jwk" }).x }],
        endpoints: { capabilities: `https://${domain}/merchant-agent-protocol/capabilities`,
          actions: `https://${domain}/merchant-agent-protocol/actions` },
        conformance_level: "L1", vertical_profiles: ["appointments"],
        supported_action_types: ["reserve"] };
      doc.signature = { algorithm: "Ed25519", key_id: "fake-1",
        signed_at: new Date().toISOString(),
        value: sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") };
      return doc;
    };
    const bizState = { down: false, doc: discoveryDoc("Fake Co"), discoveryHits: 0 };
    const biz = createHttpServer((req, res) => {
      const path = new URL(req.url, "http://fake.local").pathname;
      res.writeHead(bizState.down ? 503 : 200, { "content-type": "application/json" });
      if (path === "/.well-known/merchant-agent-protocol.json") {
        bizState.discoveryHits++;
        return res.end(JSON.stringify(bizState.down ? { error: "down" } : bizState.doc));
      }
      return res.end(JSON.stringify({ capabilities: [] }));
    });
    const bizPort = await new Promise((r) => biz.listen(0, "127.0.0.1", () => r(biz.address().port)));
    const bizBase = `http://127.0.0.1:${bizPort}`;
    let clock = Date.now();
    const registry = createRegistry({ now: () => clock, ttlMs: 7 * 24 * 3600_000,
      registryDomain: "registry.test", allowLocalBaseUrls: true,
      validatorPath: fakeValidator, keyPair: generateKeyPairSync("ed25519"),
      seedFile: "none", reverifyTransientGraceMs: 60_000, reverifyBackoffBaseMs: 10_000 });
    const regPort = await new Promise((r) =>
      registry.server.listen(0, "127.0.0.1", () => r(registry.server.address().port)));
    const reg = `http://127.0.0.1:${regPort}`;
    const submit = () => call(reg, "POST", "/listings", { domain, base_url: bizBase });
    try {
      const first = await submit();
      check("registry submit lists verified", first.status === 201 &&
        first.json.status === "verified", `${first.status}`);
      bizState.down = true;
      const downSubmit = await submit();
      check("submit while endpoint down -> 422 (unchanged surface)",
        downSubmit.status === 422 && downSubmit.json.error === "discovery_unreachable",
        `${downSubmit.status} ${downSubmit.json?.error}`);
      const degraded = (await call(reg, "GET", `/listings/${domain}`)).json;
      check("transient submit failure marks listing degraded (not untouched)",
        degraded.status === "verified" &&
        degraded.reverification?.consecutive_transient_failures === 1,
        JSON.stringify(degraded.reverification));
      const hitsBefore = bizState.discoveryHits;
      const backoffSubmit = await submit();
      check("submit inside reverify backoff -> 429, no validator/business spend",
        backoffSubmit.status === 429 && backoffSubmit.json.error === "reverify_backoff" &&
        bizState.discoveryHits === hitsBefore,
        `${backoffSubmit.status} ${backoffSubmit.json?.error}`);
      clock += 11_000; // past backoff, inside grace
      bizState.down = false;
      const tampered = discoveryDoc("Fake Co");
      tampered.business.legal_name = "Tampered Co"; // signature now invalid
      bizState.doc = tampered;
      const materialSubmit = await submit();
      check("material submit failure -> 422 discovery_signature_invalid",
        materialSubmit.status === 422 &&
        materialSubmit.json.error === "discovery_signature_invalid",
        `${materialSubmit.status} ${materialSubmit.json?.error}`);
      const suspended = (await call(reg, "GET", `/listings/${domain}`)).json;
      check("material submit failure suspends listing, badge withdrawn",
        suspended.status === "suspended" && suspended.badge === null,
        suspended.status);
      bizState.doc = discoveryDoc("Fake Co");
      const reEarn = await submit();
      check("resubmit with healthy discovery re-earns listing",
        reEarn.status === 200 && reEarn.json.status === "verified",
        `${reEarn.status} ${reEarn.json?.status}`);
    } finally {
      registry.server.closeAllConnections?.();
      registry.server.close();
      biz.closeAllConnections?.();
      biz.close();
    }
  }
} finally {
  for (const proc of children) { try { proc.kill("SIGKILL"); } catch { /* gone */ } }
  receiver.closeAllConnections?.();
  receiver.close();
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`\ncycle22-gateway-registry: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
