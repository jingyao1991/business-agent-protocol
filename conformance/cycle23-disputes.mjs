#!/usr/bin/env node
// Cycle-23 track A: dispute-state persistence + subscription audience
// binding (cycle-22 residuals). Same-author evidence only: Draft 0.1,
// zero adopters, payments simulated, Gates A-D unchanged, nothing
// published/contacted.
//
// Findings fixed and pinned here:
//  1. Dispute state was in-memory on every stateful server: a restart
//     forgot the open dispute, so a same-key retry minted a second
//     dispute_id and a different key opened a second dispute for the
//     same receipt. Reference/seller/gateway now persist a
//     dispute_opened record (key + bundle) before answering, carry it
//     in compaction snapshots, evict it with its receipt, and refuse a
//     duplicated dispute record at startup. (Appointments has no
//     durable state at all and refuses production posture, so there is
//     no restart state to persist into.)
//  2. A signed subscription registration carried no audience/business
//     binding, so a captured body replayed verbatim at a different
//     business (or gateway tenant) inside the freshness window and
//     returned that business's management token to the replayer. The
//     signed body now SHOULD carry audience = the business domain from
//     signed discovery; a present audience naming another business is
//     refused (invalid_subscription_signature) before challenge/state,
//     the accepted audience is stored + echoed, and stored snapshots
//     naming another business are corrupt. Absent audience remains the
//     legacy unbound form (accepted, stored/echoed null) for backward
//     compatibility — new clients must send it.
//
// Usage: node conformance/cycle23-disputes.mjs (exit 0 = green; CI runs this)
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSubscriptionRequest, generateKeyPair, verify }
  from "../sdk/typescript/src/index.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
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

// --- SDK builder: audience rides inside the signed body ----------------------
{
  const key = generateKeyPair("cycle23-sdk-1");
  const sub = buildSubscriptionRequest({
    audience: "shop.example.com",
    endpoint: "https://agent.example/events", event_types: ["receipt.*"],
    subscriber: { pseudonymous_id: "u1", platform: "cycle23" },
  }, key);
  check("sdk", "buildSubscriptionRequest carries signed audience",
    sub.audience === "shop.example.com" && verify(sub, key.public_key));
  check("sdk", "rewriting audience breaks the subscription signature",
    !verify({ ...sub, audience: "other.example.com" }, key.public_key));
}

// --- identity / signing helpers ----------------------------------------------
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const alice = {
  pseudonymous_id: "user_cycle23", platform: "cycle23-harness",
  agentKey: {
    key_id: "cycle23-key-1", algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x, status: "active",
  },
};
const signDoc = (unsigned) => ({
  ...unsigned,
  signature: {
    algorithm: "Ed25519", key_id: alice.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey)
      .toString("base64url"),
    signed_at: new Date().toISOString(),
  },
});
const ext = {
  "io.github.jingyao1991.merchant-agent-protocol.reference":
    { agent_signing_key: alice.agentKey },
};
const receiptAction = (action, receiptId, key, extra = {}) => signDoc({
  receipt_id: receiptId, idempotency_key: key, action,
  requester: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
  ...extra, extensions: ext,
});
function makeApproval(quote, capabilityId) {
  return signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "cycle23 dispute test",
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      purpose: "full_payment", valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet",
      token_reference: "tok_test_only", amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext,
  });
}
const makeSubscription = (fields) => signDoc({
  scopes: ["events.read"], event_types: ["cancellation.*"],
  subscriber: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
  nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
  extensions: ext, ...fields,
});

// --- receiver (challenge echo) ------------------------------------------------
const receiverHits = [];
const receiver = createHttpServer(async (req, res) => {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  let body = null;
  try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
  receiverHits.push({ path: req.url, body });
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(body?.event_type === "business.subscription_challenge"
    ? { challenge_nonce: body.payload.challenge_nonce } : {}));
});
const recvBase = await new Promise((r) =>
  receiver.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${receiver.address().port}`)));
const challengesAt = (path) => receiverHits.filter(
  (h) => h.path === path && h.body?.event_type === "business.subscription_challenge").length;

// --- server spawning ------------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle23-"));
const children = [];
const RATE_ENV = Object.fromEntries(
  ["QUOTE", "WRITE", "READ"].flatMap((kind) => [
    [`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${kind}_PER_MINUTE`, "10000"],
    [`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${kind}_BURST`, "10000"],
  ]));
function spawnRaw(cfg, extraEnv = {}) {
  const child = spawn(process.execPath, [join(ROOT, cfg.script)], {
    cwd: ROOT,
    env: {
      ...process.env, PORT: "0", ...RATE_ENV,
      MERCHANT_AGENT_PROTOCOL_STATE_FILE: cfg.stateFile,
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "40,80",
      ...cfg.env, ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let buf = "";
  child.stdout.on("data", (d) => { buf += d; });
  child.stderr.on("data", (d) => { buf += d; });
  return { child, output: () => buf };
}
async function waitListening(cfg, spawned) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`${cfg.label} did not start: ${spawned.output()}`)), 15000);
    const poll = setInterval(() => {
      const m = spawned.output().match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearInterval(poll); clearTimeout(timer); resolve(m[1]); }
    }, 25);
    spawned.child.on("exit", (code) => {
      clearInterval(poll); clearTimeout(timer);
      reject(new Error(`${cfg.label} exited early (${code}): ${spawned.output()}`));
    });
  });
}
async function startServer(cfg, extraEnv = {}) {
  const spawned = spawnRaw(cfg, extraEnv);
  cfg.child = spawned.child;
  cfg.base = await waitListening(cfg, spawned);
  return cfg;
}
async function killHard(cfg) {
  if (!cfg.child || cfg.child.exitCode !== null) return;
  const exited = new Promise((r) => cfg.child.on("exit", r));
  cfg.child.kill("SIGKILL");
  await Promise.race([exited, sleep(5000)]);
}
async function call(cfg, prefix, method, path, body, headers = {}) {
  const res = await fetch(cfg.base + prefix + path, {
    method, headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { ok: res.ok, status: res.status, json };
}

let slotDay = 1;
const SERVERS = [
  { label: "reference", script: "reference/typescript/src/server.ts", env: {},
    domain: "northwind-studio.example.com", prefix: "",
    capabilityId: "appointment.reserve",
    quoteBody: () => ({ capability_id: "appointment.reserve", parameters: {
      service_id: "haircut",
      starts_at: new Date(Date.UTC(2035, 2, slotDay++, 10)).toISOString(),
      party_size: 1 } }) },
  { label: "seller", script: "examples/independent-seller/server.mjs", env: {},
    domain: "marenandoak.example.com", prefix: "",
    capabilityId: "product.order",
    quoteBody: () => ({ capability_id: "product.order", parameters: {
      items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } }) },
  { label: "gateway", script: "gateway/server.mjs",
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle23-admin" },
    domain: "cycle23-a.example.com", prefix: "/brands/cycle23-a.example.com",
    capabilityId: "product.order",
    quoteBody: () => ({ capability_id: "product.order", parameters: {
      items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" } }) },
];
for (const cfg of SERVERS) cfg.stateFile = join(tmp, `${cfg.label}.jsonl`);
const gateway = SERVERS[2];
const gatewayBPrefix = "/brands/cycle23-b.example.com";

async function buy(cfg) {
  const quote = (await call(cfg, cfg.prefix, "POST",
    "/merchant-agent-protocol/actions/quote", cfg.quoteBody())).json;
  if (!quote?.quote_id) throw new Error(`${cfg.label} quote failed: ${JSON.stringify(quote)}`);
  const approval = makeApproval(quote, cfg.capabilityId);
  const ap = await call(cfg, cfg.prefix, "POST",
    "/merchant-agent-protocol/actions/approve", approval);
  if (!ap.ok) throw new Error(`${cfg.label} approve failed: ${JSON.stringify(ap.json)}`);
  const exec = await call(cfg, cfg.prefix, "POST",
    "/merchant-agent-protocol/actions/execute", {
      quote_id: quote.quote_id, approval_id: approval.approval_id,
      idempotency_key: `exec_${randomUUID()}`,
    });
  if (!exec.ok) throw new Error(`${cfg.label} execute failed: ${JSON.stringify(exec.json)}`);
  return exec.json;
}
const subscribe = (cfg, prefix, body) =>
  call(cfg, prefix, "POST", "/merchant-agent-protocol/events/subscriptions", body);
const dispute = (cfg, receiptId, key) => call(cfg, cfg.prefix, "POST",
  "/merchant-agent-protocol/actions/dispute",
  receiptAction("dispute", receiptId, key, { reason: "charged_incorrectly" }));

try {
  for (const cfg of SERVERS) await startServer(cfg);
  for (const domain of ["cycle23-a.example.com", "cycle23-b.example.com"]) {
    const res = await fetch(`${gateway.base}/admin/brands`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-admin-token": "cycle23-admin" },
      body: JSON.stringify({ domain, name: "Cycle23 Example",
        catalog: [{ sku: "serum", name: "Serum", description: "30ml.",
          price_minor: 6800, inventory: 500, tags: ["serum"] }] }),
    });
    if (!res.ok) throw new Error(`gateway onboard ${domain} failed: ${res.status}`);
  }

  // --- per-server: dispute opens + audience binding --------------------------
  for (const cfg of SERVERS) {
    const { label } = cfg;
    console.log(`\n== ${label} ==`);
    const receipt = await buy(cfg);
    cfg.receiptId = receipt.receipt_id;

    const d1 = await dispute(cfg, cfg.receiptId, "cycle23-dispute-key-1");
    check(label, "dispute opens (201 + dispute_id)",
      d1.status === 201 && Boolean(d1.json?.dispute_id), `${d1.status}`);
    cfg.disputeId = d1.json.dispute_id;
    cfg.claimMinor = d1.json.claim_amount.amount_minor;
    const dReplay = await dispute(cfg, cfg.receiptId, "cycle23-dispute-key-1");
    check(label, "same-key fresh-nonce dispute returns original bundle",
      dReplay.status === 200 && dReplay.json?.dispute_id === cfg.disputeId);
    const dSecond = await dispute(cfg, cfg.receiptId, "cycle23-dispute-key-2");
    check(label, "second dispute with new key refused",
      dSecond.status === 409 && dSecond.json?.code?.endsWith("dispute_already_open"),
      `${dSecond.status} ${dSecond.json?.code}`);
    const stateLines = readFileSync(cfg.stateFile, "utf8").trim().split("\n");
    cfg.disputeLine = stateLines.find((line) => {
      try { return JSON.parse(line).type === "dispute_opened"; } catch { return false; }
    });
    check(label, "dispute_opened record persisted before answering",
      Boolean(cfg.disputeLine) &&
      JSON.parse(cfg.disputeLine).bundle.dispute_id === cfg.disputeId);

    // Wrong / non-string audience: refused, no challenge, no state.
    const wrongPath = `/wrong-aud-${label}`;
    const wrong = await subscribe(cfg, cfg.prefix, makeSubscription({
      endpoint: `${recvBase}${wrongPath}`, audience: "other-business.example.com" }));
    check(label, "signed audience naming another business refused",
      wrong.status === 403 &&
      wrong.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature",
      `${wrong.status} ${wrong.json?.code}`);
    check(label, "wrong-audience registration never challenged",
      challengesAt(wrongPath) === 0);
    const nonString = await subscribe(cfg, cfg.prefix, makeSubscription({
      endpoint: `${recvBase}${wrongPath}`, audience: 12345 }));
    check(label, "non-string audience refused",
      nonString.status === 403 &&
      nonString.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature");

    // Correct audience: activates, stored + echoed.
    cfg.boundBody = makeSubscription({
      endpoint: `${recvBase}/bound-${label}`, audience: cfg.domain,
      expires_at: new Date(Date.now() + 86400_000).toISOString() });
    const bound = await subscribe(cfg, cfg.prefix, cfg.boundBody);
    check(label, "audience-bound registration activates and echoes audience",
      bound.status === 201 && bound.json?.status === "active" &&
      bound.json?.audience === cfg.domain, `${bound.status} ${JSON.stringify(bound.json?.audience)}`);
    cfg.subId = bound.json.subscription_id;
    cfg.subToken = bound.json.management_token;

    // Tampering audience after signing breaks the signature.
    const tampered = { ...cfg.boundBody, audience: "other-business.example.com",
      nonce: `subnonce-${randomUUID()}` };
    const tamperRes = await subscribe(cfg, cfg.prefix, tampered);
    check(label, "audience rewritten after signing refused",
      tamperRes.status === 403 &&
      tamperRes.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature");

    // Legacy unbound form still registers (backward compatibility).
    const legacy = await subscribe(cfg, cfg.prefix, makeSubscription({
      endpoint: `${recvBase}/legacy-${label}` }));
    check(label, "legacy registration without audience accepted, echoed null",
      legacy.status === 201 && legacy.json?.audience === null, `${legacy.status}`);

    // Renewals preserve the stored audience (and bulk the log so the
    // restart below really compacts into a snapshot).
    let renewOk = true; let renewDetail = "";
    for (let i = 0; i < 40; i++) {
      const r = await call(cfg, cfg.prefix, "POST",
        `/merchant-agent-protocol/events/subscriptions/${cfg.subId}/renew`,
        { expires_at: new Date(Date.now() + (i + 2) * 86400_000).toISOString() },
        { authorization: `Bearer ${cfg.subToken}` });
      if (!r.ok || r.json?.audience !== cfg.domain) {
        renewOk = false; renewDetail = `${r.status} ${JSON.stringify(r.json)}`; break; }
    }
    check(label, "renewals preserve stored audience", renewOk, renewDetail);
  }

  // --- cross-business / cross-tenant replay of bound bodies ------------------
  console.log("\n== cross-business audience replay ==");
  const challengesBefore = receiverHits.filter(
    (h) => h.body?.event_type === "business.subscription_challenge").length;
  for (const from of SERVERS) {
    for (const to of SERVERS) {
      if (to === from) continue;
      const r = await subscribe(to, to.prefix, from.boundBody);
      check("cross", `${from.label}-bound body refused at ${to.label}`,
        r.status === 403 &&
        r.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature",
        `${r.status} ${r.json?.code}`);
    }
  }
  const crossTenant = await subscribe(gateway, gatewayBPrefix, gateway.boundBody);
  check("cross", "gateway tenant-A-bound body refused at tenant B",
    crossTenant.status === 403 &&
    crossTenant.json?.code === "merchant-agent-protocol.consent.invalid_subscription_signature",
    `${crossTenant.status} ${crossTenant.json?.code}`);
  check("cross", "no cross-business replay reached endpoint challenge",
    receiverHits.filter(
      (h) => h.body?.event_type === "business.subscription_challenge").length ===
      challengesBefore);

  // --- SIGKILL restart with forced compaction --------------------------------
  for (const cfg of SERVERS) {
    const { label } = cfg;
    console.log(`\n== ${label} restart ==`);
    await killHard(cfg);
    await startServer(cfg, {
      MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES: "1",
      MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS: "0",
    });
    const lines = readFileSync(cfg.stateFile, "utf8").trim().split("\n")
      .map((line) => JSON.parse(line));
    const snapshot = lines.find((r) => r.type === "snapshot");
    check(label, "startup compaction wrote a snapshot", Boolean(snapshot));
    const snapDisputes = label === "gateway"
      ? snapshot.state.tenants.find((t) => t.domain === cfg.domain)?.disputes
      : snapshot.state.disputes;
    check(label, "snapshot carries the open dispute",
      Array.isArray(snapDisputes) && snapDisputes.some(([receiptId, entry]) =>
        receiptId === cfg.receiptId && entry.bundle.dispute_id === cfg.disputeId));
    const snapSubs = label === "gateway"
      ? snapshot.state.tenants.find((t) => t.domain === cfg.domain)?.subscriptions
      : snapshot.state.subscriptions;
    check(label, "snapshot carries stored subscription audience",
      Array.isArray(snapSubs) && snapSubs.some(([, sub]) =>
        sub.subscription_id === cfg.subId && sub.audience === cfg.domain));

    const dAfter = await dispute(cfg, cfg.receiptId, "cycle23-dispute-key-1");
    check(label, "same-key dispute after restart returns original bundle",
      dAfter.status === 200 && dAfter.json?.dispute_id === cfg.disputeId &&
      dAfter.json?.claim_amount?.amount_minor === cfg.claimMinor,
      `${dAfter.status} ${dAfter.json?.dispute_id}`);
    const dSecondAfter = await dispute(cfg, cfg.receiptId, "cycle23-dispute-key-2");
    check(label, "second dispute after restart still refused",
      dSecondAfter.status === 409 &&
      dSecondAfter.json?.code?.endsWith("dispute_already_open"),
      `${dSecondAfter.status} ${dSecondAfter.json?.code}`);

    const list = await call(cfg, cfg.prefix, "GET",
      `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`,
      undefined, { authorization: `Bearer ${cfg.subToken}` });
    const view = list.json?.subscriptions?.find((s) => s.subscription_id === cfg.subId);
    check(label, "subscription audience survives restart (list view)",
      list.ok && view?.audience === cfg.domain, JSON.stringify(view?.audience));
    const replayBound = await subscribe(cfg, cfg.prefix, cfg.boundBody);
    check(label, "bound body replay at same business is nonce replay, not a new sub",
      replayBound.status === 409 &&
      replayBound.json?.code === "merchant-agent-protocol.consent.subscription_replay",
      `${replayBound.status} ${replayBound.json?.code}`);
  }

  // --- corrupt state: duplicated dispute record fails startup ----------------
  for (const cfg of SERVERS) {
    await killHard(cfg);
    appendFileSync(cfg.stateFile, cfg.disputeLine + "\n");
    const spawned = spawnRaw(cfg);
    const outcome = await Promise.race([
      new Promise((r) => spawned.child.on("exit", (code) => r(`exit ${code}`))),
      sleep(8000).then(() => "still running"),
    ]);
    if (outcome === "still running") spawned.child.kill("SIGKILL");
    check(cfg.label, "duplicated dispute_opened record fails startup loudly",
      outcome.startsWith("exit") && outcome !== "exit 0", outcome);
  }

  console.log(`\nAll ${passed} cycle-23 dispute/audience checks passed — reference + seller + gateway.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* already dead */ }
  try { receiver.close(); } catch { /* already closed */ }
  rmSync(tmp, { recursive: true, force: true });
}
