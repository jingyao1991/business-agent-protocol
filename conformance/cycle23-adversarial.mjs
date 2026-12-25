#!/usr/bin/env node
// Cycle-23 track C: adversarial audit of grants / events / validator /
// registry / SDKs (new findings, not cycle-22 repeats; subscription
// audience + dispute persistence are track A's cycle23-disputes.mjs).
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged, nothing published/contacted. Every
// business below is a loopback stub or an in-repo server.
//
// Findings fixed and pinned here:
//  1. Registry badges were signed with the CONFIGURED key_id, not the
//     active key-file key's id: after rotation (key file active entry
//     with its own key_id) badges named a key absent from the
//     published signing_keys and no verifier could check them.
//  2. Registry discovery verification ignored signer `use` and (via
//     identity/verify.mjs + reference protocol.ts) an active key's
//     valid_until: a quote-only or expired-active signer earned a
//     listing the SDKs refuse to trust. Duplicate signing key_ids
//     (SDK-refused discovery) also listed. State-load now requires
//     badge/listing expiry agreement.
//  3. Grant sweep deleted voided payment-authorization ids with the
//     swept approval: after APPROVAL_RETENTION_MS a voided id was
//     reusable (GRANTS §3 says permanently refused), and compaction
//     persisted the loss. Consumed approvals under a still-active
//     grant were also evictable with their receipt, resetting the
//     grant's spent-cap accounting. All three servers fixed.
//  4. Subscription delete (reference + seller; gateway fixed cycle 22)
//     left pending deliveries "pending" forever, and a reference
//     in-flight attempt could overwrite the cascade's cancelled
//     snapshot with its own outcome. Delete now cancels pending
//     deliveries in the tombstone record; outcomes never overwrite a
//     cancelled delivery.
//  5. SDK grant builders hashed the caller's expires_at spelling while
//     businesses hash the normalized instant: offset/no-millis
//     expiries always failed grant_consent_invalid (TS + Python).
//  6. Validator L3/L4 and SDK status() verified each lifecycle event's
//     signature in isolation: dropped/reordered/duplicated events,
//     unbound subjects, a receipt for another quote/approval, a
//     cancellation for another receipt, and hash-matching-but-foreign
//     dispute evidence all passed. Chain + binding now checked
//     (validator eventChainIssue; TS + Python status()).
//
// Usage: node conformance/cycle23-adversarial.mjs (exit 0 = green; CI)
import { spawn, execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyDocument } from "../identity/verify.mjs";
import { validatorEventChainIssue } from "./validate.mjs";
import { createRegistry } from "../registry/server.mjs";
import {
  MerchantAgentProtocolClient, buildGrantRequest, generateKeyPair, sign as sdkSign, signingKey,
} from "../sdk/typescript/src/index.ts";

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
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
function makeIdentity(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    pseudonymous_id: id, platform: "cycle23-harness", privateKey,
    agentKey: { key_id: `${id}-key-1`, algorithm: "Ed25519",
      public_key: publicKey.export({ format: "jwk" }).x, status: "active" },
  };
}
const signWith = (identity, unsigned) => ({
  ...unsigned,
  signature: { algorithm: "Ed25519", key_id: identity.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), identity.privateKey).toString("base64url"),
    signed_at: new Date().toISOString() },
});
const ext = (identity) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference":
  { agent_signing_key: identity.agentKey } });

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle23-"));
const children = [];
const servers = [];
function spawnServer(label, script, env) {
  const child = spawn(process.execPath, [script], {
    env: { ...process.env, PORT: "0",
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "60000,60000",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP: "64",
      ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
  const ready = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    child.on("exit", (code) => reject(new Error(`${label} exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error(`${label} did not start`)), 10000).unref();
  });
  return { child, ready };
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(base + path, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = await res.json(); } catch { /* non-JSON */ }
  return { ok: res.ok, status: res.status, json };
}
const bearer = (t) => ({ authorization: `Bearer ${t}` });
function makeReceiver() {
  const hits = [];
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    let body = null;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* null */ }
    hits.push({ path: req.url, body });
    const isChallenge = body?.event_type === "business.subscription_challenge";
    res.writeHead(!isChallenge && req.url === "/always500" ? 500 : 200,
      { "content-type": "application/json" });
    res.end(JSON.stringify(body?.event_type === "business.subscription_challenge"
      ? { challenge_nonce: body.payload.challenge_nonce } : {}));
  });
  servers.push(server);
  return { server, hits };
}
const listen = (server) => new Promise((r) =>
  server.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${server.address().port}`)));
async function waitFor(fn, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { if (fn()) return; await sleep(40); }
  throw new Error(`timeout waiting for ${what}`);
}

try {
  // --- 1. identity verifier: active valid_until -------------------------
  {
    const biz = makeIdentity("biz");
    const doc = signWith(biz, { updated_at: "2026-12-25T00:00:00.000Z", hello: "world" });
    const entry = (extra) => [{ key_id: biz.agentKey.key_id, algorithm: "Ed25519",
      public_key: biz.agentKey.public_key, status: "active", ...extra }];
    check("identity", "active key inside valid_until verifies",
      verifyDocument(doc, entry({ valid_until: "2027-01-01T00:00:00.000Z" })));
    check("identity", "active key past valid_until (body time) refused",
      !verifyDocument(doc, entry({ valid_until: "2026-12-01T00:00:00.000Z" })));
    check("identity", "active key with unparseable valid_until refused",
      !verifyDocument(doc, entry({ valid_until: "not-a-date" })));
  }

  // --- 2. validator event chain ------------------------------------------
  {
    const receiptId = randomUUID();
    const mk = (seq, prev, extra = {}) => {
      const e = { event_id: randomUUID(), event_type: "receipt.issued",
        occurred_at: new Date().toISOString(), sequence: seq,
        subject: { receipt_id: receiptId, business: { domain: "shop.example" } },
        previous_event_hash: prev, payload: {}, ...extra };
      e.event_hash = sha256Hash(e);
      return e;
    };
    const e1 = mk(3, null); const e2 = mk(5, e1.event_hash); const e3 = mk(6, e2.event_hash);
    check("validator", "intact chain passes",
      validatorEventChainIssue([e1, e2, e3], receiptId, "shop.example") === null);
    check("validator", "dropped middle event breaks chain",
      validatorEventChainIssue([e1, e3], receiptId, "shop.example") !== null);
    check("validator", "reordered events break chain",
      validatorEventChainIssue([e2, e1], receiptId, "shop.example") !== null);
    check("validator", "duplicated event breaks chain",
      validatorEventChainIssue([e1, e1], receiptId, "shop.example") !== null);
    const foreign = mk(7, e3.event_hash,
      { subject: { receipt_id: randomUUID(), business: { domain: "shop.example" } } });
    check("validator", "foreign-receipt subject breaks chain",
      validatorEventChainIssue([e1, e2, e3, foreign], receiptId, "shop.example") !== null);
    const tampered = { ...e2, payload: { forged: true } };
    check("validator", "tampered payload breaks event_hash",
      validatorEventChainIssue([e1, tampered], receiptId, "shop.example") !== null);
  }

  // --- 3. registry: badge key_id, signer use, duplicate keys, expiry ----
  {
    const biz = makeIdentity("shop");
    let discoveryMutator = () => {};
    const stub = createHttpServer((req, res) => {
      const send = (obj) => { res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(obj)); };
      if (req.url === "/.well-known/merchant-agent-protocol.json") {
        const doc = { merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
          environment: "test",
          business: { domain: "shop.example.com", legal_name: "Shop LLC" },
          signing_keys: [{ ...biz.agentKey }],
          endpoints: { capabilities: "https://shop.example.com/merchant-agent-protocol/capabilities",
            actions: "https://shop.example.com/merchant-agent-protocol/actions" },
          updated_at: new Date().toISOString() };
        discoveryMutator(doc);
        return send(signWith(biz, doc));
      }
      return send({ capabilities: [] });
    });
    servers.push(stub);
    const stubBase = await listen(stub);
    const validatorStub = join(tmp, "fake-validator.mjs");
    writeFileSync(validatorStub, `console.log(JSON.stringify({
      passed: 1, total: 1, achieved: "L1", business_domain: "shop.example.com",
      environment: "test", ssrf_guard: "loopback",
      mutating_probes: "refused", quote_probes: "refused", results: [] }));\n`);
    // Key file whose active entry carries its own id (rotation shape);
    // no keyId option, so the configured default differs.
    const { privateKey: regPriv, publicKey: regPub } = generateKeyPairSync("ed25519");
    const keyFile = join(tmp, "registry-keys.json");
    writeFileSync(keyFile, JSON.stringify({ version: 1, keys: [{
      key_id: "file-key-9", algorithm: "Ed25519", status: "active",
      public_key: regPub.export({ format: "jwk" }).x,
      private_key_pem: regPriv.export({ format: "pem", type: "pkcs8" }),
    }] }), { mode: 0o600 });
    const registry = createRegistry({ allowLocalBaseUrls: true, seedFile: "none",
      keyFile, validatorPath: validatorStub });
    servers.push(registry.server);
    const regBase = await listen(registry.server);
    const submit = () => call(regBase, "POST", "/listings",
      { domain: "shop.example.com", base_url: stubBase });

    discoveryMutator = (d) => { d.signing_keys[0].use = "receipt"; };
    let r = await submit();
    check("registry", "quote/receipt-only signer cannot mint discovery listing",
      r.status === 422 && r.json?.error === "discovery_signature_invalid", JSON.stringify(r.json));
    discoveryMutator = (d) => { d.signing_keys.push({ ...biz.agentKey, key_id: "other-1" },
      { ...biz.agentKey, key_id: "other-1" }); };
    r = await submit();
    check("registry", "duplicate signing key_ids refused",
      r.status === 422, JSON.stringify(r.json));
    discoveryMutator = (d) => {
      d.signing_keys[0].valid_until = new Date(Date.now() - 86400_000).toISOString(); };
    r = await submit();
    check("registry", "expired-active discovery signer refused",
      r.status === 422 && r.json?.error === "discovery_signature_invalid", JSON.stringify(r.json));
    discoveryMutator = () => {};
    r = await submit();
    const badge = r.json?.badge;
    check("registry", "clean discovery lists; badge signed under active key-file id",
      r.status === 201 && badge?.signature?.key_id === "file-key-9", JSON.stringify(r.json).slice(0, 300));
    const { signature, ...unsignedBadge } = badge ?? {};
    const badgeVerifies = signature && verify(null,
      Buffer.from(canonical(unsignedBadge), "utf8"),
      createPublicKey({ key: { kty: "OKP", crv: "Ed25519",
        x: regPub.export({ format: "jwk" }).x }, format: "jwk" }),
      Buffer.from(signature.value, "base64url"));
    check("registry", "badge signature verifies against published key", Boolean(badgeVerifies));
    registry.server.close();
  }

  // --- 4. reference: grant builder normalization, void permanence,
  //        delete cancels pending ---------------------------------------
  const alice = makeIdentity("user_alice_c23");
  const receiver = makeReceiver();
  const recvBase = await listen(receiver.server);
  const ref = spawnServer("reference", join(ROOT, "reference/typescript/src/server.ts"), {
    MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "4000",
    MERCHANT_AGENT_PROTOCOL_APPROVAL_RETENTION_MS: "0",
    MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS: "400",
  });
  const base = await ref.ready;
  const discovery = (await call(base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  const domain = discovery.business.domain;
  let slotDay = 3;
  const quote = async () => {
    const q = (await call(base, "POST", "/merchant-agent-protocol/actions/quote", {
      capability_id: "appointment.reserve",
      parameters: { service_id: "haircut",
        starts_at: new Date(Date.UTC(2032, 0, slotDay++, 10)).toISOString(), party_size: 1 },
    })).json;
    if (!q?.quote_id) throw new Error(`quote failed: ${JSON.stringify(q)}`);
    return q;
  };
  const approvalFor = (q, { grantId, authorizationId } = {}) => signWith(alice, {
    approval_id: randomUUID(), quote_id: q.quote_id, capability_id: "appointment.reserve",
    ...(grantId ? { grant_id: grantId } : {}),
    business: q.business, commitment_hash: q.commitment_hash,
    approver: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
    approved_at: new Date().toISOString(), expires_at: q.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: q.payment.amount_cap,
      data_fields_consented: (q.data_required ?? []).map((d) => d.field), purpose: "cycle23" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: authorizationId ?? `auth_${randomUUID()}`,
      quote_id: q.quote_id, business: q.business,
      payer: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      purpose: "full_payment", valid_until: q.expires_at, method: "card_wallet",
      provider: "test-wallet", token_reference: "tok_test_only",
      amount_cap: q.payment.amount_cap, commitment_hash: q.commitment_hash,
      status: "authorized", ...(grantId ? { grant_id: grantId } : {}),
    },
    extensions: ext(alice),
  });
  const receiptAction = (action, receiptId) => signWith(alice, {
    receipt_id: receiptId, idempotency_key: `${action}_${randomUUID()}`, action,
    requester: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext(alice),
  });
  const subscribe = (endpoint, grantId) => call(base, "POST",
    "/merchant-agent-protocol/events/subscriptions", signWith(alice, {
      endpoint, event_types: ["cancellation.*"], scopes: ["events.read"],
      subscriber: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      ...(grantId ? { grant_id: grantId } : {}),
      audience: domain,
      nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
      extensions: ext(alice),
    }));

  {
    // Offset + no-millis expiry spelling (TS builder).
    const expiry = new Date(Date.now() + 7 * 86400_000);
    const offsetSpelling = expiry.toISOString().replace(/\.\d{3}Z$/, "+00:00");
    const tsKey = generateKeyPair("alice-ts-key");
    // Bind the SDK key to alice's identity fields via a fresh grantor:
    const body = buildGrantRequest({
      grantor: { pseudonymous_id: "user_ts_builder", platform: "cycle23-harness" },
      business: { domain, legal_name: discovery.business.legal_name },
      scopes: ["events.read"], purpose: "builder normalization",
      expires_at: offsetSpelling,
    }, tsKey);
    const r = await call(base, "POST", "/merchant-agent-protocol/grants", body);
    check("sdk-ts", "grant builder offset expiry accepted (terms_hash normalized)",
      r.status === 201, JSON.stringify(r.json).slice(0, 200));
    // Python builder, same spelling class.
    const pyBody = JSON.parse(execFileSync("python3", ["-c", `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(ROOT, "sdk/python/src"))})
from merchant_agent_protocol import Ed25519KeyPair, build_grant_request
kp = Ed25519KeyPair.generate()
print(json.dumps(build_grant_request({
  "grantor": {"pseudonymous_id": "user_py_builder", "platform": "cycle23-harness"},
  "business": {"domain": ${JSON.stringify(domain)},
               "legal_name": ${JSON.stringify(discovery.business.legal_name)}},
  "scopes": ["events.read"], "purpose": "builder normalization",
  "expires_at": ${JSON.stringify(offsetSpelling)},
}, kp, "py-key-1")))`], { encoding: "utf8" }));
    const rp = await call(base, "POST", "/merchant-agent-protocol/grants", pyBody);
    check("sdk-py", "grant builder offset expiry accepted (terms_hash normalized)",
      rp.status === 201, JSON.stringify(rp.json).slice(0, 200));
  }

  {
    const q0 = await quote();
    const price = q0.price;
    const dataFields = (q0.data_required ?? []).map((d) => d.field);
    const grantTerms = {
      business: { domain, legal_name: discovery.business.legal_name },
      grantor: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      scopes: ["bookings.create", "events.read", "payments.authorize"],
      capability_ids: ["appointment.reserve"], data_fields: dataFields,
      spending_cap: { amount_minor: price.amount_minor * 3, currency: price.currency },
      purpose: "cycle23 void permanence",
      expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
    };
    const grantReq = signWith(alice, {
      ...grantTerms,
      consent: { method: "explicit_confirmation", consented_at: new Date().toISOString(),
        terms_hash: sha256Hash(grantTerms) },
      nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
      extensions: ext(alice),
    });
    let r = await call(base, "POST", "/merchant-agent-protocol/grants", grantReq);
    if (r.status !== 201) throw new Error(`grant failed: ${JSON.stringify(r.json)}`);
    const grantId = r.json.grant.grant_id;
    const grantToken = r.json.management_token;

    const deadSub = await subscribe(`${recvBase}/always500`, grantId);
    if (deadSub.status !== 201) throw new Error(`sub failed: ${JSON.stringify(deadSub.json)}`);
    // Execute + cancel to create a pending (failing) delivery.
    const q1 = await quote();
    const a1 = approvalFor(q1, { grantId });
    r = await call(base, "POST", "/merchant-agent-protocol/actions/approve", a1);
    if (!r.ok) throw new Error(`approve1 failed: ${JSON.stringify(r.json)}`);
    r = await call(base, "POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: q1.quote_id, approval_id: a1.approval_id, idempotency_key: `exec_${randomUUID()}` });
    if (!r.ok) throw new Error(`execute failed: ${JSON.stringify(r.json)}`);
    const receipt1 = r.json.receipt_id;
    r = await call(base, "POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction("cancel", receipt1));
    if (!r.ok) throw new Error(`cancel failed: ${JSON.stringify(r.json)}`);
    await waitFor(() => receiver.hits.some((h) => h.path === "/always500" &&
      h.body?.event_type === "cancellation.completed"), "pending delivery attempt");

    // Pending bound approval whose authorization the cascade voids.
    const q2 = await quote();
    const voidedAuthId = `auth_${randomUUID()}`;
    const a2 = approvalFor(q2, { grantId, authorizationId: voidedAuthId });
    r = await call(base, "POST", "/merchant-agent-protocol/actions/approve", a2);
    if (!r.ok) throw new Error(`approve2 failed: ${JSON.stringify(r.json)}`);
    r = await call(base, "POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
      { reason: "cycle23" }, bearer(grantToken));
    check("grants", "cascade voids authorization + cancels pending delivery",
      r.ok && r.json.cascade.payment_authorizations_voided.includes(voidedAuthId) &&
      r.json.cascade.pending_deliveries_cancelled.length >= 1, JSON.stringify(r.json.cascade));

    // Let the invalidated approval expire and be swept (retention 0,
    // quote TTL 4s, sweep interval 400ms), then reuse the voided id.
    await sleep(5200);
    await quote(); // opportunistic sweep trigger
    const q3 = await quote();
    r = await call(base, "POST", "/merchant-agent-protocol/actions/approve",
      approvalFor(q3, { authorizationId: voidedAuthId }));
    check("grants", "voided authorization id still refused after approval sweep",
      r.status === 402 && r.json?.code === "merchant-agent-protocol.payment.payment_authorization_voided",
      JSON.stringify(r.json));
  }

  {
    // Delete cancels pending deliveries (reference).
    const sub = await subscribe(`${recvBase}/always500`);
    if (sub.status !== 201) throw new Error(`sub2 failed: ${JSON.stringify(sub.json)}`);
    const q = await quote();
    const a = approvalFor(q);
    let r = await call(base, "POST", "/merchant-agent-protocol/actions/approve", a);
    if (!r.ok) throw new Error(`approve3 failed: ${JSON.stringify(r.json)}`);
    r = await call(base, "POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: q.quote_id, approval_id: a.approval_id, idempotency_key: `exec_${randomUUID()}` });
    const receiptId = r.json.receipt_id;
    const hitsBefore = receiver.hits.filter((h) => h.path === "/always500").length;
    r = await call(base, "POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction("cancel", receiptId));
    if (!r.ok) throw new Error(`cancel2 failed: ${JSON.stringify(r.json)}`);
    await waitFor(() => receiver.hits.filter((h) => h.path === "/always500").length > hitsBefore,
      "second pending delivery attempt");
    r = await call(base, "DELETE",
      `/merchant-agent-protocol/events/subscriptions/${sub.json.subscription_id}`,
      undefined, bearer(sub.json.management_token));
    if (!r.ok) throw new Error(`delete failed: ${JSON.stringify(r.json)}`);
    const listPath = `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
    r = await call(base, "GET", listPath, undefined, bearer(sub.json.management_token));
    const view = r.json.subscriptions.find((s) => s.subscription_id === sub.json.subscription_id);
    check("events", "reference delete cancels pending deliveries (not pending forever)",
      view?.status === "deleted" && view.delivery_counts.pending === 0 &&
      view.delivery_counts.cancelled >= 1, JSON.stringify(view?.delivery_counts));
  }
  ref.child.kill("SIGKILL");

  // --- 5. seller delete cancels pending -----------------------------------
  {
    const seller = spawnServer("seller", join(ROOT, "examples/independent-seller/server.mjs"), {});
    const sBase = await seller.ready;
    const sDisc = (await call(sBase, "GET", "/.well-known/merchant-agent-protocol.json")).json;
    const sub = await call(sBase, "POST", "/merchant-agent-protocol/events/subscriptions",
      signWith(alice, {
        endpoint: `${recvBase}/always500`, event_types: ["cancellation.*"],
        scopes: ["events.read"],
        subscriber: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
        audience: sDisc.business.domain,
        nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
        extensions: ext(alice),
      }));
    if (sub.status !== 201) throw new Error(`seller sub failed: ${JSON.stringify(sub.json)}`);
    const q = (await call(sBase, "POST", "/merchant-agent-protocol/actions/quote", {
      capability_id: "product.order",
      parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" },
    })).json;
    const a = signWith(alice, {
      approval_id: randomUUID(), quote_id: q.quote_id, capability_id: "product.order",
      business: q.business, commitment_hash: q.commitment_hash,
      approver: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      approved_at: new Date().toISOString(), expires_at: q.expires_at, single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: q.payment.amount_cap,
        data_fields_consented: (q.data_required ?? []).map((d) => d.field), purpose: "cycle23" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`, quote_id: q.quote_id, business: q.business,
        payer: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
        purpose: q.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment",
        valid_until: q.expires_at, method: "card_wallet", provider: "test-wallet",
        token_reference: "tok_test_only", amount_cap: q.payment.amount_cap,
        commitment_hash: q.commitment_hash, status: "authorized",
      },
      extensions: ext(alice),
    });
    let r = await call(sBase, "POST", "/merchant-agent-protocol/actions/approve", a);
    if (!r.ok) throw new Error(`seller approve failed: ${JSON.stringify(r.json)}`);
    r = await call(sBase, "POST", "/merchant-agent-protocol/actions/execute",
      { quote_id: q.quote_id, approval_id: a.approval_id, idempotency_key: `exec_${randomUUID()}` });
    if (!r.ok) throw new Error(`seller execute failed: ${JSON.stringify(r.json)}`);
    const hitsBefore = receiver.hits.filter((h) => h.path === "/always500").length;
    r = await call(sBase, "POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction("cancel", r.json.receipt_id));
    if (!r.ok) throw new Error(`seller cancel failed: ${JSON.stringify(r.json)}`);
    await waitFor(() => receiver.hits.filter((h) => h.path === "/always500").length > hitsBefore,
      "seller pending delivery attempt");
    r = await call(sBase, "DELETE",
      `/merchant-agent-protocol/events/subscriptions/${sub.json.subscription_id}`,
      undefined, bearer(sub.json.management_token));
    if (!r.ok) throw new Error(`seller delete failed: ${JSON.stringify(r.json)}`);
    const listPath = `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
    r = await call(sBase, "GET", listPath, undefined, bearer(sub.json.management_token));
    const view = r.json.subscriptions.find((s) => s.subscription_id === sub.json.subscription_id);
    check("events", "seller delete cancels pending deliveries (not pending forever)",
      view?.status === "deleted" && view.delivery_counts.pending === 0 &&
      view.delivery_counts.cancelled >= 1, JSON.stringify(view?.delivery_counts));
    seller.child.kill("SIGKILL");
  }

  // --- 6. SDK status() chain ----------------------------------------------
  {
    const bizKey = generateKeyPair("stub-biz-1");
    const receiptId = randomUUID();
    const mkEvent = (seq, prev, subject) => {
      const e = { event_id: randomUUID(), event_type: "receipt.issued",
        occurred_at: new Date().toISOString(), sequence: seq,
        subject: subject ?? { receipt_id: receiptId, business: { domain: "stub.example" } },
        previous_event_hash: prev, payload: {}, protocol_version: "0.1" };
      e.event_hash = sha256Hash(e);
      return sdkSign(e, bizKey);
    };
    const e1 = mkEvent(1, null);
    const e2 = mkEvent(2, e1.event_hash);
    const e3 = mkEvent(3, e2.event_hash);
    let events = [e1, e2, e3];
    let stubBase = "";
    const stub = createHttpServer((req, res) => {
      const send = (obj) => { res.writeHead(200, { "content-type": "application/json",
        "merchant-agent-protocol-protocol-version": "0.1" }); res.end(JSON.stringify(obj)); };
      if (req.url === "/.well-known/merchant-agent-protocol.json") {
        return send(sdkSign({
          merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
          environment: "test",
          business: { legal_name: "Stub LLC", display_name: "Stub", domain: "stub.example" },
          signing_keys: [signingKey(bizKey)],
          endpoints: { capabilities: `${stubBase}/merchant-agent-protocol/capabilities`,
            actions: `${stubBase}/merchant-agent-protocol/actions` },
          supported_action_types: ["order"], conformance_level: "L4",
          policies: { data_use_url: "https://stub.example/data-use" },
          human_fallback: { url: "https://stub.example/book" },
          updated_at: new Date().toISOString(),
        }, bizKey));
      }
      if (req.url.startsWith("/merchant-agent-protocol/actions/status/")) {
        return send({ receipt_id: receiptId, status: "completed", lifecycle_events: events });
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end("{}");
    });
    servers.push(stub);
    stubBase = await listen(stub);
    const client = new MerchantAgentProtocolClient({ baseUrl: stubBase });
    const okStatus = await client.status(receiptId);
    check("sdk-ts", "status accepts intact signed event chain",
      okStatus.lifecycle_events.length === 3);
    for (const [name, variant] of [
      ["dropped middle event", [e1, e3]],
      ["reordered events", [e2, e1, e3]],
      ["duplicated event", [e1, e2, e2]],
      ["subject-less event", [e1, mkEvent(2, e1.event_hash, { business: { domain: "stub.example" } })]],
    ]) {
      events = variant;
      let refused = false;
      try { await client.status(receiptId); } catch { refused = true; }
      check("sdk-ts", `status refuses ${name}`, refused);
    }
    stub.close();
  }

  console.log(`\nAll ${passed} cycle-23 adversarial checks passed.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* dead */ }
  for (const s of servers) try { s.close(); } catch { /* closed */ }
  rmSync(tmp, { recursive: true, force: true });
}
