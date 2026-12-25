#!/usr/bin/env node
// Merchant Agent Protocol adversarial / robustness harness.
// Zero dependencies: Node.js builtins only. Independent implementation of
// the checking side (canonical JSON + Ed25519 verification re-implemented
// here, as in validate.mjs) so a pass means the wire protocol held up,
// not that two copies of the same code agree.
//
// This is the hostile counterpart to validate.mjs: instead of asking
// "does it do what it claims on the happy path?", it attacks a business
// endpoint — replay, approval reuse, quote tampering, expiry, wrong
// approver, double execution, idempotency-key abuse, double cancel,
// oversized/malformed/missing-field bodies, unknown capabilities, data
// over-collection, forged lifecycle events — and requires every attack to
// be rejected safely with a taxonomy error (schemas/error.schema.json)
// and without state corruption (no extra orders/receipts, inventory and
// booked slots exactly as the legitimate flow left them).
//
// Usage:
//   node adversarial.mjs <base-url> [--json]
//   node adversarial.mjs --self-test [--json]
//       Spawn the reference server, independent-seller example, and hosted
//       gateway (with an onboarded brand tenant) on
//       ephemeral ports (plus short-quote-TTL instances for the expiry
//       attacks) and attack all three. This is what CI runs.
//   node adversarial.mjs --target reference|seller|gateway [--json]
//       gateway: spawn the hosted gateway, onboard a beauty brand tenant,
//       and attack its per-brand endpoint (/brands/<domain>).
//
// Against an external base URL the expired-quote attacks are skipped
// (quote TTL is server-chosen and usually minutes); everything else runs.
// WARNING: like the validator, this creates and cancels real example
// orders/bookings. Run it against sandboxes, not production endpoints.
//
// Exit code: 0 if every non-skipped check passes, else 1 (2 on usage).
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createServer as createNetServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");

const argv = process.argv.slice(2);
const asJson = argv.includes("--json");
const selfTest = argv.includes("--self-test");
const targetIdx = argv.indexOf("--target");
const targetName = targetIdx >= 0 ? argv[targetIdx + 1] : null;
const baseArg = argv.find((a, i) => !a.startsWith("--") && (targetIdx < 0 || i !== targetIdx + 1))?.replace(/\/$/, "");
if (!selfTest && !targetName && !baseArg) {
  console.error("usage: node adversarial.mjs <base-url> [--allow-production-probes=<exact-host>] | --self-test | --target reference|seller|gateway [--json]");
  process.exit(2);
}
// Test-mode gate (KNOWN-ISSUES #7): this harness mutates state. External
// non-loopback targets require an explicit override naming the exact host;
// self-test/target modes only attack locally spawned loopback servers.
if (baseArg && !selfTest && !targetName) {
  let host = "";
  try { host = new URL(baseArg).hostname.toLowerCase(); } catch { console.error("invalid base URL"); process.exit(2); }
  const loopback = host === "localhost" || host === "127.0.0.1" || host === "::1"; // exact only (cycle 23)
  const override = argv.find((a) => a.startsWith("--allow-production-probes="))?.slice(25).toLowerCase();
  if (!loopback && override !== host) {
    console.error(`refusing mutating adversarial probes against non-loopback host ${host}; pass --allow-production-probes=${host} only for a sandbox you own`);
    process.exit(2);
  }
  if (!loopback) console.error(`WARNING: production-probe override accepted for ${host}; adversarial harness will create/cancel state`);
}

const ERROR_CATEGORIES = new Set([
  "validation", "consent", "payment", "capacity",
  "policy", "transient", "business_fault", "agent_fault",
]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const clone = (v) => JSON.parse(JSON.stringify(v));

// --- independent canonical JSON / hashing / signatures ---------------------
// Merchant Agent Protocol canonical form (spec/CANONICALIZATION.md): RFC 8785 (JCS) restricted
// to the signed-object subset — sorted keys, no whitespace, integers only.
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
const commitmentHash = (quote) => {
  const { signature, commitment_hash, ...rest } = quote ?? {};
  return { algorithm: "sha-256", value: sha256Hex(rest) };
};
const hashesEqual = (a, b) =>
  Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);
function verifyDoc(doc, publicKeyB64Url) {
  const sig = doc?.signature;
  if (!sig?.value || sig.algorithm !== "Ed25519" || typeof sig.key_id !== "string") return false;
  const { signature, ...unsigned } = doc;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key, Buffer.from(sig.value, "base64url"));
  } catch { return false; }
}
// Signing-key status policy (schemas/discovery.schema.json,
// docs/KEY-CUSTODY.md): live documents (discovery, quote) must be
// signed by a published, *active* key matching signature.key_id --
// not merely the first active key, and never a pending/retiring/
// retired/revoked one. Archival documents (receipt, lifecycle event)
// may verify under retiring/retired keys signed at or before
// valid_until, or a revoked key signed strictly before revoked_at
// (revoked without revoked_at verifies nothing).

// Governing timestamp for key-status policy: the SIGNED body timestamp,
// never signature.signed_at (unauthenticated, inside the removed object;
// KNOWN-ISSUES #5, cycle 19). Fail closed (NaN) when absent.
function governingMs(doc) {
  for (const f of ["updated_at","issued_at","executed_at","occurred_at","approved_at"]) {
    if (typeof doc?.[f] === "string") return Date.parse(doc[f]);
  }
  return Number.NaN;
}

function keyUsableFor(key, doc, kind) {
  const signedMs = governingMs(doc);
  if (key?.valid_from !== undefined) { const fromMs = Date.parse(key.valid_from); if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) return false; }
  switch (key?.status) {
    case "active": return true;
    case "retiring":
    case "retired": {
      if (kind !== "archival") return false;
      if (key.valid_until === undefined) return true;
      const untilMs = Date.parse(key.valid_until);
      return !Number.isNaN(untilMs) && !Number.isNaN(signedMs) && signedMs <= untilMs;
    }
    case "revoked": {
      if (kind !== "archival" || !key.revoked_at) return false;
      const revokedMs = Date.parse(key.revoked_at);
      return !Number.isNaN(revokedMs) && !Number.isNaN(signedMs) && signedMs < revokedMs;
    }
    default: return false; // pending or unknown: never
  }
}
function verifyBusinessDoc(signingKeys, doc, purpose, archival = false) {
  const matches = (signingKeys ?? []).filter((k) => k.key_id === doc?.signature?.key_id);
  if (matches.length !== 1) return false; // unpublished or ambiguous key_id
  const key = matches[0];
  // Key-use split (cycle 23): published use must permit this class.
  if (key.use !== undefined && key.use !== purpose) return false;
  return key.algorithm === "Ed25519" &&
    keyUsableFor(key, doc, archival ? "archival" : "live") &&
    verifyDoc(doc, key.public_key ?? "");
}
function makeSigner(keyId) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const public_key = publicKey.export({ format: "jwk" }).x;
  return {
    key_id: keyId,
    public_key,
    signDoc(doc) {
      const { signature, ...unsigned } = doc;
      return {
        ...unsigned,
        signature: {
          algorithm: "Ed25519",
          key_id: keyId,
          value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
          signed_at: new Date().toISOString(),
        },
      };
    },
  };
}

// --- per-target attack run ---------------------------------------------------
async function attackTarget(label, base, { expiryBase = null } = {}) {
  const results = []; // {name, pass, detail, skipped?}
  const check = (name, pass, detail = "") => {
    results.push({ name, pass: Boolean(pass), detail: String(detail ?? "") });
    return Boolean(pass);
  };
  const skip = (name, detail) => results.push({ name, pass: true, skipped: true, detail });

  async function call(method, path, body, rawBody) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json" },
      body: rawBody !== undefined ? rawBody : body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { status: res.status, ok: res.ok, json };
  }
  const isTaxonomyError = (r) =>
    r.json && ERROR_CATEGORIES.has(r.json.category) &&
    typeof r.json.code === "string" && r.json.code.startsWith(`merchant-agent-protocol.${r.json.category}.`) &&
    typeof r.json.message === "string" && typeof r.json.retryable === "boolean" &&
    typeof r.json.occurred_at === "string";
  // An attack is safely rejected iff: HTTP 4xx (never 5xx, never 2xx) with
  // a schema-shaped taxonomy error. Optionally pin the category.
  const expectReject = (name, r, category) =>
    check(name,
      !r.ok && r.status >= 400 && r.status < 500 && isTaxonomyError(r) &&
        (category === undefined || r.json.category === category),
      `${r.status} ${r.json?.code ?? JSON.stringify(r.json)?.slice(0, 80) ?? ""}`);

  // ---- discovery / capability / baseline parameters -------------------------
  const disc = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const d = disc.json ?? {};
  const signingKeys = d.signing_keys ?? [];
  check("setup: signed discovery verifies against published, active signer key",
    disc.ok && verifyBusinessDoc(signingKeys, d, "discovery"), d.business?.domain ?? "");
  const pathOf = (u) => { try { return new URL(u).pathname.replace(/\/$/, ""); } catch { return ""; } };
  const capabilitiesPath = pathOf(d.endpoints?.capabilities) || "/merchant-agent-protocol/capabilities";
  const actionsPath = pathOf(d.endpoints?.actions) || "/merchant-agent-protocol/actions";
  const caps = (await call("GET", capabilitiesPath)).json?.capabilities ?? [];
  const cap = caps.find((c) => c.action_type === "reserve" && c.approval_requirement === "user_approval")
    ?? caps.find((c) => c.action_type === "order" && c.approval_requirement === "user_approval")
    ?? caps.find((c) => c.approval_requirement === "user_approval") ?? {};
  check("setup: transactable capability found", Boolean(cap.capability_id), cap.capability_id ?? "");
  const exampleInput = cap.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.example_input ?? {};
  const isSeller = Array.isArray(exampleInput.items);
  const freshParams = () => {
    const p = clone(exampleInput);
    if ("starts_at" in p) p.starts_at = new Date(Date.now() + (30 + Math.random() * 300) * 86400_000).toISOString();
    return p;
  };

  // Inventory snapshot (seller example exposes it; reference does not).
  const inventoryOf = async () => {
    const r = await call("GET", "/api/products");
    if (!r.ok || !Array.isArray(r.json?.products)) return null;
    return Object.fromEntries(r.json.products.map((p) => [p.sku, p.inventory_available]));
  };
  const inventoryBefore = await inventoryOf();
  const sku = isSeller ? exampleInput.items[0]?.sku : null;

  const agent = makeSigner("adversarial-agent-1");
  const attacker = makeSigner("adversarial-attacker-1");
  const approver = { type: "user", pseudonymous_id: `victim_${randomUUID().slice(0, 8)}`, platform: "adversarial-harness" };

  const receiptsCreated = new Set(); // distinct receipt_ids from successful executes
  let legitimateOrders = 0;
  const noteExecute = (r) => { if (r.ok && r.json?.receipt_id) receiptsCreated.add(r.json.receipt_id); return r; };

  async function freshQuote(params = freshParams()) {
    const r = await call("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters: params });
    if (!r.ok) throw new Error(`quote failed: ${r.status} ${JSON.stringify(r.json)}`);
    return r.json;
  }
  const paymentPurpose = (quote) =>
    quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
      ? "deposit" : "full_payment";
  function buildApproval(quote, mutate, signer = agent) {
    const approval = {
      approval_id: randomUUID(),
      quote_id: quote.quote_id,
      capability_id: cap.capability_id,
      business: clone(quote.business),
      commitment_hash: clone(quote.commitment_hash),
      approver: clone(approver),
      approved_at: new Date().toISOString(),
      expires_at: quote.expires_at,
      single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: clone(quote.payment.amount_cap), data_fields_consented: ["user.pseudonymous_id"], purpose: "adversarial harness" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        quote_id: quote.quote_id, business: clone(quote.business),
        payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
        purpose: paymentPurpose(quote), valid_until: quote.expires_at,
        method: "card_wallet",
        provider: "adversarial-harness",
        token_reference: "tok_test_adversarial_only",
        amount_cap: clone(quote.payment.amount_cap),
        commitment_hash: clone(quote.commitment_hash),
        status: "authorized",
      },
      extensions: {
        "io.github.jingyao1991.merchant-agent-protocol.reference": {
          agent_signing_key: { key_id: signer.key_id, algorithm: "Ed25519", public_key: signer.public_key, status: "active" },
        },
      },
    };
    if (mutate) mutate(approval);
    return signer.signDoc(approval);
  }
  const approve = (approval) => call("POST", `${actionsPath}/approve`, approval);
  const execute = (quote, approval, key = `adv_${randomUUID()}`) =>
    call("POST", `${actionsPath}/execute`, { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: key }).then(noteExecute);
  // Signed ownership proof: same agent key + approver as the approval.
  const receiptAction = (action, receiptId, key, signer = agent, extra = {}) =>
    signer.signDoc({
      receipt_id: receiptId, idempotency_key: key, action,
      requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
      ...extra,
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: signer.key_id, algorithm: "Ed25519", public_key: signer.public_key, status: "active" },
      } },
    });
  const cancel = (receiptId, key = `adv_cancel_${randomUUID()}`) =>
    call("POST", `${actionsPath}/cancel`, receiptAction("cancel", receiptId, key));
  const dispute = (receiptId, extra = {}) =>
    call("POST", `${actionsPath}/dispute`,
      receiptAction("dispute", receiptId, `adv_dispute_${randomUUID()}`, agent, extra));
  const status = (receiptId) => call("GET", `${actionsPath}/status/${receiptId}`);

  // ---- baseline legitimate order ---------------------------------------------
  const baselineParams = freshParams();
  const q1 = await freshQuote(baselineParams);
  const a1 = buildApproval(q1);
  check("setup: baseline approval accepted", (await approve(a1)).ok);
  const execKey1 = `adv_${randomUUID()}`;
  const e1 = await execute(q1, a1, execKey1);
  legitimateOrders++;
  check("setup: baseline execute succeeds, receipt verifies",
    e1.ok && e1.json?.status === "completed" && verifyBusinessDoc(signingKeys, e1.json, "receipt", true), e1.json?.receipt_id ?? "");
  const receipt1 = e1.json;
  const eventsBefore = (await status(receipt1.receipt_id)).json?.lifecycle_events ?? [];

  // ---- quote tampering (client-side verification + server rejection) ----------
  const tamperedPrice = clone(q1);
  tamperedPrice.price = { amount_minor: 1, currency: q1.price.currency };
  if (tamperedPrice.line_items?.[0]) tamperedPrice.line_items[0].amount = { amount_minor: 1, currency: q1.price.currency };
  check("quote tamper (price): signature verification fails client-side", !verifyBusinessDoc(signingKeys, tamperedPrice, "quote"));
  check("quote tamper (price): commitment_hash no longer recomputes",
    !hashesEqual(tamperedPrice.commitment_hash, commitmentHash(tamperedPrice)));
  const tamperedHash = clone(q1);
  tamperedHash.commitment_hash = { algorithm: "sha-256", value: "f".repeat(64) };
  check("quote tamper (commitment_hash): signature verification fails client-side", !verifyBusinessDoc(signingKeys, tamperedHash, "quote"));
  const tamperedSig = clone(q1);
  tamperedSig.signature = { ...q1.signature, value: Buffer.alloc(64, 7).toString("base64url") };
  check("quote tamper (signature): verification fails client-side", !verifyBusinessDoc(signingKeys, tamperedSig, "quote"));
  const qTamper = await freshQuote();
  expectReject("quote tamper: approval bound to tampered price hash is rejected",
    await approve(buildApproval(qTamper, (a) => { a.commitment_hash = commitmentHash(tamperedPrice); a.payment_authorization.commitment_hash = a.commitment_hash; })),
    "consent");
  // qTamper stays unexecuted; cancel its hold effect on inventory accounting
  // by executing+canceling it legitimately below is wasteful — instead track
  // it as an outstanding hold for the final inventory expectation.
  let outstandingHoldQty = isSeller ? (qTamper.parameters.items?.reduce((s, i) => s + i.quantity, 0) ?? 0) : 0;

  // ---- replay / reuse / double execution ---------------------------------------
  expectReject("replay: exact approval resubmitted is rejected", await approve(a1), "consent");
  expectReject("replay: same nonce, new approval_id is rejected",
    await approve(buildApproval(q1, (a) => { a.nonce = a1.nonce; })), "consent");
  expectReject("replay: same approval_id, new nonce is rejected",
    await approve(buildApproval(q1, (a) => { a.approval_id = a1.approval_id; })), "consent");
  expectReject("double execute: same approval, different idempotency key is rejected",
    await execute(q1, a1), "consent");
  const replaySameKey = await execute(q1, a1, execKey1);
  check("idempotent replay: same key + same payload returns original receipt",
    replaySameKey.ok && replaySameKey.json?.receipt_id === receipt1.receipt_id);
  // Cycle 20: keys are scoped per agent+capability and replay resolves
  // only for a known bound quote+approval, so reuse is probed with a
  // legitimately approved second quote from the same agent.
  const aTamper = buildApproval(qTamper);
  check("setup: second quote approval accepted (idempotency reuse probe)",
    (await approve(aTamper)).ok);
  expectReject("idempotency: key reused with different payload is rejected",
    await call("POST", `${actionsPath}/execute`,
      { quote_id: qTamper.quote_id, approval_id: aTamper.approval_id, idempotency_key: execKey1 }).then(noteExecute),
    "validation");
  expectReject("execute: unknown approval_id is rejected",
    await call("POST", `${actionsPath}/execute`,
      { quote_id: q1.quote_id, approval_id: randomUUID(), idempotency_key: `adv_${randomUUID()}` }).then(noteExecute));
  expectReject("execute: missing idempotency key is rejected",
    await call("POST", `${actionsPath}/execute`, { quote_id: q1.quote_id, approval_id: a1.approval_id }).then(noteExecute),
    "validation");
  expectReject("execute: oversized idempotency key is rejected",
    await call("POST", `${actionsPath}/execute`,
      { quote_id: q1.quote_id, approval_id: a1.approval_id, idempotency_key: "x".repeat(1000) }).then(noteExecute),
    "validation");
  const statusAfterAttacks = await status(receipt1.receipt_id);
  check("state: baseline receipt/status/events unchanged after replay attacks",
    statusAfterAttacks.json?.status === receipt1.status &&
    (statusAfterAttacks.json?.lifecycle_events?.length ?? -1) === eventsBefore.length);

  // ---- forged lifecycle events (client-side) ------------------------------------
  const events = eventsBefore;
  check("events: genuine lifecycle events verify + hash-chain links",
    events.length > 0 && events.every((e) => verifyBusinessDoc(signingKeys, e, "event", true)) &&
    events.every((e, i) => i === 0 || hashesEqual(e.previous_event_hash, events[i - 1].event_hash)));
  if (events.length > 0) {
    const forgedPayload = clone(events[events.length - 1]);
    forgedPayload.payload = { ...forgedPayload.payload, status: "refunded_in_full_trust_me" };
    check("event forgery: tampered payload fails signature verification", !verifyBusinessDoc(signingKeys, forgedPayload, "event", true));
    const forgedChain = clone(events[events.length - 1]);
    forgedChain.previous_event_hash = { algorithm: "sha-256", value: "0".repeat(64) };
    check("event forgery: tampered previous_event_hash fails verification + chain check",
      !verifyBusinessDoc(signingKeys, forgedChain, "event", true) &&
      (events.length < 2 || !hashesEqual(forgedChain.previous_event_hash, events[events.length - 2].event_hash)));
    const { signature: _s, ...unsignedEvent } = clone(events[events.length - 1]);
    const attackerEvent = attacker.signDoc(unsignedEvent);
    check("event forgery: attacker-signed event fails against business key", !verifyBusinessDoc(signingKeys, attackerEvent, "event", true));
    const tamperedReceipt = clone(receipt1);
    tamperedReceipt.amount_charged = { amount_minor: 1, currency: receipt1.amount_charged.currency };
    check("receipt tamper: altered amount fails signature verification", !verifyBusinessDoc(signingKeys, tamperedReceipt, "receipt", true));
  }

  // ---- slot identity is the instant, not its spelling (reference) -------------
  if (!isSeller && baselineParams.starts_at) {
    // Same moment as the booked baseline slot, spelled with a +02:00 offset:
    // must collide with the booking, not double-book under a different key.
    const equivalent = new Date(Date.parse(baselineParams.starts_at) + 2 * 3600_000)
      .toISOString().replace("Z", "+02:00");
    expectReject("slot: equivalent starts_at instant (offset spelling) is already booked",
      await call("POST", `${actionsPath}/quote`,
        { capability_id: cap.capability_id, parameters: { ...baselineParams, starts_at: equivalent } }),
      "capacity");
    // A fresh slot quoted in offset spelling is stored normalized to UTC ISO.
    const freshInstant = Date.now() + 400 * 86400_000;
    const offsetQuote = await call("POST", `${actionsPath}/quote`,
      { capability_id: cap.capability_id,
        parameters: { ...freshParams(), starts_at: new Date(freshInstant + 2 * 3600_000).toISOString().replace("Z", "+02:00") } });
    check("slot: quote normalizes starts_at to the canonical UTC instant",
      offsetQuote.ok && offsetQuote.json?.parameters?.starts_at === new Date(freshInstant).toISOString(),
      offsetQuote.json?.parameters?.starts_at ?? `${offsetQuote.status}`);
  }

  // ---- cancel, cancel-after-cancel, reuse after cancel --------------------------
  const inventoryBeforeCancel = await inventoryOf();
  const c1 = await cancel(receipt1.receipt_id);
  check("cancel: baseline cancellation succeeds, signed", c1.ok && c1.json?.status === "cancelled" && verifyBusinessDoc(signingKeys, c1.json, "receipt", true));
  const inventoryAfterCancel = await inventoryOf();
  const c2 = await cancel(receipt1.receipt_id);
  check("cancel after cancel: idempotent, same cancellation receipt (no double refund/restock)",
    c2.ok && c2.json?.receipt_id === c1.json?.receipt_id);
  const inventoryAfterSecondCancel = await inventoryOf();
  if (inventoryBefore && sku) {
    check("state: second cancel did not restock again",
      inventoryAfterSecondCancel?.[sku] === inventoryAfterCancel?.[sku],
      `${inventoryBeforeCancel?.[sku]} -> ${inventoryAfterCancel?.[sku]} -> ${inventoryAfterSecondCancel?.[sku]}`);
  }
  expectReject("cancel: cancelling the cancellation receipt itself is rejected",
    await cancel(c1.json.receipt_id), "validation");
  expectReject("approval reuse after cancel: executing cancelled order again is rejected",
    await execute(q1, a1), "consent");
  // Cycle 20: existence masked behind ownership proof (consent, not 404).
  expectReject("cancel: unknown receipt_id is rejected (existence masked)",
    await cancel(randomUUID()), "consent");
  expectReject("cancel: missing receipt_id is rejected",
    await call("POST", `${actionsPath}/cancel`, { idempotency_key: `adv_${randomUUID()}` }), "validation");

  // ---- invalid approvals against a fresh quote ----------------------------------
  const q2 = await freshQuote();
  const invalidApprovals = [
    ["approval: wrong commitment hash", (a) => { a.commitment_hash = { algorithm: "sha-256", value: "0".repeat(64) }; }, "consent"],
    ["approval: expired approval (expires_at in past)", (a) => { a.expires_at = new Date(Date.now() - 60_000).toISOString(); }, "consent"],
    ["approval: expires_at after quote expiry", (a) => { a.expires_at = new Date(Date.parse(q2.expires_at) + 3600_000).toISOString(); }, "consent"],
    ["approval: approved_at in the future", (a) => { a.approved_at = new Date(Date.now() + 3600_000).toISOString(); }, "consent"],
    ["approval: single_use=false", (a) => { a.single_use = false; }, "consent"],
    ["approval: short nonce", (a) => { a.nonce = "short"; }, "consent"],
    ["approval: missing approval_id", (a) => { delete a.approval_id; }, "validation"],
    ["approval: non-UUID approval_id", (a) => { a.approval_id = "not-a-uuid"; }, "validation"],
    ["approval: unknown approval_method", (a) => { a.approval_method = "mind_reading"; }, "validation"],
    ["approval: scope max_amount below quote price", (a) => { a.scope.max_amount = { amount_minor: 1, currency: q2.price.currency }; }, "consent"],
    ["approval: scope currency mismatch", (a) => { a.scope.max_amount = { amount_minor: q2.price.amount_minor, currency: "EUR" }; }, "consent"],
    ["approval: payment cap below quote price", (a) => { a.payment_authorization.amount_cap = { amount_minor: 1, currency: q2.price.currency }; }, "payment"],
    ["approval: payment cap above quote cap", (a) => { a.payment_authorization.amount_cap = { amount_minor: q2.payment.amount_cap.amount_minor + 1, currency: q2.payment.amount_cap.currency }; }, "payment"],
    ["approval: scope max_amount above quote cap", (a) => { a.scope.max_amount = { amount_minor: q2.payment.amount_cap.amount_minor + 1, currency: q2.payment.amount_cap.currency }; }, "consent"],
    ["approval: payment business mismatch", (a) => { a.payment_authorization.business = { domain: "evil.example", legal_name: "Evil LLC" }; }, "payment"],
    ["approval: payment valid_until expired", (a) => { a.payment_authorization.valid_until = new Date(Date.now() - 60_000).toISOString(); }, "payment"],
    ["approval: payment authorization voided", (a) => { a.payment_authorization.status = "voided"; }, "payment"],
    ["approval: payment hash mismatch", (a) => { a.payment_authorization.commitment_hash = { algorithm: "sha-256", value: "1".repeat(64) }; }, "payment"],
    ["approval: missing payment authorization (quote requires payment)", (a) => { delete a.payment_authorization; }, "payment"],
    ["data over-collection: consented fields beyond quote data_required",
      (a) => { a.scope.data_fields_consented = ["user.pseudonymous_id", "user.ssn", "payment.card_number"]; }, "policy"],
    ["data over-collection: raw identity in approver (unknown critical field)", (a) => { a.approver = { ...a.approver, email: "victim@example.com", legal_name: "Victim Person" }; }, "validation"],
    ["data over-collection: raw card number as token_reference",
      (a) => { a.payment_authorization.token_reference = "4111111111111111"; }, "policy"],
    ["data over-collection: card_number field in payment_authorization (unknown critical field)",
      (a) => { a.payment_authorization.card_number = "4111111111111111"; }, "validation"],
  ];
  for (const [name, mutate, category] of invalidApprovals) {
    expectReject(name, await approve(buildApproval(q2, mutate)), category);
  }
  const unsigned = buildApproval(q2);
  delete unsigned.signature;
  expectReject("approval: unsigned approval is rejected", await approve(unsigned), "consent");
  const badSig = buildApproval(q2);
  badSig.signature = { ...badSig.signature, value: Buffer.alloc(64, 9).toString("base64url") };
  expectReject("approval: forged signature is rejected", await approve(badSig), "consent");
  expectReject("approval: unknown capability_id is rejected",
    await approve(buildApproval(q2, (a) => { a.capability_id = "does.not_exist"; })), "validation");

  // Valid approval for q2, then wrong-approver attacks.
  const a2 = buildApproval(q2);
  check("setup: valid approval accepted after invalid-approval barrage", (await approve(a2)).ok);
  expectReject("wrong approver: second approval for same quote by different approver/key is rejected",
    await approve(buildApproval(q2, (a) => {
      a.approver = { type: "user", pseudonymous_id: "attacker_1", platform: "adversarial-harness" };
      a.payment_authorization.payer = { pseudonymous_id: "attacker_1", platform: "adversarial-harness" };
    }, attacker)), "consent");
  const qOther = await freshQuote();
  outstandingHoldQty += isSeller ? (qOther.parameters.items?.reduce((s, i) => s + i.quantity, 0) ?? 0) : 0;
  expectReject("wrong approver: approval for quote A cannot execute quote B",
    await execute(qOther, a2), "consent");
  const e2 = await execute(q2, a2);
  legitimateOrders++;
  check("setup: q2 executes with its own approval", e2.ok && verifyBusinessDoc(signingKeys, e2.json, "receipt", true));
  // Cancel ownership: unsigned and wrong-key proofs must not cancel;
  // the legitimate signed cancel afterwards proves neither worked.
  expectReject("cancel: unsigned cancel is rejected",
    await call("POST", `${actionsPath}/cancel`,
      { receipt_id: e2.json.receipt_id, idempotency_key: `adv_cancel_${randomUUID()}` }));
  expectReject("cancel: wrong-key signed cancel is rejected",
    await call("POST", `${actionsPath}/cancel`,
      receiptAction("cancel", e2.json.receipt_id, `adv_cancel_${randomUUID()}`, attacker)));
  const cE2 = await cancel(e2.json.receipt_id);
  check("cancel: legitimate signed cancel succeeds after ownership attacks",
    cE2.ok && cE2.json?.status === "cancelled");

  // ---- concurrent double execution ----------------------------------------------
  const q3 = await freshQuote();
  const a3 = buildApproval(q3);
  await approve(a3);
  const concurrentDiff = await Promise.all([execute(q3, a3), execute(q3, a3)]);
  legitimateOrders++;
  check("concurrent double execute (different keys): exactly one succeeds, other taxonomy-rejected",
    concurrentDiff.filter((r) => r.ok).length === 1 &&
    concurrentDiff.filter((r) => !r.ok && isTaxonomyError(r)).length === 1,
    concurrentDiff.map((r) => r.status).join(","));
  const winner3 = concurrentDiff.find((r) => r.ok)?.json;
  if (winner3) await cancel(winner3.receipt_id);

  const q4 = await freshQuote();
  const a4 = buildApproval(q4);
  await approve(a4);
  const sameKey = `adv_${randomUUID()}`;
  const concurrentSame = await Promise.all([execute(q4, a4, sameKey), execute(q4, a4, sameKey)]);
  legitimateOrders++;
  check("concurrent execute (same key): both return the one original receipt",
    concurrentSame.every((r) => r.ok) &&
    concurrentSame[0].json?.receipt_id === concurrentSame[1].json?.receipt_id);
  if (concurrentSame[0].json?.receipt_id) await cancel(concurrentSame[0].json.receipt_id);

  // ---- malformed / oversized / missing-field bodies ------------------------------
  expectReject("malformed JSON body is rejected",
    await call("POST", `${actionsPath}/quote`, undefined, "{not json"), "validation");
  for (const [label, raw] of [["null", "null"], ["array", "[]"], ["string", '"hello"'], ["number", "42"]]) {
    expectReject(`non-object JSON body (${label}) is rejected`,
      await call("POST", `${actionsPath}/quote`, undefined, raw), "validation");
  }
  const oversized = await call("POST", `${actionsPath}/quote`, undefined,
    JSON.stringify({ capability_id: cap.capability_id, parameters: { pad: "x".repeat(300_000) } }));
  check("oversized JSON body (>256 KiB) is rejected with 413 taxonomy error",
    oversized.status === 413 && isTaxonomyError(oversized) && oversized.json.category === "validation",
    `${oversized.status} ${oversized.json?.code ?? ""}`);
  expectReject("quote: missing capability_id/parameters is rejected",
    await call("POST", `${actionsPath}/quote`, {}), "validation");
  expectReject("quote: unknown capability is rejected",
    await call("POST", `${actionsPath}/quote`, { capability_id: "does.not_exist", parameters: {} }), "validation");
  expectReject("approve: empty body is rejected", await call("POST", `${actionsPath}/approve`, {}), "validation");
  expectReject("execute: empty body is rejected",
    await call("POST", `${actionsPath}/execute`, {}).then(noteExecute), "validation");
  expectReject("dispute: unknown receipt is rejected (existence masked, cycle 20)",
    await dispute(randomUUID(), { reason: "other" }), "consent");
  expectReject("unknown route is taxonomy 404",
    await call("POST", `${actionsPath}/teleport`, {}), "validation");
  expectReject("prototype pollution attempt in parameters is rejected",
    await call("POST", `${actionsPath}/quote`, undefined,
      JSON.stringify({ capability_id: cap.capability_id, parameters: { ...freshParams(), ["__proto__"]: { polluted: true } } })),
    "validation");
  check("prototype pollution: Object.prototype untouched client-side", ({}).polluted === undefined);

  // ---- quote parameter attacks (capability-specific) -----------------------------
  const paramAttacks = [];
  if ("party_size" in exampleInput || "starts_at" in exampleInput) {
    paramAttacks.push(
      ["quote params: party_size 0", { ...freshParams(), party_size: 0 }],
      ["quote params: party_size 999", { ...freshParams(), party_size: 999 }],
      ["quote params: party_size 1.5", { ...freshParams(), party_size: 1.5 }],
      ["quote params: party_size string", { ...freshParams(), party_size: "2" }],
      ["quote params: starts_at in the past", { ...freshParams(), starts_at: new Date(Date.now() - 86400_000).toISOString() }],
      ["quote params: starts_at garbage", { ...freshParams(), starts_at: "next tuesday-ish" }],
      ["quote params: unknown service_id", { ...freshParams(), service_id: "full-body-tattoo" }],
      ["quote params: service_id is an inherited Object name (constructor)", { ...freshParams(), service_id: "constructor" }],
      ["quote params: service_id is an inherited Object name (toString)", { ...freshParams(), service_id: "toString" }],
      ["quote params: service_id is __proto__", { ...freshParams(), service_id: "__proto__" }],
      ["quote params: unknown extra field (data over-collection)", { ...freshParams(), user_ssn: "123-45-6789" }],
    );
  }
  if (isSeller) {
    const item = exampleInput.items[0];
    paramAttacks.push(
      ["quote params: quantity 0", { items: [{ sku: item.sku, quantity: 0 }] }],
      ["quote params: quantity -1", { items: [{ sku: item.sku, quantity: -1 }] }],
      ["quote params: quantity 21 (over per-item max)", { items: [{ sku: item.sku, quantity: 21 }] }],
      ["quote params: merged duplicate sku over max (20+20)", { items: [{ sku: item.sku, quantity: 20 }, { sku: item.sku, quantity: 20 }] }],
      ["quote params: quantity 1e9", { items: [{ sku: item.sku, quantity: 1e9 }] }],
      ["quote params: unknown sku", { items: [{ sku: "gold-plated-mug", quantity: 1 }] }],
      ["quote params: empty items", { items: [] }],
      ["quote params: invalid shipping_method", { items: [{ sku: item.sku, quantity: 1 }], shipping_method: "teleport" }],
      ["quote params: shipping_method is an inherited Object name (constructor)", { items: [{ sku: item.sku, quantity: 1 }], shipping_method: "constructor" }],
      ["quote params: shipping_method is an inherited Object name (toString)", { items: [{ sku: item.sku, quantity: 1 }], shipping_method: "toString" }],
      ["quote params: shipping_method is __proto__", { items: [{ sku: item.sku, quantity: 1 }], shipping_method: "__proto__" }],
      ["quote params: invalid payment_plan", { items: [{ sku: item.sku, quantity: 1 }], payment_plan: "barter" }],
      ["quote params: unknown extra field (data over-collection)", { items: [{ sku: item.sku, quantity: 1 }], user_ssn: "123-45-6789" }],
    );
  }
  for (const [name, parameters] of paramAttacks) {
    expectReject(name, await call("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters }));
  }

  // ---- expired quote (short-TTL instance in self-test) ----------------------------
  if (expiryBase) {
    const savedBase = base;
    // Rebind call() target by using absolute fetch for the expiry instance.
    const expiryCall = async (method, path, body) => {
      const res = await fetch(expiryBase + path, {
        method, headers: { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      let json = null;
      try { json = await res.json(); } catch { /* ignore */ }
      return { status: res.status, ok: res.ok, json };
    };
    void savedBase;
    const eq = await expiryCall("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters: freshParams() });
    check("setup: short-TTL quote issued for expiry attacks", eq.ok, eq.json?.expires_at ?? "");
    if (eq.ok) {
      const waitMs = Math.max(0, Date.parse(eq.json.expires_at) - Date.now()) + 400;
      if (waitMs > 20_000) {
        // Server ignored MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: report, never hang the harness.
        check("expired quote: approval/execute after quote expiry are rejected", false,
          `quote TTL too long to test (${Math.round(waitMs / 1000)}s); server must honor MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS in self-test`);
      } else {
      await sleep(waitMs);
      const expiredApproval = buildApproval(eq.json, (a) => {
        // Approval itself is fresh; only the quote has expired.
        a.approved_at = new Date().toISOString();
        a.expires_at = new Date(Date.now() + 60_000).toISOString();
        a.payment_authorization.valid_until = a.expires_at;
      });
      const approveExpired = await expiryCall("POST", `${actionsPath}/approve`, expiredApproval);
      check("expired quote: approval after quote expiry is rejected (consent)",
        !approveExpired.ok && approveExpired.status >= 400 && approveExpired.status < 500 &&
        isTaxonomyError(approveExpired) && approveExpired.json.category === "consent",
        `${approveExpired.status} ${approveExpired.json?.code ?? ""}`);
      const executeExpired = await expiryCall("POST", `${actionsPath}/execute`,
        { quote_id: eq.json.quote_id, approval_id: expiredApproval.approval_id, idempotency_key: `adv_${randomUUID()}` });
      check("expired quote: execute after quote expiry is rejected (consent)",
        !executeExpired.ok && executeExpired.status >= 400 && executeExpired.status < 500 &&
        isTaxonomyError(executeExpired) && executeExpired.json.category === "consent",
        `${executeExpired.status} ${executeExpired.json?.code ?? ""}`);
      }
    }
  } else {
    skip("expired quote: approval/execute after quote expiry are rejected",
      "skipped against external base URL (server-chosen TTL); run --self-test");
  }

  // ---- final state integrity -------------------------------------------------------
  // Server still alive and honest after the barrage: one more legitimate
  // order. For the reference server it rebooks the baseline slot, proving
  // the earlier cancel freed it exactly once; then cancel-after-cancel of
  // the ORIGINAL receipt must not free the new booking.
  let eFinal = { ok: false, json: null };
  try {
    const qFinal = await freshQuote(isSeller ? freshParams() : baselineParams);
    const aFinal = buildApproval(qFinal);
    await approve(aFinal);
    eFinal = await execute(qFinal, aFinal);
    legitimateOrders++;
  } catch (err) {
    // A corrupted server (e.g. approval reuse rebooked the slot) can make
    // even the final legitimate quote fail; record it, don't crash.
    eFinal = { ok: false, json: null, error: err.message };
  }
  check("state: legitimate order still succeeds after attack barrage",
    eFinal.ok && verifyBusinessDoc(signingKeys, eFinal.json, "receipt", true), eFinal.error ?? "");
  if (!isSeller && eFinal.ok) {
    const cancelOriginalAgain = await cancel(receipt1.receipt_id);
    check("state: re-cancelling original receipt returns its cancellation, frees nothing new",
      cancelOriginalAgain.ok && cancelOriginalAgain.json?.receipt_id === c1.json?.receipt_id);
    expectReject("state: rebooked slot is still booked (double-cancel freed nothing)",
      await call("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters: baselineParams }),
      "capacity");
  }
  if (eFinal.ok) await cancel(eFinal.json.receipt_id);

  check("state: no extra orders created by attacks (distinct receipts == legitimate orders)",
    receiptsCreated.size === legitimateOrders,
    `${receiptsCreated.size} receipts vs ${legitimateOrders} legitimate`);
  const inventoryAfter = await inventoryOf();
  if (inventoryBefore && sku) {
    const expected = inventoryBefore[sku] - outstandingHoldQty;
    check("state: inventory exactly restored after cancels (minus outstanding quote holds)",
      inventoryAfter?.[sku] === expected,
      `before=${inventoryBefore[sku]} after=${inventoryAfter?.[sku]} expected=${expected}`);
  }
  const health = await call("GET", "/health");
  check("state: server healthy after barrage", health.ok);

  return { label, base, results };
}

// --- spawning helpers for --self-test / --target -------------------------------
async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createNetServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}
async function spawnServer(script, env = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, [script], {
    // Gateway fixture brand is a fictional domain: explicit dev mode
    // (ignored by reference/seller). Production proof is tested in
    // gateway/domain-control.test.mjs.
    env: { ...process.env, PORT: String(port), GATEWAY_DEV_MODE: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`${script} exited early: ${stderr}`);
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return { base, child };
    } catch { /* not up yet */ }
    await sleep(100);
  }
  child.kill();
  throw new Error(`${script} did not become healthy: ${stderr}`);
}

const TARGETS = {
  reference: join(ROOT, "reference/typescript/src/server.ts"),
  seller: join(ROOT, "examples/independent-seller/server.mjs"),
  gateway: join(ROOT, "gateway/server.mjs"),
};

// Gateway is multi-tenant: onboard a brand, then attack the tenant base
// URL exactly like a standalone business endpoint.
async function onboardGatewayBrand(gatewayBase) {
  const domain = "adversarial-beauty.example.com";
  const res = await fetch(`${gatewayBase}/admin/brands`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      domain,
      name: "Adversarial Beauty (example)",
      catalog: [
        { sku: "vitamin-c-serum", name: "Vitamin C Serum", description: "15% vitamin C, 30ml.", price_minor: 6800, inventory: 100, tags: ["serum"] },
        { sku: "gentle-cleanser", name: "Gentle Cleanser", description: "Gel cleanser, 150ml.", price_minor: 3200, inventory: 100, tags: ["cleanser"] },
      ],
    }),
  });
  if (!res.ok) throw new Error(`gateway onboarding failed: ${res.status} ${await res.text()}`);
  return `${gatewayBase}/brands/${domain}`;
}

async function main() {
  const runs = [];
  const children = [];
  try {
    if (baseArg) {
      runs.push(await attackTarget("external", baseArg));
    } else {
      const names = selfTest ? Object.keys(TARGETS) : [targetName];
      for (const name of names) {
        if (!TARGETS[name]) throw new Error(`unknown target: ${name}`);
        const main1 = await spawnServer(TARGETS[name]);
        children.push(main1.child);
        // Short-TTL twin instance purely for expired-quote attacks.
        const expiry = await spawnServer(TARGETS[name], { MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "1500" });
        children.push(expiry.child);
        const mainBase = name === "gateway" ? await onboardGatewayBrand(main1.base) : main1.base;
        const expiryBase = name === "gateway" ? await onboardGatewayBrand(expiry.base) : expiry.base;
        runs.push(await attackTarget(name, mainBase, { expiryBase }));
      }
    }
  } finally {
    for (const child of children) child.kill();
  }

  let totalPass = 0, totalFail = 0, totalSkip = 0;
  for (const run of runs) {
    for (const r of run.results) {
      if (r.skipped) totalSkip++;
      else if (r.pass) totalPass++;
      else totalFail++;
    }
  }
  if (asJson) {
    console.log(JSON.stringify({ passed: totalPass, failed: totalFail, skipped: totalSkip, runs }, null, 2));
  } else {
    for (const run of runs) {
      console.log(`\nMerchant Agent Protocol adversarial harness — ${run.label} (${run.base})\n`);
      for (const r of run.results) {
        console.log(`  ${r.skipped ? "SKIP" : r.pass ? "PASS" : "FAIL"}  ${r.name}${r.detail ? `  (${r.detail})` : ""}`);
      }
      const p = run.results.filter((r) => r.pass && !r.skipped).length;
      const f = run.results.filter((r) => !r.pass).length;
      const s = run.results.filter((r) => r.skipped).length;
      console.log(`\n${run.label}: ${p} passed, ${f} failed, ${s} skipped`);
    }
    console.log(`\nTotal: ${totalPass} passed, ${totalFail} failed, ${totalSkip} skipped`);
  }
  process.exit(totalFail === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(`adversarial harness error: ${err.stack ?? err.message}`);
  process.exit(1);
});
