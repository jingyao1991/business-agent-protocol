// End-to-end test for the Northwind Studio appointments example.
// Spawns server.mjs on a random port and drives it the way a personal
// agent would: discover -> list_services -> search_availability ->
// reserve (deposit) -> approve -> execute -> status -> reschedule ->
// cancel, plus request_quote, request_handoff, slot holds / no
// double-book, late-cancel fee math, idempotency, ownership proofs,
// dispute evidence, and hold expiry on a short-TTL instance.
// Zero dependencies. Exit 0 = green.
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}

function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer in signed object");
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
}
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature) return false;
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
  return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
}
const commitmentHashValue = (quote) => {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return createHash("sha256").update(canonical(rest), "utf8").digest("hex");
};

async function startServer(env = {}) {
  const server = spawn(process.execPath, [join(here, "server.mjs")], {
    env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    server.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    server.stderr.on("data", (d) => process.stderr.write(d));
    server.on("exit", (code) => reject(new Error(`server exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error("server did not start in time")), 10000).unref();
  });
  return { server, base };
}
function client(base) {
  return async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: res.ok, status: res.status, json, text };
  };
}

// Personal-agent signing key + approval/ownership builders.
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const agentKey = { key_id: "test-agent-1", algorithm: "Ed25519",
  public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
const signAsAgent = (unsigned) => ({ ...unsigned, signature: {
  algorithm: "Ed25519", key_id: agentKey.key_id,
  value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
  signed_at: new Date().toISOString(),
} });
function makeApproval(quote, hashOverride) {
  const consented = quote.data_required.filter((d) => d.required).map((d) => d.field);
  return signAsAgent({
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    business: quote.business,
    commitment_hash: hashOverride ?? quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: consented, purpose: "test booking" },
    approval_method: "explicit_confirmation",
    ...(quote.payment.required ? { payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_test_1", platform: "test-agent" },
      purpose: quote.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet", token_reference: "tok_test_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: hashOverride ?? quote.commitment_hash,
      status: "authorized",
    } } : {}),
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  });
}
const receiptAction = (action, receiptId, extra = {}) => signAsAgent({
  receipt_id: receiptId, idempotency_key: `${action}_${randomUUID()}`, action,
  requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
  extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
});

/** Signed quote request (cycle 20: required for cancel/reschedule,
 * which must prove booking ownership before any disclosure). */
function signedQuoteBody(capabilityId, parameters, extra = {}) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const audience = "northwind-studio.example.com";
  const signed = signAsAgent({ capability_id: capabilityId, parameters,
    nonce, requested_at: requestedAt, audience });
  return { capability_id: capabilityId, parameters, ...extra,
    agent_signing_key: agentKey,
    quote_request: { nonce, requested_at: requestedAt, audience, signature: signed.signature } };
}
/** Authenticated read headers (cycle 20, TRUST-AND-IDENTITY 4.5). */
/** Signed execute owner proof (cycle 21: execute requires it here). */
function executeHeaders(body) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = signAsAgent({ action: "execute", quote_id: body.quote_id,
    approval_id: body.approval_id, idempotency_key: body.idempotency_key,
    requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
    nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": "user_test_1",
    "merchant-agent-protocol-read-platform": "test-agent",
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agentKey.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}
/** Signed quote-subject replay owner proof (cycle 21). */
function quoteProofHeaders(quoteId) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = signAsAgent({ action: "events.read", quote_id: quoteId,
    requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
    nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": "user_test_1",
    "merchant-agent-protocol-read-platform": "test-agent",
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agentKey.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
    "merchant-agent-protocol-read-public-key": agentKey.public_key,
    "merchant-agent-protocol-read-algorithm": agentKey.algorithm,
  };
}
function readHeaders(action, receiptId) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = signAsAgent({ action, receipt_id: receiptId,
    requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
    nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": "user_test_1",
    "merchant-agent-protocol-read-platform": "test-agent",
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agentKey.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}

/** quote -> approve -> execute for a committing capability. */
async function transact(call, capabilityId, parameters) {
  const quoteRes = await call("POST", "/merchant-agent-protocol/actions/quote",
    signedQuoteBody(capabilityId, parameters));
  if (!quoteRes.ok) return { quoteRes };
  const quote = quoteRes.json.quote ?? quoteRes.json; // request_quote wraps
  const approval = makeApproval(quote);
  const approveRes = await call("POST", "/merchant-agent-protocol/actions/approve", approval);
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
    idempotency_key: `exec_${randomUUID()}` };
  const execRes = await call("POST", "/merchant-agent-protocol/actions/execute", execBody, executeHeaders(execBody));
  return { quoteRes, quote, approval, approveRes, execBody, execRes, receipt: execRes.json };
}

const DAY = 86400_000;
const at = (offsetMs) => new Date(Date.now() + offsetMs).toISOString();

const { server, base } = await startServer();
try {
  const call = client(base);

  console.log("Discovery + capabilities (all eight profile capabilities)");
  const disc = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const businessKey = disc.json.signing_keys[0].public_key;
  check("discovery signature verifies", verifyDoc(disc.json, businessKey), disc.json.business.domain);
  check("discovery declares appointments profile + L4",
    disc.json.vertical_profiles.includes("appointments") && disc.json.conformance_level === "L4");
  check("discovery declares environment (test default; MERCHANT_AGENT_PROTOCOL_ENVIRONMENT overrides)", disc.json.environment === "test", disc.json.environment);
  const caps = (await call("GET", "/merchant-agent-protocol/capabilities")).json.capabilities;
  const expectedCaps = ["appointment.reserve", "appointment.list_services",
    "appointment.search_availability", "appointment.reschedule", "appointment.cancel",
    "appointment.status", "appointment.request_quote", "appointment.request_handoff"];
  check("all 8 capabilities advertised, typed, profile-tagged",
    caps.length === 8 && expectedCaps.every((id) => caps.some((c) => c.capability_id === id)) &&
    caps.every((c) => c.input_schema?.type && c.output_schema?.type &&
      c.vertical_profiles.includes("appointments")),
    caps.map((c) => c.capability_id).join(", "));
  check("capability hashes match signed discovery",
    caps.every((c) => disc.json.capabilities.find((d) => d.capability_id === c.capability_id)
      ?.capability_hash?.value === c.capability_hash.value));
  const openapi = await call("GET", "/merchant-agent-protocol/openapi.json");
  check("openapi served with capability operations",
    openapi.json.openapi === "3.1.0" && Boolean(openapi.json.paths["/merchant-agent-protocol/capabilities/appointment.reserve"]));

  console.log("list_services + search_availability (anonymous, no user data)");
  const catalog = await call("POST", "/merchant-agent-protocol/actions/search",
    { capability_id: "appointment.list_services", parameters: {} });
  const haircutSvc = catalog.json.services.find((s) => s.service_id === "haircut");
  const customSvc = catalog.json.services.find((s) => s.service_id === "custom_styling");
  check("catalog lists services with duration/price/deposit",
    catalog.ok && haircutSvc.duration_minutes === 45 && haircutSvc.indicative_price.amount_minor === 4500 &&
    haircutSvc.deposit.amount_minor === 2000 && Boolean(catalog.json.catalog_version));
  check("custom service declares bookable_online false + alternatives",
    customSvc.bookable_online === false && customSvc.alternative_capabilities.includes("appointment.request_quote"));
  const windowStart = at(2 * DAY);
  const search = await call("POST", "/merchant-agent-protocol/actions/search", {
    capability_id: "appointment.search_availability",
    parameters: { service_id: "haircut", window_start: windowStart, window_end: at(4 * DAY), party_size: 1 },
  });
  check("search returns indicative slots with timezone + slot_id",
    search.ok && search.json.slots.length > 0 &&
    search.json.slots.every((s) => s.slot_id && s.timezone === "America/Los_Angeles" &&
      s.indicative_price.amount_minor === 4500),
    `${search.json.slots.length} slots, first ${search.json.slots[0]?.starts_at}`);
  const firstSlot = search.json.slots[0];

  console.log("reserve: deposit quote terms, hold, no double-book");
  const reserveParams = { service_id: "haircut", starts_at: firstSlot.starts_at,
    slot_id: firstSlot.slot_id, provider_id: firstSlot.provider_id, party_size: 1 };
  const quoteRes = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: reserveParams, idempotency_key: "quote-key-0001" });
  const quote = quoteRes.json;
  const ext = quote.extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"];
  check("deposit quote issued, signed, hash recomputes",
    quoteRes.ok && verifyDoc(quote, businessKey) && quote.commitment_hash.value === commitmentHashValue(quote));
  check("price is full price; deposit/balance/fee exact; cap = worst case",
    quote.price.amount_minor === 4500 && ext.deposit.amount.amount_minor === 2000 &&
    ext.balance_due.amount.amount_minor === 2500 && ext.late_cancel.fee.amount_minor === 2250 &&
    ext.no_show.fee.amount_minor === 2250 && ext.no_show.grace_minutes === 15 &&
    quote.payment.amount_cap.amount_minor === 4500 && quote.payment.timing === "deposit_then_balance" &&
    ext.worst_case.amount_cap.amount_minor === 4500);
  check("quote holds the slot until expiry (<=900s)",
    Boolean(quote.hold?.hold_id) && quote.hold.expires_at === quote.expires_at &&
    Date.parse(quote.expires_at) - Date.parse(quote.issued_at) <= 900_000);
  const quoteReplay = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: reserveParams, idempotency_key: "quote-key-0001" });
  check("quote idempotency replay returns same quote/hold", quoteReplay.json.quote_id === quote.quote_id);
  const doubleBook = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: reserveParams });
  check("held slot cannot be quoted to another agent (slot_unavailable)",
    doubleBook.status === 409 && doubleBook.json.code === "merchant-agent-protocol.capacity.slot_unavailable");
  const searchHeld = await call("POST", "/merchant-agent-protocol/actions/search", {
    capability_id: "appointment.search_availability",
    parameters: { service_id: "haircut", window_start: windowStart, window_end: at(4 * DAY),
      provider_id: firstSlot.provider_id },
  });
  check("held slot disappears from search",
    !searchHeld.json.slots.some((s) => s.slot_id === firstSlot.slot_id));

  console.log("approve + execute: deposit captured, receipt, idempotent replay");
  const badApproval = await call("POST", "/merchant-agent-protocol/actions/approve",
    makeApproval(quote, { algorithm: "sha-256", value: "0".repeat(64) }));
  check("wrong-hash approval rejected (consent)",
    !badApproval.ok && badApproval.json.code === "merchant-agent-protocol.consent.commitment_hash_mismatch");
  const approval = makeApproval(quote);
  const approved = await call("POST", "/merchant-agent-protocol/actions/approve", approval);
  check("hash-bound approval accepted", approved.ok && verifyDoc(approved.json, agentKey.public_key));
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
    idempotency_key: `exec_${randomUUID()}` };
  const exec = await call("POST", "/merchant-agent-protocol/actions/execute", execBody, executeHeaders(execBody));
  const receipt = exec.json;
  check("execute captures deposit only (<= declared deposit, <= cap)",
    exec.status === 201 && receipt.status === "completed" && verifyDoc(receipt, businessKey) &&
    receipt.amount_charged.amount_minor === 2000 &&
    receipt.outcome.details.balance_due_on_fulfillment.amount_minor === 2500 &&
    receipt.outcome.details.booking_reference.startsWith("NW-"),
    receipt.outcome.details.booking_reference);
  const bookingRef = receipt.outcome.details.booking_reference;
  const replay = await call("POST", "/merchant-agent-protocol/actions/execute", execBody, executeHeaders(execBody));
  check("idempotent execute replay returns same receipt", replay.json.receipt_id === receipt.receipt_id);
  const reuseBody = { quote_id: quote.quote_id, approval_id: randomUUID(),
    idempotency_key: execBody.idempotency_key };
  const reuse = await call("POST", "/merchant-agent-protocol/actions/execute",
    reuseBody, executeHeaders(reuseBody));
  check("idempotency key with unknown approval reveals no reuse/receipt (cycle 20 scoping, cycle 21 proof masks)",
    reuse.status === 403 &&
    reuse.json.code === "merchant-agent-protocol.consent.authenticated_read_invalid" &&
    !reuse.json.receipt_id);
  const noKey = await call("POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: quote.quote_id, approval_id: approval.approval_id });
  check("execute without idempotency key rejected",
    !noKey.ok && noKey.json.code === "merchant-agent-protocol.validation.missing_idempotency_key");
  const bookedQuote = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: reserveParams });
  check("booked slot cannot be double-booked", bookedQuote.status === 409 &&
    bookedQuote.json.code === "merchant-agent-protocol.capacity.slot_unavailable");

  console.log("status (authenticated) + events + dispute");
  const statusProof = signAsAgent({
    receipt_id: receipt.receipt_id, action: "status",
    requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  });
  const status = await call("POST", "/merchant-agent-protocol/actions/invoke", {
    capability_id: "appointment.status",
    parameters: { receipt_id: receipt.receipt_id, booking_reference: bookingRef },
    requester: statusProof.requester, nonce: statusProof.nonce,
    requested_at: statusProof.requested_at, extensions: statusProof.extensions,
    signature: statusProof.signature,
  });
  check("status capability: confirmed with signed lifecycle events",
    status.ok && status.json.status === "confirmed" && status.json.booking_reference === bookingRef &&
    status.json.lifecycle_events.length === 5 &&
    status.json.lifecycle_events.every((e) => verifyDoc(e, businessKey)),
    status.json.lifecycle_events.map((e) => e.event_type).join(" -> "));
  const statusNoProof = await call("POST", "/merchant-agent-protocol/actions/invoke", {
    capability_id: "appointment.status", parameters: { receipt_id: receipt.receipt_id },
  });
  check("status without ownership proof rejected",
    !statusNoProof.ok && statusNoProof.json.code === "merchant-agent-protocol.consent.receipt_ownership_required");
  const eventsReplay = await call("GET", `/merchant-agent-protocol/events?subject=receipt:${receipt.receipt_id}&limit=500`,
    undefined, readHeaders("events.read", receipt.receipt_id));
  check("event replay matches status events, gap-free",
    eventsReplay.ok && eventsReplay.json.events.length === 5 &&
    eventsReplay.json.gap.detected === false && eventsReplay.json.dedup.key === "event_id");
  const dispute = await call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction("dispute", receipt.receipt_id, { reason: "charged_incorrectly" }));
  check("dispute evidence bundle (discovery hash + signed quote/approval/receipt)",
    dispute.json.status === "opened" && Boolean(dispute.json.evidence.discovery.document_hash) &&
    dispute.json.evidence.quote.commitment_hash.value === quote.commitment_hash.value &&
    verifyDoc(dispute.json.evidence.receipt, businessKey));

  console.log("reschedule: atomic swap, same booking_reference, original survives abandonment");
  const newStart = at(9 * DAY);
  const abandoned = await call("POST", "/merchant-agent-protocol/actions/quote",
    signedQuoteBody("appointment.reschedule",
      { receipt_id: receipt.receipt_id, new_starts_at: at(10 * DAY),
        provider_id: firstSlot.provider_id }));
  check("reschedule quote: zero delta, free inside window, new slot held",
    abandoned.ok && abandoned.json.price.amount_minor === 0 &&
    abandoned.json.extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"].reschedule.price_delta.amount_minor === 0 &&
    Boolean(abandoned.json.hold));
  const statusAfterAbandon = await call("GET", `/merchant-agent-protocol/actions/status/${receipt.receipt_id}`,
    undefined, readHeaders("status.read", receipt.receipt_id));
  check("abandoned reschedule leaves original booking intact",
    statusAfterAbandon.json.booking_status === "confirmed" &&
    Date.parse(statusAfterAbandon.json.starts_at) === Date.parse(firstSlot.starts_at));
  const moved = await transact(call, "appointment.reschedule", {
    receipt_id: receipt.receipt_id, new_starts_at: newStart, provider_id: firstSlot.provider_id,
  });
  check("reschedule executes: new receipt, same booking_reference, previous start recorded",
    moved.execRes.status === 201 && moved.receipt.receipt_id !== receipt.receipt_id &&
    moved.receipt.outcome.details.booking_reference === bookingRef &&
    Date.parse(moved.receipt.outcome.details.previous_starts_at) === Date.parse(firstSlot.starts_at) &&
    Date.parse(moved.receipt.outcome.details.starts_at) === Date.parse(newStart),
    `exec=${moved.execRes.status} new=${moved.receipt?.receipt_id} ref=${moved.receipt?.outcome?.details?.booking_reference}/${bookingRef} prev=${moved.receipt?.outcome?.details?.previous_starts_at} vs ${firstSlot.starts_at} start=${moved.receipt?.outcome?.details?.starts_at} vs ${newStart}`);
  const originalFree = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.reserve",
    parameters: { service_id: "haircut", starts_at: firstSlot.starts_at,
      provider_id: firstSlot.provider_id, party_size: 1 },
  });
  check("original slot released after reschedule executes", originalFree.ok);

  console.log("cancel capability: exact refund/fee quote, free window auto-refund");
  const cancelled = await transact(call, "appointment.cancel",
    { receipt_id: moved.receipt.receipt_id, reason_code: "schedule_change" });
  const cancelExt = cancelled.quote.extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"].cancellation;
  check("cancel quote: fee 0, exact deposit refund, auto-approved",
    cancelled.quote.price.amount_minor === 0 && cancelExt.fee.amount_minor === 0 &&
    cancelExt.refund.amount_minor === 2000 && cancelExt.auto_approved === true);
  check("cancel executes: signed cancellation receipt with refund",
    cancelled.execRes.status === 201 && cancelled.receipt.status === "cancelled" &&
    verifyDoc(cancelled.receipt, businessKey) &&
    cancelled.receipt.outcome.details.refund.amount_minor === 2000 &&
    cancelled.receipt.outcome.details.fee_charged.amount_minor === 0);
  const statusCancelled = await call("GET", `/merchant-agent-protocol/actions/status/${receipt.receipt_id}`,
    undefined, readHeaders("status.read", receipt.receipt_id));
  check("status reflects cancellation with cancellation+refund events",
    statusCancelled.json.status === "cancelled" &&
    statusCancelled.json.lifecycle_events.some((e) => e.event_type === "cancellation.completed") &&
    statusCancelled.json.lifecycle_events.some((e) => e.event_type === "refund.issued"));
  const coreCancelAgain = await call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction("cancel", receipt.receipt_id));
  check("cancelling already-cancelled returns original cancellation receipt",
    coreCancelAgain.ok && coreCancelAgain.json.receipt_id === cancelled.receipt.receipt_id);

  console.log("late cancel: fee capped at declared amount, shortfall captured, never above cap");
  const late = await transact(call, "appointment.reserve", {
    service_id: "haircut", starts_at: at(60 * 60_000), provider_id: "provider_mia", party_size: 1,
  });
  check("late-window booking executes with deposit", late.execRes.status === 201 &&
    late.receipt.amount_charged.amount_minor === 2000);
  const lateCancel = await transact(call, "appointment.cancel",
    { receipt_id: late.receipt.receipt_id, reason_code: "user_request" });
  const lateExt = lateCancel.quote.extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"].cancellation;
  check("late-cancel quote: exact fee 2250, refund 0, additional capture 250",
    lateCancel.quote.price.amount_minor === 2250 && lateExt.refund.amount_minor === 0 &&
    lateExt.additional_capture.amount_minor === 250 && lateExt.inside_free_cancel_window === false);
  check("late-cancel execute captures shortfall only; net kept = declared fee <= cap",
    lateCancel.receipt.amount_charged.amount_minor === 250 &&
    lateCancel.receipt.outcome.details.fee_charged.amount_minor === 2250 &&
    2000 + lateCancel.receipt.amount_charged.amount_minor <= late.quote.payment.amount_cap.amount_minor);

  console.log("full payment plan + core cancel idempotency");
  const full = await transact(call, "appointment.reserve", {
    service_id: "consultation", starts_at: at(12 * DAY), provider_id: "provider_ben",
    party_size: 1, payment_plan: "full",
  });
  check("full plan captures whole price, cap = price",
    full.receipt.amount_charged.amount_minor === 9000 &&
    full.quote.payment.timing === "on_execute" &&
    full.quote.payment.amount_cap.amount_minor === 9000);
  const coreCancelBody = receiptAction("cancel", full.receipt.receipt_id);
  const coreCancel = await call("POST", "/merchant-agent-protocol/actions/cancel", coreCancelBody);
  check("core cancel refunds full capture inside free window",
    coreCancel.json.status === "cancelled" &&
    coreCancel.json.outcome.details.refund.amount_minor === 9000 &&
    verifyDoc(coreCancel.json, businessKey));
  const coreCancelReplay = await call("POST", "/merchant-agent-protocol/actions/cancel", coreCancelBody);
  check("core cancel replay idempotent (same receipt, no second refund)",
    coreCancelReplay.json.receipt_id === coreCancel.json.receipt_id);

  console.log("request_quote: issued for bookable window, pending for custom, refused over capacity");
  const rq = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.request_quote",
    parameters: { service_id: "consultation", description: "Quarterly planning",
      preferred_window_start: at(14 * DAY), preferred_window_end: at(16 * DAY),
      intake: { topic: "planning" } },
  });
  check("request_quote issues binding quote for earliest slot in window",
    rq.ok && rq.json.status === "quote_issued" && rq.json.quote_id === rq.json.quote.quote_id &&
    verifyDoc(rq.json.quote, businessKey));
  const rqApproval = makeApproval(rq.json.quote);
  await call("POST", "/merchant-agent-protocol/actions/approve", rqApproval);
  const rqExecBody = {
    quote_id: rq.json.quote.quote_id, approval_id: rqApproval.approval_id,
    idempotency_key: `exec_${randomUUID()}`,
  };
  const rqExec = await call("POST", "/merchant-agent-protocol/actions/execute",
    rqExecBody, executeHeaders(rqExecBody));
  check("request_quote quote executes into a booking (deposit captured)",
    rqExec.status === 201 && rqExec.json.amount_charged.amount_minor === 3000 &&
    rqExec.json.outcome.details.booking_reference.startsWith("NW-"));
  const rqCustom = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.request_quote",
    parameters: { service_id: "custom_styling", description: "Wedding party",
      intake: { event_type: "wedding" } },
  });
  check("custom service request_quote -> pending_review with respond_by",
    rqCustom.status === 202 && rqCustom.json.status === "pending_review" && Boolean(rqCustom.json.respond_by));
  const rqRefused = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.request_quote",
    parameters: { service_id: "deep_tissue_massage", party_size: 4,
      preferred_window_start: at(14 * DAY), preferred_window_end: at(15 * DAY) },
  });
  check("over-capacity request_quote -> refused with alternatives",
    rqRefused.json.status === "refused" && rqRefused.json.alternatives.includes("appointment.request_handoff"));
  const rqBadIntake = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.request_quote",
    parameters: { service_id: "consultation", intake: { medical_history: "none" } },
  });
  check("undeclared intake field rejected (data minimization)",
    !rqBadIntake.ok && rqBadIntake.json.code === "merchant-agent-protocol.validation.unknown_intake_field");

  console.log("request_handoff + validation taxonomy");
  const handoff = await call("POST", "/merchant-agent-protocol/actions/invoke", {
    capability_id: "appointment.request_handoff",
    parameters: { reason_code: "complex_booking", receipt_id: rqExec.json.receipt_id,
      pseudonymous_id: "user_test_1", summary: "Need two providers at once" },
  });
  check("handoff: ticket, disclosed AI participant, callback window",
    handoff.status === 201 && Boolean(handoff.json.ticket_id) &&
    handoff.json.status === "pending_human" && handoff.json.participant.kind === "ai_agent" &&
    Boolean(handoff.json.callback_window?.starts_at));
  const unknownCap = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "does.not_exist", parameters: {} });
  check("unknown capability uses error taxonomy",
    !unknownCap.ok && unknownCap.json.code === "merchant-agent-protocol.validation.unknown_capability" &&
    unknownCap.json.category === "validation" && typeof unknownCap.json.retryable === "boolean");
  const past = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.reserve",
    parameters: { service_id: "haircut", starts_at: at(-DAY) },
  });
  check("past starts_at rejected at quote time with field error",
    !past.ok && past.json.code === "merchant-agent-protocol.validation.invalid_starts_at" &&
    past.json.field_errors?.[0]?.field === "parameters.starts_at");
  const notBookable = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.reserve",
    parameters: { service_id: "custom_styling", starts_at: at(20 * DAY) },
  });
  check("reserve on non-bookable service routes to request_quote",
    !notBookable.ok && notBookable.json.code === "merchant-agent-protocol.validation.not_bookable_online");
  const capOp = await call("POST", "/merchant-agent-protocol/capabilities/appointment.list_services", { parameters: {} });
  check("OpenAPI capability operation dispatches", capOp.ok && capOp.json.services.length === 4);
} finally {
  server.kill();
}

console.log("hold expiry (short-TTL instance): lapsed hold frees the slot, quote.expired emitted");
const short = await startServer({ MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS: "300" });
try {
  const call = client(short.base);
  const params = { service_id: "haircut", starts_at: at(5 * DAY), provider_id: "provider_ada" };
  const first = await call("POST", "/merchant-agent-protocol/actions/quote",
    signedQuoteBody("appointment.reserve", params));
  check("short-TTL quote issued with hold", first.ok && Boolean(first.json.hold));
  const blocked = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params });
  check("slot held while quote live", blocked.status === 409);
  await new Promise((r) => setTimeout(r, 450));
  const expiredApproval = await call("POST", "/merchant-agent-protocol/actions/approve", makeApproval(first.json));
  check("approving expired quote rejected",
    expiredApproval.status === 410 && expiredApproval.json.code === "merchant-agent-protocol.consent.quote_expired");
  const second = await call("POST", "/merchant-agent-protocol/actions/quote",
    { capability_id: "appointment.reserve", parameters: params });
  check("lapsed hold frees the slot for a new quote", second.ok && second.json.quote_id !== first.json.quote_id);
  const quoteEvents = await call("GET", `/merchant-agent-protocol/events?subject=quote:${first.json.quote_id}`,
    undefined, quoteProofHeaders(first.json.quote_id));
  check("quote.expired event signed and replayable",
    quoteEvents.ok && quoteEvents.json.events.length === 1 &&
    quoteEvents.json.events[0].event_type === "quote.expired");
} finally {
  short.server.kill();
}

console.log(`\nAll ${passed} checks passed — appointments example green.`);
