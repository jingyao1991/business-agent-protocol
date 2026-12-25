#!/usr/bin/env node
// Shared Core server kit tests (kit/core.mjs): all 73 canonicalization
// vectors, Ed25519 sign/verify tamper cases, the HTTP helpers
// (envelope, capped body reader, rate limiter, origin guard), and the
// verifyApproval accept/refuse matrix (hash, expiry, cap equality,
// consent under-/over-consent, single-use/replay, payment binding,
// signer floor) plus recordApproval and verifyExecuteBinding.
//
//   node kit/core.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { constants as cryptoConstants, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import {
  canonicalize, assertNoLoneSurrogate, sha256hex, hashOf, commitmentHash,
  createSigner, signObject, generateEd25519KeyPair, verifyEd25519,
  verifySignedDocument, verifyAgainstSigningKeys,
  isObj, moneyEq, findNonCanonical, send, err, readBody, originRejected,
  parseJsonStrict, isDuplicateJsonKeyError,
  createRateLimiter, verifyApproval, recordApproval, verifyExecuteBinding,
  signedRequestFreshnessIssue,
} from "./core.mjs";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : `  (${detail})`}`);
  ok ? passed++ : failed++;
}
const throws = (fn) => { try { fn(); return false; } catch { return true; } };

// ---------- canonicalization: full vector set ----------
const vectors = JSON.parse(readFileSync(join(here, "..", "conformance", "vectors", "canonical.json"), "utf8"));
check("canonical vectors file carries 73 cases", vectors.cases.length === 73, `found ${vectors.cases.length}`);
let vecOk = 0;
for (const c of vectors.cases) {
  // NaN/Infinity raw cases fail JSON.parse itself; the conformance
  // runner counts that as rejection, and so does this test. Raw
  // input_json goes through the strict parser: duplicate keys reject
  // at parse time, before canonicalize (KNOWN-ISSUES #9).
  let input, parseFailed = false;
  try { input = "input_json" in c ? parseJsonStrict(c.input_json) : c.input; }
  catch { parseFailed = true; }
  if (c.error) {
    if (parseFailed || throws(() => canonicalize(input))) vecOk++;
    else console.log(`  FAIL  vector ${c.name}: must reject`);
  } else if (canonicalize(input) === c.canonical &&
             sha256hex(c.canonical) === c.sha256 &&
             hashOf(input).value === c.sha256 && hashOf(input).algorithm === "sha-256") vecOk++;
  else console.log(`  FAIL  vector ${c.name}`);
}
check(`canonicalize + sha256 + hashOf match all ${vectors.cases.length} vectors ` +
      `(${vectors.cases.filter((c) => c.error).length} reject cases)`, vecOk === vectors.cases.length);
check("commitmentHash is hashOf", commitmentHash === hashOf);
check("canonicalize rejects undefined/function/BigInt",
  throws(() => canonicalize(undefined)) && throws(() => canonicalize(() => {})) && throws(() => canonicalize(1n)));
check("assertNoLoneSurrogate accepts paired surrogates, rejects lone",
  !throws(() => assertNoLoneSurrogate("a\u{1F600}b")) &&
  throws(() => assertNoLoneSurrogate("\uD800")) && throws(() => assertNoLoneSurrogate("x\uDC00")));

// ---------- predicates ----------
check("isObj", isObj({}) && !isObj(null) && !isObj([]) && !isObj("x") && !isObj(1));
check("moneyEq exact amount+currency only",
  moneyEq({ amount_minor: 100, currency: "USD" }, { amount_minor: 100, currency: "USD" }) &&
  !moneyEq({ amount_minor: 99, currency: "USD" }, { amount_minor: 100, currency: "USD" }) &&
  !moneyEq({ amount_minor: 101, currency: "USD" }, { amount_minor: 100, currency: "USD" }) &&
  !moneyEq({ amount_minor: 100, currency: "EUR" }, { amount_minor: 100, currency: "USD" }) &&
  !moneyEq(null, { amount_minor: 100, currency: "USD" }) && !moneyEq({ amount_minor: 100 }, { amount_minor: 100, currency: "USD" }));
check("findNonCanonical paths",
  findNonCanonical({ a: [1, { b: 1.5 }] }, "") === "a[1].b" &&
  findNonCanonical({ a: "ok", n: -0 }, "") === null &&
  findNonCanonical(2 ** 53, "") === "(root)" &&
  findNonCanonical({ s: "\uD800" }, "") === "s" &&
  findNonCanonical({ a: 1, b: [true, null, "x"] }, "") === null);

// ---------- sign / verify ----------
const biz = generateEd25519KeyPair();
const sign = createSigner({ privateKey: biz.privateKey, keyId: "biz-1" });
const doc = { quote_id: "q1", price: { amount_minor: 15400, currency: "USD" }, nested: { b: 2, a: [1, "x"] } };
const signed = sign(doc);
check("sign adds Ed25519 envelope, keeps document",
  signed.signature.algorithm === "Ed25519" && signed.signature.key_id === "biz-1" &&
  /^[A-Za-z0-9_-]{86}$/.test(signed.signature.value) && signed.quote_id === "q1" && !("signature" in doc));
check("verify accepts own signature", verifyEd25519(signed, biz.public_key));
check("re-signing strips prior signature and still verifies",
  verifyEd25519(sign(signed), biz.public_key));
check("signObject matches createSigner shape",
  verifyEd25519(signObject(doc, { privateKey: biz.privateKey, keyId: "biz-1" }), biz.public_key));
check("createSigner requires key + id", throws(() => createSigner({})) && throws(() => createSigner({ privateKey: biz.privateKey })));
const tampered = { ...signed, price: { amount_minor: 1, currency: "USD" } };
check("verify rejects tampered field", !verifyEd25519(tampered, biz.public_key));
const sigFlip = (signed.signature.value[0] === "A" ? "B" : "A") + signed.signature.value.slice(1);
check("verify rejects tampered signature bytes",
  !verifyEd25519({ ...signed, signature: { ...signed.signature, value: sigFlip } }, biz.public_key));
check("verify rejects wrong public key", !verifyEd25519(signed, generateEd25519KeyPair().public_key));
check("verify rejects algorithm mislabel / padding / truncation / missing signature",
  !verifyEd25519({ ...signed, signature: { ...signed.signature, algorithm: "ES256" } }, biz.public_key) &&
  !verifyEd25519({ ...signed, signature: { ...signed.signature, value: signed.signature.value + "==" } }, biz.public_key) &&
  !verifyEd25519({ ...signed, signature: { ...signed.signature, value: signed.signature.value.slice(0, 85) } }, biz.public_key) &&
  !verifyEd25519(doc, biz.public_key) && !verifyEd25519(null, biz.public_key) &&
  !verifyEd25519(signed, "not-a-key"));
check("verify returns false (not throw) on non-canonical content",
  !verifyEd25519({ ...signed, price: { amount_minor: 1.5, currency: "USD" } }, biz.public_key));

// ---------- HTTP envelope ----------
function mockRes() {
  return { status: null, headers: null, body: null,
    writeHead(s, h) { this.status = s; this.headers = h; },
    end(b) { this.body = JSON.parse(b); } };
}
{
  const res = mockRes(); send(res, 200, { ok: true }, { "Cache-Control": "no-store" });
  check("send: status, JSON + protocol-version headers, body",
    res.status === 200 && res.headers["Content-Type"] === "application/json" &&
    res.headers["Merchant-Agent-Protocol-Protocol-Version"] === "0.1" && res.headers["Cache-Control"] === "no-store" &&
    res.body.ok === true);
  const e = mockRes();
  err(e, 403, "merchant-agent-protocol.consent.cap_mismatch", "nope", { field_errors: [{ field: "scope", issue: "x" }] });
  check("err: category derived, retryable defaults false, field_errors kept",
    e.status === 403 && e.body.code === "merchant-agent-protocol.consent.cap_mismatch" && e.body.category === "consent" &&
    e.body.retryable === false && e.body.http_status === 403 && e.body.field_errors[0].field === "scope" &&
    typeof e.body.occurred_at === "string" && !("retry_after_seconds" in e.body));
  const r = mockRes();
  err(r, 429, "merchant-agent-protocol.policy.rate_limited", "slow down", { retryable: true, retry_after_seconds: 60, headers: { "Retry-After": "60" } });
  check("err: retryable + retry_after_seconds + extra headers",
    r.body.retryable === true && r.body.retry_after_seconds === 60 && r.headers["Retry-After"] === "60");
}

// ---------- readBody ----------
const reqOf = (text) => (async function* () { yield Buffer.from(text, "utf8"); })();
{
  let res = mockRes();
  assert.deepEqual(await readBody(reqOf('{"a":1}'), res), { a: 1 });
  check("readBody parses a JSON object", res.status === null);
  res = mockRes();
  check("readBody malformed JSON -> 400 malformed_json",
    (await readBody(reqOf("{nope"), res)) === undefined && res.status === 400 && res.body.code === "merchant-agent-protocol.validation.malformed_json");
  res = mockRes();
  check("readBody duplicate keys (nested) -> 400 duplicate_keys, retryable false",
    (await readBody(reqOf('{"a":{"b":1,"b":2}}'), res)) === undefined && res.status === 400 &&
    res.body.code === "merchant-agent-protocol.validation.duplicate_keys" && res.body.category === "validation" &&
    res.body.retryable === false);
  check("kit re-exports the strict parser (duplicate detection by code)",
    isDuplicateJsonKeyError((() => { try { parseJsonStrict('{"a":1,"\\u0061":2}'); } catch (e) { return e; } })()));
  res = mockRes();
  check("readBody non-object top level -> 400 malformed_json",
    (await readBody(reqOf("[1,2]"), res)) === undefined && res.status === 400 && res.body.code === "merchant-agent-protocol.validation.malformed_json");
  res = mockRes();
  check("readBody float leaf -> 400 non_canonical_number with field path",
    (await readBody(reqOf('{"price":1.5}'), res)) === undefined && res.status === 400 &&
    res.body.code === "merchant-agent-protocol.validation.non_canonical_number" && res.body.field_errors[0].field === "price");
  res = mockRes();
  check("readBody oversize -> 413 payload_too_large (custom cap)",
    (await readBody(reqOf('{"a":"' + "x".repeat(64) + '"}'), res, { maxBytes: 16 })) === undefined &&
    res.status === 413 && res.body.code === "merchant-agent-protocol.validation.payload_too_large");
  res = mockRes();
  const big = '{"a":"' + "x".repeat(256 * 1024) + '"}';
  check("readBody default cap is 256 KiB",
    (await readBody(reqOf(big), res)) === undefined && res.status === 413);
}

// ---------- origin guard + rate limiter ----------
check("originRejected: absent ok, same-host ok, cross-origin and malformed rejected",
  originRejected({ headers: { host: "shop.example" } }) === false &&
  originRejected({ headers: { host: "shop.example", origin: "https://shop.example" } }) === false &&
  originRejected({ headers: { host: "shop.example", origin: "https://evil.example" } }) === true &&
  originRejected({ headers: { host: "shop.example", origin: "not a url" } }) === true);
{
  let t = 0;
  const limited = createRateLimiter({ limit: 3, windowMs: 60000, now: () => t });
  check("rate limiter: limit per key per fixed window",
    [limited("1.1.1.1"), limited("1.1.1.1"), limited("1.1.1.1"), limited("1.1.1.1")].join() === "false,false,false,true" &&
    limited("2.2.2.2") === false);
  t = 60000;
  check("rate limiter: next window resets", limited("1.1.1.1") === false);
  const dflt = createRateLimiter();
  let last = false; for (let i = 0; i < 601; i++) last = dflt("9.9.9.9");
  check("rate limiter: default limit 600/minute", last === true);
}

// ---------- verifyApproval matrix ----------
const NOW = Date.parse("2026-12-20T12:00:00.000Z");
const iso = (ms) => new Date(ms).toISOString();
const agent = generateEd25519KeyPair();
const agentSign = createSigner({ privateKey: agent.privateKey, keyId: "agent-1" });
const CAP = { amount_minor: 15400, currency: "USD" };

function makeQuote(over = {}) {
  const q = {
    quote_id: "quote-1", capability_id: "cleaning.book_visit",
    business: { domain: "brightnest.example.com", legal_name: "BrightNest" },
    expires_at: iso(NOW + 15 * 60000), approval_requirement: "user_approval",
    data_required: [
      { field: "user.pseudonymous_id", required: true },
      { field: "service.address", required: true },
      { field: "marketing.email", required: false },
    ],
    payment: { required: true, methods: ["card_wallet", "card"], amount_cap: { ...CAP } },
    ...over,
  };
  q.commitment_hash = hashOf({ quote_id: q.quote_id, cap: CAP });
  return q;
}
function makeApproval(q, mutate) {
  const a = {
    approval_id: "approval-1", quote_id: q.quote_id, capability_id: q.capability_id,
    business: { domain: q.business.domain }, commitment_hash: { ...q.commitment_hash },
    approver: { type: "user", pseudonymous_id: "user_1", platform: "agent-platform" },
    approved_at: iso(NOW), expires_at: iso(NOW + 10 * 60000),
    single_use: true, nonce: "nonce-0123456789abcdef", approval_method: "explicit_confirmation",
    scope: { max_amount: { ...CAP }, data_fields_consented: ["user.pseudonymous_id", "service.address"] },
    payment_authorization: {
      authorization_id: "auth-1", commitment_hash: { ...q.commitment_hash },
      amount_cap: { ...CAP }, method: "card_wallet", status: "authorized",
      purpose: "full_payment", valid_until: iso(NOW + 10 * 60000),
      token_reference: "tok_test_simulated_123",
    },
    protocol_version: "0.1",
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: {
      public_key: agent.public_key, algorithm: "Ed25519", key_id: "agent-1" } } },
  };
  if (mutate) mutate(a);
  return agentSign(a); // re-sign after mutation so each refusal is the intended one
}
const freshState = () => ({ approvals: new Map(), seenNonces: new Set(), usedAuthIds: new Set() });
const verdict = (a, q, state = freshState()) => verifyApproval(a, q, state, { now: NOW });
const refused = (name, a, q, status, code, state) => {
  const v = verdict(a, q, state);
  check(name, v.ok === false && v.status === status && v.code === code,
    `got ${JSON.stringify(v)}`);
};

{
  const q = makeQuote(), state = freshState();
  const a = makeApproval(q);
  check("approval: well-formed approval accepted", verdict(a, q, state).ok === true);
  check("approval: verifyApproval mutates no state",
    state.approvals.size === 0 && state.seenNonces.size === 0 && state.usedAuthIds.size === 0);
  const record = recordApproval(a, state);
  check("recordApproval stores unconsumed + marks nonce/auth used",
    record._consumed === false && state.approvals.get("approval-1") === record &&
    state.seenNonces.has(a.nonce) && state.usedAuthIds.has("auth-1"));
  refused("approval replay: same approval_id after record -> 409 already_recorded",
    a, q, 409, "merchant-agent-protocol.consent.approval_already_recorded", state);
  refused("approval replay: fresh id, reused nonce -> 409 approval_replay",
    makeApproval(q, (x) => { x.approval_id = "approval-2"; x.payment_authorization.authorization_id = "auth-2"; }),
    q, 409, "merchant-agent-protocol.consent.approval_replay", state);
  refused("approval: second live approval for same quote -> 409 already_recorded",
    makeApproval(q, (x) => { x.approval_id = "approval-3"; x.nonce = "nonce-fedcba9876543210";
      x.payment_authorization.authorization_id = "auth-3"; }),
    q, 409, "merchant-agent-protocol.consent.approval_already_recorded", state);
  refused("payment replay: reused authorization_id -> 409 authorization_reused",
    makeApproval(makeQuote({ quote_id: "quote-2" }), (x) => {
      x.approval_id = "approval-4"; x.nonce = "nonce-aaaaaaaabbbbbbbb"; }),
    makeQuote({ quote_id: "quote-2" }), 409, "merchant-agent-protocol.payment.authorization_reused", state);
  check("verifyApproval/recordApproval refuse missing replay state (no vacuous checks)",
    throws(() => verifyApproval(a, q, undefined, { now: NOW })) &&
    throws(() => verifyApproval(a, q, { approvals: new Map() }, { now: NOW })) &&
    throws(() => recordApproval(a, null)));
}

const q = makeQuote();
refused("unknown top-level field -> 400 unknown_critical_field",
  makeApproval(q, (x) => { x.surprise = 1; }), q, 400, "merchant-agent-protocol.validation.unknown_critical_field");
refused("non-namespaced extension key -> 400 unknown_critical_field",
  makeApproval(q, (x) => { x.extensions.plain = {}; }), q, 400, "merchant-agent-protocol.validation.unknown_critical_field");
refused("unsupported protocol_version -> 400 unsupported_version",
  makeApproval(q, (x) => { x.protocol_version = "9.9"; }), q, 400, "merchant-agent-protocol.validation.unsupported_version");
refused("grant-backed approval -> 403 delegated_approval_not_supported",
  makeApproval(q, (x) => { x.grant_id = "grant-1"; }), q, 403, "merchant-agent-protocol.consent.delegated_approval_not_supported");
refused("delegate approver -> 403 delegated_approval_not_supported",
  makeApproval(q, (x) => { x.approver.type = "delegate"; }), q, 403, "merchant-agent-protocol.consent.delegated_approval_not_supported");
refused("unknown quote -> 404 unknown_quote", makeApproval(q), undefined, 404, "merchant-agent-protocol.validation.unknown_quote");
refused("expired quote -> 410 quote_expired",
  makeApproval(q), makeQuote({ expires_at: iso(NOW - 1000) }), 410, "merchant-agent-protocol.consent.quote_expired");
refused("commitment hash mismatch -> 403 commitment_hash_mismatch",
  makeApproval(q, (x) => { x.commitment_hash.value = "0".repeat(64); }),
  q, 403, "merchant-agent-protocol.consent.commitment_hash_mismatch");
refused("capability mismatch -> 403 commitment_hash_mismatch",
  makeApproval(q, (x) => { x.capability_id = "other.capability"; }),
  q, 403, "merchant-agent-protocol.consent.commitment_hash_mismatch");
refused("business mismatch -> 403 commitment_hash_mismatch",
  makeApproval(q, (x) => { x.business.domain = "evil.example.com"; }),
  q, 403, "merchant-agent-protocol.consent.commitment_hash_mismatch");
refused("single_use false -> 403 approval_replay",
  makeApproval(q, (x) => { x.single_use = false; }), q, 403, "merchant-agent-protocol.consent.approval_replay");
refused("short nonce -> 400 invalid_approval",
  makeApproval(q, (x) => { x.nonce = "short"; }), q, 400, "merchant-agent-protocol.validation.invalid_approval");
refused("approved_at outside ±5min -> 403 approval_expired",
  makeApproval(q, (x) => { x.approved_at = iso(NOW - 6 * 60000); }), q, 403, "merchant-agent-protocol.consent.approval_expired");
refused("approval already expired -> 410 approval_expired",
  makeApproval(q, (x) => { x.expires_at = iso(NOW - 1000); }), q, 410, "merchant-agent-protocol.consent.approval_expired");
refused("approval expires after quote -> 403 approval_expired",
  makeApproval(q, (x) => { x.expires_at = iso(NOW + 20 * 60000); }), q, 403, "merchant-agent-protocol.consent.approval_expired");
refused("approver with extra field -> 403 invalid_approver",
  makeApproval(q, (x) => { x.approver.email = "a@b.example"; }), q, 403, "merchant-agent-protocol.consent.invalid_approver");
refused("unsupported approval_method -> 403 strong_approval_required",
  makeApproval(q, (x) => { x.approval_method = "clicked_ok"; }), q, 403, "merchant-agent-protocol.consent.strong_approval_required");
{
  const strongQ = makeQuote({ approval_requirement: "strong_approval" });
  refused("strong_approval quote + explicit_confirmation -> 403 strong_approval_required",
    makeApproval(strongQ), strongQ, 403, "merchant-agent-protocol.consent.strong_approval_required");
  check("strong_approval quote + passkey accepted",
    verdict(makeApproval(strongQ, (x) => { x.approval_method = "passkey"; }), strongQ).ok === true);
}
refused("cap above quote cap -> 403 cap_mismatch (exact equality, not ceiling)",
  makeApproval(q, (x) => { x.scope.max_amount.amount_minor = CAP.amount_minor + 1; }),
  q, 403, "merchant-agent-protocol.consent.cap_mismatch");
refused("cap below quote cap -> 403 cap_mismatch",
  makeApproval(q, (x) => { x.scope.max_amount.amount_minor = CAP.amount_minor - 1; }),
  q, 403, "merchant-agent-protocol.consent.cap_mismatch");
refused("cap wrong currency -> 403 cap_mismatch",
  makeApproval(q, (x) => { x.scope.max_amount.currency = "EUR"; }), q, 403, "merchant-agent-protocol.consent.cap_mismatch");
refused("data_fields_consented missing -> 400 invalid_approval",
  makeApproval(q, (x) => { delete x.scope.data_fields_consented; }), q, 400, "merchant-agent-protocol.validation.invalid_approval");
refused("under-consent: required service.address not consented -> 403 required_data_not_consented",
  makeApproval(q, (x) => { x.scope.data_fields_consented = ["user.pseudonymous_id"]; }),
  q, 403, "merchant-agent-protocol.consent.required_data_not_consented");
refused("over-consent: undeclared field -> 403 data_overcollection",
  makeApproval(q, (x) => { x.scope.data_fields_consented.push("user.ssn"); }),
  q, 403, "merchant-agent-protocol.policy.data_overcollection");
check("optional declared field may be consented or not",
  verdict(makeApproval(q, (x) => { x.scope.data_fields_consented.push("marketing.email"); }), q).ok === true);

// payment binding floor
const pa = (mutate) => makeApproval(q, (x) => mutate(x.payment_authorization, x));
refused("payment_authorization missing -> 403 payment_authorization_invalid",
  makeApproval(q, (x) => { delete x.payment_authorization; }),
  q, 403, "merchant-agent-protocol.payment.payment_authorization_invalid");
refused("payment not bound to commitment -> 403 binding_mismatch",
  pa((p) => { p.commitment_hash.value = "0".repeat(64); }), q, 403, "merchant-agent-protocol.payment.binding_mismatch");
refused("payment cap mismatch -> 403 payment cap_mismatch",
  pa((p) => { p.amount_cap.amount_minor = CAP.amount_minor + 100; }), q, 403, "merchant-agent-protocol.payment.cap_mismatch");
refused("payment method not offered -> 403 payment_authorization_invalid",
  pa((p) => { p.method = "bank_transfer"; }), q, 403, "merchant-agent-protocol.payment.payment_authorization_invalid");
refused("payment valid_until beyond approval expiry -> 403 authorization_expired",
  pa((p) => { p.valid_until = iso(NOW + 12 * 60000); }), q, 403, "merchant-agent-protocol.payment.authorization_expired");
refused("payment valid_until in the past -> 403 authorization_expired",
  pa((p) => { p.valid_until = iso(NOW - 1000); }), q, 403, "merchant-agent-protocol.payment.authorization_expired");
refused("payment quote_id mismatch -> 403 binding_mismatch",
  pa((p) => { p.quote_id = "quote-other"; }), q, 403, "merchant-agent-protocol.payment.binding_mismatch");
refused("payment payee mismatch -> 403 binding_mismatch",
  pa((p) => { p.business = { domain: "evil.example.com" }; }), q, 403, "merchant-agent-protocol.payment.binding_mismatch");
refused("payment payer mismatch -> 403 binding_mismatch",
  pa((p) => { p.payer = { pseudonymous_id: "someone_else" }; }), q, 403, "merchant-agent-protocol.payment.binding_mismatch");
refused("grant-backed payment -> 403 binding_mismatch",
  pa((p) => { p.grant_id = "grant-1"; }), q, 403, "merchant-agent-protocol.payment.binding_mismatch");
refused("raw card number as token_reference -> 403 payment_authorization_invalid",
  pa((p) => { p.token_reference = "4242 4242 4242 4242"; }),
  q, 403, "merchant-agent-protocol.payment.payment_authorization_invalid");
refused("missing authorization_id -> 409 authorization_reused",
  pa((p) => { delete p.authorization_id; }), q, 409, "merchant-agent-protocol.payment.authorization_reused");
check("payment not required: authorization may be absent",
  verdict(makeApproval(makeQuote({ payment: { required: false, methods: [], amount_cap: { ...CAP } } }),
    (x) => { delete x.payment_authorization; }),
    makeQuote({ payment: { required: false, methods: [], amount_cap: { ...CAP } } })).ok === true);

// signer floor
refused("platform-bound signer authority -> 403 signer_authority_unverifiable",
  makeApproval(q, (x) => { x.signer = { authority: "platform_bound", public_key: agent.public_key }; }),
  q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
refused("signer key != presented agent key -> 403 signer_authority_unverifiable",
  makeApproval(q, (x) => { x.signer = { authority: "self_asserted", public_key: biz.public_key }; }),
  q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
refused("agent key extension missing -> 403 signer_authority_unverifiable",
  makeApproval(q, (x) => { delete x.extensions; }), q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
refused("agent public_key malformed -> 403 signer_authority_unverifiable",
  makeApproval(q, (x) => {
    x.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key.public_key = "short"; }),
  q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
refused("agent key_id != signature key_id -> 403 signer_authority_unverifiable",
  makeApproval(q, (x) => {
    x.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key.key_id = "agent-2"; }),
  q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
{
  const good = makeApproval(q);
  refused("approval tampered after signing -> 403 invalid_signature",
    { ...good, scope: { ...good.scope, data_fields_consented: [...good.scope.data_fields_consented] },
      approved_at: iso(NOW + 1000) },
    q, 403, "merchant-agent-protocol.consent.invalid_signature");
  const other = generateEd25519KeyPair();
  const wrongKey = createSigner({ privateKey: other.privateKey, keyId: "agent-1" })(
    (() => { const a = makeApproval(q); const { signature, ...rest } = a; return rest; })());
  refused("signed by a different key than presented -> 403 invalid_signature",
    wrongKey, q, 403, "merchant-agent-protocol.consent.invalid_signature");
}

// ---------- verifyExecuteBinding ----------
{
  const state = freshState();
  const record = recordApproval(makeApproval(q), state);
  check("execute binding: fresh approval ok",
    verifyExecuteBinding(record, q, { now: NOW }).ok === true);
  const consumed = { ...record, _consumed: true };
  let v = verifyExecuteBinding(consumed, q, { now: NOW });
  check("execute binding: consumed -> 409 approval_replay (before expiry checks)",
    !v.ok && v.status === 409 && v.code === "merchant-agent-protocol.consent.approval_replay" &&
    verifyExecuteBinding(consumed, makeQuote({ expires_at: iso(NOW - 1) }), { now: NOW }).code === "merchant-agent-protocol.consent.approval_replay");
  v = verifyExecuteBinding(record, makeQuote({ expires_at: iso(NOW - 1) }), { now: NOW });
  check("execute binding: quote expired -> 410 quote_expired",
    !v.ok && v.status === 410 && v.code === "merchant-agent-protocol.consent.quote_expired");
  v = verifyExecuteBinding({ ...record, expires_at: iso(NOW - 1) }, q, { now: NOW });
  check("execute binding: approval expired -> 410 approval_expired",
    !v.ok && v.status === 410 && v.code === "merchant-agent-protocol.consent.approval_expired");
  v = verifyExecuteBinding(
    { ...record, scope: { max_amount: { amount_minor: 1, currency: "USD" } } }, q, { now: NOW });
  check("execute binding: cap no longer binds -> 403 cap_mismatch",
    !v.ok && v.status === 403 && v.code === "merchant-agent-protocol.consent.cap_mismatch");
}

// ---------- agent-key algorithm parity (ES256/RS256 approvals) ----------
{
  const makeParityAgent = (algorithm, key_id) => {
    const { privateKey, publicKey } = algorithm === "ES256"
      ? generateKeyPairSync("ec", { namedCurve: "P-256" })
      : generateKeyPairSync("rsa", { modulusLength: 2048 });
    const entry = { key_id, algorithm, status: "active",
      public_key: publicKey.export({ format: "der", type: "spki" }).toString("base64url") };
    const signApproval = (unsigned, { sigAlgorithm = algorithm, sigKeyId = key_id,
                                       encoding = "jose" } = {}) => {
      const bytes = Buffer.from(canonicalize(unsigned), "utf8");
      const value = (algorithm === "ES256"
        ? cryptoSign("sha256", bytes, { key: privateKey,
            dsaEncoding: encoding === "der" ? "der" : "ieee-p1363" })
        : cryptoSign("sha256", bytes, { key: privateKey,
            padding: encoding === "pss" ? cryptoConstants.RSA_PKCS1_PSS_PADDING
                                         : cryptoConstants.RSA_PKCS1_PADDING,
            ...(encoding === "pss" ? { saltLength: 32 } : {}) })
      ).toString("base64url");
      return { ...unsigned, signature: { algorithm: sigAlgorithm, key_id: sigKeyId,
        value, signed_at: iso(NOW) } };
    };
    return { algorithm, entry, signApproval };
  };
  for (const algorithm of ["ES256", "RS256"]) {
    const parity = makeParityAgent(algorithm, `agent-${algorithm.toLowerCase()}`);
    const unsigned = (() => { const a = makeApproval(q); const { signature, ...rest } = a;
      rest.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key = parity.entry;
      return rest; })();
    check(`${algorithm} agent approval accepted`,
      verdict(parity.signApproval(unsigned), q).ok === true);
    check(`${algorithm} verifySignedDocument binds presented key`,
      verifySignedDocument(parity.signApproval(unsigned), parity.entry) === true &&
      verifySignedDocument(parity.signApproval(unsigned),
        { ...parity.entry, key_id: "other" }) === false);
    const otherAlg = algorithm === "ES256" ? "RS256" : "ES256";
    refused(`${algorithm} approval relabeled ${otherAlg} -> 403 signer_authority_unverifiable`,
      parity.signApproval(unsigned, { sigAlgorithm: otherAlg }),
      q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
    refused(`${algorithm} approval relabeled none -> 403 signer_authority_unverifiable`,
      parity.signApproval(unsigned, { sigAlgorithm: "none" }),
      q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
    refused(`${algorithm} approval key_id mismatch -> 403 signer_authority_unverifiable`,
      parity.signApproval(unsigned, { sigKeyId: "agent-other" }),
      q, 403, "merchant-agent-protocol.consent.signer_authority_unverifiable");
    refused(`${algorithm === "ES256" ? "DER-form ES256" : "PSS-as-RS256"} approval -> 403 invalid_signature`,
      parity.signApproval(unsigned, { encoding: algorithm === "ES256" ? "der" : "pss" }),
      q, 403, "merchant-agent-protocol.consent.invalid_signature");
    // Business-key set verification through the kit (discovery/quote shape).
    const bizDoc = parity.signApproval({ quote_id: "q-biz", price: { ...CAP } });
    check(`${algorithm} business document verifies against signing_keys set`,
      verifyAgainstSigningKeys(bizDoc, [parity.entry]) === true &&
      verifyAgainstSigningKeys(bizDoc, [{ ...parity.entry, algorithm: otherAlg }]) === false &&
      verifyAgainstSigningKeys(bizDoc, [parity.entry, parity.entry]) === false);
  }
}

// Cycle 21 signed-request freshness: signed requested_at, never signed_at.
{
  const now = Date.now();
  check("freshness: fresh requested_at ok",
    signedRequestFreshnessIssue({ requested_at: new Date(now).toISOString() }, now) === null);
  check("freshness: missing requested_at refused (fresh signed_at cannot substitute)",
    signedRequestFreshnessIssue({ signature: { signed_at: new Date(now).toISOString() } }, now) !== null);
  check("freshness: stale requested_at refused despite fresh signed_at",
    signedRequestFreshnessIssue({ requested_at: new Date(now - 3600_000).toISOString(),
      signature: { signed_at: new Date(now).toISOString() } }, now) !== null);
  check("freshness: future requested_at beyond skew refused",
    signedRequestFreshnessIssue({ requested_at: new Date(now + 3600_000).toISOString() }, now) !== null);
}
console.log(`\n${passed} passed, ${failed} failed (kit/core).`);
process.exit(failed ? 1 : 0);
