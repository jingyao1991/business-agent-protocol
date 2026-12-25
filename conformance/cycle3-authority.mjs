#!/usr/bin/env node
// Cycle-3 authority rules (docs/reviews/cycle-3.md): signer authority
// binding (CIMD/Web Bot Auth alignment, pinned platform directory,
// fail-closed unverifiable claims), mandate/delegation representation,
// grant issuance consent proof, float-in-signed-object canonical
// rejection, authenticated receipt/status reads option.
// Spawns reference + seller + gateway (default profile) and a reference
// instance with MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY=1 +
// MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS=1 + MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE.
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
  : JSON.stringify(v);
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const signDoc = (doc) => {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  };
  return { key, privateKey, signDoc,
    signValue: (doc) => sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") };
}
const children = [];
async function start(args, env, ready) {
  const proc = spawn("node", args, { cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let buf = "";
  const url = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(ready); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
  return url;
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, ok: res.ok, json };
}
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });

/** Signed execute owner proof (cycle 21; ignored where auth reads off). */
function executeHeaders(agent, approver, body) {
  const nonce = `nonce-${randomUUID()}`;
  const requestedAt = new Date().toISOString();
  const signed = agent.signDoc({ action: "execute", quote_id: body.quote_id,
    approval_id: body.approval_id, idempotency_key: body.idempotency_key,
    requester: approver, nonce, requested_at: requestedAt });
  return {
    "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
    "merchant-agent-protocol-read-platform": approver.platform,
    "merchant-agent-protocol-read-nonce": nonce,
    "merchant-agent-protocol-read-requested-at": requestedAt,
    "merchant-agent-protocol-read-key-id": agent.key.key_id,
    "merchant-agent-protocol-read-signature": signed.signature.value,
  };
}
function buildApproval(agent, approver, quote, capabilityId, mutate) {
  const cap = quote.payment.amount_cap;
  const approval = {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap, data_fields_consented: (quote.data_required ?? []).map((d) => d.field), purpose: "cycle3" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle3-wallet",
      token_reference: "tok_test_cycle3_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  };
  if (mutate) mutate(approval);
  return agent.signDoc(approval);
}
function buildMandate({ kind, principal, delegate, principalAgent, quote, capabilityId, scopeMutate, hashMutate }) {
  const core = {
    mandate_id: `mandate_${randomUUID()}`, kind, principal,
    ...(delegate ? { delegate } : {}),
    scope: {
      capability_ids: [capabilityId],
      business_domains: [quote.business.domain],
      max_amount: quote.payment.amount_cap,
      data_fields: (quote.data_required ?? []).map((d) => d.field),
    },
    valid_from: new Date(Date.now() - 60000).toISOString(),
    valid_until: new Date(Date.now() + 86400_000).toISOString(),
    sub_delegation_allowed: false,
    principal_signing_key: principalAgent.key,
  };
  if (scopeMutate) scopeMutate(core.scope);
  const mandate = { ...core, mandate_hash: sha256Hash(core),
    principal_signature: { algorithm: "Ed25519", key_id: principalAgent.key.key_id,
      value: principalAgent.signValue(core), signed_at: new Date().toISOString() } };
  if (hashMutate) hashMutate(mandate);
  return mandate;
}
function grantRequest(agent, grantor, business, scopes, mutate) {
  const terms = {
    business, grantor, scopes, capability_ids: [], data_fields: ["user.pseudonymous_id"],
    spending_cap: null, purpose: "cycle3 grant",
    expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  };
  const { capability_ids: _omit, ...bodyTerms } = terms;
  const body = { ...bodyTerms,
    consent: { method: "explicit_confirmation", consented_at: new Date().toISOString(),
      terms_hash: sha256Hash(terms) },
    nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(), extensions: ext(agent) };
  if (mutate) mutate(body, terms);
  return agent.signDoc(body);
}

async function exercise(label, base, prefix, capabilityId, parameters, createScope) {
  const agent = makeAgent(`cycle3-${label}`);
  const approver = { type: "user", pseudonymous_id: `user_cycle3_${label}`, platform: "cycle3-harness" };
  const discovery = (await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  const business = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
  check(`${label}: discovery advertises authority/read policy flags`,
    discovery.policies?.authenticated_reads === false &&
    discovery.policies?.signer_authority_required === false);
  let quoteSeq = 0;
  const newQuote = async () => {
    const params = parameters.starts_at
      ? { ...parameters, starts_at: new Date(Date.parse(parameters.starts_at) + (quoteSeq++) * 86400_000).toISOString() }
      : parameters;
    return (await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`,
      { capability_id: capabilityId, parameters: params })).json;
  };
  const quote = await newQuote();
  check(`${label}: quote issued`, !!quote?.quote_id, quote?.code ?? "");
  if (!quote?.quote_id) return;
  const approve = (a) => call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, a);

  // Float in signed parameters/extensions: taxonomy rejection, not 500/sig.
  const floatQuote = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`,
    { capability_id: capabilityId, parameters: { ...parameters, ratio: 1.5 } });
  check(`${label}: float quote parameter rejected non_canonical_number`,
    floatQuote.json?.code === "merchant-agent-protocol.validation.non_canonical_number", floatQuote.json?.code ?? "");
  const floatApproval = await approve(buildApproval(agent, approver, quote, capabilityId,
    (a) => { a.extensions["com.example.ratio"] = { ratio: 0.25 }; }));
  check(`${label}: float in signed approval extension rejected non_canonical_number`,
    floatApproval.json?.code === "merchant-agent-protocol.validation.non_canonical_number", floatApproval.json?.code ?? "");

  // Signer authority claims.
  const unverifiable = await approve(buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.signer = { authority: "platform_cimd", platform_domain: "cycle3-harness",
      client_id: "https://cycle3-harness/client.json", key_id: agent.key.key_id,
      algorithm: "Ed25519", public_key: agent.key.public_key };
  }));
  check(`${label}: unverifiable platform authority claim fails closed`,
    unverifiable.json?.code === "merchant-agent-protocol.consent.signer_authority_unverifiable", unverifiable.json?.code ?? "");
  const mismatched = await approve(buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.signer = { authority: "platform_cimd", platform_domain: "other.example.com",
      client_id: "https://other.example.com/client.json", key_id: agent.key.key_id, algorithm: "Ed25519" };
  }));
  check(`${label}: signer platform != presenter platform rejected`,
    mismatched.json?.code === "merchant-agent-protocol.consent.signer_authority_invalid", mismatched.json?.code ?? "");

  // Mandates: unrepresented, forged, out-of-scope, then valid standing.
  const noMandate = await approve(buildApproval(agent, approver, quote, capabilityId,
    (a) => { a.approval_method = "delegated_mandate"; }));
  check(`${label}: delegated_mandate without mandate object rejected`,
    noMandate.json?.code === "merchant-agent-protocol.consent.mandate_required", noMandate.json?.code ?? "");
  const forged = await approve(buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.approval_method = "delegated_mandate";
    a.mandate = buildMandate({ kind: "standing_mandate", principal: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      principalAgent: agent, quote, capabilityId,
      hashMutate: (m) => { m.scope.max_amount = { amount_minor: 99999999, currency: m.scope.max_amount.currency }; } });
  }));
  check(`${label}: mandate scope tampered after principal signature rejected`,
    forged.json?.code === "merchant-agent-protocol.consent.mandate_invalid", forged.json?.code ?? "");
  const exceeded = await approve(buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.approval_method = "delegated_mandate";
    a.mandate = buildMandate({ kind: "standing_mandate", principal: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      principalAgent: agent, quote, capabilityId,
      scopeMutate: (s) => { s.max_amount = { amount_minor: 1, currency: s.max_amount.currency }; } });
  }));
  check(`${label}: mandate max_amount below cap rejected scope_exceeded`,
    exceeded.json?.code === "merchant-agent-protocol.consent.mandate_scope_exceeded", exceeded.json?.code ?? "");
  const subDelegation = await approve(buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.approval_method = "delegated_mandate";
    a.mandate = buildMandate({ kind: "standing_mandate", principal: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      principalAgent: agent, quote, capabilityId,
      hashMutate: (m) => { m.sub_delegation_allowed = true; } });
  }));
  check(`${label}: sub-delegation claim rejected`, !subDelegation.ok, subDelegation.json?.code ?? "");

  // Grant consent proof.
  const grantor = { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
  const noConsent = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`,
    grantRequest(agent, grantor, business, [createScope], (b) => { delete b.consent; }));
  check(`${label}: grant without consent proof rejected`,
    noConsent.json?.code === "merchant-agent-protocol.consent.grant_consent_invalid", noConsent.json?.code ?? "");
  const wrongTerms = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`,
    grantRequest(agent, grantor, business, [createScope],
      (b) => { b.purpose = "broader than consented"; }));
  check(`${label}: grant terms differing from consented terms_hash rejected`,
    wrongTerms.json?.code === "merchant-agent-protocol.consent.grant_consent_invalid", wrongTerms.json?.code ?? "");
  const wrongBusiness = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`,
    grantRequest(agent, grantor, { domain: "evil.example.com" }, [createScope]));
  check(`${label}: grant consented for another business rejected`, !wrongBusiness.ok,
    wrongBusiness.json?.code ?? "");
  const goodGrant = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`,
    grantRequest(agent, grantor, business, [createScope]));
  check(`${label}: grant with consent proof issued, consent on signed grant doc`,
    goodGrant.status === 201 && goodGrant.json?.grant?.consent?.terms_hash?.value,
    goodGrant.json?.code ?? "");

  // Valid standing mandate completes the flow (quote not burned by attacks).
  const approval = buildApproval(agent, approver, quote, capabilityId, (a) => {
    a.approval_method = "delegated_mandate";
    a.signer = { authority: "self_asserted", platform_domain: approver.platform,
      key_id: agent.key.key_id, algorithm: "Ed25519", public_key: agent.key.public_key };
    a.mandate = buildMandate({ kind: "standing_mandate", principal: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      principalAgent: agent, quote, capabilityId });
  });
  const approved = await approve(approval);
  check(`${label}: valid standing-mandate approval accepted`, approved.ok, approved.json?.code ?? "");
  const exec = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `cycle3_${randomUUID()}` });
  check(`${label}: mandate approval executes`, exec.ok && !!exec.json?.receipt_id, exec.json?.code ?? "");

  // Valid delegation on a fresh quote: delegate approves for principal.
  const quote2 = await newQuote();
  const principalAgent = makeAgent(`cycle3-principal-${label}`);
  const principal = { pseudonymous_id: `principal_cycle3_${label}`, platform: "cycle3-harness" };
  const delegateApprover = { type: "delegate", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
  const delegated = buildApproval(agent, delegateApprover, quote2, capabilityId, (a) => {
    a.approval_method = "delegated_mandate";
    a.mandate = buildMandate({ kind: "delegation", principal,
      delegate: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform, relationship: "assistant" },
      principalAgent, quote: quote2, capabilityId });
  });
  const delegatedRes = await approve(delegated);
  check(`${label}: valid delegation approval accepted`, delegatedRes.ok, delegatedRes.json?.code ?? "");
}

async function exerciseAuthorityRequired() {
  const label = "authority-required";
  const platformDomain = "agents.example.com";
  const agent = makeAgent("cycle3-platform-key-1");
  const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle3-"));
  const trustedFile = join(tmp, "trusted-platforms.json");
  writeFileSync(trustedFile, JSON.stringify({ platforms: [{
    platform_domain: platformDomain,
    client_id: `https://${platformDomain}/.well-known/oauth-client.json`,
    keys: [{ key_id: agent.key.key_id, algorithm: "Ed25519",
      public_key: agent.key.public_key, status: "active",
      valid_from: new Date(Date.now() - 86400_000).toISOString() }],
  }] }));
  const base = await start(["reference/typescript/src/server.ts"], {
    MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY: "1", MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS: "1",
    MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: trustedFile,
  }, /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  const approver = { type: "user", pseudonymous_id: "user_cycle3_platform", platform: platformDomain };
  const discovery = (await call(base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label}: discovery advertises required authority + authenticated reads`,
    discovery.policies?.signer_authority_required === true &&
    discovery.policies?.authenticated_reads === true);
  const quote = (await call(base, "POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "appointment.reserve",
    parameters: { service_id: "haircut",
      starts_at: new Date(Date.UTC(2032, 0, 5, 10)).toISOString(), party_size: 1 },
  })).json;
  const approve = (a) => call(base, "POST", "/merchant-agent-protocol/actions/approve", a);
  const noSigner = await approve(buildApproval(agent, approver, quote, "appointment.reserve"));
  check(`${label}: approval without signer refused`,
    noSigner.json?.code === "merchant-agent-protocol.consent.signer_authority_required", noSigner.json?.code ?? "");
  const selfAsserted = await approve(buildApproval(agent, approver, quote, "appointment.reserve", (a) => {
    a.signer = { authority: "self_asserted", platform_domain: platformDomain,
      key_id: agent.key.key_id, algorithm: "Ed25519", public_key: agent.key.public_key };
  }));
  check(`${label}: self-asserted signer refused`,
    selfAsserted.json?.code === "merchant-agent-protocol.consent.signer_authority_required", selfAsserted.json?.code ?? "");
  const signer = { authority: "platform_cimd", platform_domain: platformDomain,
    client_id: `https://${platformDomain}/.well-known/oauth-client.json`,
    key_id: agent.key.key_id, algorithm: "Ed25519", public_key: agent.key.public_key };
  const approval = buildApproval(agent, approver, quote, "appointment.reserve",
    (a) => { a.signer = signer; });
  const approved = await approve(approval);
  check(`${label}: platform_cimd-bound approval accepted`, approved.ok, approved.json?.code ?? "");
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id,
    idempotency_key: `cycle3_${randomUUID()}` };
  const exec = await call(base, "POST", "/merchant-agent-protocol/actions/execute",
    execBody, executeHeaders(agent, approver, execBody));
  check(`${label}: execute succeeds`, exec.ok && !!exec.json?.receipt_id, exec.json?.code ?? "");
  const receiptId = exec.json.receipt_id;
  const unauth = await call(base, "GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`);
  check(`${label}: receipt read by id alone refused 401`,
    unauth.status === 401 && unauth.json?.code === "merchant-agent-protocol.consent.authenticated_read_required",
    unauth.json?.code ?? String(unauth.status));
  const readHeaders = (action, nonce, who = approver, signerAgent = agent) => {
    const requestedAt = new Date().toISOString();
    const doc = { action, receipt_id: receiptId,
      requester: { type: who.type, pseudonymous_id: who.pseudonymous_id, platform: who.platform },
      nonce, requested_at: requestedAt };
    return { "merchant-agent-protocol-read-requester": who.pseudonymous_id, "merchant-agent-protocol-read-platform": who.platform,
      "merchant-agent-protocol-read-nonce": nonce, "merchant-agent-protocol-read-requested-at": requestedAt,
      "merchant-agent-protocol-read-key-id": signerAgent.key.key_id,
      "merchant-agent-protocol-read-signature": signerAgent.signValue(doc) };
  };
  const nonce = `readnonce-${randomUUID()}`;
  const signedRead = await call(base, "GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`,
    undefined, readHeaders("receipt.read", nonce));
  check(`${label}: signed receipt read accepted`, signedRead.ok &&
    signedRead.json?.receipt_id === receiptId, signedRead.json?.code ?? "");
  const replay = await call(base, "GET", `/merchant-agent-protocol/actions/receipts/${receiptId}`,
    undefined, readHeaders("receipt.read", nonce));
  check(`${label}: signed read nonce replay refused`, !replay.ok, replay.json?.code ?? "");
  const attacker = makeAgent("cycle3-attacker");
  const wrongKey = await call(base, "GET", `/merchant-agent-protocol/actions/status/${receiptId}`,
    undefined, readHeaders("status.read", `readnonce-${randomUUID()}`, approver, attacker));
  check(`${label}: status read signed by wrong key refused`, !wrongKey.ok, wrongKey.json?.code ?? "");
  const signedStatus = await call(base, "GET", `/merchant-agent-protocol/actions/status/${receiptId}`,
    undefined, readHeaders("status.read", `readnonce-${randomUUID()}`));
  check(`${label}: signed status read accepted`, signedStatus.ok, signedStatus.json?.code ?? "");
  rmSync(tmp, { recursive: true, force: true });
}

try {
  const refBase = await start(["reference/typescript/src/server.ts"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("reference", refBase, "", "appointment.reserve",
    { service_id: "haircut", starts_at: new Date(Date.UTC(2032, 0, 2, 10)).toISOString(), party_size: 1 },
    "bookings.create");
  const sellerBase = await start(["examples/independent-seller/server.mjs"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("seller", sellerBase, "", "product.order",
    { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }, "orders.create");
  const gwBase = await start(["gateway/server.mjs"],
    { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle3-admin" },
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  const onboard = await fetch(`${gwBase}/admin/brands`, { method: "POST",
    headers: { "content-type": "application/json", "x-admin-token": "cycle3-admin" },
    body: JSON.stringify({ domain: "cycle3.example.com", name: "Cycle3 Example",
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 50, tags: ["serum"] }] }) });
  if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  await exercise("gateway", gwBase, "/brands/cycle3.example.com", "product.order",
    { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }, "orders.create");
  await exerciseAuthorityRequired();
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch {}
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
