#!/usr/bin/env node
// Business Agent Protocol conformance validator.
// Zero dependencies: Node.js builtins only. This is an independent
// implementation of the checking side — it shares no code with the
// reference server, so a pass means the wire protocol agrees, not the code.
// Object shapes checked are those of the normative schemas in schemas/.
//
// Usage:
//   node validate.mjs <base-url> [--require L1|L2|L3|L4] [--json]
//
// Levels (spec/CORE.md section 12):
//   L1 discoverable   signed discovery document, identity, endpoints, policies
//   L2 quotable       typed capabilities, binding signed quote, approval hash binding
//   L3 transactable   idempotent execute, signed receipt, error taxonomy
//   L4 full lifecycle status follow-up, idempotent cancel, dispute evidence bundle
//
// Exit code: 0 if the achieved level meets --require (default L4), else 1.
import { constants, createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { pathToFileURL } from "node:url";

// CLI entry only when run directly; importing this module (e.g. the
// canonical-vector runner checking the validator's own canonicalizer,
// KNOWN-ISSUES #15) must not start a validation run.
const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
const args = process.argv.slice(2);
const base = (args.find((a) => !a.startsWith("--")) ?? "").replace(/\/$/, "");
const requireIdx = args.indexOf("--require");
const requireLevel = (requireIdx >= 0 ? args[requireIdx + 1] ?? "L4" : "L4").toUpperCase();
const asJson = args.includes("--json");
if (isMain && !base) {
  console.error("usage: node validate.mjs <base-url> [--require L1|L2|L3|L4] [--json]");
  process.exit(2);
}

const ERROR_CATEGORIES = new Set([
  "validation", "consent", "payment", "capacity",
  "policy", "transient", "business_fault", "agent_fault",
]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// --- independent canonical-JSON + signature verification -------------------
// BAP canonical form (spec/CANONICALIZATION.md): RFC 8785 (JCS) restricted
// to the subset signed objects use — sorted keys, no whitespace, integers.
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer or unsafe number in signed/hashed object");
    return String(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("lone surrogate in signed/hashed object");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate in signed/hashed object");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
// commitment_hash = {algorithm:"sha-256", value: SHA-256 hex of canonical
// quote minus signature/commitment_hash} (spec/CANONICALIZATION.md).
const commitmentHash = (quote) => {
  const { signature, commitment_hash, ...rest } = quote ?? {};
  return { algorithm: "sha-256", value: sha256Hex(rest) };
};
const hashesEqual = (a, b) => Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);
// Strict unpadded base64url (spec/CANONICALIZATION.md section 2.1):
// padding, foreign alphabets, impossible lengths, and non-canonical
// trailing bits all reject -- Buffer's decoder alone accepts them.
function decodeB64UrlStrict(value) {
  if (typeof value !== "string" || !value || value.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  return bytes.toString("base64url") === value ? bytes : null;
}
// Verify Ed25519 (raw 32-byte key), ES256 (ECDSA P-256+SHA-256, JOSE
// raw R||S signature, SPKI key), or RS256 (RSASSA-PKCS1-v1_5+SHA-256,
// modulus >= 2048 bits, SPKI key). The published key entry's algorithm
// must equal signature.algorithm: a key is never reinterpreted under a
// different algorithm than it was published with.
function verifyDoc(doc, keyEntry) {
  const sig = doc?.signature;
  if (!sig?.value || typeof sig.key_id !== "string") return false;
  if (!["Ed25519", "ES256", "RS256"].includes(sig.algorithm)) return false;
  if (!keyEntry || keyEntry.algorithm !== sig.algorithm || keyEntry.key_id !== sig.key_id) return false;
  const sigBytes = decodeB64UrlStrict(sig.value);
  const keyBytes = decodeB64UrlStrict(keyEntry.public_key);
  if (!sigBytes || !keyBytes) return false;
  if ((sig.algorithm === "Ed25519" || sig.algorithm === "ES256") && sigBytes.length !== 64) return false;
  if (sig.algorithm === "RS256" && sigBytes.length < 256) return false;
  const { signature, ...unsigned } = doc;
  try {
    let key;
    if (sig.algorithm === "Ed25519") {
      if (keyBytes.length !== 32) return false;
      key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: keyEntry.public_key }, format: "jwk" });
    } else {
      key = createPublicKey({ key: keyBytes, format: "der", type: "spki" });
      if (!key.export({ format: "der", type: "spki" }).equals(keyBytes)) return false;
      if (sig.algorithm === "ES256" &&
          (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1")) return false;
      if (sig.algorithm === "RS256") {
        const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
        if (key.asymmetricKeyType !== "rsa" || bits < 2048) return false;
        if (sigBytes.length !== Math.ceil(bits / 8)) return false;
      }
    }
    const message = Buffer.from(canonical(unsigned), "utf8");
    return sig.algorithm === "Ed25519" ? verify(null, message, key, sigBytes)
      : sig.algorithm === "ES256" ? verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, sigBytes)
      : verify("sha256", message, { key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
  } catch { return false; }
}
// Signing-key status policy (schemas/discovery.schema.json,
// docs/KEY-CUSTODY.md): live documents (discovery, quote) must be
// signed by a published, *active* key matching signature.key_id --
// not merely the first active key, and never a pending/retiring/
// retired/revoked one. Archival documents (receipt, lifecycle event,
// evidence bundle) may verify under retiring/retired keys signed at
// or before valid_until, or a revoked key signed strictly before
// revoked_at (revoked without revoked_at verifies nothing).
function keyUsableFor(key, doc, kind) {
  const signedMs = Date.parse(doc?.signature?.signed_at ?? "");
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
function verifyBusinessDoc(signingKeys, doc, kind) {
  const matches = (signingKeys ?? []).filter((k) => k.key_id === doc?.signature?.key_id);
  if (matches.length !== 1) return false; // unpublished or ambiguous key_id
  const key = matches[0];
  return keyUsableFor(key, doc, kind) && verifyDoc(doc, key);
}
function signDoc(doc, keyId, privateKey) {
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
}

// --- harness ----------------------------------------------------------------
const results = []; // {level, name, pass, detail}
function check(level, name, pass, detail = "") {
  results.push({ level, name, pass: Boolean(pass), detail });
  return Boolean(pass);
}
const MAX_RESPONSE_BYTES = 1024 * 1024;
async function call(method, path, body) {
  // Redirects are never followed: the registry runs this validator against
  // submitted domains, so a 3xx hop to another origin (internal service,
  // other tenant) would be SSRF by proxy. A redirect is a failed check.
  // Bodies are byte-capped and calls time out for the same reason.
  let res;
  try {
    res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
  } catch { return { status: 0, ok: false, json: null }; }
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => {});
    return { status: res.status, ok: false, json: null };
  }
  const chunks = [];
  let total = 0;
  try {
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > MAX_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          return { status: res.status, ok: false, json: null };
        }
        chunks.push(value);
      }
    }
  } catch { return { status: res.status, ok: false, json: null }; }
  let json = null;
  try { json = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* non-JSON body */ }
  return { status: res.status, ok: res.ok, json };
}
// Schema-shaped error object, unwrapped: {code:"bap.<category>.<code>", ...}
const isError = (r) =>
  r.json && ERROR_CATEGORIES.has(r.json.category) &&
  typeof r.json.code === "string" && r.json.code.startsWith(`bap.${r.json.category}.`) &&
  typeof r.json.message === "string" && typeof r.json.retryable === "boolean" &&
  typeof r.json.occurred_at === "string";

async function main() {
  // ---- L1: discoverable ----------------------------------------------------
  const disc = await call("GET", "/.well-known/business-agent.json");
  const d = disc.json ?? {};
  check("L1", "discovery document served at /.well-known/business-agent.json (bap_version 0.1)",
    disc.ok && d.bap_version === "0.1");
  check("L1", "protocol_versions declared", Array.isArray(d.protocol_versions) && d.protocol_versions.length > 0, (d.protocol_versions ?? []).join(","));
  const signingKeys = d.signing_keys ?? [];
  const activeKey = signingKeys.find(
    (k) => k.status === "active" && k.key_id &&
      ["Ed25519", "ES256", "RS256"].includes(k.algorithm) && k.public_key) ?? {};
  check("L1", "business identity with top-level signing_keys incl. an active key (Ed25519/ES256/RS256; key_id/algorithm/public_key/status)",
    Boolean(d.business?.legal_name && d.business?.domain && activeKey.key_id));
  check("L1", "endpoints declared (capabilities + actions, https URLs)",
    ["capabilities", "actions"].every((k) => typeof d.endpoints?.[k] === "string" && d.endpoints[k].startsWith("https://")));
  check("L1", "policies + human fallback declared", Boolean(d.policies?.data_use_url && d.human_fallback?.url));
  check("L1", "graceful gaps declared (unsupported actions with alternatives + feedback)",
    Array.isArray(d.graceful_gaps?.unsupported) && d.graceful_gaps.unsupported.every((u) => u.action && u.alternative) &&
    Boolean(d.graceful_gaps.feedback_endpoint || d.graceful_gaps.feedback_email));
  check("L1", "scopes_supported with change/reversibility/personal-data hints",
    Array.isArray(d.scopes_supported) && d.scopes_supported.length > 0 &&
    d.scopes_supported.every((x) => x.id && x.change && x.reversibility && x.personal_data));
  check("L1", "conversation policy: AI disclosure + human handoff",
    d.conversation_policy?.ai_disclosure_required === true && d.conversation_policy?.human_handoff_available === true);
  check("L1", "discovery signature verifies against the published, active key matching signature.key_id",
    verifyBusinessDoc(signingKeys, d, "live"),
    d.signature?.key_id ?? "");
  // Endpoint URLs are canonical https; map their pathnames onto the base URL.
  const pathOf = (u) => { try { return new URL(u).pathname.replace(/\/$/, ""); } catch { return ""; } };
  const capabilitiesPath = pathOf(d.endpoints?.capabilities);
  const actionsPath = pathOf(d.endpoints?.actions);

  // ---- L2: quotable ---------------------------------------------------------
  const capsRes = capabilitiesPath ? await call("GET", capabilitiesPath) : { json: null };
  const capabilities = capsRes.json?.capabilities ?? [];
  check("L2", "capabilities listed", capabilities.length > 0, `${capabilities.length} capability(ies)`);
  const cap = capabilities.find((c) => c.action_type === "reserve") ?? capabilities[0] ?? {};
  check("L2", "capability is typed (capability_id, title, business, input/output JSON Schemas)",
    Boolean(/^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/.test(cap.capability_id ?? "") && cap.title && cap.business?.domain && cap.input_schema?.type && cap.output_schema?.type),
    cap.capability_id ?? "");
  check("L2", "capability declares pricing, commitment, approval, data_required, idempotency",
    Boolean(cap.pricing?.model && typeof cap.commitment?.binding_quote === "boolean" && cap.approval_requirement && Array.isArray(cap.data_required) && cap.idempotency?.required));

  // example_input may live under any reverse-domain extension (the
  // inspector accepts any); requiring the reference namespace made a
  // partner's own namespace fail with haircut parameters and then crash
  // below on quote.payment (pilot simulation, Loop 14).
  const exampleInput = Object.values(cap.extensions ?? {})
    .find((ext) => ext && typeof ext === "object" && !Array.isArray(ext) &&
      ext.example_input && typeof ext.example_input === "object" && !Array.isArray(ext.example_input))
    ?.example_input ?? { service_id: "haircut", party_size: 1 };
  const parameters = { ...exampleInput };
  if ("starts_at" in parameters) parameters.starts_at = new Date(Date.now() + (7 + Math.random() * 60) * 86400_000).toISOString();
  const quoteRes = actionsPath ? await call("POST", `${actionsPath}/quote`, { capability_id: cap.capability_id, parameters }) : { json: null };
  const quote = quoteRes.json ?? {};
  check("L2", "quote issued for example parameters", quoteRes.ok && UUID.test(quote.quote_id ?? ""), quote.quote_id ?? JSON.stringify(quote).slice(0, 120));
  check("L2", "quote carries parameters, exact price, line_items, terms, future expiry",
    Boolean(quote.parameters && Number.isInteger(quote.price?.amount_minor) && Array.isArray(quote.line_items) && quote.terms?.summary && quote.terms?.cancellation_policy && Date.parse(quote.expires_at) > Date.now()),
    quote.price ? `${quote.price.amount_minor} ${quote.price.currency}, expires ${quote.expires_at}` : "");
  check("L2", "commitment_hash = {sha-256, SHA-256 of canonical quote minus signature/commitment_hash}",
    hashesEqual(quote.commitment_hash, commitmentHash(quote)));
  check("L2", "quote signature verifies against a published, active key", verifyBusinessDoc(signingKeys, quote, "live"));

  // Approval bound to the exact commitment hash (agent-signed, schema-shaped).
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const agentPublicKey = publicKey.export({ format: "jwk" }).x;
  // One stable approver: cancel/dispute sign the ownership proof for
  // the same approver/key as the approval.
  const approver = { type: "user", pseudonymous_id: `validator_${randomUUID().slice(0, 8)}`, platform: "conformance-validator" };
  const receiptAction = (action, receiptId, key, extra = {}) => signDoc({
    receipt_id: receiptId, idempotency_key: key, action,
    requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    ...extra,
    extensions: {
      "org.businessagentprotocol.reference": {
        agent_signing_key: { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey, status: "active" },
      },
    },
  }, "validator-1", privateKey);
  const requiredDataFields = [...new Set((quote.data_required ?? [])
    .filter((d) => d?.required && typeof d.field === "string" && d.field).map((d) => d.field))];
  if (!requiredDataFields.length) requiredDataFields.push("user.pseudonymous_id");
  const makeApproval = (hash) => signDoc({
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: cap.capability_id,
    business: quote.business,
    commitment_hash: hash,
    approver,
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    // Consent to exactly the fields the quote declares required (a
    // cleaning visit needs service.address; hardcoding pseudonymous_id
    // made every such vertical unapprovable by the validator).
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: requiredDataFields, purpose: "conformance check" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
        ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet",
      provider: "conformance-validator",
      token_reference: "tok_validator_test_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: hash,
      status: "authorized",
    },
    extensions: {
      "org.businessagentprotocol.reference": {
        agent_signing_key: { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey, status: "active" },
      },
    },
  }, "validator-1", privateKey);
  // A failed quote must report failed checks, not crash the validator
  // and mask the root cause (pilot simulation, Loop 14).
  const quotable = Boolean(actionsPath && quoteRes.ok && quote.payment?.amount_cap && quote.commitment_hash);
  const badApproval = quotable
    ? await call("POST", `${actionsPath}/approve`, makeApproval({ algorithm: "sha-256", value: "0".repeat(64) }))
    : { ok: false, json: null };
  check("L2", "approval with wrong commitment hash is rejected (consent error)",
    quotable && !badApproval.ok && badApproval.json?.category === "consent",
    badApproval.json?.code ?? (quotable ? "" : "no quotable quote"));
  const approvalRes = quotable ? await call("POST", `${actionsPath}/approve`, makeApproval(quote.commitment_hash)) : { ok: false, json: null };
  const approval = approvalRes.json ?? {};
  check("L2", "approval bound to commitment hash accepted (schema-shaped, signature intact)",
    approvalRes.ok && UUID.test(approval.approval_id ?? "") && hashesEqual(approval.commitment_hash, quote.commitment_hash) && verifyDoc(approval, { key_id: "validator-1", algorithm: "Ed25519", public_key: agentPublicKey }),
    approval.approval_id ?? "");

  // ---- L3: transactable -------------------------------------------------------
  const executeBody = {
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    idempotency_key: `validator_${randomUUID()}`,
  };
  const execRes = actionsPath ? await call("POST", `${actionsPath}/execute`, executeBody) : { json: null };
  const receipt = execRes.json ?? {};
  check("L3", "execute succeeds with approval + payment authorization",
    execRes.ok && UUID.test(receipt.receipt_id ?? "") && receipt.status === "completed",
    receipt.references?.confirmation_code ?? "");
  check("L3", "receipt signature verifies (archival key policy)", verifyBusinessDoc(signingKeys, receipt, "archival"));
  check("L3", "receipt amount_charged, commitment_hash, dispute window match the quote",
    receipt.amount_charged?.amount_minor === quote.price?.amount_minor &&
    hashesEqual(receipt.commitment_hash, quote.commitment_hash) &&
    Boolean(receipt.dispute?.window_ends_at && receipt.dispute?.route_url));
  const replay = actionsPath ? await call("POST", `${actionsPath}/execute`, executeBody) : { json: null };
  check("L3", "idempotent execute replay returns same receipt",
    replay.ok && replay.json?.receipt_id === receipt.receipt_id);
  const fetched = actionsPath && receipt.receipt_id
    ? await call("GET", `${actionsPath}/receipts/${receipt.receipt_id}`) : { json: null };
  check("L3", "receipt retrievable by id and signature verifies",
    fetched.ok && verifyBusinessDoc(signingKeys, fetched.json ?? {}, "archival"));
  const badCap = actionsPath ? await call("POST", `${actionsPath}/quote`, { capability_id: "does.not_exist", parameters: {} }) : { json: null };
  check("L3", "errors use the standard taxonomy (bap.<category>.<code>, unwrapped)",
    !badCap.ok && isError(badCap), badCap.json?.code ?? "");
  const noKey = actionsPath ? await call("POST", `${actionsPath}/execute`, { quote_id: quote.quote_id, approval_id: approval.approval_id }) : { json: null };
  check("L3", "execute without idempotency key is rejected", !noKey.ok && isError(noKey), noKey.json?.code ?? "");

  // ---- L4: full lifecycle -------------------------------------------------------
  const status = actionsPath && receipt.receipt_id
    ? await call("GET", `${actionsPath}/status/${receipt.receipt_id}`) : { json: null };
  const events = status.json?.lifecycle_events ?? [];
  check("L4", "status follow-up by receipt id with signed lifecycle events",
    status.ok && typeof status.json?.status === "string" && events.length > 0 &&
    events.every((e) => UUID.test(e.event_id ?? "") && e.event_hash?.algorithm === "sha-256" && verifyBusinessDoc(signingKeys, e, "archival")),
    `${status.json?.status ?? ""}, ${events.length} events`);
  // Event replay (§8): subject-scoped, after_sequence exclusive. Servers
  // with BAP_EVENTS_TOKEN set require bearer + events.read; the validator
  // runs against the default (receipt-capability) mode.
  const eventsPath = actionsPath ? actionsPath.replace(/\/actions$/, "/events") : null;
  const eventReplay = eventsPath && receipt.receipt_id
    ? await call("GET", `${eventsPath}?subject=receipt:${receipt.receipt_id}&limit=500`) : { json: null };
  const replayEvents = eventReplay.json?.events ?? [];
  check("L4", "event replay returns signed sequenced envelopes with gap/dedup reporting",
    eventReplay.ok && replayEvents.length === events.length &&
    replayEvents.every((e, i) => e.event_id === events[i].event_id &&
      e.sequence === events[i].sequence && verifyBusinessDoc(signingKeys, e, "archival")) &&
    eventReplay.json?.gap?.detected === false &&
    eventReplay.json?.dedup?.key === "event_id" &&
    typeof eventReplay.json?.retention?.event_retention_days === "number",
    `${replayEvents.length} events replayed`);
  const dispute = actionsPath && receipt.receipt_id
    ? await call("POST", `${actionsPath}/dispute`,
        receiptAction("dispute", receipt.receipt_id, `validator_dispute_${randomUUID()}`,
          { reason: "charged_incorrectly", description: "conformance check" }))
    : { json: null };
  const evidence = dispute.json?.evidence ?? {};
  check("L4", "dispute returns evidence bundle (discovery hash + signed quote/approval/receipt)",
    dispute.ok && dispute.json?.status === "opened" && Boolean(evidence.discovery?.document_hash) &&
    hashesEqual(evidence.quote?.commitment_hash, quote.commitment_hash) && verifyBusinessDoc(signingKeys, evidence.quote ?? {}, "archival") &&
    hashesEqual(evidence.approval?.commitment_hash, quote.commitment_hash) &&
    evidence.receipt?.receipt_id === receipt.receipt_id && verifyBusinessDoc(signingKeys, evidence.receipt ?? {}, "archival"));
  const cancelBody = receiptAction("cancel", receipt.receipt_id, `validator_cancel_${randomUUID()}`);
  const cancel = actionsPath ? await call("POST", `${actionsPath}/cancel`, cancelBody) : { json: null };
  check("L4", "cancel issues signed cancellation receipt",
    cancel.ok && cancel.json?.status === "cancelled" && verifyBusinessDoc(signingKeys, cancel.json ?? {}, "archival"));
  const cancelReplay = actionsPath ? await call("POST", `${actionsPath}/cancel`, cancelBody) : { json: null };
  check("L4", "cancel is idempotent", cancelReplay.ok && cancelReplay.json?.receipt_id === cancel.json?.receipt_id);
  const statusAfter = actionsPath && receipt.receipt_id
    ? await call("GET", `${actionsPath}/status/${receipt.receipt_id}`) : { json: null };
  check("L4", "status reflects cancellation", statusAfter.json?.status === "cancelled");

  // ---- report ------------------------------------------------------------------
  const levels = ["L1", "L2", "L3", "L4"];
  let achieved = "none";
  for (const level of levels) {
    if (results.filter((r) => r.level === level).every((r) => r.pass)) achieved = level;
    else break;
  }
  const passed = results.filter((r) => r.pass).length;
  if (asJson) {
    console.log(JSON.stringify({ base, achieved, required: requireLevel, passed, total: results.length, results }, null, 2));
  } else {
    console.log(`Business Agent Protocol conformance — ${base}\n`);
    for (const level of levels) {
      console.log(`${level}`);
      for (const r of results.filter((x) => x.level === level)) {
        console.log(`  ${r.pass ? "PASS" : "FAIL"}  ${r.name}${r.detail ? `  (${r.detail})` : ""}`);
      }
    }
    console.log(`\n${passed}/${results.length} checks passed — level achieved: ${achieved} (required: ${requireLevel})`);
  }
  const rank = (l) => levels.indexOf(l);
  process.exit(rank(achieved) >= rank(requireLevel) && achieved !== "none" ? 0 : 1);
}

if (isMain) {
  main().catch((err) => {
    console.error(`validator error: ${err.message} (is the business server running at ${base}?)`);
    process.exit(1);
  });
}

// Exported for conformance/canonical-vectors.mjs so a validator-only
// canonicalization drift fails CI (KNOWN-ISSUES #15). Still independent:
// this code is checked against the vectors, not shared with servers.
export { canonical as validatorCanonical };
