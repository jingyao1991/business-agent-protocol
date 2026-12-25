// Shared Core server kit for the Merchant Agent Protocol (Draft 0.1,
// zero adopters). Zero dependencies, Node >= 18, ESM only.
//
// This module is the consent-bearing floor that examples/pilot-partner
// and examples/core-independent each used to copy-paste: canonical JSON,
// commitment hashing, Ed25519 sign/verify, the error envelope, the capped
// body reader, the fixed-window rate limiter, and the full approval
// verification sequence (hash / expiry / cap / consent fields /
// single-use / payment binding / signer floor). Extracted faithfully:
// where the two servers agreed, wire behaviour and error codes are
// unchanged; where they differed, the stricter behaviour won and the
// divergence is documented in kit/README-core.md.
//
// examples/core-independent deliberately does NOT import this kit: its
// value is proving the spec alone is implementable. New partner servers
// should import this instead of copying either example.
//
// Honest limits: in-memory state is the caller's problem (this kit only
// reads/records the Maps/Sets you pass in), signing is Ed25519 (the
// RECOMMENDED algorithm; verification accepts Ed25519/ES256/RS256 for
// business, agent, and principal keys alike), payments are simulated
// (token_reference is checked for shape, never charged), and nothing
// here is published to a package registry.
import crypto from "node:crypto";
// Shared strict verifier (identity/verify.mjs, CANONICALIZATION §2.1).
import { SIGNING_ALGORITHMS, verifyDocument, verifyWithSigningKey } from "../identity/verify.mjs";
export { SIGNING_ALGORITHMS };
import { isDuplicateJsonKeyError, parseJsonStrict } from "../identity/strict-json.mjs";
// Shared abuse brakes (cycle 20): IPv6 /64 buckets + weighted holds.
import { normalizeIp, quoteHoldWeight, rateLimitBucketKey } from "../identity/rate-limit.mjs";
export { quoteHoldWeight, rateLimitBucketKey };

// Re-exported so partner servers built on the kit parse inbound JSON
// the same strict way readBody does (duplicate keys rejected at any
// depth, KNOWN-ISSUES #9) without a second import path to learn.
export { DuplicateJsonKeyError, isDuplicateJsonKeyError, parseJsonStrict } from "../identity/strict-json.mjs";

// ---------- canonical JSON (spec/CANONICALIZATION.md: JCS subset) ----------
// Safe integers only, UTF-16 code-unit key sort, minimal escaping via
// JSON.stringify, lone surrogates rejected in strings and keys.
export function canonicalize(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("non-canonical number");
    return String(v === 0 ? 0 : v); // -0 -> 0
  }
  if (typeof v === "string") { assertNoLoneSurrogate(v); return JSON.stringify(v); }
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map((k) => { assertNoLoneSurrogate(k); return JSON.stringify(k) + ":" + canonicalize(v[k]); }).join(",") + "}";
  }
  throw new Error("non-canonical value");
}
export function assertNoLoneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new Error("lone surrogate");
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate");
  }
}

// ---------- hashing ----------
export const sha256hex = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
// Commitment hash of a document as it stands at call time. Callers hash
// the quote before adding commitment_hash/signature (both absent then).
export const hashOf = (obj) => ({ algorithm: "sha-256", value: sha256hex(canonicalize(obj)) });
export const commitmentHash = hashOf;
export const nowISO = () => new Date().toISOString();

// ---------- Ed25519 signing ----------
// Sign a document: strips any existing `signature`, canonicalizes the
// rest, and returns a copy carrying the signature envelope. The wire
// shape ({algorithm, key_id, value base64url, signed_at}) is unchanged
// from both example servers.
export function signObject(obj, { privateKey, keyId, now = nowISO } = {}) {
  const { signature, ...rest } = obj;
  const value = crypto.sign(null, Buffer.from(canonicalize(rest), "utf8"), privateKey).toString("base64url");
  return { ...rest, signature: { algorithm: "Ed25519", key_id: keyId, value, signed_at: now() } };
}
// Bind a key once, sign many documents: const sign = createSigner({...}).
export function createSigner({ privateKey, keyId, now } = {}) {
  if (!privateKey || !keyId) throw new TypeError("createSigner requires { privateKey, keyId }");
  return (obj) => signObject(obj, { privateKey, keyId, now });
}
// Fresh Ed25519 pair with the public half in the wire encoding (raw
// 32 bytes, base64url — the JWK `x` value discovery publishes).
export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { publicKey, privateKey, public_key: publicKey.export({ format: "jwk" }).x };
}
// Verify a signed document against one presented signing-key entry
// ({key_id, algorithm, public_key, status?}) — business, agent, or
// principal — via the shared strict verifier (identity/verify.mjs,
// CANONICALIZATION §2.1): Ed25519/ES256/RS256, signature key_id AND
// algorithm bound to the entry, strict unpadded base64url, DER-form
// ES256 / PSS-as-RS256 refused, presented status must be "active" when
// present. Returns false, never throws, on any defect.
export function verifySignedDocument(obj, key) {
  return verifyWithSigningKey(obj, key);
}
// Verify a signed document against a published signing_keys set
// (business discovery/quote live, receipt/event archival). Exactly one
// entry may carry the signature's key_id; algorithm/status policy per
// identity/verify.mjs. Never throws.
export function verifyAgainstSigningKeys(obj, keys, opts = {}) {
  return verifyDocument(obj, keys, opts);
}
// Verify a signed document against a base64url raw Ed25519 public key.
// Strict on shape: algorithm must be exactly "Ed25519", strict unpadded
// base64url, 64-byte signature; anything else — tampering, wrong key,
// non-canonical content — returns false, never throws. (Kept for
// existing callers; new code should present the full key entry to
// verifySignedDocument so key_id/algorithm bind.)
export function verifyEd25519(obj, pubB64) {
  const sig = obj?.signature;
  if (!sig || typeof sig.key_id !== "string" || !sig.key_id) return false;
  return verifyDocument(obj, [{
    key_id: sig.key_id, algorithm: "Ed25519", public_key: pubB64, status: "active",
  }]);
}

// Signed-request freshness (cycle 21): subscription registration and
// grant issuance (and any signed request like them) carry `requested_at`
// INSIDE the signed body; the business requires it within ±5 minutes.
// `signature.signed_at` is unauthenticated (inside the removed signature
// object) and must never be the freshness basis — rewriting it cannot
// resurrect a captured request. Returns an issue string, or null when
// fresh. Callers still verify the signature itself (verifySignedDocument)
// and the nonce; this checks only the signed timestamp. Management
// calls (list/renew/delete/revoke/audit) are management-token bearer,
// not signed requests, and have no requested_at.
export function signedRequestFreshnessIssue(body, nowMs = Date.now()) {
  if (!isObj(body) || typeof body.requested_at !== "string") {
    return "signed requested_at is required";
  }
  const requestedMs = Date.parse(body.requested_at);
  if (!Number.isFinite(requestedMs) || Math.abs(nowMs - requestedMs) > 5 * 60_000) {
    return "signed requested_at is outside ±5 minutes";
  }
  return null;
}

// ---------- small predicates ----------
export const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
// Money equality is exact: same minor units AND same currency. A cap
// that is merely "not exceeded" is a mismatch (cap equality rule).
// Closed money (cycle 18): exactly {amount_minor, currency}; a fee
// field riding inside money is an unknown critical term.
export const moneyEq = (a, b) => isObj(a) && isObj(b) &&
  Object.keys(a).length === 2 && Object.keys(b).length === 2 &&
  a.amount_minor === b.amount_minor && a.currency === b.currency;
// First non-canonical leaf (unsafe/non-integer number, lone-surrogate
// string) as a dotted path, or null. Preserved from both servers,
// including its gap: object *keys* are not scanned here, so a
// lone-surrogate key passes readBody and is only rejected later — by
// canonicalize itself (signing/verify) or by unknown-field checks.
// See README-core.md "Preserved gaps".
export function findNonCanonical(v, path) {
  if (typeof v === "number" && !Number.isSafeInteger(v)) return path || "(root)";
  if (typeof v === "string") { try { assertNoLoneSurrogate(v); } catch { return path || "(root)"; } }
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) { const r = findNonCanonical(v[i], `${path}[${i}]`); if (r) return r; } }
  if (isObj(v)) for (const k of Object.keys(v)) { const r = findNonCanonical(v[k], path ? `${path}.${k}` : k); if (r) return r; }
  return null;
}

// ---------- HTTP envelope ----------
export function send(res, status, obj, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", "Merchant-Agent-Protocol-Protocol-Version": "0.1", ...headers });
  res.end(JSON.stringify(obj));
}
// Error envelope: category is derived from the code's middle segment
// (merchant-agent-protocol.<category>.<name>), retryable defaults false.
export function err(res, status, code, message, opts = {}) {
  send(res, status, {
    code, category: code.split(".")[1], message, retryable: !!opts.retryable,
    occurred_at: nowISO(), http_status: status,
    ...(opts.field_errors ? { field_errors: opts.field_errors } : {}),
    ...(opts.retry_after_seconds != null ? { retry_after_seconds: opts.retry_after_seconds } : {}),
  }, opts.headers);
}

// Read and parse a JSON-object request body with a byte cap (default
// 256 KiB, as both servers). On any failure this writes the error
// response itself and returns undefined; the caller just returns.
// Rejects: oversize (413 payload_too_large), duplicate object keys at
// any depth (400 duplicate_keys, before canonicalization --
// KNOWN-ISSUES #9), malformed JSON or a non-object top level (400
// malformed_json), and any non-canonical leaf (400
// non_canonical_number with the offending field path).
export async function readBody(req, res, { maxBytes = 256 * 1024 } = {}) {
  const chunks = []; let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > maxBytes) { err(res, 413, "merchant-agent-protocol.validation.payload_too_large", "Request body too large"); return undefined; }
    chunks.push(c);
  }
  let parsed;
  try { parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8")); }
  catch (e) {
    if (isDuplicateJsonKeyError(e)) {
      err(res, 400, "merchant-agent-protocol.validation.duplicate_keys",
        `Body contains duplicate JSON object key ${JSON.stringify(e.key)}; duplicate keys are rejected`);
    } else {
      err(res, 400, "merchant-agent-protocol.validation.malformed_json", "Body is not valid JSON");
    }
    return undefined;
  }
  if (!isObj(parsed)) { err(res, 400, "merchant-agent-protocol.validation.malformed_json", "Body must be a JSON object"); return undefined; }
  const bad = findNonCanonical(parsed, "");
  if (bad) { err(res, 400, "merchant-agent-protocol.validation.non_canonical_number", `Non-canonical number at ${bad}`, { field_errors: [{ field: bad, issue: "must be a safe integer" }] }); return undefined; }
  return parsed;
}

// Cross-origin POST guard (core-independent had it, pilot-partner did
// not; the kit takes the stricter side). True means reject with
// 403 merchant-agent-protocol.policy.origin_rejected. No Origin header (non-browser
// agents) is allowed; an unparseable Origin is rejected.
export function originRejected(req) {
  const origin = req.headers?.origin;
  if (!origin) return false;
  try { return new URL(origin).host !== req.headers.host; }
  catch { return true; }
}

// ---------- rate limiting ----------
// Fixed-window per-key limiter, defaulting to both servers' declared
// 600/minute. Windows are wall-clock aligned, so a burst straddling a
// boundary can pass up to 2x the limit; it is a backstop, not a quota
// system — put a real limiter in front for production. `now` is
// injectable for tests. Cycle-18: the map no longer clears wholesale at
// capacity (a flood of distinct keys used to reset everyone's count,
// including the flooder's own bucket); expired windows evict, and a NEW
// key at capacity fails closed (limited) rather than allocating or
// resetting existing buckets. Cycle-20: IP keys bucket by IPv6 /64
// prefix (rotating host addresses in one /64 share a bucket; IPv4
// exact), so address rotation cannot mint fresh allowances. Non-IP
// keys (caller-chosen identifiers) are used verbatim.
export function createRateLimiter({ limit = 600, windowMs = 60000, maxEntries = 10000, now = Date.now } = {}) {
  const rl = new Map(); // key -> {window, count}
  return function rateLimited(key) {
    const ip = normalizeIp(key) ? rateLimitBucketKey(key) : String(key);
    const w = Math.floor(now() / windowMs);
    const entry = rl.get(ip);
    if (entry && entry.window === w) {
      entry.count += 1;
      return entry.count > limit;
    }
    if (!entry && rl.size >= maxEntries) {
      for (const [k, v] of rl) if (v.window !== w) rl.delete(k);
      if (rl.size >= maxEntries) return true; // fail closed for new keys
    }
    rl.set(ip, { window: w, count: 1 });
    return 1 > limit;
  };
}

// ---------- approval-fatigue gate (PA side, cycle-18 #14) ----------
// Approval prompts are a consent surface: a business (or a compromised
// agent loop) that generates endless near-identical quotes can fatigue
// the user into approving. This gate is the reference PA-side brake
// (APPROVAL-UX §4): per-business and global prompt budgets per hour,
// identical-commitment dedupe, and a decline cooldown for the same
// business+capability+amount. It never approves anything; check()
// returning {allowed:false} means do not prompt now (batch/defer), and
// the reason is for the PA's own log/UI, not for the business.
export function createApprovalGate({
  maxPromptsPerBusinessPerHour = 6,
  maxPromptsPerHour = 20,
  declineCooldownMs = 24 * 3600_000,
  maxEntries = 10000,
  now = Date.now,
} = {}) {
  const prompts = []; // {at, businessDomain}
  const presented = new Map(); // commitmentHash -> {at, decision|null}
  const declines = new Map(); // `${domain}|${capabilityId}|${amountMinor}|${currency}` -> at
  const prune = (t) => {
    while (prompts.length && prompts[0].at <= t - 3600_000) prompts.shift();
    for (const [k, v] of presented) if (v.at <= t - Math.max(declineCooldownMs, 3600_000)) presented.delete(k);
    for (const [k, at] of declines) if (at <= t - declineCooldownMs) declines.delete(k);
  };
  const declineKey = ({ businessDomain, capabilityId, amountMinor, currency }) =>
    JSON.stringify([businessDomain, capabilityId, amountMinor ?? null, currency ?? null]);
  return {
    /** May the PA prompt for this quote now? Records the presentation
     *  when allowed (so a second identical quote dedupes). */
    check(quote) {
      const t = now();
      prune(t);
      const { businessDomain, commitmentHash } = quote ?? {};
      if (typeof businessDomain !== "string" || !businessDomain ||
          typeof commitmentHash !== "string" || !/^[0-9a-f]{64}$/.test(commitmentHash)) {
        return { allowed: false, reason: "invalid_commitment" };
      }
      const prior = presented.get(commitmentHash);
      if (prior && prior.decision === "declined") {
        return { allowed: false, reason: "identical_commitment_declined" };
      }
      if (prior && prior.decision === null) {
        return { allowed: false, reason: "identical_commitment_already_presented" };
      }
      const declinedAt = declines.get(declineKey(quote));
      if (declinedAt !== undefined && t - declinedAt < declineCooldownMs) {
        return { allowed: false, reason: "decline_cooldown" };
      }
      if (prompts.filter((p) => p.businessDomain === businessDomain).length >=
          maxPromptsPerBusinessPerHour) {
        return { allowed: false, reason: "business_prompt_budget" };
      }
      if (prompts.length >= maxPromptsPerHour) {
        return { allowed: false, reason: "global_prompt_budget" };
      }
      if (presented.size >= maxEntries) {
        return { allowed: false, reason: "gate_state_capacity" };
      }
      prompts.push({ at: t, businessDomain });
      presented.set(commitmentHash, { at: t, decision: null });
      return { allowed: true, reason: null };
    },
    /** Record the user's decision for a presented commitment. */
    recordDecision(quote, decision) {
      if (!["approved", "declined"].includes(decision) ||
          typeof quote?.commitmentHash !== "string" ||
          !/^[0-9a-f]{64}$/.test(quote.commitmentHash)) return;
      const t = now();
      prune(t);
      if (!presented.has(quote.commitmentHash) && presented.size >= maxEntries) return;
      presented.set(quote.commitmentHash, { at: t, decision });
      if (decision === "declined") declines.set(declineKey(quote), t);
    },
  };
}

// ---------- approval verification ----------
// The closed set of top-level approval fields. Anything else is an
// unknown critical field; extensions must be namespaced keys.
export const APPROVAL_KEYS = new Set(["approval_id", "quote_id", "capability_id", "business", "grant_id", "commitment_hash", "approver", "approved_at", "expires_at", "single_use", "nonce", "scope", "approval_method", "payment_authorization", "protocol_version", "signature", "extensions", "signer", "mandate"]);

const fail = (status, code, message) => ({ ok: false, status, code, message });
const nowMsOf = (opts) => (typeof opts.now === "function" ? opts.now() : (opts.now ?? Date.now()));

function requireApprovalState(state) {
  if (!state || !(state.approvals instanceof Map) ||
      !(state.seenNonces instanceof Set) || !(state.usedAuthIds instanceof Set))
    throw new TypeError(
      "approval state must be { approvals: Map, seenNonces: Set, usedAuthIds: Set } " +
      "persisted across requests — without it replay/single-use checks are vacuous");
}

// Verify an approval against the quote it claims to approve, in the
// exact check order both servers used (first failure wins; status,
// code, and message are wire-identical). Pure check: mutates nothing.
// On { ok: true } the caller MUST recordApproval() before responding,
// or the same approval/nonce/authorization can be replayed.
//
//   verifyApproval(approval, quoteOrUndefined, state, { now }?)
//
// `quote` is the stored quote for approval.quote_id, or undefined if
// unknown (that case is part of the sequence: 404 unknown_quote, but
// only after the field/version/delegation checks). `state` is the
// caller's persistent { approvals, seenNonces, usedAuthIds }.
// `now` (ms epoch or () => ms) is injectable for tests.
//
// What it does NOT do: look up the quote, persist anything, charge a
// payment, resolve platform-bound signer authority (extension-tier,
// refused), or check business rules (stock, slots, pricing).
export function verifyApproval(a, q, state, opts = {}) {
  requireApprovalState(state);
  const { approvals, seenNonces, usedAuthIds } = state;
  const now = nowMsOf(opts);
  if (!isObj(a))
    return fail(400, "merchant-agent-protocol.validation.invalid_approval", "approval must be an object");
  // Cycle 18 (KNOWN-ISSUES #11): version first (negotiation signal),
  // then the full closed-keys matrix — nested consent/payment/identity
  // objects are refused on unknown fields, never ignore-and-approve
  // unrendered terms. Mirrors the reference/seller/gateway matrix.
  if (a.protocol_version !== undefined && a.protocol_version !== "0.1")
    return fail(400, "merchant-agent-protocol.validation.unsupported_version", "Unsupported protocol_version");
  for (const k of Object.keys(a)) if (!APPROVAL_KEYS.has(k))
    return fail(400, "merchant-agent-protocol.validation.unknown_critical_field", `Unknown field ${k} in approval`);
  const closed = (value, allowed, where) => {
    if (!isObj(value)) return null;
    for (const k of Object.keys(value)) if (!allowed.includes(k))
      return fail(400, "merchant-agent-protocol.validation.unknown_critical_field",
        `Unknown critical field: ${where}.${k}; consent/payment/identity-bearing unknowns are refused, not ignored.`);
    return null;
  };
  // Signature is excluded from the signed canonical form: extras would
  // be unsigned, post-signing-mutable terms. Closed everywhere.
  let issue = closed(a.signature, ["algorithm", "key_id", "value", "signed_at"], "signature") ||
    closed(a.commitment_hash, ["algorithm", "value"], "commitment_hash") ||
    closed(a.business, ["domain", "legal_name"], "business") ||
    closed(a.scope, ["max_amount", "data_fields_consented", "purpose"], "scope") ||
    closed(a.scope?.max_amount, ["amount_minor", "currency"], "scope.max_amount") ||
    closed(a.signer, ["authority", "platform_domain", "client_id", "key_id", "algorithm", "public_key"], "signer");
  if (issue) return issue;
  if (a.payment_authorization !== undefined) {
    const pa = a.payment_authorization;
    issue = closed(pa, ["authorization_id", "quote_id", "business", "payer", "purpose",
      "valid_until", "mandate_ref", "method", "provider", "token_reference",
      "amount_cap", "commitment_hash", "status", "grant_id"], "payment_authorization") ||
      closed(pa?.business, ["domain", "legal_name"], "payment_authorization.business") ||
      closed(pa?.payer, ["type", "pseudonymous_id", "platform"], "payment_authorization.payer") ||
      closed(pa?.amount_cap, ["amount_minor", "currency"], "payment_authorization.amount_cap") ||
      closed(pa?.commitment_hash, ["algorithm", "value"], "payment_authorization.commitment_hash") ||
      closed(pa?.mandate_ref, ["mandate_id", "mandate_hash"], "payment_authorization.mandate_ref") ||
      closed(pa?.mandate_ref?.mandate_hash, ["algorithm", "value"], "payment_authorization.mandate_ref.mandate_hash");
    if (issue) return issue;
  }
  if (a.extensions !== undefined && !isObj(a.extensions))
    return fail(400, "merchant-agent-protocol.validation.unknown_critical_field", "extensions must be an object");
  if (isObj(a.extensions)) {
    for (const k of Object.keys(a.extensions))
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(k))
        return fail(400, "merchant-agent-protocol.validation.unknown_critical_field", `Non-namespaced extension key ${k}`);
    const reference = a.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"];
    issue = closed(reference, ["agent_signing_key"], "extensions.reference") ||
      closed(reference?.agent_signing_key, ["key_id", "algorithm", "public_key", "status"], "agent_signing_key");
    if (issue) return issue;
  }
  if (a.grant_id !== undefined || a.mandate !== undefined || a.approval_method === "delegated_mandate" || a.approver?.type === "delegate")
    return fail(403, "merchant-agent-protocol.consent.delegated_approval_not_supported", "Grant/mandate/delegate approval is extension-tier; explicit user approval required");
  if (!q) return fail(404, "merchant-agent-protocol.validation.unknown_quote", "Unknown quote_id");
  if (a.quote_id !== q.quote_id)
    return fail(403, "merchant-agent-protocol.consent.commitment_hash_mismatch", "quote_id does not match the quote");
  if (a.business?.legal_name !== undefined && a.business.legal_name !== q.business.legal_name)
    return fail(403, "merchant-agent-protocol.consent.commitment_hash_mismatch", "business legal_name does not match the quote");
  if (Date.parse(q.expires_at) <= now) return fail(410, "merchant-agent-protocol.consent.quote_expired", "Quote expired");
  if (!isObj(a.commitment_hash) || a.commitment_hash.algorithm !== "sha-256" || a.commitment_hash.value !== q.commitment_hash.value)
    return fail(403, "merchant-agent-protocol.consent.commitment_hash_mismatch", "commitment_hash does not match the quote");
  if (a.capability_id !== q.capability_id || a.business?.domain !== q.business.domain)
    return fail(403, "merchant-agent-protocol.consent.commitment_hash_mismatch", "capability_id/business do not match the quote");
  if (a.single_use !== true) return fail(403, "merchant-agent-protocol.consent.approval_replay", "single_use must be true");
  if (typeof a.approval_id !== "string" || typeof a.nonce !== "string" || a.nonce.length < 16)
    return fail(400, "merchant-agent-protocol.validation.invalid_approval", "approval_id and nonce (>=16 chars) required");
  if (approvals.has(a.approval_id)) return fail(409, "merchant-agent-protocol.consent.approval_already_recorded", "approval_id already recorded");
  if (seenNonces.has(a.nonce)) return fail(409, "merchant-agent-protocol.consent.approval_replay", "nonce already seen");
  const isoMs = (v) => (typeof v === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(v)
    ? Date.parse(v) : NaN);
  const approvedAt = isoMs(a.approved_at), expiresAt = isoMs(a.expires_at);
  if (!approvedAt || Math.abs(now - approvedAt) > 5 * 60 * 1000)
    return fail(403, "merchant-agent-protocol.consent.approval_expired", "approved_at outside ±5 minute tolerance");
  if (!expiresAt || expiresAt <= now) return fail(410, "merchant-agent-protocol.consent.approval_expired", "Approval expired");
  if (expiresAt > Date.parse(q.expires_at)) return fail(403, "merchant-agent-protocol.consent.approval_expired", "Approval expires after quote");
  if (!isObj(a.approver) || a.approver.type !== "user" ||
      typeof a.approver.pseudonymous_id !== "string" || !a.approver.pseudonymous_id ||
      typeof a.approver.platform !== "string" || !a.approver.platform ||
      Object.keys(a.approver).some((k) => !["type", "pseudonymous_id", "platform"].includes(k)))
    return fail(403, "merchant-agent-protocol.consent.invalid_approver", "approver must be {type:\"user\",pseudonymous_id,platform}");
  if (!["explicit_confirmation", "biometric", "passkey"].includes(a.approval_method))
    return fail(403, "merchant-agent-protocol.consent.strong_approval_required", "Unsupported approval_method");
  // Stricter side of a divergence: core-independent enforced
  // strong_approval quotes, pilot-partner (user_approval only) never
  // had the branch. Keyed off the quote, so user_approval quotes are
  // unaffected. See README-core.md.
  if (q.approval_requirement === "strong_approval" && !["biometric", "passkey"].includes(a.approval_method))
    return fail(403, "merchant-agent-protocol.consent.strong_approval_required", "Strong approval required");
  if (!moneyEq(a.scope?.max_amount, q.payment.amount_cap))
    return fail(403, "merchant-agent-protocol.consent.cap_mismatch", "scope.max_amount must exactly equal quote payment.amount_cap");
  if (a.scope?.purpose !== undefined && typeof a.scope.purpose !== "string")
    return fail(400, "merchant-agent-protocol.validation.invalid_approval", "scope.purpose must be a string");
  const consented = a.scope?.data_fields_consented;
  if (!Array.isArray(consented) || consented.some((f) => typeof f !== "string") ||
      new Set(consented).size !== consented.length)
    return fail(400, "merchant-agent-protocol.validation.invalid_approval", "scope.data_fields_consented must be unique data-field strings");
  const declared = new Set(q.data_required.map((d) => d.field));
  for (const d of q.data_required) if (d.required && !consented.includes(d.field))
    return fail(403, "merchant-agent-protocol.consent.required_data_not_consented", `Required field ${d.field} not consented`);
  for (const f of consented) if (!declared.has(f))
    return fail(403, "merchant-agent-protocol.policy.data_overcollection", `Consented field ${f} beyond declared data_required`);
  // One live approval per quote (re-approval allowed once the prior
  // approval has expired or been consumed).
  for (const prev of approvals.values())
    if (prev.quote_id === q.quote_id && !prev._consumed && Date.parse(prev.expires_at) > now)
      return fail(409, "merchant-agent-protocol.consent.approval_already_recorded", "Quote already has a live approval");
  // Payment binding floor: the authorization must be bound to this
  // commitment, at exactly the quote cap, by an offered method, alive
  // no longer than the approval/quote, single-use, and an opaque
  // provider token — never a raw credential.
  if (q.payment.required) {
    const pa = a.payment_authorization;
    if (!isObj(pa)) return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid", "payment_authorization required");
    if (pa.commitment_hash?.value !== q.commitment_hash.value || pa.commitment_hash?.algorithm !== "sha-256")
      return fail(403, "merchant-agent-protocol.payment.binding_mismatch", "payment_authorization not bound to commitment_hash");
    if (!moneyEq(pa.amount_cap, q.payment.amount_cap))
      return fail(403, "merchant-agent-protocol.payment.cap_mismatch", "payment_authorization amount_cap must exactly equal quote cap");
    if (!q.payment.methods.includes(pa.method))
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid", "method not among quote payment.methods");
    // Cycle 22: status/purpose were unchecked in the kit floor — a
    // voided/captured authorization or a hold/no_show_fee/subscription
    // purpose funded a full capture. Purpose is bound to quote timing.
    if (pa.status !== "authorized")
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid", "payment_authorization status must claim authorized");
    const expectedPurpose = q.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    if (pa.purpose !== expectedPurpose)
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid",
        `payment_authorization.purpose must be ${expectedPurpose} for this quote`);
    if (!pa.valid_until || Date.parse(pa.valid_until) > expiresAt || Date.parse(pa.valid_until) > Date.parse(q.expires_at))
      return fail(403, "merchant-agent-protocol.payment.authorization_expired", "valid_until must be <= approval and quote expiry");
    if (Date.parse(pa.valid_until) <= now)
      return fail(403, "merchant-agent-protocol.payment.authorization_expired", "payment_authorization expired");
    if (pa.quote_id !== undefined && pa.quote_id !== q.quote_id)
      return fail(403, "merchant-agent-protocol.payment.binding_mismatch", "payment_authorization quote_id mismatch");
    if (pa.business !== undefined && pa.business?.domain !== q.business.domain)
      return fail(403, "merchant-agent-protocol.payment.binding_mismatch", "payment_authorization payee mismatch");
    if (pa.payer !== undefined &&
        (pa.payer?.pseudonymous_id !== a.approver.pseudonymous_id ||
         (pa.payer?.type !== undefined && pa.payer.type !== "user") ||
         (pa.payer?.platform !== undefined && pa.payer.platform !== a.approver.platform)))
      return fail(403, "merchant-agent-protocol.payment.binding_mismatch", "payment_authorization payer mismatch");
    if (pa.grant_id !== undefined || pa.mandate_ref !== undefined)
      return fail(403, "merchant-agent-protocol.payment.binding_mismatch", "Grant/mandate-backed authorization is extension-tier");
    if (typeof pa.token_reference !== "string" || !pa.token_reference || /^[0-9 -]{13,25}$/.test(pa.token_reference))
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid", "token_reference must be an opaque provider token, never a raw credential");
    // Cycle-17 R3: kit servers are sandbox/test builds (simulated
    // payments), so only sandbox tokens succeed; arbitrary tokens refuse.
    if (!/^tok_(test|sandbox)_[A-Za-z0-9_-]+$/.test(pa.token_reference))
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid", "test environment accepts only sandbox payment tokens (tok_test_*/tok_sandbox_*)");
    if (typeof pa.authorization_id !== "string" || !pa.authorization_id ||
        (pa.provider !== undefined && typeof pa.provider !== "string") ||
        usedAuthIds.has(pa.authorization_id))
      return fail(409, "merchant-agent-protocol.payment.authorization_reused", "payment_authorization already used");
  }
  // Signer floor: self-asserted agent key in the reference extension,
  // consistent with any signer block, signature must verify over the
  // whole approval. Platform-bound authority is extension-tier.
  const ext = a.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key;
  if (a.signer !== undefined) {
    if (a.signer?.authority !== "self_asserted")
      return fail(403, "merchant-agent-protocol.consent.signer_authority_unverifiable", "Platform-bound signer authority is extension-tier and cannot be resolved here");
    if (a.signer.public_key && ext?.public_key && a.signer.public_key !== ext.public_key)
      return fail(403, "merchant-agent-protocol.consent.signer_authority_unverifiable", "signer public_key does not match presented agent key");
    if ((a.signer.algorithm !== undefined &&
          (a.signer.algorithm !== a.signature?.algorithm ||
           (ext?.algorithm !== undefined && a.signer.algorithm !== ext.algorithm))) ||
        (a.signer.key_id !== undefined &&
          (a.signer.key_id !== a.signature?.key_id ||
           (ext?.key_id !== undefined && a.signer.key_id !== ext.key_id))))
      return fail(403, "merchant-agent-protocol.consent.signer_authority_unverifiable", "signer key_id/algorithm does not match presented agent key");
  }
  // Agent key parity (CANONICALIZATION §2.1): Ed25519/ES256/RS256 with
  // the §2.1 public_key encoding for the named algorithm, bound to the
  // signature's key_id and algorithm. A missing algorithm is the legacy
  // Ed25519-only shape and is read as Ed25519 (never as whatever
  // signature.algorithm claims).
  const agentAlgorithm = ext?.algorithm ?? "Ed25519";
  const publicKeyShape = agentAlgorithm === "Ed25519" ? /^[A-Za-z0-9_-]{43}$/
    : agentAlgorithm === "ES256" ? /^[A-Za-z0-9_-]{122}$/ : /^[A-Za-z0-9_-]{392,}$/;
  if (!isObj(ext) || typeof ext.public_key !== "string" || !publicKeyShape.test(ext.public_key) ||
      !SIGNING_ALGORITHMS.includes(agentAlgorithm) ||
      agentAlgorithm !== a.signature?.algorithm ||
      typeof ext.key_id !== "string" || !ext.key_id ||
      ext.key_id !== a.signature?.key_id ||
      (ext.status !== undefined && ext.status !== "active"))
    return fail(403, "merchant-agent-protocol.consent.signer_authority_unverifiable", "Agent signing key extension missing or malformed");
  if (!verifySignedDocument(a, { ...ext, algorithm: agentAlgorithm }))
    return fail(403, "merchant-agent-protocol.consent.invalid_signature", "Approval signature does not verify");
  return { ok: true };
}

// Record a verified approval: marks the approval_id, nonce, and
// payment authorization as seen so none can be replayed, and stores
// the approval unconsumed for execute. Call only after
// verifyApproval returned ok, and before responding to the client.
// Returns the stored record (approval plus _consumed: false).
export function recordApproval(a, state) {
  requireApprovalState(state);
  if (!isObj(a) || state.approvals.has(a.approval_id) ||
      state.seenNonces.has(a.nonce) ||
      (a.payment_authorization?.authorization_id &&
        state.usedAuthIds.has(a.payment_authorization.authorization_id))) {
    throw new Error("recordApproval: approval_id/nonce/payment authorization already recorded; refusing to overwrite replay state");
  }
  // Deep-copy: a shallow copy leaves scope/payment_authorization
  // aliased to the caller's objects, so post-approval mutation could
  // widen the stored cap/hash before execute.
  const record = { ...structuredClone(a), _consumed: false };
  state.approvals.set(a.approval_id, record);
  state.seenNonces.add(a.nonce);
  if (a.payment_authorization?.authorization_id) state.usedAuthIds.add(a.payment_authorization.authorization_id);
  return record;
}

// Execute-time binding re-check, in both servers' order: the stored
// approval must be unconsumed, quote and approval unexpired, and the
// approval must still bind the quote's commitment hash and cap.
// Idempotency-key handling and business capacity checks stay with the
// caller (they differ per business); mark _consumed = true only after
// this passes and any capacity check passes, before side effects.
export function verifyExecuteBinding(a, q, opts = {}) {
  const now = nowMsOf(opts);
  if (!isObj(a) || !isObj(q) || !isObj(q.payment) || !isObj(q.commitment_hash))
    return fail(400, "merchant-agent-protocol.validation.invalid_approval", "stored approval/quote malformed");
  if (a._consumed) return fail(409, "merchant-agent-protocol.consent.approval_replay", "Approval already consumed by a different idempotency key");
  if (a.quote_id !== q.quote_id || a.capability_id !== q.capability_id ||
      a.business?.domain !== q.business?.domain || a.single_use !== true)
    return fail(403, "merchant-agent-protocol.consent.cap_mismatch", "Approval does not bind this quote/capability/business");
  if (!(Date.parse(q.expires_at) > now)) return fail(410, "merchant-agent-protocol.consent.quote_expired", "Quote expired or has invalid expiry");
  if (!(Date.parse(a.expires_at) > now)) return fail(410, "merchant-agent-protocol.consent.approval_expired", "Approval expired or has invalid expiry");
  if (a.commitment_hash?.value !== q.commitment_hash.value ||
      a.commitment_hash?.algorithm !== "sha-256" ||
      !moneyEq(a.scope?.max_amount, q.payment.amount_cap))
    return fail(403, "merchant-agent-protocol.consent.cap_mismatch", "Approval no longer binds this quote");
  // Cycle 22: re-check the payment binding at execute, not just the
  // scope cap — the authorization may have expired (valid_until can
  // precede approval expiry) or the stored record may have been
  // mutated since approval (recordApproval is a shallow copy).
  if (q.payment.required) {
    const pa = a.payment_authorization;
    const expectedPurpose = q.payment.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    if (!isObj(pa) || pa.commitment_hash?.value !== q.commitment_hash.value ||
        pa.commitment_hash?.algorithm !== "sha-256" ||
        !moneyEq(pa.amount_cap, q.payment.amount_cap) ||
        pa.status !== "authorized" || pa.purpose !== expectedPurpose ||
        !q.payment.methods.includes(pa.method) ||
        !(Date.parse(pa.valid_until ?? "") > now) ||
        Date.parse(pa.valid_until) > Date.parse(a.expires_at) ||
        Date.parse(pa.valid_until) > Date.parse(q.expires_at))
      return fail(403, "merchant-agent-protocol.payment.payment_authorization_invalid",
        "Payment authorization no longer binds this quote (hash/cap/status/purpose/method/valid_until)");
  }
  return { ok: true };
}
