# Shared Core server kit (`kit/core.mjs`)

Draft 0.1, zero adopters, nothing published. Zero-dependency Node
(>= 18) ESM library holding the consent-bearing floor that
`examples/pilot-partner/server.mjs` and
`examples/core-independent/server.mjs` each used to copy-paste:
canonical JSON, commitment hashing, Ed25519 sign/verify, the error
envelope, the capped body reader, the rate limiter, and the full
approval-verification sequence. New partner servers should import
this kit instead of copying either example, so a fix to a consent
check lands in one place.

`examples/pilot-partner` now imports the kit (426 -> 271 lines; what
remains is manifest handling, cleaning pricing/capacity, and routes).
`examples/core-independent` deliberately does **not**: its whole
value is proving the spec alone (`spec/CORE-PROFILE.md` + schemas +
vectors) is implementable without reading anyone else's code.
Refactoring it onto the kit would destroy that evidence. It stays as
the independent cross-check that the kit's behaviour matches a
from-spec build.

Tests: `node kit/core.test.mjs` (90 checks: all 73 canonicalization
vectors, sign/verify tamper cases, HTTP helpers, and the
`verifyApproval` accept/refuse matrix). Wired into CI.

## Usage

Import by relative path (there is no package; see Limits):

```js
import {
  canonicalize, hashOf, nowISO, createSigner, verifyEd25519,
  err, send, isObj, moneyEq, findNonCanonical, readBody,
  createRateLimiter, originRejected,
  verifyApproval, recordApproval, verifyExecuteBinding,
} from "../../kit/core.mjs"; // adjust to your location
```

The approve handler collapses to:

```js
const approvalState = { approvals: new Map(), seenNonces: new Set(), usedAuthIds: new Set() };

function handleApprove(req, res, a) {
  const verdict = verifyApproval(a, quotes.get(a.quote_id), approvalState);
  if (!verdict.ok) return err(res, verdict.status, verdict.code, verdict.message);
  recordApproval(a, approvalState); // before responding, or it can be replayed
  send(res, 200, a);
}
```

And execute re-checks the binding before side effects:

```js
const binding = verifyExecuteBinding(approval, quote);
if (!binding.ok) return err(res, binding.status, binding.code, binding.message);
approval._consumed = true; // then do the business work, then sign the receipt
```

Signing: `const sign = createSigner({ privateKey, keyId })`, then
`sign(quote)` / `sign(receipt)` / `sign(discovery)`. Hash the quote
with `hashOf(quote)` *before* adding `commitment_hash` and signing.

## What's in

| Export | What it does |
|---|---|
| `canonicalize(v)`, `assertNoLoneSurrogate(s)` | Canonical JSON (spec/CANONICALIZATION.md JCS subset): safe integers only, UTF-16 code-unit key sort, lone surrogates rejected. Throws on non-canonical input. |
| `sha256hex(s)`, `hashOf(obj)` (= `commitmentHash`), `nowISO()` | Commitment hash `{algorithm: "sha-256", value}` over the canonical form. |
| `createSigner({privateKey, keyId})`, `signObject(obj, {...})`, `generateEd25519KeyPair()` | Ed25519 signing with the wire envelope `{algorithm, key_id, value, signed_at}`; strips any prior `signature`. |
| `signedRequestFreshnessIssue(body, nowMs?)` | Cycle-21 signed-request freshness: issue string unless signed-body `requested_at` is present within ±5m; `signature.signed_at` never consulted (subscription/grant handlers). |
| `verifyEd25519(obj, publicKeyB64url)` | Strict verify: algorithm exactly `Ed25519`, value exactly 86 unpadded base64url chars. Returns `false` (never throws) on tampering, wrong key, or non-canonical content. |
| `isObj`, `moneyEq`, `findNonCanonical(v, path)` | Predicates. `moneyEq` is exact amount+currency (a cap is an equality, not a ceiling). `findNonCanonical` returns the dotted path of the first unsafe number / lone-surrogate string, or `null`. |
| `send(res, status, obj, headers?)`, `err(res, status, code, message, opts?)` | JSON response with `Merchant-Agent-Protocol-Protocol-Version: 0.1`; error envelope with category derived from the code. |
| `readBody(req, res, {maxBytes}?)` | Capped (default 256 KiB) JSON-object body reader. Writes its own error response (413 / 400 `malformed_json` / 400 `non_canonical_number` with field path) and returns `undefined` on failure. |
| `originRejected(req)` | Cross-origin POST guard: no `Origin` (non-browser agent) is fine, mismatched or unparseable `Origin` is rejected. |
| `createRateLimiter({limit, windowMs, maxEntries, now}?)` | Fixed-window per-key limiter, default 600/minute; IP keys bucket IPv6 by /64 (cycle 20). Crude on purpose (see Limits). |
| `rateLimitBucketKey(ip)`, `quoteHoldWeight({units, durationMinutes, amountMinor})` | Shared abuse brakes (cycle 20, `identity/rate-limit.mjs`): IPv4-exact / IPv6-/64 bucket key, and resource-weighted quote-hold units (light hold = 1) for hold budgets. |
| `APPROVAL_KEYS` | The closed set of top-level approval fields. |
| `verifyApproval(approval, quoteOrUndefined, state, {now}?)` | The whole consent floor, pure check, first failure wins: `{ok: true}` or `{ok: false, status, code, message}`. See below. |
| `recordApproval(approval, state)` | Records a verified approval as unconsumed and marks approval_id/nonce/authorization_id as seen. Call after `verifyApproval` passes, before responding. |
| `verifyExecuteBinding(approval, quote, {now}?)` | Execute-time re-check: unconsumed, quote/approval unexpired, hash+cap still bind. Same verdict shape. |

`verifyApproval` check order (identical to both example servers):
unknown fields / non-namespaced extensions -> protocol version ->
delegated (grant/mandate/delegate) refusal -> quote exists -> quote
unexpired -> commitment hash -> capability/business match ->
`single_use` -> approval_id/nonce shape -> approval_id and nonce
replay -> `approved_at` within ±5 minutes -> approval expiry (and
not past the quote) -> approver shape -> approval method (plus
strong-approval enforcement, below) -> scope cap exactly equals
quote cap -> consent fields (required present, nothing undeclared)
-> one live approval per quote -> payment binding floor (bound to
commitment, exact cap, offered method, validity window, payee/payer
match, no grant backing, opaque token, single-use authorization) ->
signer floor (self-asserted agent key, consistent key_id, signature
verifies over the whole approval).

`state` must be a persistent `{approvals: Map, seenNonces: Set,
usedAuthIds: Set}`; both `verifyApproval` and `recordApproval`
throw if it is missing or malformed, because replay checks against
fresh state would be vacuous.

## What's out (caller's job)

- **Business logic**: pricing, parameters validation, stock/slot
  capacity, quote construction, receipt contents, idempotency-key
  storage and replay, routes, discovery/capabilities documents.
- **Quote lookup and storage**: pass the stored quote (or
  `undefined`) to `verifyApproval`; persist quotes/approvals/
  receipts and the replay state yourself.
- **Keys**: loading/rotating/revoking signing keys, publishing them
  in discovery. The kit only signs with a key you hand it.
- **Payments**: nothing is charged. `token_reference` is checked
  for shape (opaque, not a raw card number); a real provider
  integration is yours.
- **Platform-bound signer authority, grants/mandates, delegated
  approval**: extension-tier; the kit refuses them, it does not
  resolve them.
- **ES256/RS256**: verification parity for business and agent keys; signing is Ed25519. The multi-algorithm verifier lives
  in `identity/verify.mjs` and is not integrated here.
- **Transport hardening**: TLS, authentication, bind address (bind
  loopback by default, as pilot-partner does), a production rate
  limiter in front.

## Divergences between the two servers, and what the kit does

The primitives were near-identical (canonicalize, hash, sign/verify,
error envelope, body reader, rate limiter, approval and execute
sequences matched check-for-check). Where they differed, the kit
took the stricter side:

1. **Strong approval**: core-independent enforced
   `approval_requirement: "strong_approval"` (biometric/passkey
   only); pilot-partner had no branch (its manifest is
   `user_approval`, so it never fired). Kit includes the check,
   keyed off the quote. Pilot behaviour is unchanged today; if its
   manifest ever flips to `strong_approval`, it is now enforced
   instead of silently ignored.
2. **Origin guard**: core-independent rejected cross-origin POSTs
   (`403 merchant-agent-protocol.policy.origin_rejected`); pilot-partner did not check.
   Kit exports `originRejected` and pilot-partner now applies it.
   This is a deliberate pilot behaviour change, browser-only:
   non-browser agents send no `Origin` and are unaffected (the SDK,
   simulator, and validator all still pass).
3. **Bind address**: pilot-partner binds loopback by default
   (cycle-14 fix); core-independent binds all interfaces while
   logging 127.0.0.1. The kit does not listen at all; pilot keeps
   its loopback default. Core-independent is unchanged (see above),
   so its all-interfaces bind remains a known wart of that example,
   not something the kit can fix for it.
4. **Routes**: pilot serves `/health` and `/merchant-agent-protocol/openapi.json`;
   core-independent serves neither. Example/business layer, not kit.
5. **Quote TTL**: core-independent allows a `MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS`
   override; pilot fixes 15 minutes. Business configuration, not kit.
6. **Key source**: core-independent always generates an ephemeral
   key; pilot loads `MERCHANT_AGENT_PROTOCOL_KEY_FILE` or falls back to ephemeral. The
   kit takes a `privateKey` from the caller either way
   (`generateEd25519KeyPair` covers the ephemeral case).

## Preserved gaps (faithful extraction, not silent fixes)

- `findNonCanonical` does not scan object *keys* for lone
  surrogates, so such a key passes `readBody`. It is still rejected
  downstream — by `canonicalize` when signing/verifying, or by
  unknown-field checks — but the error is not the tidy
  `non_canonical_number` one. Both servers behaved this way; fixing
  it changes wire behaviour and should be its own change with tests.
- The rate limiter's wall-clock windows allow up to 2x the limit
  across a boundary, and past 10,000 keys a new key fails closed
  (limited) until windows expire — existing buckets are never reset
  by a flood of distinct keys (cycle 18). Backstop, not quota.
- `verifyApproval` trusts the stored quote's shape
  (`commitment_hash`, `payment`, `data_required` must exist, as
  your own quote handler wrote them). A malformed stored quote
  throws; the example servers' catch-all turns that into a 503.

## Honest limits

- **In-memory by default**: if you pass plain Maps/Sets (as
  pilot-partner does), replay state dies on restart and grows
  without eviction. Persist and expire it yourself for anything
  real; note nonces/authorizations must be remembered at least as
  long as an approval could be replayed.
- **Signing Ed25519 only**; verification accepts Ed25519/ES256/RS256. Self-asserted agent keys only.
- **Simulated payments**: no provider, no capture, no refunds.
- **Not published**: no package name, no version, no registry.
  Import by relative path from this repo. Draft 0.1 with zero
  adopters — the API can still change; the wire behaviour (error
  codes, check order) is the part treated as stable.
