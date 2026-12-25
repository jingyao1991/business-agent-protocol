# Merchant Agent Protocol Core Profile — the minimal weekend-implementable subset (Draft 0.1)

Status: Draft 0.1, normative subset definition. Companion to
[CORE.md](CORE.md). Keywords MUST / MUST NOT / SHOULD / SHOULD NOT / MAY are
per RFC 2119 / RFC 8174.

Merchant Agent Protocol's full surface — grants, mandates, event subscriptions, multi-party
actions, payment rails, disputes, registries, adapters — is the contract
layer a business eventually wants. It is not what a first implementer should
have to build before an agent can transact with them once, safely. This
document names the smallest subset that still deserves to be called Merchant Agent Protocol:
**discovery, capabilities, the quote → approve → execute → receipt
lifecycle, canonicalization/signing, the error taxonomy, and must-ignore** —
and puts everything else in an explicitly extension-tier table (§9) with a
declared graceful gap instead of a silent absence.

The one-sentence version: **the Core Profile is what you build first;
L1–L4 is what you may claim after testing** (§10). It is an on-ramp, not a
shortcut around conformance.

## 1. What this profile is — and is not

- **It is a selection, not a dialect.** Every object, field, hash, signature,
  and error in the Core Profile is exactly the Draft 0.1 core object defined
  by [CORE.md](CORE.md), its normative companions, and `../schemas/`. A peer
  does not need to know an implementation is "Core-only" to transact with it:
  it discovers the same signed document, reads the same capabilities, and
  runs the same lifecycle. What is absent is simply not advertised
  (no `endpoints.grants`, no `endpoints.webhooks`, …), and agents MUST NOT
  assume unadvertised features — the existing core rule.
- **It never weakens an invariant.** The invariant core in
  [PROFILES-AND-EXTENSIONS.md](PROFILES-AND-EXTENSIONS.md) §2 — identity,
  consent/approval, signed quote/receipt, one canonicalization, closed error
  categories, data minimization, payment binding, lifecycle/disputes —
  applies in full to every transaction a Core Profile implementation does
  perform. Deferring a feature means *not offering that transaction*, never
  offering it with weaker consent, unsigned quotes, reusable approvals, or
  alternate signing. Strengthening (strong approval where user approval
  would do, shorter quote expiry, stricter retention) remains conformant.
- **It is not a vertical profile.** In
  [PROFILES-AND-EXTENSIONS.md](PROFILES-AND-EXTENSIONS.md), a *profile* is a
  domain bundle (appointments, restaurant reservations) layered on a core
  conformance level. "Core Profile" here uses *profile* in the
  implementation-profile sense: a named subset of core itself. It adds no
  domain semantics, claims no vertical, and must not be listed in discovery
  `vertical_profiles`. A business may implement Core Profile plus a vertical
  profile's capability semantics; the claim rules for that combination are
  in §10.
- **It is not a conformance level, a trust tier, or a version.** It is not
  "L0", "L2.5", or "L5"; the `L1`–`L4` namespace remains conformance-only
  and `T0`–`T4` attestation-only ([CORE.md](CORE.md) §12). The wire version
  is still `0.1`; there is no Core Profile protocol version, header value,
  or discovery field in Draft 0.1, and implementations MUST NOT invent one
  in `conformance_level`, `vertical_profiles`, or `extensions_supported`
  (§10). If this document and a normative companion ever disagree, the
  companion and the schemas win and this document is the bug.
- **Scope of the subset.** One business, on its own domain, offering one or
  more *committing* capabilities to a guest/pseudonymous user, one party,
  synchronous execution, explicit per-deal approval, atomic
  (all-or-nothing) outcome. Anything outside that sentence is extension-tier
  (§9) or a graceful gap — declared in discovery, with a human alternative,
  never improvised around.

## 2. The subset at a glance

| # | Piece | Core Profile requirement | Normative source |
|---|-------|--------------------------|------------------|
| 1 | Discovery | Signed `/.well-known/merchant-agent-protocol.json` (§3) | CORE §3; DISCOVERY-AND-VERIFICATION §1 |
| 2 | Capabilities | Typed capability list, hash-bound to discovery (§4) | CORE §6; MUST-IGNORE §4.2 |
| 3 | Lifecycle | Quote → Approve → Execute → Receipt + receipt read (§5) | CORE §7 |
| 4 | Canonicalization / signing | JCS subset, Ed25519, `commitment_hash`, capability hash (§6) | CANONICALIZATION |
| 5 | Errors | Closed `merchant-agent-protocol.<category>.<name>` taxonomy, unwrapped (§7) | CORE §10; `../schemas/error.schema.json` |
| 6 | Must-ignore / versioning | Ignore the ignorable, refuse the critical-unknown (§8) | MUST-IGNORE-AND-VERSIONING |
| 7 | Safety floor | Idempotency, unknown-outcome resolution, payment binding, data minimization, rate limits (§5) | CORE §§5–7, 9, 11; MULTIPARTY-AND-FAILURE Part B |

Endpoints (paths under the advertised `endpoints.actions` base, following
the reference layout; the advertised base URL is what agents use):

```
GET  /.well-known/merchant-agent-protocol.json     signed discovery
GET  {endpoints.capabilities}             typed capabilities
POST {endpoints.actions}/quote            → signed binding quote
POST {endpoints.actions}/approve          → recorded approval (signature intact)
POST {endpoints.actions}/execute          → signed receipt (idempotency key required)
GET  {endpoints.actions}/receipts/{id}    → signed receipt (status floor)
```

That is the whole required surface: six routes, six schemas
(`discovery`, `capability`, `quote`, `approval`, `receipt`, `error`, plus
the `common` definitions they reference), one hash function, one
signature algorithm. Everything else in `spec/` is §9.

## 3. Discovery

Publish `https://<domain>/.well-known/merchant-agent-protocol.json` over HTTPS,
`Content-Type: application/json`, no authentication or cookies, cacheable
with max-age ≤ 3600. The document MUST be schema-valid against
`../schemas/discovery.schema.json`, signed by a key it lists, and
`business.domain` MUST match the serving domain. Required content is the
schema's required set — `merchant_agent_protocol_version: "0.1"`, `protocol_versions`,
`business` (legal name + domain), `signing_keys`, `endpoints`,
`supported_action_types`, `conformance_level` (claim rules: §10),
`policies`, `human_fallback`, `updated_at`, `signature` — plus, for the
Core Profile, these declarations that make the subset honest:

- `endpoints` contains exactly what is implemented: `capabilities` and
  `actions` are required; `connect`, `conversation`, `webhooks`, `events`,
  `grants`, and `openapi` MUST be omitted unless actually served. An
  advertised dead URL is non-conformant, Core or otherwise.
- `capabilities: [{capability_id, version, capability_hash}]` — the signed
  binding of capability semantics (§4). Not optional in the Core Profile,
  even though the schema allows omitting it: without it, capability
  semantics are unbound between discovery and quote.
- `policies.data_use_url` (schema-required), `retention_days`, and
  `rate_limits` the business actually enforces (§5.5).
- `human_fallback.url` — a real human route. For a Core Profile business
  this is load-bearing: it is the modify/cancel/dispute/support path for
  everything in §9, so it must reach a human or a working self-service page,
  not a marketing homepage.
- `graceful_gaps`: every §9 feature a user might expect (in-protocol
  cancel, account access, subscriptions, …) listed under `unsupported`
  with a reason and the alternative, plus a feedback route. This is how a
  small implementation stays honest instead of looking broken.
- `scopes_supported`: the scope(s) the offered capabilities need, with
  change/reversibility/personal-data hints ([SCOPES.md](SCOPES.md)).
  Declaring scopes is Core; grant issuance/enforcement over them is
  extension-tier (§9).
- `conversation_policy: {ai_disclosure_required: true,
  human_handoff_available: true}` — a policy declaration, not a
  conversation endpoint. The conversation channel itself is extension-tier;
  the disclosure/handoff commitment and the human fallback are not.
- `extensions_supported`: only extensions actually supported, each
  `{id, version, required}` with a reverse-domain id (§8). A Core-only
  business with no extensions declares an empty list or omits the field;
  it MUST NOT declare the Core Profile itself as an extension.
- `verification_claims`: only claims that are true; a claim without a valid
  `issuer_signature` is self-asserted (attestation tier T0) and MUST be
  presented as such. No tier above T0 is required to participate.

**Keys.** One active Ed25519 key is enough to start: `signing_keys[]` entry
with `key_id`, `algorithm: "Ed25519"`, `public_key` as base64url raw public
key, `status: "active"`, and validity window. The private key lives in a
secret manager, never in the repo. Key *automation* is extension-tier, but
key *lifecycle honesty* is not: the business MUST have a documented manual
rotation/revocation procedure (publish successor as `pending` ≥ 7 days
before planned activation; on suspected compromise, immediately publish an
updated discovery document marking the key `revoked` with `revoked_at` and
`revocation_reason`, signed by a different key or asserted by domain
control alone with the T0 downgrade that implies —
[TRUST-AND-IDENTITY.md](TRUST-AND-IDENTITY.md) §1.3), and MUST retain
retired/revoked public keys for at least the dispute window of receipts
signed with them (RECOMMENDED ≥ 400 days) so old receipts stay verifiable.
Agents pin keys per business and re-fetch discovery on signature failure or
rotation signals, rate-limited.

**Sandbox / localhost.** The HTTPS + domain-match rules govern production.
A local sandbox cannot satisfy them literally, so: declare a clearly fake
domain (e.g. `core-independent.example.com`), advertise
`https://<that-domain>/merchant-agent-protocol/...` endpoints, and serve the same paths over
`http://127.0.0.1:<port>`. Conformance tooling run against a loopback
base URL rewrites advertised endpoint origins to the base URL, preserving
paths — that rewriting is a sandbox affordance of the tooling, never a
production behavior: agents MUST NOT rewrite origins for a real business,
and a business MUST NOT advertise endpoints on a domain it does not control.
`conformance_level` in a sandbox document declares the *target* level being
built toward; it becomes a claim only per §10 after a validator pass.

## 4. Capabilities

`GET {endpoints.capabilities}` returns `{capabilities: [...]}`; each
capability is schema-valid against `../schemas/capability.schema.json`:
namespaced `capability_id` (`<profile-or-domain>.<action>`, never a bare
core-looking name squatted for proprietary behavior), `version`,
`action_type`, `title`, `business`, typed `input_schema`/`output_schema`
(JSON Schema), `pricing`, `commitment` (binding quote, hold duration,
cancellation policy), `approval_requirement`, `data_required` (minimum set,
each field with purpose and retention), `idempotency`, `rate_limits`,
`scopes` it needs, and `error_codes` it may return.

Core Profile constraints on what may be offered:

- **Committing capabilities only, explicitly approved.** Each capability is
  a commitment the lifecycle in §5 can complete atomically. For binding,
  paid, or state-changing capabilities `approval_requirement` MUST be
  `"user_approval"` or `"strong_approval"` — never `"none"`. The
  silent-commitment closure ([CORE.md](CORE.md) §6) applies unchanged:
  `"none"` is only for free, non-binding search/support with no required
  raw personal data, which the Core Profile does not require implementing
  at all; a quote carrying `"none"` must be free (price 0, payment not
  required, cap 0) and has no approve/execute path. There is no
  execute-without-approval path; receipts always carry `approval_id`.
- **Pricing models:** `free`, `fixed`, or `quoted`. `metered` and `auction`
  pricing — where the final amount is not known at quote time — are
  extension-tier (§9): a Core quote states the exact price and worst-case
  cap up front.
- **Atomicity:** the capability MUST be executable all-or-nothing, or not
  offered as Core. Partial fulfilment semantics are extension-tier; a
  business that cannot guarantee atomic outcome or automatic compensation
  declares the capability a graceful gap instead.
- **Data:** completable with the capability `parameters` plus the
  per-business pseudonymous user ID. `data_required` declares the minimum;
  raw user identity is never required by default, and capabilities that
  legally require identity, an account, or sensitive data are
  extension-tier/graceful-gap, not Core. (Draft 0.1 defines consent over
  declared fields in the approval `scope`; it does not define a separate
  post-approval data-release payload, so a Core capability must not depend
  on one.)
- **Hash binding.** Each served capability carries its `capability_hash`:
  SHA-256 of the canonical JSON of the semantic projection defined in
  [MUST-IGNORE-AND-VERSIONING.md](MUST-IGNORE-AND-VERSIONING.md) §4.2
  (`capability_id`, `version`, `action_type`, `business`, `input_schema`,
  `output_schema`, `pricing`, `commitment`, `approval_requirement`,
  `data_required`, `idempotency`, `scopes`, `vertical_profiles`,
  `error_codes`, `deprecated`, `deprecation_date`). It MUST match the
  signed discovery entry; agents MUST refuse to transact on mismatch, and
  a semantic change without a version bump is non-conformant. Projection
  construction is exact: include each listed field **only if present** on
  the served capability — absent optional fields are omitted from the
  projection, never nulled or defaulted (so emitting `deprecated: false`
  vs omitting it are different projections; pick one and hash what you
  serve). Nested objects are included as served, canonicalized per §6.
- **Pricing semantics.** `pricing.fixed_amount` (model `fixed`) is the
  price for the capability's unit of sale as described by `title` /
  `input_schema` — if quantity is an input, state in `pricing.notes`
  whether `fixed_amount` is per-unit or per-order; the quote's `price`
  and `line_items` are authoritative for the actual deal either way, and
  a quote whose total contradicts the declared fixed pricing without a
  line-item explanation is non-conformant.
- A sandbox-safe example input (reference extension
  `extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].example_input`) SHOULD
  be included so the conformance validator can quote/book against a sandbox
  without guessing parameters. It carries no price/consent/safety semantics
  and is ignorable by everyone else.

## 5. Lifecycle: quote → approve → execute → receipt

### 5.1 Quote

`POST {actions}/quote` with `{capability_id, parameters}`, returning
`200` with the bare quote object on success (all Core lifecycle successes
are `200` with the bare object — quote, approval, receipt; no envelope
wrapper, no `201`). Request envelopes (`{capability_id, parameters}`,
the approval object, `{quote_id, approval_id, idempotency_key}`) are
**lenient**: unknown envelope fields are ignored (forward compatibility,
e.g. a future `protocol_version` echo), while the commitment objects
inside them — `parameters` against the closed `input_schema`, the
approval per §8 — are closed and strict. Validate
`parameters` against the capability `input_schema` (closed: unknown fields
are a validation error, not silently dropped), check capacity/inventory,
and return a schema-valid signed quote (`../schemas/quote.schema.json`):
UUID `quote_id`, `capability_id`, `business`, `status: "quoted"`,
`issued_at`/`expires_at`, echoed validated `parameters`, exact `price` and
`line_items` summing to it (integer minor units, one currency),
`terms{summary, cancellation_policy, …}`, `data_required`,
`payment{required, methods, amount_cap, timing}`, `approval_requirement`,
`capability_version` + `capability_hash`, `protocol_version: "0.1"`,
`commitment_hash`, and `signature` (§6).

- A quote is a **binding commitment until `expires_at`**: price, terms, and
  any declared hold are honoured as quoted. Repricing or refusing a live
  quote at execute time is a conformance failure; the remedy for changed
  costs is a new quote, never a changed charge.
- `payment.amount_cap` is the one worst-case number: same currency as
  `price`, `>= price`, including every fee/tax maximum. Nothing may be
  charged above it, ever, under this quote.
- No user data beyond declared `data_required` may be demanded at quote
  stage, and quoting demands no identity: discovery, capabilities, and
  quote work for a guest agent with no account and no grant.
- Capacity failure is `merchant-agent-protocol.capacity.*` (retryable as appropriate), invalid
  input `merchant-agent-protocol.validation.*` with `field_errors` — never a 500, never an
  unstructured body (§7).

### 5.2 Approve

The personal agent renders the commitment from the signed quote itself —
who (business name + domain, attestation tier in plain language when
T0/T1), what (summary + structured essentials, times in the user's
timezone), how much worst-case (`amount_cap`, charged now vs. held vs. due
later, deposit/no-show/late-cancel fees visible without interaction), until
when / how to undo (quote expiry, free-cancel deadline, cancellation
schedule, human route), and exactly which data fields will be released —
then, only on explicit user confirmation, creates and platform-signs the
approval (`../schemas/approval.schema.json`). No pre-selected approval, no
countdown pressure beyond factual expiry, no conversation text presented as
terms; if summary and structured fields conflict, approval is blocked and
the business re-quotes. Timeout or silence is never approval; decline is
free and final for that quote; any term change is a new quote and a new
approval, even a favourable one. (Full surface rules, rendering record,
and accessibility requirements: [APPROVAL-UX.md](APPROVAL-UX.md) §§1–4 —
they bind a PA claiming the Core Profile client side; the business side
verifies the resulting object.)

`POST {actions}/approve` accepts that approval object. The business MUST
verify, before recording anything:

- schema shape and closed-object rules (§8); `protocol_version` supported;
- `commitment_hash` equals a live, unexpired quote's hash, and
  `quote_id`/`capability_id`/`business` match that quote — mismatch is
  `merchant-agent-protocol.consent.commitment_hash_mismatch` (or the specific consent code),
  no state change, and a rejected approval never burns the quote;
- `single_use: true`, `nonce` unseen, `approval_id` not previously
  recorded, `approved_at` fresh (within the ±5-minute live-message
  tolerance) and `expires_at` ≤ quote expiry;
- `approver` is `{type: "user", pseudonymous_id, platform}` — per-business
  pseudonymous ID, never raw identity. Delegate/mandate approvers and
  `approval_method: "delegated_mandate"` are extension-tier: refuse them
  with a taxonomy error rather than treating them as user approval;
- `approval_method` satisfies the capability: `strong_approval` requires
  `biometric` or `passkey`; `explicit_confirmation` does not satisfy it;
- `scope.max_amount` **exactly equals** the quote `payment.amount_cap`
  (same amount, same currency — cap equality, §5.4), and
  `scope.data_fields_consented` covers every required `data_required`
  field and contains nothing beyond the declared set (over-collection is
  refused, not stored);
- the approval signature verifies over the canonical approval minus
  `signature`, against the agent signing key presented in the known
  reference extension
  (`extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key`),
  which is identity-bearing and validated closed (§8). Its exact shape —
  the one reference-extension structure a Core business must parse — is
  `{key_id, algorithm, public_key, status?}` and no other fields:
  `key_id` string, `algorithm` one of `"Ed25519"`, `"ES256"`, `"RS256"`
  (refuse others, including `"none"`; it MUST equal
  `signature.algorithm`, and `key_id` MUST equal `signature.key_id`),
  `public_key` in the CANONICALIZATION §2.1 encoding for that
  algorithm (same encodings as discovery `signing_keys[]`: Ed25519 raw
  32 bytes, ES256/RS256 DER SPKI), optional `status` `"active"` (any
  other value is refused). The reference extension object itself contains only
  `agent_signing_key` in an approval; extra fields anywhere in this
  structure are `merchant-agent-protocol.validation.unknown_critical_field`. This proves key
  possession, not platform identity (`signer.authority: "self_asserted"`
  floor); platform-bound signer authority is extension-tier, and a
  `signer` claim the business cannot resolve MUST fail closed
  (`merchant-agent-protocol.consent.signer_authority_unverifiable`), never silently downgrade;
- no `grant_id` / `mandate` is present — standing consent is
  extension-tier; a Core approval stands on the user's explicit
  confirmation alone, and an approval claiming grant/mandate backing the
  business cannot check MUST be refused, not honoured on trust.

**One live approval per quote.** A second distinct approval for a quote
that already has a live (unexpired, unconsumed) approval is refused
(`merchant-agent-protocol.consent.approval_already_recorded`); re-approval is permitted only
after the prior approval has expired (and the quote is still live), or
under a new quote. An approval consumed by execution can never approve
again. Record the approval **with the approver's signature intact** (never
overwritten by the business) and return it (`200`, bare object). Approval alone charges and
books nothing beyond the quote's declared hold.

### 5.3 Execute and receipt

`POST {actions}/execute` with `{quote_id, approval_id, idempotency_key}`.
Missing idempotency key is rejected (`merchant-agent-protocol.validation.*` taxonomy error).
The business MUST:

1. Re-verify the recorded approval against the still-live quote (hash,
   expiry, single-use, cap equality, payment binding §5.4). An approval
   already consumed by a *different* idempotency key is rejected; the same
   key + same payload returns the original receipt.
2. Write-ahead the idempotency record **before** side effects, scoped to
   (business, approver/agent key, capability, key) (cycle 20; was
   business+capability+key, which made a low-entropy client key a
   cross-agent reuse oracle): same scoped key + same payload → original
   result, no re-execution, for at least 24 hours (RECOMMENDED 7 days);
   same scoped key + different payload →
   `409 merchant-agent-protocol.validation.idempotency_key_reuse`, never
   execute the second payload under a reused key. A different agent
   presenting the same client key is an independent scope, not a
   conflict. Replay MUST be resolved only after the presented
   quote+approval are known and bound to each other, so a guessed key
   with unknown/mismatched ids reveals neither reuse nor the receipt;
   the stored record SHOULD key on a hash of the scope+key, never the
   raw client key. One scoped key ⇒ at most one charge, one booking,
   one shipment, however many times it arrives, including concurrent
   duplicates (exactly one winner). Quote-level idempotency, where
   offered, is scoped the same way (signed agent, or unsigned source
   bucket, plus capability).
3. Perform the business action atomically and charge/hold only within the
   approved cap. If execution fails, no completed receipt is issued and no
   money is kept for an unexecuted commitment: capture last, or
   automatically void/refund/release within the rail's window. A Core
   capability whose failure modes cannot guarantee this is not Core (§4).
4. Return a schema-valid signed receipt (`../schemas/receipt.schema.json`):
   UUID `receipt_id`, `quote_id`, `approval_id`, `capability_id`,
   `business`, `commitment_hash` equal to the approved quote's, `status`,
   `executed_at`, `idempotency_key`, `outcome{summary, details}`,
   `amount_charged` (never above cap; equal to `price` unless the quote's
   declared terms say otherwise), `references` (confirmation code, business
   and payment references), `terms_snapshot`, `dispute{window_ends_at,
   route_url}`, `support`, `protocol_version`, `signature`.
   `dispute.route_url` and the cancellation terms must be *true*: if
   in-protocol cancel/dispute is extension-tier for this business, the
   route is the human fallback that actually honours the quoted policy.

`GET {actions}/receipts/{receipt_id}` returns the current signed receipt —
the status-polling floor. It MUST work with or without any event/webhook
machinery (which is extension-tier), be served `no-store`/`no-referrer`,
and receipt IDs (unguessable UUIDs) must never be logged or placed in URLs
shared with third parties: knowing a `receipt_id` authorizes no mutation,
and mutating follow-ups are not part of the Core Profile at all.
Authenticated receipt/status reads are an extension-tier strengthening a
business MAY add, advertised in `policies.authenticated_reads`
(TRUST-AND-IDENTITY §4.5, including the `events.read` action for
receipt- and quote-subject event replay, which MUST NOT bypass
authenticated reads, and — cycle 21 — the `execute` action: under
authenticated reads, fresh execute and idempotent replay alike require
the signed owner proof over `{quote_id, approval_id, idempotency_key}`,
so quote+approval UUID possession neither triggers the commitment nor
discloses the replayed receipt; clients SHOULD always sign execute,
and businesses not requiring authenticated reads ignore the headers).
Without authenticated reads, receipt read, quote-subject replay, and
execute rest on unguessable-UUID possession: that bearer model is the
test/guest posture only, declared as `authenticated_reads: false`,
and MUST NOT be the production posture. A vertical profile MAY require them: the appointments profile
does (its status capability is authenticated, so the core GET
receipt/status routes and receipt-subject replay must not be a
receipt-UUID bypass around it), and booking-bound quote capabilities
(cancel/reschedule) MUST prove booking ownership — a signed quote
request from the booking owner's agent key — before disclosing
booking details, refund/fee terms, or an already-cancelled receipt.

**Unknown outcome.** A timeout or dropped connection after execute means
*unknown*, not failed. Resolution is: retry execute with the **same**
idempotency key (safe by rule 2, returns the original receipt if it
executed), or read the receipt. A fresh execute with a new key for the
same commitment MUST NOT be issued until the unknown is resolved — that is
how users get double-booked. Businesses MUST make the outcome resolvable
this way for at least the dispute window; "we don't know either" is a
conformance failure. Synchronous execution only: `202`/async completion,
offline queueing, and standing instructions are extension-tier.

### 5.4 Payment binding floor (rails are extension-tier)

Merchant Agent Protocol does not move money; it binds money movement to an approved commitment.
The Core Profile includes the binding, not the rails:

- If `payment.required` is true, the approval MUST embed a
  `payment_authorization` bound to the same `commitment_hash`, with
  `amount_cap` exactly equal to the quote cap and approval
  `scope.max_amount` (one worst-case number per deal —
  [PAYMENTS-AND-LIABILITY.md](PAYMENTS-AND-LIABILITY.md) §1.1),
  `method` among the quote's declared `methods`, `valid_until` ≤ approval
  and quote expiry, payer = approver and payee = quote business (explicit
  fields, when present, MUST match), single-use (reuse across quotes,
  businesses, or purposes is `merchant-agent-protocol.payment.authorization_reused`), and
  `token_reference` an opaque provider token only. Raw credentials (PAN,
  bank account numbers, wallet secrets) MUST NOT appear in any message; a
  business receiving them rejects and treats the sender as non-conforming.
  The authorization is covered by the enclosing approval signature; the
  receipt references it (`payment_authorization_id`) and
  `amount_charged` never exceeds the cap.
- Actually redeeming that token — card/wallet/bank/escrow/invoice rails,
  holds, capture timing, refunds, chargebacks, AP2 mandates — is
  extension-tier (§9), normally the business's existing payment-provider
  integration rather than new Merchant Agent Protocol code. A business with no token-redemption
  path MUST NOT quote `payment.required: true` Core capabilities: it
  offers free/no-charge capabilities (still explicitly approved when
  binding or state-changing; `payment{required: false, methods: ["none"],
  amount_cap: 0}` only when genuinely free) or declares the paid path a
  graceful gap. Quoting a payment the business cannot take, or taking a
  payment the quote did not declare, are both non-conformant.
- Sandbox/test instruments MUST exist for validation: the conformance
  validator executes with a test payment authorization and expects a
  completed receipt, so a Core business provides a sandbox capability or
  test mode where that authorization succeeds without real money moving.
  Sandbox acceptance MUST be gated: a test instrument succeeds only on a
  sandbox capability / explicit test mode, never on a production
  capability, and production code MUST NOT accept arbitrary opaque tokens
  as payment — an authorization the business cannot redeem through its
  provider is `merchant-agent-protocol.payment.payment_authorization_invalid`, not a sale.

### 5.5 Transport and abuse floor

The normative wire rules are [TRANSPORT-BINDING.md](TRANSPORT-BINDING.md)
(endpoints/methods, version negotiation, size limits, TLS/origins/
redirects, headers); this section is the Core Profile checklist.

HTTPS everywhere; mutating endpoints require `Content-Type:
application/json` and reject cross-origin `Origin` (CSRF closure); request
bodies are size-bounded and malformed/non-object JSON gets a taxonomy
error, never a 500 or a stack trace. Declared rate limits are enforced as
declared (`429` + `merchant-agent-protocol.policy.rate_limited` + `Retry-After`, no
shadow-bans), request bodies over **256 KiB** are refused `413`
(`merchant-agent-protocol.validation.request_too_large`) before parsing, rate limits are
keyed per source IP at minimum (per agent key additionally when
presented) over the declared window, quote/hold abuse is bounded by the
declared limits, short quote expiry, and the signed/unsigned hold tiers
of TRUST-AND-IDENTITY §6.5 (discovery `policies.abuse_policy` declares
them; a claimed signed quote request that does not verify is refused,
never downgraded), existence-oracle masking applies wherever a read or
management endpoint requires proof (TRUST-AND-IDENTITY §4.5), and
responses carry `Merchant-Agent-Protocol-Protocol-Version` (§8). Reputation
systems, proof-of-intent ladders, and deposit-based abuse economics beyond
the quoted terms are extension-tier.

## 6. Canonicalization and signing

One canonical form, no alternatives ([CANONICALIZATION.md](CANONICALIZATION.md)
is the single normative definition; this section is the implementer's
checklist, not a restatement that can drift):

- Canonical JSON = RFC 8785 (JCS) restricted to the Merchant Agent Protocol signed-object
  subset: UTF-8; object keys sorted lexicographically **by UTF-16 code
  unit**, recursively; arrays in order; no whitespace; minimal string
  escaping (only `"`, `\`, U+0000–U+001F); **safe integers only**
  (±(2^53−1); money is integer `amount_minor`, fractions are minor units /
  basis points / strings); `-0` serializes as `0`; lone surrogates and
  non-integer numbers are rejected, never approximated — a non-canonical
  number in a signed request body is `merchant-agent-protocol.validation.non_canonical_number`
  naming the field, not a signature failure or a 500.
- Signing: remove the top-level `signature`, canonicalize the rest, sign
  the UTF-8 bytes with Ed25519 (REQUIRED to verify, RECOMMENDED to sign;
  a Core implementation need only *produce* Ed25519, but MUST verify
  `ES256`/`RS256` business, agent, and principal signatures under
  CANONICALIZATION §2.1 or refuse the document — never ignore the
  signature — and MUST refuse unknown algorithms including `"none"`).
  `signature = {algorithm, key_id, value (base64url), signed_at}`.
  `signed_at` is inside the removed object and therefore unauthenticated:
  advisory only, never governing freshness or key validity — the signed
  body timestamp (`issued_at`/`approved_at`/`executed_at`) governs.
- `commitment_hash = {algorithm: "sha-256", value: <lowercase hex>}` where
  value is SHA-256 of the canonical quote with **`signature` and
  `commitment_hash` both removed**; the quote is then signed *including*
  the hash. Capability hash per §4. Every signed instance carries
  `protocol_version` inside the signed body.
- Verification order: verify discovery signature + domain before trusting
  endpoints/keys; recompute `commitment_hash` and verify the quote
  signature before presenting for approval, rejecting on any mismatch;
  sign approval over the verified hash only; verify receipt signature and
  hash equality with the approved quote. Key status/validity is judged
  against the signed body timestamp: `pending` keys never verify,
  `retiring`/`retired` keys verify archival documents only, `revoked` keys
  verify nothing signed at or after `revoked_at`.
- **Test vector (prove this first):** canonicalizing
  `{"quote_id":"11111111-1111-4111-8111-111111111111","capability_id":"appointment.reserve","status":"quoted","price":{"amount_minor":4500,"currency":"USD"},"parameters":{"party_size":1,"service_id":"haircut","starts_at":"2030-01-01T10:00:00.000Z"},"expires_at":"2030-01-01T10:05:00.000Z"}`
  and SHA-256 hashing the UTF-8 bytes must give
  `0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8`
  ([CANONICALIZATION.md](CANONICALIZATION.md) §1; the 73-case artifact
  `../conformance/vectors/canonical.json` is the fuller check — note its
  `reject-nan`/`reject-infinity` cases are unparseable JSON by design:
  a runner treats parse failure there as the expected rejection).
  If yours differs, the canonicalizer is wrong — fix it before building
  anything on top. Common causes: locale-aware key sorting, float
  formatting, escaping non-ASCII, signing with `signature` still present.

Use an existing JCS implementation plus the integer-only restriction, or
the repo SDKs/reference (`../sdk/typescript/`, `../sdk/python/`,
`../reference/typescript/src/protocol.ts`) — do not hand-roll canonicalization
from this summary.

## 7. Errors

Every error response is the unwrapped taxonomy object
(`../schemas/error.schema.json`): `{code: "merchant-agent-protocol.<category>.<name>", category,
message, retryable, occurred_at}` plus optional `retry_after_seconds`,
`http_status`, `field_errors`, `details`, `correlation_id`,
`documentation_url`. The category set is closed — `validation`, `consent`,
`payment`, `capacity`, `policy`, `transient`, `business_fault`,
`agent_fault` — profiles/extensions may add names *within* categories
(`merchant-agent-protocol.capacity.<profile>_<name>`), never categories, and never unstructured
errors, including on malformed-request paths. `code`'s category segment
MUST equal `category`; `retryable` MUST be truthful (a retryable error
retried as-is can succeed; a non-retryable one cannot); HTTP status is
consistent with the category (e.g. 400 validation, 403 consent/policy,
404 unknown quote/receipt, 409 capacity/idempotency conflict, 410 expired,
429 rate-limited, 503 transient).

Minimum Core error surface (names already defined across the spec;
implement the ones your capabilities can produce, return them consistently):

| Situation | Code |
|-----------|------|
| Unknown capability / quote / receipt | `merchant-agent-protocol.validation.unknown_capability` / `unknown_quote` / `unknown_receipt` |
| Invalid parameters (with `field_errors`) | `merchant-agent-protocol.validation.*` (capability-specific name) |
| Non-canonical number / unknown critical field | `merchant-agent-protocol.validation.non_canonical_number` / `unknown_critical_field` |
| Unsupported protocol version / required extension | `merchant-agent-protocol.validation.unsupported_version` / `unsupported_extension` |
| Missing idempotency key | `merchant-agent-protocol.validation.missing_idempotency_key` |
| Commitment-hash mismatch | `merchant-agent-protocol.consent.commitment_hash_mismatch` |
| Quote / approval expired | `merchant-agent-protocol.consent.quote_expired` / `approval_expired` |
| Approval replay / reuse / already recorded | `merchant-agent-protocol.consent.approval_replay` / `approval_already_recorded` |
| Silent commitment (`approval_requirement: "none"` on a binding deal) | `merchant-agent-protocol.consent.silent_commitment_forbidden` |
| Strong approval required but not presented | `merchant-agent-protocol.consent.strong_approval_required` |
| Required data not consented / over-collection | `merchant-agent-protocol.consent.required_data_not_consented` / `merchant-agent-protocol.policy.data_overcollection` |
| Payment cap / binding mismatch | `merchant-agent-protocol.consent.cap_mismatch` / `merchant-agent-protocol.payment.cap_mismatch` / `merchant-agent-protocol.payment.binding_mismatch` |
| Authorization invalid / reused / expired | `merchant-agent-protocol.payment.payment_authorization_invalid` / `authorization_reused` / `authorization_expired` |
| No capacity / slot taken | `merchant-agent-protocol.capacity.*` (capability-specific name) |
| Rate limited | `merchant-agent-protocol.policy.rate_limited` (429, `Retry-After`) |
| Transient / unknown outcome | `merchant-agent-protocol.transient.*` (retryable, same idempotency key) |
| Invalid approval signature | `merchant-agent-protocol.consent.invalid_signature` (403) |
| Delegate / mandate / grant approval not supported (Core) | `merchant-agent-protocol.consent.delegated_approval_not_supported` (403) |
| Malformed / non-object JSON | `merchant-agent-protocol.validation.malformed_json` (400) |
| Wrong content-type | `merchant-agent-protocol.validation.unsupported_content_type` (415) |
| Body over 256 KiB | `merchant-agent-protocol.validation.request_too_large` (413) |
| Cross-origin `Origin` on a mutating endpoint | `merchant-agent-protocol.policy.cross_origin_forbidden` (403) |
| Unknown route | `merchant-agent-protocol.validation.unknown_route` (404) |
| Invalid parameters (generic) | `merchant-agent-protocol.validation.invalid_parameters` (400, `field_errors`) |
| Approval malformed / unknown approval | `merchant-agent-protocol.consent.invalid_approval` / `unknown_approval` (400/404) |
| Stale `approved_at` (outside quote validity) | `merchant-agent-protocol.consent.approval_expired` (410) |
| Missing agent signing key | `merchant-agent-protocol.consent.missing_agent_key` (400) |
| Missing payment authorization (paid capability) | `merchant-agent-protocol.payment.payment_authorization_required` (402) |
| Authorization `valid_until` overrun | `merchant-agent-protocol.payment.authorization_expired` (410) |

Pinned clarifications (cycle 12, second independent build): HTTP
statuses in this table are normative for Core, not exemplary.
Byte-identical approve retry is refused `approval_replay` (approve is
not idempotent-return; unknown-outcome recovery is via execute/status
with the same idempotency key). `business` equality is by `domain`
only; optional fields (`legal_name`) are descriptive. Sandbox payment
tokens MUST match `^tok_(test|sandbox)_[A-Za-z0-9_-]+$` in test mode
and MUST be refused in production mode; arbitrary tokens are refused
`payment_authorization_invalid`. Duplicate JSON keys are REJECTED
(`merchant-agent-protocol.validation.duplicate_keys`, cycle 16; the
former last-wins rule is withdrawn — parser divergence hole). Integral floats in requests are normalized to
integers before hashing/echo.

Errors never leak internals, other customers' data, or raw identifiers,
and an error response never partially executes: refusal means no state
change beyond the idempotency/approval records that make the refusal
itself replay-safe.

## 8. Must-ignore and versioning

Merchant Agent Protocol evolves additively within a version; a Core implementation must survive
newer peers without crashing or silently misreading material terms
([MUST-IGNORE-AND-VERSIONING.md](MUST-IGNORE-AND-VERSIONING.md)):

- **Ignore, without error:** unknown fields in descriptive objects
  (discovery, capabilities list, status, error), unknown values in
  extensible enumerations (treat the containing item as not actionable,
  keep processing the rest), unknown optional extensions and unknown
  reverse-domain `extensions` keys, unknown query parameters and
  non-required headers. Ignoring means: do not reject, do not
  strip-and-resign, do not present unknown material to the user as
  understood, and preserve signed documents byte-for-byte (canonical form,
  unknown fields included) when forwarding or archiving — signatures and
  hashes cover them.
- **Never ignore — understand or refuse:** unknown material that is or
  could be price-bearing (inside `price`, `line_items`, `payment`, caps,
  fees, terms altering the worst case), consent-bearing (approval, its
  `scope`, data consented, approver), safety-bearing (unknown required
  extensions, unknown signature algorithms or key statuses, unknown
  commitment/cancellation semantics, required data fields), or
  identity-bearing. Concretely, in commitment objects (quote, approval,
  receipt, payment authorization) any unknown field outside `extensions`
  is refused with `merchant-agent-protocol.validation.unknown_critical_field` and no state
  change. Producers put non-critical additions in `extensions` under
  reverse-domain keys and MUST NOT hide price, consent, identity, or
  safety semantics there; non-namespaced extension keys are refused; the
  one known identity-bearing extension (agent signing key, §5.2) is
  validated closed. A receiver that refuses a critical-unknown is
  conforming, not brittle.
- **Negotiation:** agents select the highest mutually supported
  `protocol_versions` entry and send `Merchant-Agent-Protocol-Protocol-Version: 0.1`; servers
  always echo it. No mutual version → `merchant-agent-protocol.validation.unsupported_version`
  plus human fallback, never guessed semantics. Signed instances carry
  `protocol_version`; an unsupported present value is refused (a missing
  value in Draft 0.1 means `0.1` for pre-cycle-4 peers). The
  `Merchant-Agent-Protocol-Extensions` header grammar is a comma-separated list of
  `reverse-domain-id[;required]` entries (optional whitespace around
  commas; no version parameter in Draft 0.1 — extension versions are
  negotiated via discovery `extensions_supported`). Per-request
  `Merchant-Agent-Protocol-Extensions` negotiation: unknown *optional* extensions are ignored;
  unknown *required* (`;required`) extensions are refused with
  `merchant-agent-protocol.validation.unsupported_extension`, listing what is supported —
  never silently downgraded. A capability that requires an extension
  declares it `required: true` in discovery and in the capability; agents
  not supporting it must not attempt the capability. For a Core-only
  business this mostly means: declare nothing required, refuse required
  extensions you do not support, and keep transacting.
- **Breaking changes** follow the single regime in
  MUST-IGNORE-AND-VERSIONING §4 (pre-1.0, the minor is the breaking unit;
  within 0.1, additive only). The Core Profile does not create a second
  regime: when core moves, the profile is re-selected from the new core,
  and quotes/receipts already issued remain verifiable under the version
  that issued them.

## 9. Extension tier: everything else, explicitly deferred

The following are **not** required for the Core Profile. "Extension-tier"
means: defined by the full spec, adoptable incrementally without changing
Core behavior, and — until adopted — declared as a graceful gap with a
human alternative, with any attempt to use it refused by taxonomy error
rather than half-honoured. Adopting one never licenses weakening §5;
several rows are required for higher conformance levels (§10) or for
particular verticals, which is exactly the adoption trigger.

| Deferred feature | Defined in | Core Profile behavior instead | Adopt when |
|------------------|------------|-------------------------------|------------|
| Standing grants + revocation cascade (issue/list/revoke/audit, spending-cap accounting) | GRANTS-AND-REVOCATION; `../schemas/grant.schema.json` | Per-deal explicit approval only; `grant_id` on an approval is refused (§5.2) | Repeat customers / standing permission is a product need |
| Mandates, delegated approval, AP2 mandate reuse | APPROVAL-UX §§5–6; PAYMENTS §3 | `delegated_mandate` refused; every deal confirmed by the user | Unattended/recurring purchasing within user-set limits |
| Event subscriptions, webhooks, lifecycle events, replay | EVENTS-AND-LIFECYCLE | Receipt read is the status floor (§5.3); no `endpoints.webhooks`/`events` advertised | Agents need push updates; L4 |
| Modify / cancel / refund / dispute as protocol operations; support conversation channel | CORE §§7–8, 10; PAYMENTS §5; `../schemas/dispute-evidence.schema.json`, `../schemas/support-message.schema.json` | Quoted policy honoured via `human_fallback` / `dispute.route_url`; declared in `graceful_gaps` | Self-service lifecycle is worth automating; L4 |
| Payment rails: holds/capture/refund/chargeback records, escrow, invoice terms, currency conversion | PAYMENTS §§1.2, 4–5 | Binding floor only (§5.4); existing provider integration or free capabilities | Deposits, no-show fees, refunds at volume |
| Metered / auction pricing; subscriptions & recurring commitments | CORE §6; capability `pricing.model` | `free`/`fixed`/`quoted` with exact price + cap | Usage-based or recurring offers |
| Multi-party actions (roles, split payment, completion policies, sub-receipts) | MULTIPARTY-AND-FAILURE Part A | Single approver, single share; group requests are a graceful gap | Group bookings/orders |
| Partial execution & compensation; async execution; offline/queued actions | MULTIPARTY-AND-FAILURE §§7.2–9 | Atomic, synchronous only (§§4, 5.3) | Multi-step fulfilment, manual review, dead-zone agents |
| Account linking (OAuth-style), linked-account capabilities | CORE §5; TRUST-AND-IDENTITY §4 | Guest/pseudonymous only; account-only actions are graceful gaps | Past receipts, stored instruments, member pricing |
| Platform-bound signer authority (CIMD / Web Bot Auth); authenticated receipt/status reads | TRUST-AND-IDENTITY §§4.4–4.5 | Self-asserted agent key floor; unresolvable authority claims fail closed | Higher-value capabilities; business policy floor |
| Attestation claims beyond T0, registry listing/badges, reputation credentials, abuse-economics ladders | TRUST-AND-IDENTITY §§2–3, 5–6; DISCOVERY §§5, 8 | T0 domain-control identity; declared rate limits only | Regulated verticals, discovery via registry, scarce inventory |
| Search/catalogue capabilities, negotiation, merchant-agent-protocol conversation | CORE §§6, 8 | Quote directly against declared capability; capacity errors carry alternatives via graceful gaps | Browsing/advice before committing |
| Vertical profiles (appointments, restaurants, …) | PROFILES-AND-EXTENSIONS; `profiles/` | Namespaced capability IDs with core semantics only | Domain interoperability with profile-aware agents |
| Adapters & distribution surfaces: PAP/Poppy, MCP, A2A, UCP/ACP, generated OpenAPI, manifest compiler, hosted gateway | DISCOVERY §3; `../adapters/`, `../docs/MANIFEST.md`, `../gateway/` | Native HTTPS/JSON lifecycle only; no `endpoints.openapi` unless served | Meeting agents on surfaces they already speak |
| Key automation, provider delegation, multi-tenant hosting | TRUST-AND-IDENTITY §§1.3–1.4; `../docs/KEY-CUSTODY.md`, `../docs/GATEWAY.md` | Manual rotation/revocation procedure (§3); business's own domain and key | Operating Merchant Agent Protocol for many businesses |

Two rows deserve emphasis because they are the ones implementers most
often try to smuggle into a "minimal" build. **Payments:** the binding
floor (§5.4) is Core and non-negotiable; only the rails are deferred — a
Core business that takes money takes it under the exact cap/hash the user
approved, or it does not take money through Merchant Agent Protocol. **Lifecycle follow-up:**
deferring in-protocol cancel/dispute does not defer the *policy* — the
cancellation/refund terms in the signed quote bind the business through
whatever human route the receipt names.

## 10. Conformance claim rules: Core Profile vs L1–L4

The Core Profile is an implementation target; conformance levels are
verified claims. The two must never be conflated in either direction.

**What a Core implementation typically covers.** Discovery, capabilities,
binding quotes, approval verification, idempotent execute, signed receipts,
receipt read, error taxonomy, must-ignore — i.e. most of the surface the
L1 (discoverable), L2 (quotable), and L3 (transactable) criteria in
[DISCOVERY-AND-VERIFICATION.md](DISCOVERY-AND-VERIFICATION.md) §6 test,
minus the L3 behaviours that depend on deferred features in a given
business (e.g. payment authorization against a real rail) and minus
everything L4 (full lifecycle: modify/cancel/refund/dispute operations,
event webhooks/subscriptions/replay, support conversation, multi-party
where the profile requires it, demonstrated key rotation). Overlap is not
equivalence: passing a subset of a level's checks, or implementing this
profile, confers no level.

**Claim rules.**

1. A Core claim is phrased **"Merchant Agent Protocol Core Profile 0.1 (Draft 0.1)"** plus
   role (business server / personal-agent client), the capabilities
   covered, and — if the validator was run — validator version, date, and
   report. Example: *"Merchant Agent Protocol Core Profile 0.1, business server,
   `appointment.reserve`; conformance validator run 2026-12-20, report
   <url>."* Never bare "Merchant Agent Protocol certified", "Merchant Agent Protocol compliant", or "supports Merchant Agent Protocol"
   without the profile/level qualifier.
2. **No L-claim without a current validator pass at that level**
   (`node conformance/validate.mjs <sandbox-url> --require L<n>`), exactly
   as for any implementation. A Core business that passes L3 may claim
   "Merchant Agent Protocol 0.1 L3" — the Core Profile neither grants nor blocks that claim —
   and one that has not passed may not claim any level, however complete
   its Core implementation feels. Self-declaration without a current pass
   is not a conformance claim and MUST NOT be marketed as one; badges and
   registry listings expire and are re-verified on the usual cycle
   (DISCOVERY §8), and a Core listing, if a registry offers one, MUST be
   displayed distinctly from, and never ranked as, an L-level.
3. **Discovery `conformance_level` carries an L-value only** (the schema
   enum is `L1`–`L4`; there is no `"core"` value and inventing one is a
   schema violation). It is self-declared in the document and becomes a
   *verified* claim only via validator pass / signed conformance claim
   (attestation T4). Set it to the level actually passed, re-sign, and
   re-run the validator after changing it; before any pass, treat the
   document as a sandbox/target declaration, not a public claim. The Core
   Profile claim itself lives out-of-band (README, registry listing,
   report) in Draft 0.1 — not in `conformance_level`, not in
   `vertical_profiles`, not as a fake extension — because peers do not
   need it to interoperate (§1).
4. **Vertical profiles still claim as core level + profile + versions**
   ("Merchant Agent Protocol 0.1 L3 + appointments 0.1") per PROFILES-AND-EXTENSIONS §5, after
   passing the core validator at that level *and* the profile checks.
   "Core Profile + appointments" describes an implementation; it is not a
   profile conformance claim and must not be presented as one.
5. **Extension-tier adoption is claimed separately**, feature by feature
   with versions (and, on the wire, via `extensions_supported` /
   advertised endpoints), never by inflating the Core claim. Implementing
   grants does not make a business "Core Profile plus" anything with a
   level-like name.
6. **Non-conformant, Core claim or not:** weakening any §2 invariant
   (unsigned quotes/receipts, approval not bound to `commitment_hash`,
   reusable approvals, `approval_requirement: "none"` on a binding deal,
   raw credentials, unstructured errors, alternate canonicalization,
   identity over-collection); a parallel transaction path skipping
   quote → approve → execute → receipt, however branded; advertising
   endpoints/features not implemented; hiding price/consent/safety
   semantics in ignorable extension fields; claiming an L-level, profile,
   tier, or badge not actually passed/assessed. Forking the spec is a
   right (Apache-2.0); claiming Merchant Agent Protocol conformance for a fork is not.

## 11. Implementation checklist

Check items only when verified, not when intended. (The full
level-by-level checklist is `../kit/checklist.md`; this is the Core subset.)

**Foundations**

- [ ] Canonical JSON implemented per §6; test vector
      `0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8`
      verified before anything is built on it
- [ ] Ed25519 keypair generated; private key in secret manager; manual
      rotation/revocation procedure documented; retired-key retention
      ≥ dispute window
- [ ] Money always `{amount_minor, currency}`; no floats or lone
      surrogates in signed objects; non-canonical numbers rejected by name
- [ ] Objects closed; additions only under reverse-domain `extensions`;
      critical-unknown refusal implemented (§8)
- [ ] Error responses always unwrapped taxonomy objects, including
      malformed-request, oversized-body, and wrong-content-type paths

**Discovery & capabilities**

- [ ] `GET /.well-known/merchant-agent-protocol.json` on the business's own domain,
      schema-valid, signed, domain matches; only implemented endpoints
      advertised
- [ ] `capabilities[]` hash entries, `graceful_gaps`, `scopes_supported`,
      `conversation_policy`, `human_fallback`, policies/rate limits
      declared truthfully
- [ ] ≥1 committing capability: typed schemas, `free`/`fixed`/`quoted`
      pricing, `user_approval`/`strong_approval`, minimum `data_required`,
      idempotency, rate limits, `error_codes`, `capability_hash` matching
      discovery; sandbox-safe `example_input`

**Lifecycle**

- [ ] Quote: input validated closed, exact price/line items/cap, terms +
      cancellation policy, future expiry, hold honoured, hash + signature
      correct, quote honoured until expiry
- [ ] Approve: every §5.2 check enforced (hash, expiry, single-use, nonce,
      approver, method strength, cap equality, data consent subset,
      signature vs presented agent key, no grant/mandate); wrong-hash
      approval rejected with `merchant-agent-protocol.consent.*`; signature recorded intact;
      approval alone charges/books nothing beyond the declared hold
- [ ] Execute: idempotency key required and written ahead; same
      key+payload → identical receipt; same key, different payload →
      conflict; concurrent duplicates → exactly one execution; executed
      amount never exceeds cap; failure keeps no money
- [ ] Receipt: schema-valid, signed, hash/amount/dispute route true;
      retrievable by ID, `no-store`; unknown outcome resolvable by
      same-key retry / receipt read
- [ ] Payment floor: authorization binding verified exactly (§5.4), token
      references only, sandbox/test instrument works; or paid capabilities
      honestly not offered
- [ ] Transport floor: HTTPS, JSON-only mutations, cross-origin `Origin`
      rejected, body size bounded, declared rate limits enforced with 429

**Verify & claim**

- [ ] Payloads validated against `../schemas/`; reference demo seen green
- [ ] `node conformance/validate.mjs <sandbox-url> --require <target>`
      run; `--json` report saved (sandbox only — the validator books and
      cancels for real)
- [ ] Adversarial self-tests: tampered quote/approval, approval replay and
      cross-quote reuse, expired quote/approval, over-cap or reused
      payment authorization, duplicate/concurrent execute, unknown
      critical field, required-extension refusal, malformed requests
- [ ] No validator special-casing; validator wired into CI and re-run on
      deploy and on spec/validator releases
- [ ] Claim phrased per §10; `conformance_level` set to level actually
      passed, document re-signed, validator re-run after the change;
      graceful gaps and simulated parts stated, Draft 0.1 caveats included

## 12. Time estimate, honestly

"Weekend-implementable" is a claim about a specific starting point, and
Draft 0.1 has **zero adopters and zero unaffiliated independent implementations**, so
this estimate is unvalidated by anyone outside this repo. Treat it as a
budget to test, not a promise.

**Assumptions:** an experienced backend developer; an existing HTTPS
service on the business's domain with a database; one existing business
action that is already atomic (or free) with a known price; using the repo
SDKs/reference or a JCS library rather than hand-rolling canonicalization;
a sandbox payment token or a free capability (no new payment-rail
integration); no account system, no legal/privacy review in the loop.

| Work | Hours |
|------|-------|
| Read CORE + this profile; keys, signed discovery document | 2–4 |
| Capability definition + quote endpoint (validation, pricing, hold) | 3–5 |
| Approve endpoint (the §5.2 verification list) | 2–4 |
| Execute + idempotency + receipt + receipt read | 4–8 |
| Errors, must-ignore, rate limits, transport floor | 2–4 |
| Validator + adversarial self-tests, fix what they find | 4–8 |
| Deploy, graceful gaps, claim/report | 2–4 |
| **Total** | **19–37** |

That is a long weekend for the developer in the assumptions, and more
realistically **3–5 working days** for a first-time implementer working
normal hours — the canonicalization test vector, approval verification,
and idempotency-under-retry are where the time actually goes, not the
happy path. A personal-agent client (discovery verification, approval
rendering + signing, receipt storage/verification) is a separate
**1–3 days** if a user surface and authentication already exist; approval
surface accessibility/attestation is longer.

**Not a weekend, and not claimed to be:** building the underlying business
system; integrating a real payment rail (holds, refunds, chargebacks,
PCI scope); account linking; key custody beyond a secret manager (HSM,
automated rotation); production hardening (persistence across restarts,
load, abuse economics); legal review of liability/consumer-protection
defaults ([PAYMENTS-AND-LIABILITY.md](PAYMENTS-AND-LIABILITY.md) §10);
anything in §9. From a standing start with several of those in scope,
budget **2–6+ weeks**. The gateway/manifest path
(`../gateway/`, `../docs/MANIFEST.md`) exists precisely so a small business does
not have to spend even the weekend.

## 13. Adversarial self-check (against CORE.md and PROFILES-AND-EXTENSIONS.md)

This profile was checked against the invariant core
(PROFILES-AND-EXTENSIONS §2) and the conformance rules (CORE §12,
DISCOVERY §6, PROFILES §5) for the ways a "minimal subset" usually becomes
a quiet fork. Findings, and how the text above resolves them:

1. **"Profile" collision.** PROFILES-AND-EXTENSIONS defines profiles as
   vertical bundles claimed as *core level + profile*. A "Core Profile"
   could be misread as a vertical, or claimed without a level. Resolved in
   §1/§10: implementation-profile sense stated explicitly, no
   `vertical_profiles` entry, vertical claims still require an L-level.
2. **Subset vs invariants.** Deferring grants/mandates/events/payments
   could weaken consent, payment binding, or lifecycle invariants if the
   deferred feature were offered in degraded form. Resolved by the
   selection rule (§1): deferral = not offering the transaction, refusing
   grant/mandate-backed approvals (§5.2), keeping the payment *binding*
   floor (§5.4) and the quoted cancellation/dispute *policy* binding via
   the human route (§§5.3, 9). No invariant is optional; only features are.
3. **Silent commitment.** A minimal lifecycle tempts an
   execute-without-approval fast path. Explicitly closed (§§4, 5.2, 10):
   `approval_requirement: "none"` never on a binding/paid/state-changing
   deal, receipts always carry `approval_id`, no parallel checkout path.
4. **Conformance inflation.** Core overlaps L1–L3 surface, so "Core" could
   be marketed as a level or imply L3/L4. Resolved in §10: no L-claim
   without a current validator pass, `conformance_level` stays L-only
   (no invented `"core"` enum value), registry display must not rank Core
   as a level, L4 features are named as absent.
5. **Discovery honesty.** A subset implementation could advertise the full
   endpoint set or omit its gaps. Resolved in §3: advertise only what is
   served, `graceful_gaps` mandatory in-profile, human fallback must be
   real. The schema-optional `capabilities[]` hash binding,
   `graceful_gaps`, `scopes_supported`, and `conversation_policy` are
   required here because the validator and CORE §3 already treat them as
   part of a discoverable business; requiring more than the schema minimum
   is strengthening, which is conformant.
6. **Must-ignore as a loophole.** "Minimal" could mean ignoring unknown
   fields everywhere, including price/consent-bearing ones. Resolved in
   §8 by restating the safety exception as a refusal rule for commitment
   objects, with extensions barred from carrying critical semantics.
7. **Payment hand-wave.** Listing "payments" as extension-tier could imply
   money moves without binding. Resolved in §5.4: cap equality, hash
   binding, token-only, single-use are Core; only rails/capture/refund
   machinery is deferred, and a business that cannot redeem tokens must
   not quote paid Core capabilities.
8. **Known gaps this profile does not paper over.** Draft 0.1 has no wire
   field to advertise the Core Profile (claim is out-of-band, §10), no
   separate post-approval data-release payload (Core capabilities are
   therefore restricted to parameters + pseudonymous ID, §4), and no
   independent implementation has yet validated the weekend estimate
   (§12). Each is stated where an implementer will trip over it, rather
   than defined away.

## Open questions

- Whether a future draft adds a discovery field for implementation-profile
  claims (additive, per MUST-IGNORE §4) or keeps them out-of-band
  permanently to avoid claim inflation.
- Whether the conformance validator should gain a `--profile core` mode
  that reports Core checklist coverage distinctly from L-levels, without
  issuing anything badge-shaped.
- Which §9 row real design partners pull in first — the answer should
  drive the next profile revision more than spec completeness does.
