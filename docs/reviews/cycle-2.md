> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 2 of 5

Date: 2026-12-20. Scope: cycle-1 remaining P0s on consent/money binding.
Global rules decided and implemented this cycle; no push.

## Decisions (single global rules, replacing per-server improvisation)

### 1. Three amount caps → one worst-case number
Quote `payment.amount_cap` is canonical (same currency as price,
`>= price`). Approval `scope.max_amount` and payment authorization
`amount_cap` MUST **exactly equal** it. "At least the price" is refused
(`consent.cap_mismatch` / `payment.cap_mismatch`) before recording, so
rejected approvals don't burn quotes. Money is non-negative safe-integer
minor units (schema `minimum: 0, maximum: 2^53-1`); refunds are positive
amounts on refund records. Grant accounting reserves/spends at the cap,
not the price, so concurrent captures cannot collectively exceed a grant.
Line-item quantity is integer-only (float quantity was schema-valid but
uncanonicalizable).

### 2. Payment authorization signing/binding
Embedded in an approval, the authorization is covered by the approval
signature; payer = approver, payee = `approval.business` (new required
field, must equal `quote.business`) by definition. Explicit
`payer`/`business`/`quote_id` must match. `purpose` and `valid_until`
(`<=` approval and quote expiry) are required. Standalone authorizations
must carry their own signature + explicit payer/payee. Presentation
`status` is a claim; the business records authoritative state. Receipts
carry `payment_authorization_id`; dispute evidence authorization must
deep-equal the approval's (no substitution).

### 3. Must-ignore vs closed schemas → object classes
Descriptive objects: ignore unknowns. Commitment objects (quote,
approval, receipt, grant, payment authorization, cancel/dispute):
unknown fields outside `extensions` refused
`unknown_critical_field`. Extensions: reverse-domain keys only, opaque,
never acted on, never carry price/consent/identity/safety semantics;
known extensions validated closed. Manifest compiler rejects unknown
capability/commitment/pricing/data fields instead of silently dropping
a consent condition. (MUST-IGNORE-AND-VERSIONING.md §2.1.)

### 4. Silent-commitment closure
`approval_requirement: "none"` only for free, non-binding search/support
with no required raw personal data (`user.pseudonymous_id` excepted);
none quotes must be free (price/cap 0, payment not required). Enforced
in capability/quote/manifest schemas, manifest compiler, servers
(approve refuses none quotes), and SDK quote verification. No
execute-without-approval path; receipts always carry `approval_id`.
`strong_approval` defined: `biometric`/`passkey` only.

### 5. Receipt-ID capability hardening
Receipt IDs are identifiers, not capabilities. Cancel/dispute require a
signed ownership request (requester = approval approver, same agent key,
fresh timestamp, nonce; idempotent cancel replay excepted). Mutating
endpoints require `application/json` and reject cross-origin `Origin`.
Receipt/status reads are `no-store`/`no-referrer`; authenticated reads
remain a production requirement (see remaining).

## Verification
New harness `conformance/cycle2-global-rules.mjs` (in CI): **46/46**
(reference + seller; cap-above, currency, business/payee/payer mismatch,
expired/missing payment binding, unknown critical fields, unsigned/
wrong-key/wrong-requester cancel, unsigned dispute, cross-origin,
signed dispute bundle, owner cancel + replay, no-store reads).
Full CI sweep: **26/26 steps green** locally (schemas 22/22, profiles
26/26, manifest 20/20, adversarial 300/300, faults 81/81, grants
126/126, TS SDK 70/70, Python SDK 74/74, interop 7/7, payment 25/25,
persistence 63/63, subscriptions/replay/load/key-lifecycle green).
Local `python` shimmed to `python3` (CI provides `python`).

## Remaining (ranked, cycles 3–5)
### P0
- Approval identity still self-asserted: agent key rides in an extension,
  platform is a string; no platform key binding/discovery (CIMD/Web Bot
  Auth) yet. Business/payee now bound, signer authority is not.
- Mandates/delegation/multi-party normative but largely unrepresentable;
  grant issuance still needs no user-consent proof beyond agent signature.
- Receipt/status reads still bearer-by-UUID in reference implementations.
- Canonicalization: float values inside `parameters`/`extensions` of
  signed objects are rejected by canonicalizers but schema-valid;
  parameters need a canonical-safe profile.
### P1
- Inbound rate limiting / state eviction; quote-hold farming.
- Tier/level namespace collisions; event envelope spec≠schema;
  revocation timeline conflicts; error taxonomy formats.
- Naming/framing and public-tree hygiene — Jing decisions.
