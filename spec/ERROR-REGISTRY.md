# Error Registry

Status: Draft 0.1 normative. Companion: [CORE.md](CORE.md) §10,
[CORE-PROFILE.md](CORE-PROFILE.md) §7,
[PROFILES-AND-EXTENSIONS.md](PROFILES-AND-EXTENSIONS.md) §4,
[MUST-IGNORE-AND-VERSIONING.md](MUST-IGNORE-AND-VERSIONING.md).
Wire shape: `schemas/error.schema.json`. Machine-readable registry:
[`error-registry.json`](error-registry.json) (197 active codes at
introduction, 2026-12-20). Checker: `tools/check_error_registry.mjs`.

Until now each spec document and server introduced error codes ad hoc,
with no central list (ROBUSTNESS.md §2.10). This document makes
`error-registry.json` the single registry of record: if a code is not in
it, it is not a Merchant Agent Protocol error code, and emitting it is non-conformant.

Key words MUST, MUST NOT, SHOULD, MAY are RFC 2119.

## 1. The registry

Every error is the unwrapped taxonomy object of
`schemas/error.schema.json`: `code` is `merchant-agent-protocol.<category>.<name>`, the
category segment MUST equal the `category` field, and the category set
is closed — `validation`, `consent`, `payment`, `capacity`, `policy`,
`transient`, `business_fault`, `agent_fault`. Names are lowercase
`[a-z_]+`. No other category may be emitted, by core, profiles,
extensions, gateways, or registries claiming Merchant Agent Protocol conformance.

The registry file is `{version, updated, codes: [...]}` (plus rules and
the legacy/false-positive lists below). Each entry records: `code`,
`category`, `name`, `http_status`, `http_status_default`,
`http_status_observed`, `http_status_variable`, `retryable`,
`retryable_default`, `meaning`, `introduced` (protocol version),
`status` (`active`/`deprecated`), and `sources` (paths where the code
was found). Entries are sorted by `code`; the checker enforces it.

`http_status` is the **observed** shape, never invented: a number when
exactly one status was observed in repo code/spec, an array when
several were observed, and `null` when none was observed or the status
is inherently variable. `http_status_observed` lists every observed
status; empty means the code was only declared (capability
`error_codes` examples, spec shorthand tables), never observed being
emitted. `http_status_default` is the normative default new emitters
SHOULD use (assigned by this registry where unobserved, and normative
until superseded by a registry change); it is `null` only for
`merchant-agent-protocol.transient.unknown`, whose status is whatever the transport
returned. `retryable` is the registered default, or `"variable"` where
it depends on the rail/response (`merchant-agent-protocol.payment.rail_declined`,
`merchant-agent-protocol.transient.unknown`); `retryable_default` mirrors the boolean
default for emitters.

`http_status_variable: true` means implementations in this repo
legitimately return more than one status for the code (listed in
`http_status_observed`); clients MUST NOT key behaviour off the exact
status for those codes, and new emitters SHOULD use
`http_status_default`. Convergence of variable codes to one status is
a pre-1.0 cleanup (§8).

## 2. Registering a new code

1. **Check first.** Search the registry for an existing code with the
   same meaning, including near-aliases in other categories. Reuse
   beats registering; a second name for one meaning is a defect (§8
   lists the existing alias clusters — do not add to them).
2. **Pick the category by who must act / what failed**, not by HTTP
   status: malformed or unknown input → `validation`; consent,
   approval, grant, signer authority → `consent`; payment authorization
   binding/capture/refund → `payment`; scarce resource exhausted →
   `capacity`; business/platform policy refusal → `policy`; retryable
   infrastructure failure → `transient`; business-side fault the agent
   cannot fix → `business_fault`; agent-side fault the business can
   attribute to the agent → `agent_fault` (no codes registered yet;
   first use needs extra care, since it assigns blame).
3. **Name it** `merchant-agent-protocol.<category>.<name>`, name in lowercase snake_case,
   describing the condition, not the remedy and not one implementation's
   internals. Profile/extension names follow §6.
4. **Add the registry entry in the same PR/change** as the first
   emitter or spec mention: the `error-registry.json` entry with
   meaning (one sentence, condition only), observed `http_status`
   (number/array/`null` — never an invented observed status) plus
   `http_status_default`, `retryable`/`retryable_default` (§4),
   `introduced`, `status: "active"`, and `sources`. A spec document
   MUST NOT introduce a code in prose/table shorthand (`category.name`)
   without the registry entry; shorthand in prose means exactly
   `merchant-agent-protocol.<category>.<name>`. A code is never reused or redefined (§5):
   a new meaning is a new code, and retirement is deprecation, not
   deletion.
5. **Run the checker**: `node tools/check_error_registry.mjs` MUST pass
   (it scans literals, the `fail`/`problem`/`RequestError`
   concatenation form the servers use, tuple form, `PaymentError`
   suffixes, and spec shorthand, and fails on unregistered or
   category-mismatched codes).
6. Capability `error_codes` declarations in discovery/manifests MUST
   only list registered codes.

Registration is additive within a major version: adding a code is not a
breaking change, because clients already handle unknown codes by
category (§3).

## 3. Unknown-code client behaviour

A client (personal agent, SDK, adapter) that receives a well-formed
error object whose `code` it does not recognize MUST NOT crash, MUST
NOT treat the operation as succeeded, and MUST NOT retry blindly. It
MUST branch only on `category`, the wire `retryable` flag (plus
`retry_after_seconds`/`Retry-After`), and `http_status` — **never on
`message`**, which is human-facing text that may change or localize.
It MUST fall back to category semantics — the category set is closed
and stable even when names grow:

| Category | Unknown-code behaviour |
|---|---|
| `validation` | Request was rejected as malformed/unknown; nothing executed. Fix the request (use `field_errors` if present); do not retry as-is. Surface `message` to the user if user input caused it. |
| `consent` | Consent/approval/grant problem; nothing executed. **Deny**: do not retry as-is, do not proceed on the existing approval, and do not downgrade approval strength. Re-quote and/or obtain fresh approval; surface to the user. |
| `payment` | Payment authorization problem; assume nothing was captured unless a receipt says otherwise. Do not retry blindly and do not re-present the same authorization: first check idempotency/status (same idempotency key, receipt lookup) to rule out a capture that already happened, then re-quote / new authorization. Never fall back to raw credentials. |
| `capacity` | Resource unavailable. May retry later or search alternatives; a held/quoted slot is not guaranteed. Re-quote before committing. |
| `policy` | Refused by policy. Do not retry as-is (exception: honour `Retry-After` if `retryable` is true, e.g. rate limiting). Surface the refusal; offer human fallback if declared. |
| `transient` | Outcome may be unknown. Retry with the **same idempotency key** after backoff, or query status/receipt; never re-execute under a fresh key without checking. |
| `business_fault` | Business-side fault; nothing the agent sends will fix it. Do not retry as-is; surface to the user, offer human fallback/support route. |
| `agent_fault` | Fault attributed to the agent. Stop, surface to the user/operator, do not retry until the agent-side cause is fixed. |

If `category` itself is unknown or the body is not a taxonomy error
object, the client MUST treat the outcome as unknown (like
`transient` for safety: check status before any re-execution), MUST
NOT present the raw body as a Merchant Agent Protocol error, and SHOULD log it as a
conformance defect of the business. (The TypeScript SDK synthesizes
`merchant-agent-protocol.transient.unknown` for a codeless error body; that code is
client-side only and businesses MUST NOT emit it.)

A known code with an unexpected `category` field (segment ≠ field) is
malformed: trust neither, treat outcome as unknown, log a conformance
defect.

## 4. Retry semantics

- The wire `retryable` field is authoritative for that response;
  `retry_after_seconds` / `Retry-After`, when present, MUST be honoured
  before any retry. `retryable_default` in the registry is what
  emitters SHOULD send absent a reason to differ, and what clients may
  assume only when reasoning offline — never to override the wire.
- `retryable: true` means "a retry can succeed", not "retry the
  identical bytes immediately". For `capacity` it normally means retry
  later / re-search / re-quote (the original slot or price is not
  held). For `transient` on a mutating call it means retry with the
  same idempotency key. For `merchant-agent-protocol.policy.rate_limited` it means retry
  after the declared delay.
- Observed default rule in this repo, now normative: `retryable`
  defaults to true only for `transient` and `capacity`, plus
  `merchant-agent-protocol.policy.rate_limited`; false otherwise. An emitter that deviates
  for a specific code MUST still be truthful (CORE-PROFILE §7): a
  retryable error retried as directed can succeed; a non-retryable one
  cannot.
- HTTP/retryable consistency: `http_status` in the body, when present,
  MUST equal the transport status; the status class MUST match the
  category semantics (400/404/409/410/413/415/422 validation-style
  rejections, 401/403 consent/policy refusals, 402/403/409/410 payment
  binding failures, 409/429 capacity, 429 rate limiting with
  `Retry-After`, 5xx only for `transient`/`business_fault` — observed
  exceptions are the variable codes of §8, not a licence to add more).
  `retryable: true` with a 4xx other than 408/409/425/429 is presumed
  wrong unless the code is `capacity`/`merchant-agent-protocol.policy.rate_limited`;
  `retryable: false` on a 503 is presumed wrong. A 429 MUST carry
  `Retry-After` or `retry_after_seconds`. New registrations MUST state
  a default status consistent with these rules, and the checker
  validates the registry shape (sorted, category match, observed
  `http_status`, boolean-or-`"variable"` `retryable`).
- Retries MUST be bounded (attempts and total time) with backoff and
  jitter; unbounded retry of a `capacity`/`transient` error is an
  abuse-policy violation, not diligence.
- A non-retryable error on execute means no execution happened, unless
  a signed receipt proves otherwise; a retryable/`transient` error
  means outcome unknown until status/receipt check.

## 5. Deprecation; never reuse

- A code, once registered, is **never reused** for a different meaning,
  and never moved to another category. Renaming is registering a new
  code plus deprecating the old one.
- Deprecation: set `status: "deprecated"`, add `deprecated_in` and
  `replaced_by` (when a successor exists), keep the entry forever.
  Deprecated codes MUST NOT be emitted by new implementations; clients
  MUST keep handling them by category (§3) indefinitely.
- Meaning, category, and `retryable_default` of an active code MUST NOT
  change incompatibly within a major version. Clarifying `meaning`
  wording and narrowing `http_status_variable` to the default are
  compatible; flipping retryable or status class is not.
- Removing an entry is forbidden, even for codes that were never
  emitted: some client may have recorded it.

## 6. Profile and extension codes

Profiles and extensions add names **within** core categories, never
categories (PROFILES-AND-EXTENSIONS §4):

- Profile codes: `merchant-agent-protocol.<category>.<profile>_<name>`, e.g.
  `merchant-agent-protocol.capacity.appointment_slot_taken`. The profile prefix is the
  registered profile ID. (Existing unprefixed profile-ish names —
  `slot_unavailable`, `no_tables`, `insufficient_stock` — are
  grandfathered as registered; new profile codes MUST be prefixed.)
- Extension codes: `merchant-agent-protocol.<category>.<extension>_<name>` where
  `<extension>` is the extension's registered short name; an extension
  without a registered short name MUST NOT mint `merchant-agent-protocol.*` error codes
  (use the closest core code plus `details`). Reverse-domain names do
  not fit the `[a-z_]+` name pattern and MUST NOT be squeezed into it.
- Vendor/business-specific codes that are not registered here MUST NOT
  use the `merchant-agent-protocol.*` namespace at all: they belong in the vendor's own
  namespace (e.g. in `details`/`extensions` alongside the closest
  registered core code), so clients never mistake an unregistered
  vendor code for a protocol code. The only `merchant-agent-protocol.*` codes on the wire
  are the ones in this registry.
- Profile/extension codes are registered in this same registry (with
  the profile/extension named in `sources`/`notes`), so unknown-code
  handling (§3) and the checker cover them. A business MUST only emit
  a profile code for a profile it advertises.
- Extensions MUST NOT redefine a core code's meaning, and MUST NOT use
  a code to smuggle price/consent semantics that belong in the signed
  quote (PROFILES-AND-EXTENSIONS §2).

## 7. Enforcement

`node tools/check_error_registry.mjs` scans the repo (code + spec +
schemas + examples + docs; excluding `.git`, `dist/` incl.
`site/dist`, `node_modules`, and the registry JSON/this doc/the
checker itself — other spec docs' codes must be registered) and fails
on: unregistered codes, category-mismatched codes (name registered
under another category), codes using a category outside the schema
enum, duplicate or unsorted registry entries, and internally
inconsistent registry entries. It prints registered/observed counts.
Documented false positives (`merchant-agent-protocol.test.mjs`, the
`data.merchant_agent_protocol.result.result_count` property path, and underscore-stripped
concatenations that exist only in the generated `site/dist` search
index) are listed in the registry's `false_positives_excluded`.
Legacy non-conforming codes (§8) warn
but do not fail, so the debt stays visible without blocking work.
`node tools/check_error_registry.test.mjs` tests the checker itself.

The checker **is wired into CI** (`.github/workflows/ci.yml`,
added 2026-12-20) with the §8 warnings accepted as the baseline.

## 8. Known ambiguities at introduction (2026-12-20)

Recorded, not silently resolved; each needs a maintainer decision
before 1.0. All codes below are registered as active as emitted,
except the legacy list.

1. **Legacy non-schema categories — partly resolved loop 13.**
   `dispute` was added as a ninth category (schema + registry +
   checker) conforming `merchant-agent-protocol.dispute.evidence_incomplete`; the transient
   `merchant-agent-protocol.payment.evidence_incomplete` construction was removed. Still
   open: pre-taxonomy shorthand tables use `approval.*`
   (APPROVAL-UX §8) and `identity.*` (TRUST-AND-IDENTITY §9), and the
   registry server returns bare `{error: "identity.domain_mismatch"}`-
   style strings outside the taxonomy. Listed under
   `legacy_nonconforming`; checker warns.
2. **Alias clusters** (same meaning, different names by server):
   cross-origin (`policy.cross_origin_forbidden` /
   `policy.cross_origin_request` / `policy.origin_rejected`);
   malformed JSON (`validation.malformed_json` /
   `validation.invalid_json`); body too large
   (`validation.request_too_large` / `body_too_large` /
   `payload_too_large`); content type (`validation.invalid_content_type`
   400 / `unsupported_content_type` 415); grant not found
   (`validation.unknown_grant` / `consent.grant_not_found`); approval
   reuse (`consent.approval_replay` / `approval_already_used` /
   `approval_already_recorded` / `nonce_replay`); stock
   (`capacity.insufficient_stock` / `insufficient_inventory`); slot
   (`capacity.slot_unavailable` / `appointment_slot_taken` /
   `no_availability` / `no_capacity` / `no_tables`); internal error
   (`business_fault.internal_error`, observed non-retryable, vs
   `transient.internal_error`, retryable). Pick one canonical name per
   cluster and deprecate the rest.
3. **Same name, two categories**: `invalid_approval` and
   `invalid_approver` (validation + consent), `cap_mismatch`
   (consent + payment), `domain_control_not_proven` (consent 403 +
   validation 422). Legal under the schema, confusing in logs; clients
   MUST match on the full code, never the name alone.
4. **Variable HTTP status** for 10 codes (see
   `http_status_variable`), e.g. `consent.approval_expired` 403/410,
   `payment.authorization_reused` 402/409,
   `validation.unknown_capability` 400/404. Defaults are registered;
   emitters should converge.
5. **Declared but never emitted** codes (capability `error_codes`
   examples / spec shorthand only): assigned default statuses, no
   observed emitter. Either implement, or mark deprecated before 1.0
   so `error_codes` declarations are truthful.
6. **`agent_fault` has zero codes** and `business_fault` only three;
   the taxonomy's blame-assigning categories are effectively unused.
7. CORE-PROFILE §7's table implies `consent.unknown_approval`; the
   only emitter uses `merchant-agent-protocol.validation.unknown_approval` (404).
   Registered as emitted.
