# Changelog — Merchant Agent Protocol

Draft 0.1, zero adopters, payments simulated. Within Draft 0.1,
wire-tightening changes are recorded here per
spec/MUST-IGNORE-AND-VERSIONING.md; no tagged release exists yet
(tagging remains a maintainer decision, KNOWN-ISSUES #20).

## Unreleased — cycle 23 (2026-12-25)

### Changed (tightening)
- Dispute state persisted across restart (reference/seller/gateway);
  signed subscription `audience` binding refuses cross-business replay
  (absent = legacy unbound). `cycle23-disputes.mjs` 67/67.
- Signing-key `use` enforced per purpose class everywhere; loopback
  domain exemption exact-host + signed test environment only.
  `cycle23-keys.mjs` 31/31.
- Registry badge/signer policy, voided-id + grant spent-cap retention,
  event-chain/binding verification. `cycle23-adversarial.mjs` 25/25.

## Unreleased — cycle 22 (2026-12-24)

### Changed (tightening)
- Payments: mock-provider cap aliasing + unbound idempotency fixed;
  purpose timing-derived, rail must be quote-offered; dispute replay
  idempotent (one open dispute per receipt, claim net of refunds);
  appointments honours quoted cancel terms. `cycle22-payments.mjs` 64/64.
- Gateway/registry: cross-tenant subscription replay, revocation vs
  suspension, onboarding race, deferral disk-fill, proof SSRF TOCTOU,
  registry submit reverify bypass fixed. `cycle22-gateway-registry.mjs` 37/37.
- Clients: discovery domain/host binding, unrendered-terms refusal,
  full approval preview, MCP blind-approve closed, error-taxonomy
  spoofing refused. `cycle22-clients.mjs` 47/47. Error registry 202 codes.

## Unreleased — cycle 21 (2026-12-23)

### Changed (tightening)
- Quote-subject event replay and execute require the signed owner
  proof under authenticated reads (KNOWN-ISSUES #13 narrowed):
  `events.read` over `{quote_id}` (approval owner, or the
  signed-quote-request key presented via
  `Merchant-Agent-Protocol-Read-Public-Key`/`-Read-Algorithm` and
  matched to the persisted `sha256(public_key)` owner binding;
  unsigned unapproved quotes are not replayable by UUID) and
  `execute` over `{quote_id, approval_id, idempotency_key}` for fresh
  and idempotent-replay execute alike, on
  reference/seller/gateway/appointments, existence-masked.
  Bearer-UUID access remains only in the test posture
  (`authenticated_reads: false`; production startup refuses it).
  Validator and both SDKs sign execute always.
  `conformance/cycle21-replay.mjs` (80 checks) wired into CI.
- Subscription registration + grant issuance freshness is the **signed
  body `requested_at`** (required, ±5 minutes; stale/future/missing
  refused `invalid_subscription_signature`/`invalid_grant_signature`)
  in reference, independent seller, and gateway. Unauthenticated
  `signature.signed_at` is advisory only and never consulted:
  rewriting it cannot resurrect a captured request, and a stale
  `signed_at` does not reject a fresh signed request. Pre-cycle-21
  bodies without `requested_at` are refused (Draft 0.1 tightening,
  zero adopters; migration: stamp it inside the signed body). TS/Python
  SDK `buildSubscriptionRequest`/`buildGrantRequest`
  (`build_subscription_request`/`build_grant_request`) emit it; kit
  `signedRequestFreshnessIssue` checks it for server implementers.
  Management calls (list/renew/delete/revoke/audit) remain
  management-token bearer, not signed requests.
  `conformance/cycle21-freshness.mjs` (45 checks) wired into CI.
- Client-side version negotiation implemented (KNOWN-ISSUES #11
  narrowed): both SDKs and all three adapters (MCP/A2A/PAP) read
  `protocol_versions` from the signature-verified discovery document,
  select the highest mutual version, send it as the
  `Merchant-Agent-Protocol-Protocol-Version` header on every
  post-discovery request (discovery itself carries none), stamp it as
  `protocol_version` in signed bodies, and refuse with a clear
  `unsupported_version` error naming both lists — sending nothing
  further — when there is no mutual version. Response-echo mismatch,
  signed-instance version mismatch, malformed/inconsistent version
  declarations, and mid-session renegotiation are likewise refused;
  never a silent downgrade. New SDK surface:
  `negotiateProtocolVersion`/`negotiate_protocol_version`,
  `SUPPORTED_PROTOCOL_VERSIONS`, `MerchantAgentProtocolVersionError`,
  `supportedProtocolVersions` option, `negotiatedProtocolVersion`.
- Reserved lifecycle event types are schema-conditional
  (KNOWN-ISSUES #17 narrowed): per-type payload conditionals for all
  10 reserved types in `schemas/lifecycle-event.schema.json`
  (required fields, money/date-time/boolean types, subject
  identifiers), receiver fixtures in
  `conformance/fixtures/reserved-events.json` (14 valid / 34 invalid).
  Still not emitted — no corresponding transitions exist.
- `spec/TRANSPORT-BINDING.md` is the normative HTTPS/JSON binding
  (KNOWN-ISSUES #19 narrowed): endpoints/methods, version negotiation
  on the wire, 256 KiB body cap, TLS/origin/redirect rules, headers,
  idempotency/unknown outcomes. Linked from README, llms.txt,
  MUST-IGNORE-AND-VERSIONING, CORE-PROFILE, EVENTS-AND-LIFECYCLE.
  `conformance/cycle21-version-events.mjs` (29 checks) wired into CI.

## Unreleased — cycle 20 (2026-12-22)

### Changed (tightening)
- Hold budgets are resource-weighted (`abuse_policy.hold_weighting:
  "resource"`, new optional field in discovery/capability schemas):
  per-IP, per-agent, unsigned-sub-budget, and global live-hold caps
  are spent in weighted units (quantity / slot duration × party /
  catalog price, light hold = 1) instead of quote counts, so heavy
  holds cannot spend the signed reserve at the light-hold price.
  `429` capacity denials name `details.hold_weight`; the signed
  per-agent default rises 16 → 64 units. Absent `hold_weighting`
  still means count.
- Every per-IP brake (inbound/signed-write buckets, live-hold owner
  caps, kit limiter, registry verification buckets) keys IPv6 by
  /64 prefix, IPv4 exact: rotating host addresses inside one /64
  no longer mints fresh buckets.
- `conformance/cycle20-abuse.mjs` + `identity/rate-limit.test.mjs`
  wired into CI.
- Validator checks the cycle-18 abuse tiers: declared `abuse_policy`
  (discovery or capability override), signed main quote honoured
  within the signed TTL, forged claimed-signed request rejected never
  downgraded, unsigned tier within its TTL (or rejected when signed
  required). Absent/invalid/`unsupported` caps the level at L3 (L4
  requires tiers; Core Profile L3 unchanged). Tier probes run only
  under the test-mode gate, at most one extra live hold. Report gains
  `abuse_policy`, semantic `discovery_hash`, and protocol versions.
- Registry: transient reverify failures (`discovery_unreachable`,
  `validator_error`, `conformance_failed`) no longer suspend — they
  mark the listing degraded with exponential backoff inside a grace
  window (default 24h, 15m→6h; `REGISTRY_REVERIFY_*`), suspending only
  if sustained past grace; material signed-document failures still
  suspend immediately. Signed badge binds semantic discovery hash,
  protocol version(s), and abuse summary; badge SVG surfaces
  `environment` (`L4 verified (test)`) and degraded state.
  `conformance/cycle20-validator-registry.mjs` wired into CI.

## Cycle 19 (2026-12-22)

### Changed (tightening)
- Key-status policy in all verifiers (identity, reference, both SDKs,
  validator, adversarial harness) now judges retired/revoked windows
  from the **signed body timestamp**, never unauthenticated
  `signature.signed_at`; archival documents without a body timestamp
  fail closed under retiring/revoked keys; `valid_from` enforced.
  Backdating `signed_at` no longer resurrects a revoked key.
- TS `LifecycleEventType` aligned with the event registry (reserved
  types representable; phantom types removed; unknown types tolerated).
- CORE-PROFILE: duplicate JSON keys rejected (not last-wins);
  wrong content-type is `unsupported_content_type` 415.

### Added
- `conformance/cycle19-signed-at.mjs` tamper suite; cycle-18 suites
  wired into CI; this changelog.

## Cycle 18 (2026-12-22)
- Signed quote requests + hold tiers + contention adaptation;
  registry single-writer lock + trusted-proxy buckets; version-header
  refusal, closed execute envelope/signature/hash/money objects;
  core payment charge-split fields; privacy existence masking;
  error registry 199 codes. CI #260 green on the pushed head.

## Cycle 17 (2026-12-22)
- SSRF guarded-fetch with validated-IP pinning; quote probes gated
  like mutating probes; sandbox-token-by-environment; secure
  production defaults; Sybil buckets.

## Cycle 16 (2026-12-20)
- Duplicate JSON keys rejected everywhere; ES256/RS256 agent-key
  parity; validator/registry test-mode mandate; same-author security
  review.

## Draft 0.1 (2026-12-19/20)
- Initial core spec, schemas, reference server/client, conformance
  validator, TS + Python SDKs (unpublished), PAP/MCP/A2A adapters,
  appointments profile, gateway + registry prototypes. Renamed
  Business Agent Protocol → Counterbound → Merchant Agent Protocol
  before any adoption (see docs/RENAME.md).
