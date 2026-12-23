# Changelog — Merchant Agent Protocol

Draft 0.1, zero adopters, payments simulated. Within Draft 0.1,
wire-tightening changes are recorded here per
spec/MUST-IGNORE-AND-VERSIONING.md; no tagged release exists yet
(tagging remains a maintainer decision, KNOWN-ISSUES #20).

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
