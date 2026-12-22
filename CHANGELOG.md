# Changelog — Merchant Agent Protocol

Draft 0.1, zero adopters, payments simulated. Within Draft 0.1,
wire-tightening changes are recorded here per
spec/MUST-IGNORE-AND-VERSIONING.md; no tagged release exists yet
(tagging remains a maintainer decision, KNOWN-ISSUES #20).

## Unreleased — cycle 19 (2026-12-22)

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
