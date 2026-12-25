# Cycle 21 review — freshness, replay proof, version negotiation

Date: 2026-12-23. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted.

## Freshness (track A)
- Subscription/grant freshness judged from signed-body `requested_at`
  (required, ±5 min); unauthenticated `signature.signed_at` never
  consulted, tampering cannot resurrect captured bodies. SDK builders
  + kit helper emit/check it. Evidence: cycle21-freshness 45/45.

## Replay / execute proof (track B)
- Quote-subject event replay and execute (fresh + idempotent replay)
  require signed owner proof when authenticated reads are required
  (always appointments; production core), existence masked 401/403.
  Validator + both SDKs sign execute. Bearer-UUID reads with auth
  reads off pinned as test-posture-only (production refuses).
  Evidence: cycle21-replay 80/80, cycle20-privacy 83/83.

## Version negotiation + events + transport (track C)
- TS/Python SDKs + MCP/A2A/PAP adapters negotiate from
  signature-verified discovery, send version header, refuse (never
  silent-downgrade) on no mutual version / malformed declaration /
  echo or signed-instance mismatch.
- Reserved lifecycle event payload conditionals in schema +
  fixtures 14 valid / 34 invalid; still not emitted.
- Normative `spec/TRANSPORT-BINDING.md` (HTTPS/JSON only).
  Evidence: cycle21-version-events 29/29.

## Verification
Full local CI-step sweep: 63/63 runnable steps green (pip-install
skipped; core-independent + python L3 25/34 each as required).
TS SDK 123/123, Python 196/196, adversarial 303/303.

## Residuals ranked
- No real 0.2 peer / independent implementer; negotiation drilled
  same-author only. Absent version header tolerated in 0.1.
- Bearer-UUID receipt reads in test posture; Sybil/distributed
  flood; validator cannot flood caps; environment honesty.
- P0 unchanged: no independent implementation/review, simulated
  payments, no real approval, identity not live, hygiene, registry
  prototype. Distribution remains binding constraint.
