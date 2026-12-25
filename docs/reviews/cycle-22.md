# Cycle 22 review — payments, gateway/registry, clients

Date: 2026-12-24. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted.

## Payments / disputes (track A)
- Mock-provider cap aliasing (mutate-after-authorize captured above
  cap), unbound capture/refund idempotency keys, unvalidated refund
  decision, hashless void — fixed, deep-cloned, fingerprint-bound.
- Evidence bundle chain checks (approval/quote/payee/payer/purpose/
  status/claim-vs-charged/refunds-vs-captures); purpose timing-derived
  and rail must be quote-offered on all servers + kit; dispute replay
  idempotent (one open dispute/receipt, claim net of refunds);
  appointments honours quoted cancel terms + booking snapshot;
  reference cancel honours declared fee; SDK execute/cancel/receipt
  bound to quote/approval/cap/status. Error registry 199→202.
  Evidence: cycle22-payments 64/64.

## Gateway / registry (track B)
- Cross-tenant subscription replay (nonce burn gateway-wide),
  revocation blocked by suspension, delete leaving pending deliveries,
  concurrent-onboarding race breaking restart, deferral disk-fill
  bypassing state cap, restart redelivery past retention, well-known
  proof SSRF TOCTOU (now pinned guarded-fetch), hanging-DNS webhook,
  registry submit bypassing reverify backoff/suspend.
  Evidence: cycle22-gateway-registry 37/37 (15 failed pre-fix).

## Clients / adapters / kit / validator (track C)
- Discovery domain↔host binding (`consent.domain_mismatch`,
  loopback exempt), signer `use`/`valid_until`, canonicalizer
  collapsing Date/Map/Set/sparse, unsigned signature extras,
  unrendered/withdrawn/mis-summed quote terms refused, approval
  preview renders full terms sanitized with correct currency
  exponents, signing-deputy refusals, MCP blind-approve closed
  (verifies + signs only stored quotes), A2A/PAP approver binding,
  error-taxonomy spoofing, bounded transport.
  Evidence: cycle22-clients 47/47, TS 123/123, Python 196/196.

## Residuals ranked
- Dispute state in-memory (restart forgets open disputes);
  subscription audience binding across businesses needs wire field;
  key `use` enforced only for discovery (server key split first);
  loopback domain-binding exemption; Sybil/flood, validator no-flood.
- P0 unchanged: no independent implementation/review, simulated
  payments, no real approval, identity not live, hygiene, registry
  prototype. Distribution remains binding constraint.

## Verification
Full local CI-step sweep: 66/66 runnable steps green (4 setup/pip
skipped; python steps via python3 locally; core-independent L3 25/34
each as required). Adversarial 303/303, error registry 202/202.
