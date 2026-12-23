# Cycle 20 review — privacy, resource-weighted abuse, validator/registry

Date: 2026-12-22. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted.

## Privacy (track A)
- Appointments receipt/status/event-replay bearer-UUID bypass closed:
  signed read headers required, existence masked; cancel/reschedule
  quotes require booking-owner signed quote before disclosure.
- Execute idempotency scoped per agent+capability (hashed, never raw),
  replay only after quote+approval binding; legacy keys migrate.
- Cancel/dispute existence-before-proof masked on all four servers;
  receipt-subject replay requires signed events.read under auth reads.
- Evidence: cycle20-privacy 83/83, adversarial 303/303.
- Integration: validator signs receipt/status/events reads (appointments
  back to L4 34/34); TS+Python SDK receipt/status sign read headers
  when approver known (TS 100/100, Python 178/178, dist rebuilt).

## Abuse (track B)
- Resource-weighted hold budgets incl. signed reserve:
  weight = max(1, units, ceil(units×duration/45), ceil(amount/10000)),
  server-computed, declared `abuse_policy.hold_weighting`.
- IPv6 /64 bucketing everywhere per-IP (kit + registry included).
- Evidence: cycle20-abuse 39/39, rate-limit 13/13, cycle18 84/84.

## Validator + registry (track C)
- Validator checks cycle-18 abuse tiers (34 checks; absent/invalid/
  unsupported caps L3; forged signed never downgrades; test-gated,
  ≤1 extra hold, never floods).
- Registry transient reverify degrades with grace/backoff instead of
  suspending; material failures still suspend immediately.
- Badge binds semantic discovery hash + protocol versions + abuse
  policy; SVG surfaces environment:test / degraded.
- Evidence: cycle20-validator-registry 28/28, registry 114/114.

## Verification
Full local CI-step sweep green: 55 steps via sweep script + 4 manual
(sweep-script quoting artifacts: TS SDK npm test in its working dir
100/100, core-independent L3 25/34, core-independent-python L3 25/34,
combined strict-json/guarded-fetch/agent-key-parity/validate.test),
site build test 6/6. Pip-install skipped.

## Residuals ranked
- Subscription/grant freshness still signed_at-based (signed-body
  requested_at next); bearer-UUID reads when auth reads off (test
  posture); quote-subject replay; execute replay rests on UUID
  possession (no signed execute envelope in 0.1).
- Sybil signed headroom, distributed unsigned-budget consumption,
  shared-/64 bucket sharing; core-independent raw limiter.
- Validator cannot flood caps (same-author evidence only);
  degraded-but-verified up to grace by design; environment honesty.
- Version negotiation in clients/adapters, OpenAPI signed quote,
  reserved-event payload conditionals, transport binding doc.
- P0 unchanged: no independent implementation/review, simulated
  payments, no real approval, identity not live, hygiene, registry
  prototype. Distribution remains binding constraint.
