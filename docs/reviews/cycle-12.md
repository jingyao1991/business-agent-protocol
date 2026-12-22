> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 12 (loop 12: unaffiliated-proof packet)

Date: 2026-12-20. No contact/publish/push (parent handles push;
outreach needs Jing approval).

## Shipped

**External-review packet** `docs/EXTERNAL-REVIEW.md`: ranked review
asks (approval integrity, canonicalization, Core implementability,
positioning, payments/liability), threat model incl. out-of-scope
weaknesses, 30-min critique / 2h hands-on / weekend implementation
paths, feedback template with affiliation disclosure, and a
human-time Core study protocol (unaffiliated participant, spec+
schemas+vectors only, phase timing, ambiguity log, publish negative
results) to validate/refute the unvalidated 19–37h estimate.

**Second independent build, Python** `examples/core-independent-python/`
(stdlib only, pure-Python Ed25519 + JCS subset, strict spec-only
isolation): validator **L3, 25/31, exit 0, first run, zero fix
iterations**; 6 fails = unadvertised L4 surface. Self-tests 8/8
(73 canonical vectors, lifecycle, replay, transport-floor attacks).
~2 min agent time — proves cross-language spec coherence, says
nothing about human effort or unaffiliated adoption.

## Gaps found (15) / fixed

Fixed in CORE-PROFILE §7: pinned generic error codes
(`invalid_parameters`, `invalid_approval`, `unknown_approval`,
`missing_agent_key`, `payment_authorization_required`), normative
HTTP statuses, byte-identical approve retry = `approval_replay`,
`business` equality by domain only, sandbox token convention
`^tok_(test|sandbox)_…` refused in production, duplicate-key
last-wins, integral-float normalization. Remaining logged:
validator probes unadvertised L4 surface; check-ordering on
multi-violation; freshness/TTL bounds; hand-rolled-crypto bar
(spec says don't, stdlib Python forces it — SDK publish matters).

## Adversarial verdict

Proof packet is ready; proof is not. Two in-repo AI builds (Node,
Python) passing L3 first-try is spec-coherence evidence, explicitly
not unaffiliated implementation. Binding constraint unchanged:
zero adopters/reviewers, SDKs unpublished, nobody contacted.
Next unit is a human: Jing-approved reviewer outreach or SDK
publish so a Python implementer isn't hand-rolling Ed25519.
Gates A–D still NOT passed.
