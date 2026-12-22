# Cycle 19 review — signed_at revocation bypass, drift fixes, draft re-date

Date: 2026-12-22. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted.

## P0 found and fixed: #5 mitigation was violated by our own verifiers

Spec requires freshness/revocation judged from the signed body
timestamp, never unauthenticated `signature.signed_at`. All six
key-policy verifiers (identity/verify, reference protocol, TS SDK,
Python SDK, validator, adversarial harness) judged retired/revoked
windows from `signed_at`. Exploit: compromised/revoked key signs a
receipt with `executed_at` after `revoked_at`, backdates `signed_at`,
every verifier accepts as archival.

Fix: governing timestamp = signed body (`updated_at`/`issued_at`/
`executed_at`/`occurred_at`/`approved_at`), fail closed when absent
for archival retiring/revoked, `valid_from` now enforced everywhere.
Spec contradictions fixed (TRUST-AND-IDENTITY, KEY-CUSTODY, kit SKILL).
Evidence: `conformance/cycle19-signed-at.mjs` 6/6 (backdated forgery
rejected, legit pre-revocation accepted, valid_from both ways);
identity verify 123/123 (test docs now carry body timestamps);
Python SDK 178/178; TS dist rebuilt.

## Drift fixed

- CORE-PROFILE: duplicate keys "last wins" → rejected (cycle 16);
  wrong content-type → `unsupported_content_type` 415.
- TS `LifecycleEventType`: reserved types in, phantom types out,
  unknown-type fallback (receivers must store/ignore).
- `CHANGELOG.md` seeded (retroactive cycles 16–19); KNOWN-ISSUES
  #5/#17/#20 updated.
- CI: cycle-18 abuse/version + cycle-19 suites wired into ci.yml
  locally (workflow file push requires browser; App lacks workflows
  permission).
- Promotion drafts re-dated: cycle 18 evidence (abuse 84/84,
  version 105/105, sweep 55/55, CI #260 green 2026-12-22), package
  availability re-checked 2026-12-22 still unclaimed. Drafts only.

## Verification

Full local CI-step sweep: **56/56 steps passed** (57 commands,
pip-install skipped; two core-independent server steps run manually
after sweep-script quoting artifact — both L3 25/31 as required,
site build test 6/6).

## Audit findings also fixed (small, concrete)
- Gateway brand discovery spread full `domain_control` incl.
  `challenge_id`/evidence (cycle-18 stripped only `/discover`) —
  now projected status/method/dates.
- Registry trusted-proxy accepted `0.0.0.0/0`/`::/0` (XFF fully
  spoofable) — prefix floor /8 v4, /16 v6, startup refusal.
- Kit approval-gate `recordDecision` unbounded (could wedge gate) —
  bounded by maxEntries. Gateway 46/46, registry 113/113, kit 106/106.

## Residuals ranked (from privacy + abuse/registry/version audits)

- Subscription registration freshness still `signed_at`-based; needs
  signed-body `requested_at` (next cycle).
- Privacy P1: appointments receipt-UUID bypasses authenticated status
  + cancel/reschedule disclosure; idempotency replay discloses receipt
  without ownership proof, global low-entropy keys; gateway tenant
  oracle; cancel/dispute existence-before-proof.
- Abuse P1: signed reserve is quote-count not resource-weighted
  (one unsigned quote holds catalog/slot); IPv6 /64 rotation defeats
  per-IP brakes; validator checks none of cycle 18 (L4 without abuse
  tiers); core-independent/pilot templates bypass cycle 18.
- Registry P1: unauthenticated reverify suspends on transient
  failure; badge surfaces hide environment:test; badge doesn't bind
  discovery hash/version; state-lock reclaim race.
- Version P1: clients/adapters don't negotiate protocol_versions/
  required extensions; OpenAPI rejects signed quote requests.
- Reserved events: schema per-type payload conditionals + receiver
  fixtures missing (#17 narrowed).
- Transport binding doc + conformance suite missing (#19): 413 code
  aliases, content-type grammar in examples, no 405, SDK response
  caps/version header.
- P0/P1 unchanged: #1 no independent implementation/review, #2
  simulated payments, #3 no real approval, #4 identity not live,
  #6 hygiene undecided, #7 registry prototype. Distribution remains
  the binding constraint; more hardening has diminishing returns
  versus publish/reviewers.
