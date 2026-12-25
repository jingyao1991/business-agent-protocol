# Known Issues — Merchant Agent Protocol (Draft 0.1)

Published: 2026-12-20. Status: Draft 0.1, **zero adopters, zero
unaffiliated independent implementations**, payments simulated. This is the honest
list of what is known to be broken, missing, or unproven, ranked by
consequence. It is the public companion to
[spec/ROBUSTNESS.md](../spec/ROBUSTNESS.md) (maturity ratings and
hardening gates A–D) — if this list and any marketing copy disagree,
this list wins.

How to read: **P0** = can lose user money, break consent, or destroy
trust; blocks the gate named. **P1** = breaks interoperability or
adoption at scale. **P2** = important, follows first design partners.
"Gate" is the earliest hardening gate (ROBUSTNESS §4) the issue
blocks: A = broad announcement, B = design partners (sandbox),
C = live money / real users, D = 1.0.

## P0 — blockers

| # | Issue | Impact / evidence | Gate |
|---|---|---|---|
| 1 | **No independent implementation or external review.** Every interoperability proof is same-author: reference server, examples, gateway, SDKs, validator, and adapters were written against the same reading of the spec. | Ambiguities an independent implementer would hit are by definition undiscovered. This is the binding constraint on every gate. | A (announce as draft seeking reviewers, or close first), B |
| 2 | **Payments are simulated.** No real payment rail has moved money; authorization is bound to `commitment_hash` + cap in a mock provider only. Cap enforcement at capture time, holds expiring, partial capture, 3-D Secure, chargeback mapping: unmodeled where money and protocol state diverge. AP2/Poppy payment-format alignment is pending upstream. | Nothing here may be described as payment-ready. | C |
| 3 | **No real user has approved a real commitment.** Approval UX is specified (mandatory rendering set, dark-pattern prohibitions, rendering record) but no reference approval surface has had usability or accessibility review by qualified reviewers; mandates/delegated approval have no legal review. | Consent quality is asserted, not evidenced. | C |
| 4 | **Identity authority is specified, not live.** Self-asserted keys are the default profile. Loop 13 (2026-12-20) built live CIMD/Web Bot Auth resolution (`identity/resolver.mjs`: SSRF guard + validated-IP pinning, cache, continuity pins/stale fallback, RFC 9421 verify; 34/34 faked-DNS/transport tests) + snapshot refresh bridge for the synchronous reference/gateway check. Still unproven against any real CIMD/WBA document; adapters/SDKs sign self-asserted and are refused by authority-required businesses; no OAuth-PKCE/sign-in. | A business cannot yet verify *which platform* approved beyond key possession + self-assertion. | B |
| 5 | **`signed_at` is unauthenticated.** It sits inside the removed `signature` object, so anyone can rewrite it without invalidating the signature (CANONICALIZATION §2). Cycle 19 (2026-12-22) found this repo's own verifiers judging revocation windows from `signed_at` and fixed all six to the signed body timestamp (+ `valid_from` enforcement, tamper suite `conformance/cycle19-signed-at.mjs` 6/6); moving `signed_at` into the signed body remains a queued 0.2 breaking change. Cycle 21 (2026-12-23) closed the last freshness residual: subscription registration + grant issuance require signed-body `requested_at` (±5m) in reference/seller/gateway, `signature.signed_at` never consulted (tamper suite `conformance/cycle21-freshness.mjs`); management calls are bearer-token, not signed. | Implementers who trust `signed_at` alone get revocation/freshness wrong. | B, fixed in 0.2 |
| 6 | **Public-tree hygiene undecided.** Announce drafts, design-partner outreach material, and unsubmitted upstream proposals live in the public tree; domain control of the protocol namespace is not evidenced in-repo. Deletion does not unpublish. | Decision (accept / history-rewrite / fresh repo) required before announcement or outreach. Nobody has been contacted. | A |
| 7 | **Registry is prototype-grade.** Validator-earned levels and signed expiring badges exist, but attestation tiers T2/T3 (legal identity, licensing) are unimplemented, Cycle 16 implemented the test-mode mandate (signed `environment`; validator/registry/adversarial refuse mutating probes against non-test remote endpoints absent exact-host operator override) and Cycle 17 track A gated quote probes too (R4: a quote may hold capacity, so production endpoints get discovery/capabilities only, capped at L1) and added the registry/validator SSRF DNS guard + validated-IP pinning (R2), but the `environment` declaration is honesty-based and neither has live-deployment evidence. Cycle 20 track C: transient reverify failures no longer suspend (degraded + backoff inside a 24h grace; material signed-document failures still suspend immediately), the signed badge binds semantic discovery hash + protocol version(s) + abuse summary, and the badge SVG surfaces `environment:test` in the image. A badge means "passed these checks on this date", never "safe to transact". | False-confidence risk if badge copy outruns checks. | C |

## P1 — interoperability / adoption

| # | Issue | Impact / evidence | Gate |
|---|---|---|---|
| 10 | **Live bindings partially proven, no real host.** Loop 11 (2026-12-20): Poppy live guest surface serves poppy.json/conversations/tasks, upstream offline validator 8/0/0/6 on live-generated doc, 79/79 local checks; no HTTPS deployment, live validator, sign-in, or real PAP agent. MCP streamable-HTTP server 57/57 protocol tests + stdio 35/35; official SDK client unavailable offline, no real-host/OAuth run. A2A: SDK interop, not conformance suite. UCP: stub. | Claim only the dated, scoped evidence; never "certified". | B |
| 11 | **Version negotiation drilled same-author, unexercised by a real 0.2.** Cycle 18 (2026-12-22) ran the simulated 0.1↔0.2 skew drill (`conformance/cycle18-version.mjs`, 105/105): version header read (never silent downgrade), version-first refusal, closed signature/hash/money/nested approval matrix incl. kit, commitment-class execute envelope, core charge-split fields. `protocol_version` still becomes required in the next minor; no real second version or independent peer exists to prove the drill's assumptions. Cycle 21 track C (2026-12-23) implemented the client half: both SDKs + MCP/A2A/PAP adapters negotiate from signed discovery `protocol_versions` (highest mutual version, version header on post-discovery requests, clear `unsupported_version` refusal sending nothing further, response-echo/signed-instance/mid-session-switch refusals; `conformance/cycle21-version-events.mjs` 29/29 + SDK suites) — still same-author, still no real 0.2 peer. | First real breaking change can still discover gaps the simulation did not model. | B |
| 13 | **Privacy is a design intention, not a verified property.** Cycle 18 added existence-oracle/log-leakage tests and fixes (support endpoint no longer discloses order status; authenticated receipt/status reads mask existence; grant/subscription management tokens mask unknown IDs; generic 500s; `no-store`/`no-referrer` defaults). Cycle 20 closed the appointments receipt-capability paths (authenticated GET receipt/status + receipt-subject event replay, owner-signed cancel/reschedule quotes), scoped execute/quote idempotency keys per agent+capability, and masked cancel/dispute existence behind the ownership proof on all four servers (`conformance/cycle20-privacy.mjs`). Cycle 21 track B closed the authenticated-reads bypasses: quote-subject event replay requires the signed owner proof (approval owner, or the signed-quote-request key matched against the persisted owner binding; unsigned unapproved quotes are not replayable by UUID), and execute — fresh and idempotent replay — requires the signed `execute` owner proof whenever authenticated reads are required (always on appointments; production forces the flag), both existence-masked (`conformance/cycle21-replay.mjs` 80/80; validator + both SDKs sign execute). Correlation analysis, retention enforcement, bearer-UUID receipt/quote-replay/execute access when authenticated reads are off (core servers, test posture only — discovery declares `authenticated_reads: false` and production startup refuses that posture; closing it entirely is a 0.2 decision against the Core status-polling floor), and GDPR/CCPA role assignment (legal) remain incomplete. | Do not claim privacy properties beyond data minimization by design + the dated cycle-18/20 checks. | C |
| 14 | **Abuse economics flooded same-author, unproven live.** Cycle 18 (`conformance/cycle18-abuse.mjs`, 84/84): signed quote requests with unsigned/signed hold tiers, unsigned global sub-budget reserving signed headroom, contention-adaptive unsigned cap/TTL, declared `abuse_policy`, kit approval-fatigue gate, registry single-writer lock + trusted-proxy buckets. Cycle 20 (`conformance/cycle20-abuse.mjs`): hold budgets (incl. the signed reserve) are resource-weighted units (`abuse_policy.hold_weighting:"resource"`, quantity / slot duration × party / catalog price) instead of quote counts, and every per-IP brake buckets IPv6 by /64 (reference/seller/gateway/appointments/kit/registry) so host-part rotation cannot mint fresh buckets. Cycle 20 track C: the validator now checks the declared tiers (signed quote honoured, forged signed rejected never downgraded, unsigned TTL; absent/invalid/unsupported caps at L3, L4 requires tiers). A distributed attacker can still consume the unsigned sub-budget and mint Sybil keys into signed headroom; deposit/payment-hold economics and live-traffic evidence do not exist. | A business could still be forced to disable Merchant Agent Protocol by cheap request spam at real scale. | C |

## P2 — follow first design partners

| # | Issue | Notes |
|---|---|---|
| 16 | Multi-party actions (split payment, sub-receipts) specified, implemented nowhere. | Explicitly defer or harden before 1.0; shipping early multiplies every P0 by N participants. Gate D. |
| 17 | Reserved lifecycle event types (`quote.expiring`, `receipt.shipped`, …) are table-defined in EVENTS-AND-LIFECYCLE and not emitted; cycle 19 aligned TS `LifecycleEventType` with the registry. Cycle 21 track C (2026-12-23): per-type payload conditionals for all 10 reserved types in `schemas/lifecycle-event.schema.json` + receiver fixtures (`conformance/fixtures/reserved-events.json`, 14 valid / 34 invalid, proven in `conformance/cycle21-version-events.mjs`). Emitted types' payloads remain table-defined only. | Emit only when real transitions exist; untested types drift. |
| 18 | Governance is single-maintainer; no patent policy in force; liability matrix unreviewed by counsel. | Blocking for 1.0 claims, not for draft discussion. Gate D. |
| 19 | Voice/non-visual approval rules unreviewed. Cycle 21 track C (2026-12-23): `spec/TRANSPORT-BINDING.md` is the normative HTTPS/JSON binding (endpoints/methods, version negotiation on the wire, 256 KiB body cap, TLS/origins/redirects, headers, idempotency), linked from README/llms.txt/MUST-IGNORE/CORE-PROFILE/EVENTS. Non-HTTP surfaces (SSE/WebSocket/voice) remain undefined and cannot claim conformance by analogy. | Needed before non-HTTP or voice surfaces claim conformance. |
| 20 | CHANGELOG seeded cycle 19 (2026-12-22, retroactive cycles 16–19); tagged release does not exist yet; deprecation policy has never been exercised. | First tagged release + one exercised deprecation before 1.0. Gate D. |

## Recently resolved (kept for the record)

- **2026-12-20 — Error-code registry published** (was issue #12):
  `spec/error-registry.json` (198 codes) + normative
  `spec/ERROR-REGISTRY.md` + CI checker
  (`tools/check_error_registry.mjs`, 23/23) scanning code+spec for
  unregistered/category-mismatched codes. `dispute` added as a ninth
  error category to conform the pre-existing
  `merchant-agent-protocol.dispute.evidence_incomplete` wire code. Alias clusters remain
  registered as-emitted, ranked in ERROR-REGISTRY §8.

- **2026-12-20 — ES256/RS256 implemented + vectored** (was Gate A
  blocker): encodings defined (SPKI public keys, JOSE raw ES256
  signatures, RSA ≥ 2048 bits, strict unpadded base64url),
  conditional schema length patterns, TS SDK sign+verify, Python SDK
  verify, validator verify, 17 signature vectors. Residual gap is
  issue #8 above.
- **2026-12-20 — Canonicalization vector suite published** (was Gate
  A blocker): `conformance/vectors/canonical.json`, 73 cases
  (55 valid / 18 reject) passing in TS SDK + reference + Python SDK.
  Residual gap: issue #9.
- **2026-12-20 — Validator canonicalizer vector-checked** (was issue
  #15): `conformance/canonical-vectors.mjs` now checks all 73 cases
  against four implementations (TS SDK, reference, Python SDK, and the
  validator's own canonicalizer, exported for the runner; CLI entry
  guarded so import does not start a run). 73/73.
- **2026-12-20 — Cycle-16 hardening** (was issues #8/#9 + Gate A
  security-review item): duplicate JSON keys rejected at parse time
  everywhere on the wire (`merchant-agent-protocol.validation.duplicate_keys`, 198th
  registered code; strict-json 31/31, vectors 55/18); ES256/RS256
  verification parity for business + agent/principal keys across
  reference/seller/appointments/gateway/PAP/kit (agent-key-parity
  61/61; signing stays Ed25519; spec-only core-independent examples
  remain Ed25519-only); validator/registry test-mode mandate;
  same-author security review `docs/SECURITY-REVIEW-2026-12-20.md`
  (F1–F7 fixed, residuals ranked there). Gate A still NOT passed:
  claims audit + hygiene decision + final-head CI remain.

- **2026-12-22 — Cycle 17: R2 SSRF guard + R4 quote gating + secure
  defaults** (security-review residuals R2–R4/R6–R8/R10): shared
  `identity/guarded-fetch.mjs` (mock-DNS private/mixed/rebinding +
  pinned-transport tests 38/38), validator independent copy + quote
  probes gated with the mutating set (validate.test 43/43; production
  = 19/31 SKIPPED, zero quote requests, `quote_probes`/`ssrf_guard`
  in report and badge), registry fetches pinned with
  bare-origin/port-443 `base_url`, sandbox-token-by-environment,
  production auth/persistence refusal, Sybil buckets
  (cycle17-secure-defaults 56/56; registry 113/113). Integration
  review (`docs/reviews/cycle-17.md`) fixed: local-use NAT64
  (64:ff9b:1::/48) SSRF embedding bypass, `NODE_ENV=prod`/case
  variants failing open into test posture, spoofed X-Forwarded-For
  prefixes minting rate buckets, registry badge/report environment
  mismatch, and corrupt registry state loading as verified-forever.
  Spec: DISCOVERY-AND-VERIFICATION §7; addendum
  `docs/SECURITY-REVIEW-2026-12-20.md` §7–§8. Residuals: no live
  deployment/real-domain evidence, upstream DNS spoofing out of scope
  (TLS cert vs domain remains the identity check), quote flooding by
  arbitrary agents remains issue #14. Gates unchanged.

- **2026-12-22 — Cycle 18: abuse suite + registry residuals + version
  skew drill + privacy oracles** (issues #11/#13/#14 narrowed, not
  closed): signed quote requests + hold tiers + contention adaptation
  on reference/seller/gateway/appointments, SDKs sign quote requests by
  default, kit approval gate + closed approval matrix, registry
  single-writer state lock + trusted-proxy XFF buckets, version header
  read/version-first/closed signature-hash-money/execute envelope,
  support/authenticated-read/grant-subscription existence masking,
  generic 500s, error registry 199 codes
  (`merchant-agent-protocol.validation.invalid_quote_request_signature`).
  Evidence: cycle18-abuse 84/84, cycle18-version 105/105, full local
  CI-step sweep in `docs/reviews/cycle-18.md`. Gates unchanged: zero
  adopters, zero unaffiliated implementations, payments simulated,
  SDKs unpublished, nobody contacted.

- **2026-12-22 — Cycle 19: signed_at revocation bypass closed**
  (issue #5 mitigation now enforced): all six key-policy verifiers
  judge from signed body timestamps, `valid_from` enforced, tamper
  suite 6/6, identity verify 123/123, full local sweep 56/56 CI
  steps (pip-install skipped; cycle-18/19 suites wired into ci.yml
  locally, workflow push needs browser). CORE-PROFILE duplicate-key/
  content-type contradictions fixed; TS event types aligned;
  CHANGELOG seeded. Drafts re-dated to cycle 18 / CI #260. Gates
  unchanged: zero adopters, simulated payments, SDKs unpublished,
  nobody contacted.

- **2026-12-23 — Cycle 21 track A: subscription/grant freshness**
  (issue #5 residual closed): signed-body `requested_at` required
  (±5m) for subscription registration + grant issuance in
  reference/seller/gateway; tampering `signature.signed_at` cannot
  resurrect a captured request and stale `signed_at` does not reject a
  fresh one. SDK builders + kit freshness helper emit/check it;
  `conformance/cycle21-freshness.mjs` 45/45. Draft 0.1 tightening,
  zero adopters. Gates unchanged: simulated payments, SDKs
  unpublished, nobody contacted.

- **2026-12-22 — Cycle 20 track A: privacy** (issue #13 narrowed, not
  closed): appointments GET receipt/status + receipt-subject event
  replay require authenticated reads (no UUID bypass around
  `appointment.status`; discovery advertises
  `policies.authenticated_reads: true`), appointment cancel/reschedule
  quotes require a signed quote request from the booking owner's agent
  key before any booking/refund/already-cancelled disclosure, execute
  idempotency keys are stored scoped per agent+capability (hash, never
  raw; legacy persisted raw keys migrate on load) with replay resolved
  only for a known bound quote+approval, appointments quote
  idempotency is scoped per agent/source+capability, cancel/dispute
  existence is masked behind the ownership proof on
  reference/seller/gateway/appointments, and receipt-subject event
  replay under authenticated reads requires the signed `events.read`
  proof. Evidence: `conformance/cycle20-privacy.mjs` 83/83, wired into
  ci.yml. Residuals in issue #13; validator/SDK read-signing is a
  separate track (appointments L3/L4 validator probes now need signed
  reads). Gates unchanged: zero adopters, simulated payments, SDKs
  unpublished, nobody contacted.

- **2026-12-23 — Cycle 21 track B: replay/execute owner proof**
  (issue #13 narrowed, not closed): quote-subject event replay and
  execute (fresh + idempotent replay) require the signed owner proof
  under authenticated reads on reference/seller/gateway/appointments,
  existence-masked (401 missing / 403 invalid for existent and
  nonexistent ids alike); the signed-quote owner binding
  (`sha256(agent public_key)`) is persisted with the quote record and
  snapshot (optional field, pre-cycle-21 state still loads) and
  retained while quote-subject events are retained; exact signed
  execute retries stay idempotent, nonce reuse under a different
  idempotency key is refused; validator and TS/Python SDKs sign
  execute always (ignored where authenticated reads are off).
  Evidence: `conformance/cycle21-replay.mjs` 80/80 wired into ci.yml;
  cycle20-privacy 83/83, appointments 55/55, cycle3 61/61,
  cycle18-abuse 84/84, cycle18-version 105/105, event-replay 78/78,
  validator L4 against appointments and authenticated-reads reference.
  Residual: bearer-UUID access in the test posture (above). Gates
  unchanged: zero adopters, simulated payments, SDKs unpublished,
  nobody contacted.

- **2026-12-24 — Cycle 22: payments/gateway/clients adversarial**
  (issues #2/#7/#13/#14 narrowed, not closed): cap-aliasing,
  dispute replay, cross-tenant subscription replay, MCP
  blind-approve, discovery domain binding, unrendered terms —
  see `docs/reviews/cycle-22.md`. Residuals: dispute state
  in-memory, cross-business subscription audience, key-use split.
  Gates unchanged: zero adopters, simulated payments, SDKs
  unpublished, nobody contacted.

- **2026-12-25 — Cycle 23: dispute durability, key-use split,
  adversarial** (issues #7/#13/#14 narrowed, not closed): dispute
  persistence, subscription audience, per-purpose key use, loopback
  hardening, event-chain verification — see
  `docs/reviews/cycle-23.md`. Residuals: legacy unbound subscription
  bodies, voided-id growth, multi-signer deployment. Gates unchanged:
  zero adopters, simulated payments, SDKs unpublished, nobody
  contacted.

## What "resolved" means here

An issue leaves this list only with dated evidence (test, drill,
external implementation/review, legal review) named in the commit
that removes it — never by rewording. New issues found by reviewers
are added ranked, with the gate they block.
