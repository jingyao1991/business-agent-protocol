# Merchant Agent Protocol — Robustness Assessment (Draft 0.1)

Status: honest self-assessment, 2026-12-20. This document inventories
where Merchant Agent Protocol is premature, rates maturity per area, and defines the gates
that must pass before design partners, live money, a broad public
announcement, and 1.0. The companion execution plan is
[../docs/HARDENING-PLAN.md](../docs/HARDENING-PLAN.md).

**Bottom line:** Merchant Agent Protocol 0.1 is a well-specified, reference-implemented
*draft* with a strong happy path and unusually good signature/hash
discipline for its age. It is **not yet a robust protocol**. No
independent implementation exists, no real payment rail has moved
money, no real user has approved a real deal on a real surface, no
key has been rotated or revoked in anger, and the failure modes that
actually hurt people — unknown outcome, double charge, approval
misunderstanding, event loss, registry false confidence — are now
fault-injection tested in-repo, but only by their authors, against
simulated payments and no real users. Treating 0.1 as
production-ready would be the single most damaging mistake available
to this project.

## 1. Maturity scale

Every area below is rated on the same scale. Ratings are about
*evidence*, not document length.

| Level | Meaning |
|---|---|
| M0 | Idea only; no normative text |
| M1 | Specified: normative text exists, internally reviewed once |
| M2 | Reference-implemented: our code does it, happy-path tests pass |
| M3 | Adversarially tested: negative/fault-injection tests, at least one independent implementation or reviewer has tried to break it |
| M4 | Production-proven: real users, real money, real incidents handled; operational history exists |

Nothing in Merchant Agent Protocol is M4. Almost nothing is M3. That is normal for a
protocol this young; pretending otherwise is not.

## 2. Premature-areas inventory

Priority: **P0** = can lose user money, break consent, or destroy
trust; must harden before live transactions. **P1** = will break
interoperability or adoption at scale. **P2** = important, can follow
first design partners.

### 2.1 Canonicalization edge cases — M2, P0

What exists: [CANONICALIZATION.md](CANONICALIZATION.md) defines a
JCS-compatible subset (integers only, UTF-16 key sort, minimal
escaping), one worked example, one commitment-hash test vector
(`0e1e89e4…`), independently implemented in TypeScript, Python, the
validator, and the live-schema tool. Cross-language agreement on the
happy path is real evidence.

What is premature:

- ~~**One test vector is not a test suite.**~~ Resolved 2026-12-20:
  `conformance/vectors/canonical.json` carries 73 cases (55 valid,
  18 reject) covering empty/nested structures, astral-plane UTF-16
  sorting, escapes and non-escapes (DEL, U+2028), `-0`, safe-integer
  bounds and beyond-float53 rejection, float rejection, and
  lone-surrogate rejection, passing in the TS SDK, reference
  implementation, and Python SDK (`conformance/canonical-vectors.mjs`).
  Duplicate keys are rejected at parse time (cycle 16:
  any depth, decoded-key comparison, `merchant-agent-protocol.validation.duplicate_keys`;
  strict parsers in Node/Python/TS + vector flipped to reject).
- **Schema does not enforce the subset.** JSON Schema `type: integer`
  accepts `1.0` in some validators and arbitrary-precision integers
  in others. The integer-only rule lives in prose; a producer can emit
  schema-valid objects that canonicalize ambiguously.
- **Extension fields are inside the signed object.** Any extension
  value containing floats (e.g. a rating `4.5`) breaks the subset.
  The rule "no floats in signed objects, including extensions" needs
  to be explicit and validator-enforced.
- ~~**ES256/RS256 are permitted by schema but implemented nowhere.**~~
  Resolved 2026-12-20: encodings defined in CANONICALIZATION §2.1
  (SPKI public keys, JOSE raw ES256 signatures, RSA ≥ 2048 bits),
  schema length patterns conditional per algorithm, TS SDK
  sign+verify, Python SDK verify, conformance validator verify, and
  17 verification vectors (`conformance/vectors/signatures.json`).
  Cycle 16 closed verifier parity: registry/gateway/MCP/A2A/PAP/
  reference/seller/appointments/kit verify all three for business
  and agent/principal keys (`conformance/agent-key-parity.mjs` 61/61);
  signing remains Ed25519 (RECOMMENDED). Spec-only core-independent
  examples remain Ed25519-only.
- ~~**Base64url strictness** unspecified.~~ Resolved 2026-12-20:
  strict unpadded base64url is normative (CANONICALIZATION §2.1);
  padding, foreign alphabets, and non-canonical trailing bits reject
  in both SDKs and the validator, with vectors.

### 2.2 Key custody and rotation in practice — M1, P0

What exists: [TRUST-AND-IDENTITY.md](TRUST-AND-IDENTITY.md) §1.3
specifies lifecycle states, 7-day rotation overlap, revocation,
TOFU pinning, delegation. 

What is premature:

- ~~**Every implementation uses ephemeral per-process keys.**~~
  Partially resolved 2026-12-20: persistent key files
  (`MERCHANT_AGENT_PROTOCOL_KEY_FILE` and equivalents) plus a rotation/revocation drill
  (`conformance/key-lifecycle.mjs`, 27/27: restart keeps the key,
  rotation publishes retiring+active, revocation removes private
  material and post-`revoked_at` signatures fail for live docs;
  registry badge key and gateway tenant keys included). Remaining:
  persistence is opt-in — defaults are still ephemeral per-process
  keys, so a careless deployment still gets restart = new identity,
  and no key has been rotated/revoked outside drills.
- ~~**Custody guidance is absent.**~~ Resolved 2026-12-20:
  `docs/KEY-CUSTODY.md` (never commit key material, key file outside
  repo/web root, rotation/revocation) and the kit points implementers
  at it (`kit/SKILL.md`). Remaining: guidance is not enforcement — a
  vibe-coded deployment can still commit a key; HSM/KMS custody is
  described, not integrated.
- **Compromise playbook is untested**: discovery doc signed by a
  compromised key pointing to attacker endpoints; revocation
  propagation time; what agents do with in-flight quotes signed
  pre-revocation; registry suspension latency. Specified in places,
  drilled nowhere.
- **Agent-side keys are worse**: approvals are signed by ephemeral
  agent keys carried in a reference-profile extension because the
  schema has no agent-key field. A business cannot verify *which
  platform* approved, only that *some* key did. Approval-integrity
  attestation (§4.3) is M0–M1. This undermines the liability matrix,
  which assumes platform-bound approvals.

### 2.3 Payment binding on real rails — M1, P0

What exists: [PAYMENTS-AND-LIABILITY.md](PAYMENTS-AND-LIABILITY.md)
binds authorization to `commitment_hash` + amount cap, token-refs
only, refund state machine, AP2 reuse by reference, 13-row liability
matrix, explicit legal-review TODO list.

What is premature:

- **No real rail has ever been touched.** Every payment in every
  test is a simulated token. Card-network reality — authorization
  holds expiring before capture, partial captures, network token
  provisioning, 3-D Secure challenges mid-flow, issuer declines after
  approval, chargeback reason codes that don't map to our evidence
  bundle — is unmodeled where it matters most: the state machine
  where money and protocol state diverge.
- **Cap enforcement is asserted, not demonstrated.** "Cap is
  absolute" is only true if the payment provider enforces it. With
  token-ref pass-through, who checks amount ≤ cap at capture time?
  If the answer is "the business," the binding is honor-system.
- **Deposit/balance, holds for scarce inventory, escrow**: specified
  shapes, zero provider integration, zero legal review of
  money-transmission exposure for a hosted gateway.
- **Tax, invoicing, refunds to a different instrument, currency
  conversion, tipping/fees added post-quote** — the long tail that
  makes real checkout hard — are mostly open questions.
- **AP2 reuse is by reference to a moving target**; no adapter, no
  conformance check that an AP2 mandate actually binds our hash.

### 2.4 Approval UX proof — M1, P0

What exists: [APPROVAL-UX.md](APPROVAL-UX.md) — mandatory rendering
set, dark-pattern prohibitions, rendering record as evidence,
accessibility, mandates, delegation.

What is premature:

- **No human has ever used it.** Every approval in every demo is
  simulated (`--yes`, test harness). We have zero evidence that the
  mandatory rendering set is comprehensible, that users notice
  worst-case amount vs headline price, or that hash-bound approval
  survives contact with real approval fatigue.
- **No reference approval surface exists.** The most safety-critical
  UI in the protocol has no implementation to copy. Each PA will
  invent its own; conformance cannot currently test rendering at
  all (validator never sees a surface).
- **Rendering-record evidence is untested in dispute**: what exactly
  is retained, hashed how, produced to whom, with what privacy
  cost? Prose only.
- **Mandates and delegated approval are the highest-risk features**
  (standing consent, family/employee/caregiver) and the least
  specified in enforceable detail; legal authority is an open TODO.
  Shipping mandates early would be reckless; they should be gated
  behind explicit later-version work.
- **Voice/non-visual approval** rules are written but have never
  been through accessibility review by anyone qualified.

### 2.5 Unknown outcome and failure semantics — M2 (fault-injected in-repo; no independent implementation), P0

What exists: [MULTIPARTY-AND-FAILURE.md](MULTIPARTY-AND-FAILURE.md)
Part B — write-ahead idempotency keys, same-key retry, outcome
query, compensation, offline queueing. Reference/seller/registry
implement idempotent replay and test it.

What is premature:

- ~~**No fault injection anywhere.**~~ Resolved in-repo 2026-12-20:
  `conformance/faults.mjs` (81/81) injects dropped responses after
  execute/approve/cancel commit, duplicate/concurrent delivery, and
  clock skew through a real proxy; the unknown-outcome procedure
  converges on the one original outcome. Remaining: no
  business↔payment-provider partition or mid-capture drop (payments
  are simulated), and no independent implementation has run it.
- ~~**In-memory stores forget idempotency keys on restart.**~~
  Resolved when persistence is enabled 2026-12-20:
  `conformance/persistence-test.mjs` (63/63) SIGKILLs reference,
  seller, and gateway tenant mid-flow; with `MERCHANT_AGENT_PROTOCOL_STATE_FILE` +
  `MERCHANT_AGENT_PROTOCOL_KEY_FILE` the idempotent replay returns the same receipt.
  Remaining: persistence is opt-in; the in-memory default still
  loses keys on restart (asserted as an integrity boundary, not
  survival), and retention/collision semantics beyond the drill are
  thin.
- **Async execution** (202 + poll/webhook) is specified, implemented
  nowhere; long-running fulfillment (shipping, services) has no
  exercised state machine beyond `processing`.
- **Clock skew** assumptions (quote expiry, event future-tolerance)
  are scattered constants, not a coherent policy with tests.

### 2.6 Multi-party actions — M1, P2 (P0 if shipped)

Specified (roles, split payment bound to `commitment_hash + share_id`,
completion policies, sub-receipts); implemented nowhere; schema
support is partial at best. Risk is not current breakage but scope
creep: multi-party multiplies every P0 above (consent, payment,
unknown outcome) by N participants. Recommendation: explicitly
defer to post-1.0 or a profile, and say so in CORE open questions
instead of implying near-term support.

### 2.7 Events delivery — M2 (implemented + tested in prototypes; no real PA receiver), P1

What exists: [EVENTS-AND-LIFECYCLE.md](EVENTS-AND-LIFECYCLE.md) —
signed envelope, sequence + hash chain, subscription with ownership
challenge, at-least-once + replay, polling floor. Implementations
record hash-chained events and expose them via status.

What is premature:

- **PA-facing push is implemented in the prototypes.** Subscription
  registration with signed challenge, scope/subject enforcement,
  signed delivery with retry/dead-letter, expiry/renewal/unsubscribe,
  and restart persistence run in reference + seller + gateway
  (`conformance/event-subscriptions.mjs`), alongside gateway→brand
  order webhooks (`conformance/webhook-retry.mjs`) and replay (§8).
  Grant-revocation cascade is implemented (grant object, binding
  checks, atomic cascade to subscriptions/approvals/payment
  authorizations, events + audit; GRANTS-AND-REVOCATION.md,
  `conformance/grants.mjs`). Remaining: receiver-side
  ordering/gap handling (§7) in a real PA, and production
  queue/rate-limit operations.
- **SSRF surface**: business → PA webhook URLs and PA → business
  subscription endpoints are attacker-controlled URLs; the registry
  prototype already needed SSRF guards for discovery fetch. Gateway
  order webhooks now have one (`gateway/outbound.mjs`: https-only,
  public-DNS-only with per-attempt re-resolution, IP-pinned delivery,
  redirect refusal, per-endpoint rate limiting;
  `gateway/outbound.test.mjs`). Remaining: subscription endpoints must
  reuse it when implemented, and production needs egress firewalling
  as defence-in-depth.
- **Event schema vs spec drift risk**: 15 event types in schema,
  registry table in spec, implementations emit 4–5. Untested types
  will drift.

### 2.8 Registry trust — M2, P0 for claims, P1 for code

What exists: verified-only prototype, validator-earned levels,
signed expiring badges (carrying `validator_version`),
re-verification, suspension; 85/85 tests.

What is premature:

- **Prototype-grade registry operations.** Badge-key persistence +
  rotation are drilled (`conformance/key-lifecycle.mjs`), but the
  store is in-memory by default, there is no auth on submit/reverify
  beyond rate limiting, and no hosted registry exists. A badge from a
  registry anyone can submit to proves little beyond the validator
  run it records.
- **Validator-as-gatekeeper circularity**: listing level = whatever
  our validator checks; validator checks are happy-path-weighted
  (see §3). A business can pass L4 and still double-charge under
  fault, leak data, or dishonor quotes — badge must never imply
  more than "passed these checks on this date," and current copy
  must be audited for exactly that.
- **Attestation tiers T2/T3 (legal identity, licensing) are
  unimplemented**; T0/T1 only (canonical ladder TRUST-AND-IDENTITY §2;
  T4 evidence is the registry conformance claim). Anti-spam, Sybil resistance (one
  operator, 500 domains), dispute/suspension due process, registry
  federation/snapshot signing: designed-for, not built.
- **Re-verification actually books/cancels a real transaction**
  against the business; without a mandated test mode, registries
  will create real orders, holds, and support tickets. Spec flags
  this; no implementation of test mode exists.

### 2.9 Version negotiation — M1, P1

Discovery declares `merchant_agent_protocol_version` + `protocol_versions[]`; spec says
PA picks highest mutual version. Reality: validator hard-requires
`merchant_agent_protocol_version === "0.1"`, SDK types literal `"0.1"`, no negotiation
code path exists, no behavior defined for: unknown major, unknown
fields in signed objects (ignore vs reject — critical, since
ignoring a field inside a signed quote means approving terms you
didn't render), capability version skew, profile version skew,
deprecation windows in practice. The first breaking change will
discover all of this in production unless a 0.2 negotiation drill
is run deliberately before 1.0.

### 2.10 Error taxonomy completeness — M2, P1

Nine categories, `merchant-agent-protocol.<category>.<name>` codes, schema-enforced
shape. ~~No central registry file~~ Resolved 2026-12-20:
`spec/error-registry.json` (199 active codes) + normative
[ERROR-REGISTRY.md](ERROR-REGISTRY.md) (registration/deprecation,
unknown-code client behaviour by category in §3, retry semantics)
+ CI checker (`tools/check_error_registry.mjs`, 23/23 checker tests;
199 registered / 199 observed, 0 errors) scanning code+spec for
unregistered or category-mismatched codes. Remaining: unknown-code
client behaviour is specified but not yet test-proven in the SDKs;
alias clusters remain registered as-emitted (ERROR-REGISTRY §8);
field_errors conventions untested; error messages "safe to show
user" is unenforceable and untested for information leakage
(existence oracles: `unknown_receipt` vs `receipt_not_owned`
already leak differently).

### 2.11 Rate limiting and abuse — M1, P1

Declared `abuse_policy`, proof-of-intent ladder, 429 contract,
hold state machine in spec; registry has basic rate limiting;
business implementations have essentially none. Untested: quote
spam exhausting inventory holds (the seller example counts held
units — good — but no test floods it), search scraping, approval
spam/fatigue attacks, Sybil agents, credential stuffing against
status endpoints, cost asymmetry (expensive quote computation vs
cheap request). Abuse economics are the difference between a
protocol businesses enable and one they block; currently asserted.

### 2.12 Privacy — M1, P0/P1

Data minimization is a core claim: pseudonymous IDs, declared
`data_required`, purpose/retention. Premature because: pseudonymous
ID construction is specified but implementations use ad-hoc IDs;
correlation across businesses via timing/amounts/quote parameters
is unanalyzed; rendering records and dispute bundles retain
sensitive data with no retention enforcement; discovery/registry
search leaks business capabilities (intended) and query patterns
(unexamined); GDPR/CCPA controller/processor roles are legal TODOs;
no privacy test exists (e.g. assert search sends no identity,
assert status endpoint leaks no existence, assert logs contain no
raw data fields). Privacy is currently a design intention, not a
verified property.

### 2.13 Also premature (not in the original list, equally real)

- **Transport binding**: endpoints are HTTPS paths by convention;
  no normative binding document (methods, status codes, content
  types, size limits, timeouts, TLS requirements, redirect policy).
  Implementations agree because one author wrote them.
- **Schema strictness**: closed objects + extensions is good;
  format assertions (`date-time`, `uri`) depend on validator
  configuration; string length limits mostly absent (DoS via
  megabyte `terms.summary`); enum extensibility rules unclear.
- **Observability**: correlation IDs exist in errors; no logging/
  tracing/metrics guidance, no incident-report format. First real
  incident will be debugged over email screenshots.
- **Governance/legal**: single maintainer, no patent policy in
  force, liability matrix unreviewed by counsel, foundation intent
  without triggers met. Fine for draft; blocking for 1.0 claims.
- **Independent implementation count: zero.** Every interoperability
  claim is same-author. This is the meta-gap behind most rows above.

## 3. Test coverage map (summary)

Full map in HARDENING-PLAN.md §4. Headline (2026-12-20): the CI
workflow (`.github/workflows/ci.yml`) runs dozens of suites —
validator, adversarial, fault injection (81/81), persistence
(63/63), key lifecycle (27/27), webhook retry (18/18), event
subscriptions/replay, grants, load smoke, SDKs, adapters (Poppy
79/79, A2A 58/58, MCP stdio 35/35 + HTTP 57/57), registry (85/85),
canonical/signature vectors, error-registry checker — heavily
weighted to happy path, schema shape, and signature verification,
all same-author. Still absent: fuzzing, property-based
canonicalization, abuse flooding at scale, payment-rail simulation
beyond the mock, version-skew drill, privacy assertions,
accessibility review, and independent-implementation interop — the
last being the binding constraint on every maturity rating above.

## 4. Hardening gates

Gates are cumulative. Passing a gate is evidence-based (tests,
drills, reviews named in HARDENING-PLAN.md), not date-based.

### Gate A — before broad public announcement

Purpose: don't invite scrutiny we can't survive, don't make claims
we can't support.

- [ ] README/announce copy audited: every claim traceable to a test
      or labeled aspiration; "no adopters, draft, simulated
      payments" unmissable.
- [x] Canonicalization vector suite (≥50 vectors incl. edge cases
      in §2.1) passing in TS + Python + validator. *(2026-12-20:
      73 cases via `conformance/canonical-vectors.mjs` across four
      implementations — TS SDK, reference, Python SDK, and the
      validator's own canonicalizer, 73/73; see
      `docs/KNOWN-ISSUES.md`.)*
- [x] ES256/RS256 implemented+vectored or removed from schema.
      *(2026-12-20: implemented + 17 vectors; loop 13 wired the
      shared verifier into registry/gateway/MCP/A2A; cycle 16
      extended parity to reference/seller/appointments/PAP/kit and
      agent/principal keys, 61/61.)*
- [x] Security review pass over SECURITY.md threat model vs code;
      known-issue list published. *(2026-12-20 cycle 16:
      `docs/SECURITY-REVIEW-2026-12-20.md`, same-author review —
      findings F1–F7 fixed, residuals R1–R11 ranked; known issues
      in `docs/KNOWN-ISSUES.md`. Not an external audit.)*
- [x] CI green on all suites; validator version pinned in badges.
      *(2026-12-20: final head `84473a2` (~175 commits), CI #149 +
      Pages #142 green, parent-verified — see
      `docs/PROMOTION-READINESS.md`. Registry badges/listings carry
      `validator_version` (`registry/server.mjs`). Green is per-head:
      re-verify on the exact announce commit.)*

### Gate B — before design partners (sandbox, no real money)

- [ ] Gate A passed.
- [x] Persistent state + persistent keys in reference implementation;
      rotation + revocation drill executed and documented.
      *(2026-12-20: `conformance/persistence-test.mjs` 63/63 —
      SIGKILL + torn-append restart for reference/seller/gateway,
      idempotent replay returns the same receipt;
      `conformance/key-lifecycle.mjs` 27/27 — key persistence,
      rotation, revocation. Caveat: opt-in via `MERCHANT_AGENT_PROTOCOL_STATE_FILE` /
      `MERCHANT_AGENT_PROTOCOL_KEY_FILE`; defaults remain in-memory/ephemeral.)*
- [ ] Agent-key field in schema; approval verification binds platform
      identity; kit key-custody guidance (never commit keys).
      *(Partial 2026-12-20: custody guidance done —
      `docs/KEY-CUSTODY.md` + kit pointers. Still open: approval
      schema has no agent-key field (extension-carried) and platform
      identity is self-asserted; see `docs/KNOWN-ISSUES.md` #4.)*
- [x] Fault-injection suite: crash-during-execute, timeout-unknown,
      duplicate delivery; unknown-outcome procedure proven.
      *(2026-12-20: `conformance/faults.mjs` 81/81 — dropped
      response after commit, duplicate/concurrent delivery, clock
      skew, restart mid-flow; plus persistence 63/63. Caveat:
      in-repo/same-author, payments simulated — no
      business↔provider partition test.)*
- [x] Webhook delivery implemented end-to-end (subscribe, challenge,
      deliver, retry, dedup, replay) with tests.
      *(2026-12-20: `conformance/event-subscriptions.mjs` 93/93 —
      signed registration/challenge, delivery retry/dead-letter,
      expiry/renewal/unsubscribe, SIGKILL-restart persistence;
      `conformance/webhook-retry.mjs` 18/18 — backoff, Retry-After,
      DLQ/redrive, restart redelivery; `conformance/event-replay.mjs`
      78/78. Caveat: no real PA receiver has run it.)*
- [ ] Version-negotiation drill: 0.1 client vs 0.2-draft server and
      vice versa; unknown-field-in-signed-object rule decided+tested.
- [ ] Error-code registry file; unknown-code client behavior tested.
      *(Partial 2026-12-20: registry file done —
      `spec/error-registry.json` 199 codes + `spec/ERROR-REGISTRY.md`
      + CI checker 23/23, 0 errors; unknown-code behaviour specified
      (ERROR-REGISTRY §3) but not yet test-proven in the SDKs, so
      this box stays open.)*
- [x] Test-mode mandate for validator/registry probing.
      *(Cycle 16: signed discovery `environment`, validator/registry
      refuse mutating probes unless loopback, HTTPS test, or exact-host
      operator override; adversarial harness external gate too.
      Declaration is honesty-based.)*
- [ ] At least one implementation or deep review by someone who
      didn't write the spec; ambiguities filed and resolved.

### Gate C — before live money / real users

- [ ] Gate B passed.
- [ ] One real payment rail integrated in sandbox-then-live pilot;
      cap enforcement demonstrated at provider level; refund and
      chargeback evidence exercised end-to-end.
- [ ] Reference approval surface built; usability + accessibility
      review by qualified reviewers; rendering-record dispute drill.
- [ ] Legal review of liability matrix, mandates/delegation scope,
      money-transmission, privacy roles — in launch jurisdiction.
- [ ] Abuse suite: quote/hold flooding, Sybil, scraping, fatigue;
      rate-limit contract enforced in reference implementation.
- [ ] Registry: persistent store, stable signing key custody,
      submit/reverify auth, suspension due process, badge-copy audit.
- [ ] Incident playbook + key-compromise drill with a design partner.
- [ ] Privacy test suite (identity leakage, existence oracles,
      retention) passing.

### Gate D — before 1.0

- [ ] Gate C passed; ≥2 independent implementations interoperate
      against the conformance suite without same-author fixes.
- [ ] ≥3 design partners in production for ≥90 days; incident
      history reviewed; spec changes from production learnings landed.
- [ ] Multi-party and mandates either fully hardened or explicitly
      deferred out of 1.0 scope.
- [ ] Governance: multi-maintainer, patent policy, deprecation
      policy exercised at least once.
- [ ] Conformance suite covers adversarial battery (replay, reuse,
      tamper, forgery, spam, consent expansion) at L3/L4.

## 5. What "robust" will look like

Merchant Agent Protocol is robust when a hostile or merely careless counterparty cannot
make an honest implementation lose money, expand consent, leak
identity, or claim conformance it hasn't earned — and when the
failure of any single component (business, agent, registry, payment
provider, network) degrades to a known state with evidence, not to
an argument. We are not there. The plan to get there is
HARDENING-PLAN.md; the discipline is refusing to skip gates for
announcement timing.
