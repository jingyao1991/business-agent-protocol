# Pilot risk and consent boundaries — sandbox only

Companion to [RUNBOOK.md](RUNBOOK.md). Read and acknowledged in
writing by both sides before RUNBOOK Phase 2 onboarding starts.
Draft 0.1, zero adopters, simulated payments, Gates A–D not passed
([spec/ROBUSTNESS.md](../../spec/ROBUSTNESS.md) §4). **This document
is not legal advice, not a contract, and not a liability allocation.**
The liability matrix in
[spec/PAYMENTS-AND-LIABILITY.md](../../spec/PAYMENTS-AND-LIABILITY.md)
is unreviewed by counsel (KNOWN-ISSUES #18); consumer-protection and
payment-network rules override protocol defaults where they apply.
If a pilot ever needs legal effect, it needs lawyers first — which
is Gate C territory, not this sandbox.

## 1. Consent boundaries

- **Partner consent is to sandbox evaluation only.** It is not
  adoption, endorsement, a production commitment, exclusivity, or
  permission to use the partner's name/logo/words publicly. Each
  public use needs separate written consent for that use.
- **Maintainer consent is equally bounded.** Running a pilot does
  not commit the project to production support, roadmap dates, SDK
  publishing, registry listing, upstream submission, or keeping
  Draft 0.1 stable. The spec will change; breaking changes are
  expected pre-1.0 and version negotiation is unexercised
  (KNOWN-ISSUES #11).
- **End-user consent is not tested by this pilot.** No real user
  approves a real commitment. Staff standing in for users in
  approval review are labelled staff; their comprehension is
  usability signal, not consent evidence (KNOWN-ISSUES #3).
- **Withdrawal is unconditional.** Either side may stop at any
  time, without justification, and stopping is recorded neutrally
  in the funnel ([METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md)).
  No retention pitch, no guilt, no "just one more week."

## 2. No real money, no real data — hard boundary

- Payments are **simulated**: token references checked for shape,
  cap, and purpose; no rail, wallet, settlement, hold, or charge.
  Nothing in a pilot may be described as payment-ready
  (KNOWN-ISSUES #2). Real payment instruments never enter a
  sandbox endpoint, manifest, issue, or chat.
- **Test/fictional data only**: invented customers, `*.example.com`-
  style domains by default, ephemeral keys, in-memory or test
  state. No production customer PII, no production inventory,
  no production traffic, no shadow-mirroring of real bookings.
- Discovery documents for the pilot are signed with pilot keys
  whose custody is accounted for ([KEY-CUSTODY.md](../KEY-CUSTODY.md)):
  private keys never committed, never in manifests (compiler
  rejects private key material), never pasted into issues/chat.
- Identity limits are stated, not papered over: self-asserted keys
  are the default profile; live CIMD/Web Bot Auth resolution is
  built but unproven against real documents; adapters/SDKs sign
  self-asserted (KNOWN-ISSUES #4). A pilot approval proves key
  possession + hash binding, not *which platform* approved.

Breach of this section is a stop condition (RUNBOOK §6), not a
warning: stop the slice, delete/rotate as in §4, log it, tell Jing
and the partner contact in writing.

## 3. Approval UX — what the pilot must and must not do

Governed by [spec/APPROVAL-UX.md](../../spec/APPROVAL-UX.md);
pilot-specific application:

- The approval preview renders the mandatory set — who the business
  is, what is being committed, **worst-case amount / `amount_cap`**
  ("you will not be charged more than…"), line items, expiry, and
  cancellation terms — and worst case + cancellation are **not
  skippable** by design. Fees affecting worst case are not hidden
  behind an expander.
- Approval binds to the exact `commitment_hash`, is single-use, and
  a different total (even one cent) is rejected. Demonstrate the
  rejection in onboarding; do not merely assert it.
- **Never auto-approve.** Inspector has no approve command by
  design; MCP/A2A adapters must not auto-approve transactable
  tools; annotations/metadata are hints, not consent. Any
  auto-approval observed in a pilot is P0: stop, file, fix.
- **Quote-stage data is pre-consent data.** Parameters a vertical
  needs to quote (e.g. a service address) reach the business before
  any approval records consent to that field; approval consent is
  then partly retroactive. Pilot verticals must minimise quote-stage
  personal data (coarse area over exact address where pricing
  allows), and this ordering is an open spec question
  (SIMULATION-LOG #9), not a solved consent story.
- No dark patterns: no pre-ticked consent, no headline-price-only
  rendering, no approval fatigue by design (repeated prompts to
  wear a reviewer down), no mandate/delegated approval in the pilot
  — mandates are the highest-risk, least legally reviewed surface
  and stay out until explicitly gated in.
- Accessibility/voice: rules exist, qualified review does not
  (KNOWN-ISSUES #3/#19). Pilot review notes barriers found; it does
  not claim accessibility conformance.
- Rendering records, if kept, are test-data evidence bundles for
  dispute drills only, retained per §4 — not a production evidence
  system, and their dispute use is untested (ROBUSTNESS §2.4).

## 4. Data handling

- **Minimise:** collect only pilot-log material defined in
  METRICS-AND-FEEDBACK §2. No telemetry by default; sandbox is
  loopback/in-memory and phones nowhere.
- **Where it lives:** pilot log location decided at RUNBOOK
  Phase 1, outside the public tree if it holds partner-private
  detail. Public-tree hygiene is undecided (KNOWN-ISSUES #6) —
  assume anything committed publicly is published permanently.
- **Retention:** partner test data and pilot keys are deleted or
  rotated at partner exit or pilot close-out, whichever is first;
  deletion/rotation is logged with date and scope. Validator
  outputs, issue links, and consented quotes may be retained as
  evidence; contact details only while the relationship is live.
- **Sharing:** partner-private detail is not shared with other
  partners, upstream bodies, or the public without that partner's
  written consent. Aggregated funnel numbers follow the claim
  discipline in METRICS-AND-FEEDBACK §1.
- **Privacy claims:** none beyond data minimisation by design.
  Correlation, retention enforcement, existence-oracle and
  log-leakage properties are unverified (KNOWN-ISSUES #13);
  GDPR/CCPA roles are unassigned legal work. Do not tell a partner
  the pilot is "GDPR compliant" or equivalent.

## 5. Liability posture (not legal advice)

- "Binding" quote/approval language is a **protocol conformance
  commitment**, not yet a legal conclusion about enforceable offer/
  acceptance in any jurisdiction (README; PAYMENTS-AND-LIABILITY
  §10). Pilot materials must carry that qualifier wherever
  "binding" appears near a partner decision.
- A validator pass (L3/L4) or any future registry badge means
  "passed these checks on this date," never "safe to transact"
  (KNOWN-ISSUES #7). Pilot close-out confers no badge.
- Each side bears its own pilot costs and its own decision risk;
  neither side relies on the other for production, revenue, or
  compliance. If either side needs reliance, stop and get counsel
  and Gate C evidence first.
- Security findings follow [SECURITY.md](../../SECURITY.md)
  disclosure, not public issues, during and after the pilot.

## 6. Stop conditions (summary; RUNBOOK §6 governs)

Stop the pilot or the partner's slice immediately on: real money or
real data in sandbox; request to serve real users pre-Gate-C;
approval bypass/auto-approve/hash-mismatch accepted; unaccounted
or committed keys; consent confusion about worst case or terms;
maintainer capacity ending or Jing withdrawing approval; partner
withdrawing. Rollback is sandbox-boring by design: stop processes,
revoke/rotate pilot keys, delete test state/data, notify in
writing, log the reason. There is no production to roll back —
keeping it that way is the point of the gates.
