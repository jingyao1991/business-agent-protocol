# Design-partner pilot runbook — sandbox only (Loop 14 readiness)

Status: **readiness document only.** Draft 0.1, **zero adopters, zero
unaffiliated independent implementations, simulated payments, nobody
contacted.** Hardening Gates A–D ([spec/ROBUSTNESS.md](../../spec/ROBUSTNESS.md)
§4) are **not passed**. This runbook does not authorize outreach,
announcement, publishing, a registry listing, or any pilot start.
It exists so that *if* Jing explicitly approves a named batch, the
pilot runs sandbox-only, with stop conditions decided in advance —
not improvised under enthusiasm.

Companions: [ONBOARDING-CHECKLIST.md](ONBOARDING-CHECKLIST.md) ·
[DEMO-SCRIPT.md](DEMO-SCRIPT.md) ·
[METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md) ·
[RISK-AND-CONSENT.md](RISK-AND-CONSENT.md) ·
[SANDBOX.md](../SANDBOX.md) · [KNOWN-ISSUES.md](../KNOWN-ISSUES.md)

## 1. What a pilot is, and is not

A pilot under this runbook is: 3–5 design partners (the Loop 14
target in [ITERATION-BASIS.md](../ITERATION-BASIS.md) §9 — a target,
not a cohort that exists) sandboxing **their own vertical** —
appointments/reservations first — against local or partner-hosted
test endpoints, gateway-hosted path first ("don't implement it
yourself"), with simulated payments and fictional/test data only.

A pilot is **not**: production deployment, live money, real users
approving real commitments, a conformance certification, a registry
endorsement, or evidence for Gate C/D. Passing a pilot phase never
relabels a gate as passed; gates move only on the evidence named in
ROBUSTNESS §4.

## 2. Phases, entry and exit criteria

Phases are sequential. A phase may not start until its entry
criteria are met *and recorded* (dated note in the pilot log,
§7). "We talked about it" is not evidence.

### Phase 0 — Readiness (this document; no partner contact)

- Entry: none. This is the current phase.
- Work: sandbox, demo script, checklists, metrics/feedback plan,
  risk/consent boundaries (this pack); keep
  [KNOWN-ISSUES.md](../KNOWN-ISSUES.md) current.
- Exit: Jing reviews this pack and either parks it or names the
  next decision. **No exit by default, by elapsed time, or by
  document completeness.**

### Phase 1 — Authorization to contact (decision gate, not a pilot)

- Entry: Phase 0 exit recorded.
- Required before any outreach, each explicitly approved by Jing
  for that batch (per ITERATION-BASIS §8 stop/redirect rules):
  1. Gate A position stated honestly in the invitation itself:
     either Gate A closed (security-review pass, public-tree
     hygiene decision, CI green on final head — ROBUSTNESS §4
     Gate A) or the invitation says, in its first screen,
     "pre-Gate-A draft seeking reviewers; Gates A/B not passed."
  2. Public-tree hygiene decision made
     ([PUBLIC-TREE-HYGIENE.md](../PUBLIC-TREE-HYGIENE.md);
     KNOWN-ISSUES #6) — deletion does not unpublish.
  3. Named recipient list and exact invitation text approved.
     Approval of one batch does not carry to the next.
  4. Design-partner posture confirmed: pre-Gate-B, sandbox-only
     wording (README status block) or a stronger/weaker posture
     Jing chooses (ITERATION-BASIS §7 decision 4).
- Exit: approved batch sent, or Jing declines/parks. Declining is a
  valid, recorded outcome — not a failure to retry around.

### Phase 2 — Sandbox onboarding (per partner)

- Entry: partner replied affirmatively to an approved invitation
  (or arrived inbound via the CONTRIBUTING design-partner issue
  path); [RISK-AND-CONSENT.md](RISK-AND-CONSENT.md) boundaries
  acknowledged in writing by both sides; a named partner contact
  and a named maintainer contact exist.
- Work: [ONBOARDING-CHECKLIST.md](ONBOARDING-CHECKLIST.md) —
  manifest → compiled bindings → sandbox lifecycle → validator.
- Exit (per partner, any one): (a) partner endpoint passes
  validator **L3** (`node conformance/validate.mjs <base-url>
  --require L3`) against a test endpoint, dated output saved;
  (b) partner stops, with reason recorded; (c) maintainer stops
  the partner's pilot under §6. L3 here is a pilot milestone, not
  a public conformance claim and not a registry badge.
- Gate tie: this phase is the substance Gate B exists to protect
  (design partners, sandbox, no real money). Running it pre-Gate-B
  is only legitimate as the explicitly-labelled sandbox-evaluation
  posture above; it must never be described as "Gate B passed."

### Phase 3 — Vertical fit + approval-surface review

- Entry: Phase 2 exit (a) for that partner.
- Work: partner runs their real *shape* of transaction (test data)
  through quote → approve → execute → receipt → cancel/dispute
  evidence; approval preview reviewed against
  [spec/APPROVAL-UX.md](../../spec/APPROVAL-UX.md) mandatory
  rendering set (who, what, worst-case amount/`amount_cap`,
  cancellation terms) with partner users or staff standing in —
  labelled as such, never as real-user evidence (KNOWN-ISSUES #3).
  Every lifecycle misfit is filed as a spec issue, fixed in spec,
  not in chat.
- Exit: dated fit report per partner: what fit, what didn't, spec
  changes made or explicitly deferred; or stop under §6.

### Phase 4 — Close-out and honest funnel report

- Entry: all partners exited Phase 2/3, or pilot stopped.
- Work: [METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md)
  close-out: funnel numbers with denominators, exit interviews,
  gate/success-tier re-score against ITERATION-BASIS §5–§6.
- Exit: report written whether the result is traction-tier
  evidence or "nobody got past L1 and here is why." A pilot that
  produces no report did not happen, for claim purposes.
- Explicitly out of scope for close-out: registry listing (needs
  its own decision; validator test-mode mandate is still open,
  KNOWN-ISSUES #7), SDK publishing, upstream submission, announce
  post. Each is a separate Jing decision.

## 3. Roles

| Role | Owns | Must not |
|---|---|---|
| Jing (maintainer/owner) | Every go/no-go: outreach batch, posture, stop, any public claim | Be bypassed by "the pilot is already running" momentum |
| Pilot lead (maintainer side) | Pilot log, phase entry/exit evidence, issue triage, weekly check-in | Promise production, payments, certification, or dates for Gate C/D |
| Partner technical contact | Their endpoint/manifest, test data, validator runs | Put real customer data or real payment instruments in the sandbox |
| Partner product contact | Vertical-fit judgement, approval-preview review | Be treated as a real end user for consent evidence |
| Reviewer/skeptic (if any) | Adversarial findings, filed as issues | Be quoted as endorsement without their written consent |

Single-maintainer reality (KNOWN-ISSUES #18): if the pilot lead is
unavailable, the pilot pauses. There is no on-call, no SLA, and no
support commitment — say so at Phase 2 entry, not at first incident.

## 4. Timeline (sandbox-only, relative, illustrative)

No calendar dates are committed by this document; the clock starts
only at a Phase 1 approval. Illustrative cadence once started:

| Window | Work |
|---|---|
| Week 0 | Phase 1 decision; invitations if and only if approved |
| Weeks 1–2 | Phase 2 onboarding, one partner at a time for the first two |
| Weeks 3–5 | Phase 3 vertical fit + approval review; spec fixes as filed |
| Week 6 | Phase 4 close-out report; gate/tier re-score; park or propose next loop |

Slippage is reported, not hidden by compressing exit criteria. If
two consecutive weeks produce only same-author work and no partner
progress, apply the ITERATION-BASIS stop/redirect rule: say so and
redirect to distribution/proof or a Jing decision.

## 5. Escalation

1. **Spec ambiguity** → GitHub issue quoting the exact text and the
   two readings (CONTRIBUTING); pilot lead responds per
   [METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md) triage.
2. **Consent/approval confusion** (partner or their staff misread
   worst case, terms, or what approval binds) → stop that partner's
   transactions, treat as a P0 finding against approval UX, escalate
   to Jing same day. Do not "explain it away" and continue.
3. **Security finding** → [SECURITY.md](../../SECURITY.md)
   disclosure path, not a public issue; pause affected phase.
4. **Real money / real data appears in sandbox** → §6 stop,
   immediately, no judgement call.
5. **Partner asks for production commitment, exclusivity, roadmap
   dates, or public endorsement** → pilot lead declines in writing
   and escalates to Jing; only Jing can change posture.

## 6. Rollback / stop conditions

Stop the whole pilot (or the named partner's slice) when any holds:

- Real payment instrument, real customer PII, or production traffic
  reaches a sandbox endpoint.
- A partner wants to transact with real users before Gate C
  evidence exists (real rail + cap enforcement, approval usability/
  accessibility review, legal review — ROBUSTNESS Gate C). The
  answer is no, and the pilot slice ends rather than bending.
- Approval binding is bypassed, auto-approved by an adapter/host,
  or a quote is honoured at a different total than approved.
- Keys are committed to a repo, shared in chat, or a partner
  endpoint serves a discovery doc signed by a key nobody can
  account for ([KEY-CUSTODY.md](../KEY-CUSTODY.md)).
- Maintainer capacity ends, or Jing withdraws approval. Withdrawal
  needs no justification and is not negotiated.

Rollback mechanics (sandbox, so deliberately boring): stop sandbox
processes (Ctrl-C; sandbox exits 0 and ports refuse connections),
revoke/rotate any pilot keys, delete test state and any partner
test data per [RISK-AND-CONSENT.md](RISK-AND-CONSENT.md) §4,
record what was deleted and when, notify the partner contact in
writing, and file the stop reason in the pilot log. There is no
production rollback because there must never be production.

## 7. Pilot log

One dated log (location decided at Phase 1; not this repo's public
tree if it would contain partner-private detail): phase transitions
with evidence links, validator outputs, issues filed/fixed, stops
and reasons, every external claim made and its basis. Claims in any
later announce/registry/README update must trace to this log or to
dated repo evidence — never to pilot enthusiasm.
