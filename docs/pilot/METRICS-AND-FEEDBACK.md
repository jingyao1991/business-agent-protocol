# Pilot metrics and feedback — anti-vanity, privacy-minimal

Companion to [RUNBOOK.md](RUNBOOK.md). Current position, stated so
no metric below can be misread as a result: **Draft 0.1, zero
adopters, zero unaffiliated implementations, simulated payments,
Gates A–D not passed, nobody contacted, no pilot has run.** Every
number in this document is a definition or a target from
[ITERATION-BASIS.md](../ITERATION-BASIS.md) §5/§9, not a measurement.
Do not backfill results into this file; results belong in the dated
pilot log and close-out report.

## 1. Success metrics (anti-vanity)

Vanity rejected (ITERATION-BASIS §5): commits, spec lines, test
counts, seeded registry listings, demo applause, meeting counts,
"interest." Success = other people running this against their own
vertical, and evidence that survives a skeptic.

### Funnel, always with denominators

Report each stage as `n / N` with dates, never as a bare count:

| Stage | Definition of done |
|---|---|
| Invited | Approved-batch invitation sent (RUNBOOK Phase 1) |
| Replied | Any reply, including no — a no with a reason is data |
| Consented | RISK-AND-CONSENT boundaries acknowledged in writing |
| Sandbox ran | Partner ran `node tools/sandbox.mjs` + a dry-run themselves |
| Manifest compiled | Partner's own manifest compiled to bindings |
| Endpoint served | Partner test endpoint (gateway or own) answered discovery |
| **L3 passed** | `conformance/validate.mjs <url> --require L3` green, dated output saved |
| Fit report | Vertical-fit + approval-review report delivered (Phase 3) |
| Exit interview | Completed, or declined (recorded either way) |

Loop 14 target (not a result): 3–5 partners sandboxing their own
vertical; traction tier additionally needs ≥1 real validator-earned
registry listing and ≥1 host/agent integration end-to-end — both
outside this pilot's authority to promise (registry listing needs
its own decision; validator test-mode mandate is still open,
[KNOWN-ISSUES.md](../KNOWN-ISSUES.md) #7).

### Quality metrics that outrank funnel counts

- **Spec ambiguities found by partners**, and median days to a spec
  fix (in spec, with test where feasible) or explicit deferral.
  Zero ambiguities from a first independent build is a red flag
  about the build's independence, not a quality signal.
- **Time-to-L3** per partner, partner-reported hours, against the
  Core Profile's unvalidated 19–37h estimate — report the range and
  the friction, do not average away the worst case.
- **Approval-preview comprehension**: in Phase 3 review, can the
  reviewer state worst-case amount, cancellation terms, and what
  approval binds to, unprompted? Record misses verbatim. Staff
  reviewers are labelled staff, never "users" (KNOWN-ISSUES #3).
- **Lifecycle misfit count by kind** (quote shape, hold/expiry,
  cancel/refund, dispute evidence, data_required) — this is the
  vertical-schema evidence the pilot exists to produce.
- **Stop/decline reasons**, categorized. A pilot where nobody
  declines and nothing stops was probably not honest about limits.

### Claim discipline

Any external sentence using a pilot number must carry its
denominator, date, sandbox/simulated qualifier, and gate status.
"3 partners" without "/5 invited, sandbox only, Gates A/B not
passed" is a misclaim. Never "certified," never "adopter" for a
sandbox partner, never a partner name/logo/quote without written
consent for that use.

## 2. Instrumentation — privacy-minimal by design

Default: **no telemetry.** The sandbox runs on the partner's
machine, loopback, in-memory; nothing phones home, and this pilot
adds no analytics to any tool.

- Collect only what the funnel table needs, by hand, in the pilot
  log: dates, stage transitions, validator outputs, issue links,
  partner-reported hours, verbatim feedback with consent.
- No real customer data, no PII beyond named contacts who consented
  to be contacts, no payment instruments, no production logs.
  Test data only ([RISK-AND-CONSENT.md](RISK-AND-CONSENT.md) §4).
- Pseudonymous IDs in protocol objects stay pseudonymous; do not
  build a mapping to real identities for metrics convenience.
  Privacy is a design intention, not yet a verified property
  (KNOWN-ISSUES #13) — instrumentation must not make it worse.
- If a future pilot proposes any automated collection, it needs a
  written purpose, field list, retention period, and Jing approval
  *before* the pilot phase that would collect it. Absent that, the
  answer is manual log only.

## 3. Feedback loop cadence

- **Per session:** demo/onboarding notes logged same day
  ([DEMO-SCRIPT.md](DEMO-SCRIPT.md) after-action).
- **Weekly:** maintainer–partner check-in (or explicit skip in log);
  open ambiguities reviewed; slippage stated, exit criteria intact.
- **Per spec fix:** partner who found it is told what changed and
  where; fix lands in spec/schema/tests, not as chat advice.
- **Phase 4 close-out:** funnel + quality metrics + gate/tier
  re-score to Jing; honest report published or parked by Jing's
  decision — silence is not a result.

## 4. Issue triage (SLA-ish, honestly labelled)

Single maintainer (KNOWN-ISSUES #18): these are intentions with a
named owner, not contractual SLAs, and partners are told so at
Phase 2 entry. If the maintainer is unavailable, the pilot pauses
(RUNBOOK §3) rather than silently breaching a pretend SLA.

| Severity | Examples | Intention |
|---|---|---|
| P0 — consent/security | Approval bypass, auto-approve, hash mismatch accepted, key exposure, real money/data in sandbox | Acknowledge same day; stop affected slice; SECURITY.md path if exploitable |
| P1 — blocks L3 / interop | Spec ambiguity with two readings, validator false pass/fail, compiler drops consent semantics | Acknowledge ≤2 business days; fix or dated deferral ≤1 week |
| P2 — friction | Docs unclear, demo step rots, error message unhelpful | Acknowledge ≤1 week; batch into next loop |
| Question / fit debate | "Our domain doesn't work like this" | Discuss in issue; outcome recorded as fit evidence either way |

Triage rules: one topic per issue; ambiguity reports quote exact
spec text + two readings (CONTRIBUTING); duplicates linked, not
closed silently; a partner-found P0 outranks all roadmap work.

## 5. Exit interview (offer to every partner, including decliners)

30 minutes, notes with consent, quotes only with written consent:

1. What did you expect the lifecycle to look like for your vertical,
   and where did quote → approve → execute → receipt first chafe?
2. Reading the approval preview as your customer: what would you
   have missed, and what would make you refuse to approve?
3. What did time-to-L3 actually cost, and which hour was wasted?
4. Which known issue ([KNOWN-ISSUES.md](../KNOWN-ISSUES.md)) would
   block you first in production — payments, identity, approval
   UX, registry trust, something else?
5. What would have to be true (gate evidence, host support, SDK
   publishing, governance) for you to run this with real users?
6. What should we stop doing, and what did we claim that outran
   evidence? (Ask it exactly that bluntly; record the answer.)
7. May we quote you, name you, or neither? Default is neither.

Decliners get questions 5–7 only, once, with no follow-up pitch.
