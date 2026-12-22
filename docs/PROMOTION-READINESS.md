# Promotion readiness — deep dive (2026-12-20)

Status at review: Draft 0.1, public repo head `84473a2` (~175
commits), CI #149 + Pages #142 green on final head (parent-verified
2026-12-20). Zero adopters, zero unaffiliated implementations, SDKs
unpublished, payments simulated, nobody contacted. Gates A–D all
NOT passed. This document authorizes nothing: no contact, publish,
or announce without Jing's explicit per-batch approval.

## 1. Verdict in one paragraph

The protocol is **usable today as a sandbox/review artifact** by
technical evaluators, **usable with maintainer hand-holding as a
pre-Gate-B design-partner sandbox** for appointments-shaped
businesses, and **not usable in production** by anyone. Promotion
is therefore a sequencing question, not a yes/no: promoting *as a
draft seeking reviewers and sandbox design partners* is defensible
now (that is literally how proof tier gets reached — the binding
constraint is other people); promoting *as a launched standard /
production-ready protocol* would be false and self-damaging. The
cheapest credibility moves come first: publish SDKs, fix stale
claims, decide public-tree hygiene, close or explicitly waive
Gate A. Then small, targeted, honest outreach beats a broad launch.

## 2. Usable for whom

| Audience | Usable? | Evidence / limit |
|---|---|---|
| Protocol/agent engineer evaluating | **Yes** | Quickstart ~1s in CI, sandbox one command, inspector dry-run (no approve command), Core Profile + schemas + 73 canonical vectors, spec-only Node+Python builds passed validator L3 25/31 first try |
| Vertical SaaS (appointments/reservations) sandboxing own vertical | **Yes, hand-held** | Appointments server 54/54 + L4 31/31, manifest compiler (6 bindings), Core kit 90/90, pilot simulation to L3; but SDKs unpublished (relative-path imports), kit Ed25519/self-asserted only, in-memory state, simulated payments |
| Small business self-serve | **No** | Gateway is a prototype, not a hosted service; no signup, no support, no SLA; manifest documents advertise but don't serve endpoints |
| Agent host/platform integrating | **Partially** | MCP stdio 35/35 + HTTP 57/57 protocol tests, Poppy live guest surface 79/79 + upstream offline validator 8/0/0/6, A2A SDK interop; no real host has run any binding, no OAuth/sign-in, UCP stub |
| Anyone with real money/users | **No** | Simulated payments, no legal review, no approval usability/a11y review, identity self-asserted, Gate C not close |

## 3. Promotion readiness vs Gates A/B

Gate A (broad announcement) remainder, per ITERATION-BASIS §4/§6:
security-review pass, public-tree hygiene decision, final-head CI
(now green; `spec/ROBUSTNESS.md` §4 checkboxes updated 2026-12-20
for loops 11–15 work — persistence, fault injection, webhook retry
ticked with caveats; error-registry box stays open pending
unknown-code client tests).
Gate B additionally needs unaffiliated proof and live identity
evidence — which cannot be produced in-repo. This is the crux:
**waiting for Gate B before any promotion is circular**, because
Gate B's missing item (independent implementation/review) only
arrives via promotion. The runbook already resolves this: pre-Gate-B
sandbox conversations, labelled as such, are a Jing decision
(`docs/pilot/RUNBOOK.md` Phase 1).

Ready now: honest status copy (README leads with Draft 0.1 / zero
adopters / simulated), known-issues list, external-review packet
(30-min/2-h/weekend paths), sandbox + demo script, pilot pack with
stop conditions, announce drafts (`docs/announce/`, unpublished).
Not ready: SDK install story (clone-only), hygiene decision
(announce/design-partner/upstream drafts sit in the public tree —
KNOWN-ISSUES #6; deletion doesn't unpublish), single-maintainer
support capacity. (README/llms Poppy staleness fixed 2026-12-20:
live guest surface 79/79 + offline validator on live-generated
document, with no-HTTPS/live-validator/sign-in/real-host limits.)

## 4. Risks of promoting now, ranked

1. **First-impression burn.** Protocol communities remember the
   first look. Announcing before SDKs install (`npm i` / `pip
   install`) wastes the one cheap launch moment on a clone-and-pray
   funnel. MCP's lesson: distribution mechanics *are* the product.
2. **Overclaim backlash.** Any copy implying production/payment/
   certification readiness will be checked against KNOWN-ISSUES by
   exactly the reviewers we want. Mitigation is already the house
   style: lead with limits.
3. **Hygiene exposure.** Promoting drives traffic to a tree
   containing outreach lists/drafts. Decide accept/rewrite/fresh
   *before* driving traffic, not after.
4. **Support sink.** One maintainer, no SLA. A broad launch that
   works creates issue/PR load that stalls the protocol work;
   targeted batches cap this.
5. **Premature 0.2 pressure.** External implementers will hit the
   known warts (signed_at, duplicate keys, alias clusters).
   That's desired evidence — but only if we can respond fast
   enough to keep them. Batch size = response capacity.
6. **Positioning fight.** Poppy/A2A/MCP/UCP incumbents' communities
   may read Merchant Agent Protocol as competing. Framing must stay
   profile/extension + contract layer, with upstream drafts as
   contribution, not challenge.

None of these argue for silence; they argue for *order*:
mechanics → hygiene → targeted reviewers → sandbox partners →
broad announce.

## 5. Promotion plan to secure initial onboarders

Target types (no one contacted; Jing approves named batches):
(a) protocol/agent-infra engineers who review specs for sport;
(b) appointments/reservations vertical SaaS (scheduling, salons,
clinics, home services) — the wedge vertical; (c) personal-agent
builders needing a business side; (d) MCP/Poppy/A2A community
members as binding reviewers; (e) one friendly small-business
operator for shape-of-transaction feedback (not implementation).

### Days 0–30 — mechanics + first reviewers
- Jing decisions: publish SDKs (npm org + PyPI, trusted
  publishing per `docs/PUBLISHING.md`), hygiene, framing subtitle.
- ~~Fix stale claims (README Poppy line, ROBUSTNESS checkboxes)~~
  done 2026-12-20; secret-scan full history, tag nothing yet.
- Soft promotion: repo topics/description, docs site, GitHub
  Discussions on; post *draft-seeking-review* in 2–3 technical
  venues (agent-infra Discords/forums, MCP/Poppy community
  channels) using EXTERNAL-REVIEW 30-min path as the ask.
- Direct batch 1 (Jing-approved, ~10–20): reviewers, not partners.
  Ask = 30-min critique or weekend Core build. Message spine:
  "Draft 0.1, zero adopters, simulated payments. Contract layer
  over Poppy/A2A/MCP/UCP. We need approval-integrity and
  implementability criticism before it hardens. Known issues are
  published; gates not passed."
- Metrics: installs/clones, quickstart completions reported,
  review replies, issues filed, 1 unaffiliated build started.

### Days 31–60 — proof + first sandbox partners
- Publish reviewer findings + fixes (dated cycle review);
  human-time Core study with first volunteer.
- Direct batch 2: 5–10 vertical-SaaS design partners,
  appointments first, pilot runbook Phase 1–2, sandbox-only,
  simulated payments, stop conditions in writing.
- MCP binding in one real host; HTTPS Poppy surface + upstream
  live validator if domain allows; submit upstream drafts if
  Jing approves.
- Metrics: proof tier (≥1 unaffiliated L3+ or deep review
  addressed; SDKs published), partners reaching validator L3,
  time-to-L3, spec ambiguities filed/fixed.

### Days 61–90 — traction or honest re-aim
- 3–5 partners sandboxing own vertical (traction tier), first
  real registry listing or documented why-not, approval-UX review
  with partner staff.
- Broad announce *only if* Gate A closed or explicitly waived by
  Jing with pre-Gate-A labelling: blog + HN + community posts
  from `docs/announce/` drafts, rewritten to dated evidence.
- 0.2 cut only if external evidence triggers it
  (`docs/0.2-PROPOSAL.md`); otherwise say why it waits.
- Metrics: traction tier score, funnel with denominators
  (contacted → replied → sandbox → L3 → fit report), decliner
  reasons, maintainer hours per partner. If still below proof
  tier at day 90: present pause / upstream-first / announce-as-
  draft options with costs — do not default to more readiness.

## 6. Message discipline (every channel)

Lead with: Draft 0.1 · zero adopters · simulated payments ·
Gates A/B not passed · seeking criticism/sandbox partners.
Never: certified, production-ready, payment-ready, partner logos,
seeded registry as adoption, simulation timings as onboarding
evidence. Every claim dated and traceable to KNOWN-ISSUES /
cycle reviews. The honesty *is* the pitch to the reviewers whose
endorsement would matter.
