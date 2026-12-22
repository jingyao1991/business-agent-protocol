# Merchant Agent Protocol — Iteration Basis v3 for Loops 16–20

Date: 2026-12-20. Renamed to Merchant Agent Protocol 2026-12-21, briefly Counterbound 2026-12-20 (see docs/RENAME.md); name references updated, history in reviews preserved. Basis for the next five adversarial iteration
loops; supersedes v2 (loops 11–15). Sources: fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`),
`docs/reviews/cycle-1.md` … `cycle-15.md`, `docs/0.2-PROPOSAL.md`,
`docs/BRIEF-COMPLIANCE.md`, `docs/CONFORMANCE-BY-BINDING.md`,
`docs/KNOWN-ISSUES.md`, `spec/ROBUSTNESS.md` §4 gates,
`docs/PUBLIC-TREE-HYGIENE.md`, `docs/WATCHLIST.md`,
`docs/PUBLISHING.md`, `docs/pilot/`.

**How to use.** Each loop re-reads this basis, attacks the revision
against goal + brief + MCP-adoption comparison, fixes P0/P1 with
tests, verifies full sweep, pushes, appends
`docs/reviews/cycle-N.md`, updates this basis, checks in with Jing.
Claims never outrun dated evidence.

**Cycle-15 verdict shaping these loops:** loops 11–15 built
distribution *readiness* (live bindings, proof packet, live identity,
pilot pack, 0.2 proposal, shared Core kit) and the binding constraint
did not move once — zero adopters, zero unaffiliated implementations,
no host, SDKs unpublished, nobody contacted, below proof tier, Gates
A–D all NOT passed. Loops 16–20 are **decision- and evidence-first**:
each loop's primary exit is an external fact (published package,
unaffiliated build, real host run, real partner); in-repo work is
fallback, labelled as such, never presented as proof-tier progress.

---

## 1. Goal and brief (fixed point)

Design and set the standard for a general protocol businesses
implement so personal agents integrate first-party — instead of
bespoke connectors/browser automation — as the **business contract
layer** (capabilities, quote → approve → execute → receipt, payments,
disputes), a **profile/extension and hosted layer over Poppy, A2A,
MCP, UCP/AP2**, not a competing wire protocol. Contract layer,
vertical schemas, manifest compiler, gateway = small-business wedge.
General core is the standard; verticals are profiles, never forks.

Brief: Poppy 1.0 front door; A2A vendor-neutral; MCP/OpenAPI tools;
UCP then AP2/ACP commerce. Original contribution: small-business
layer (vertical schemas, conformance profile, hosted implementation).
One capability model, several bindings; namespaced extensions;
must-ignore; idempotent writes; inbound content untrusted; signed-out
zero-OAuth operation.

Documented deviations: (1) Merchant Agent Protocol commitment primitives because Poppy
1.0 lacks signed approvals/receipts (roadmap #1/#2) — align when it
ships them; (2) simulated payments vs brief's "Nothing. Wait." —
keep simulated, Gate C before live money.

Jing's constraints: robustness before announce; announce/partner
material parked behind gates, nobody contacted without per-batch
approval; clear commits, frequent check-ins, non-stopping progress;
stick to the PDF; adversarial review each revision; loops of five;
MCP-comparable adoption is the bar; honest claims (Draft 0.1, zero
adopters, simulated payments, Muse does not natively speak Merchant Agent Protocol,
never "certified").

## 2. State after cycles 1–15

Public repo `github.com/jingyao1991/merchant-agent-protocol`, docs
site live. Draft 0.1, **zero adopters, zero unaffiliated
implementations, SDKs unpublished, nobody contacted**.

- **1–5 robustness:** signed discovery, typed capabilities,
  hash-bound single-use approval lifecycle, cancel/dispute,
  must-ignore, scopes, grants/revocation, mandates, signer authority,
  events/replay, persistent keys + JSONL recovery, manifest compiler
  (Merchant Agent Protocol/poppy/A2A/MCP/OpenAPI/UCP stub), reference/seller/gateway/
  registry prototypes. Adversarial 300/300.
- **6–10 funnel:** inspector CLI (no approve command), verified
  quickstart, Core Profile (19–37h unvalidated), appointments server,
  SDK dist readiness, honest registry seeding, sandbox, ES256/RS256
  + 73 canonical vectors, spec-only build validator L3 first try,
  success tiers. Below proof tier.
- **11–15 readiness:** Poppy live guest surface 79/79 + upstream
  offline 8/0/0/6; MCP HTTP 57/57 + stdio 35/35; external-review
  packet + Python spec-only L3; CIMD/Web Bot Auth resolver 34/34
  (faked transport) + verifier parity 73/73 + error registry 197
  codes CI-checked; pilot pack + simulation (not partner evidence);
  0.2 proposal; Core kit 90/90, pilot refactored 426→271 lines.

MCP-gap (unchanged since cycle 10): 2/8 factors present (inspector,
funnel first success), 2 mechanics-ready-but-empty (SDK publish,
registry), 1 mitigated (Core minimalism), 3 absent (host day one,
pre-built real-system servers, governance traction).

## 3. Verified evidence (dated; claim only this)

- Poppy upstream validator offline 2026-12-20: 8/0/0/6 exit 0
  (compiler- and live-generated poppy.json). No live session/host.
- A2A SDK interop 2026-12-20 (`@a2a-js/sdk` 1.3.0, both dialects).
  Not the A2A conformance suite.
- MCP stdio 35/35, streamable HTTP 57/57 protocol tests. No real host.
- Spec-only Core builds ×2 (Node, Python): validator L3 25/31 first
  attempt. In-repo AI; human estimate unvalidated.
- Canonical vectors 73 × 4 implementations; signatures 17.
- Identity resolver/parity tests green; zero live fetches.
- Error registry 198 codes, checker in CI, 0 errors.
- Core kit 106/106; pilot on kit 13/13, simulation validator L3.

**Not evidence:** unaffiliated implementation, external review, live
Poppy session, real MCP host, UCP validation, real payments, real
user approval, production deployment, adopters, published SDKs,
partner onboarding time.

## 4. Remaining work, ranked

**P0 (decision/external-bound):** (1) SDKs unpublished — Jing npm org
+ PyPI, `docs/PUBLISHING.md` ready; no host; no real business.
(2) Zero unaffiliated implementations/review — needs Jing-approved
outreach or announce-as-draft. (3) Public-tree hygiene undecided —
blocks announce/outreach. (4) Payments simulated, no legal review —
Gate C not close. (5) Gate A remainder: security-review pass,
hygiene decision, CI on final head.

**P1 (fallback pool):** quote-stage data before consent + consent pinning;
all-interfaces bind sweep; dispute-category list omissions;
never-emitted codes; HTTPS live-validator run; MCP real host; A2A
conformance suite; UCP beyond stub; human-time Core study; approval
a11y review.

**P2:** multi-party (deferred in writing), reserved events, B2B,
voice (Jing confirms), governance depth, CHANGELOG/tag/deprecation
at 0.2 cut.

## 5. Success tiers (anti-vanity)

Vanity rejected: commits, lines, test counts, seeded listings,
simulation timings.

- **Proof (next):** ≥1 unaffiliated L3+ implementation or deep
  external review addressed; SDKs on npm + PyPI.
- **Traction:** 3–5 partners sandboxing own vertical; ≥1 real
  registry listing; ≥1 host speaking a binding end-to-end.
- **Standard (Gate D):** ≥2 independent implementations
  interoperating; ≥3 production partners ≥90 days; live payments
  under Gate C; multi-maintainer governance; exercised deprecation.
- **MCP-comparable:** a host people already use ships Merchant Agent Protocol by default.

Current: **below proof tier** (re-scored cycle 15).

## 6. Gates — all NOT passed

A announce (claims audit, hygiene, final-head CI; security review
done cycle 16 same-author) · B design
partners (A + unaffiliated proof + live identity;
pre-Gate-B sandbox conversations are a Jing call, labelled so) ·
C live money (not close) · D 1.0.

## 7. Decisions for Jing

1. Publish SDKs (npm org + PyPI) — blocks proof tier.
2. Public tree: accept / history-rewrite / fresh repo.
3. Name/framing: protocol vs profile/kit (subtitle middle path).
4. Outreach: approve named reviewer/partner batch or keep parked.
5. First vertical: appointments vs retail/beauty.
6. Upstream Poppy/A2A drafts: submit (needs domain evidence) or hold.
7. Announce pre-Gate-A as draft seeking reviewers, or close Gate A.
8. 0.2 trigger: accept proposal trigger or direct in-repo cut;
   tagging is Jing's.
9. Watchlist cadence: UCP 2027-01-08; Poppy/A2A/AP2/MCP/foundation
   2027-01-20; agentproto/WIMSE/ACP 2027-02-20.
10. Voice scope: out, or exploration track.

## 8. Loop protocol (16–20)

Re-read basis + latest review + known-issues + watchlist due dates;
name the Jing decision the loop depends on (if pending, say so, then
fallback labelled fallback) → adversarial review ranked P0/P1/P2 →
fix with CI tests → full sweep + demos + site links, exact counts →
push small batches, final-head CI/Pages green is the verdict →
review file + basis update → check in: verdict, tier/gate movement
or honest non-movement, decisions needed. No silent gaps.

Stop/redirect: a loop with no external-evidence progress must say so
in its review's first paragraph; next loop re-aims at a decision, not
more readiness. Never contact/publish/tag/submit/announce without
Jing's explicit approval for that batch.

## 9. Loops 16–20 proposals

- **16 Publish + real host.** SDK publish (trusted publishing,
  provenance, Node 18 smoke); MCP in a real host; HTTPS Poppy +
  upstream live validator if domain allows. Exit: stranger installs;
  dated host evidence. *Fallback: test-mode + duplicate-key.*
- **17 Unaffiliated proof.** Jing-approved outreach via loop-12
  packet; human-time Core build; fix ambiguities in spec; publish
  negatives. Exit: proof tier or honest blocker report. *Fallback:
  Gate A security-review pass.*
- **18 Partner sandbox pilot.** If approved: 3–5 appointments
  partners on gateway/kit path; first real registry listing or why
  not; approval UX with partner users. *Fallback: gateway
  multi-tenant Poppy/MCP wrappers.*
- **19 0.2 cut or convergence.** If trigger met: implement
  `docs/0.2-PROPOSAL.md` (alias convergence, consent pinning,
  signed_at, protocol_version, duplicate keys, test-mode), skew
  drill, CHANGELOG, exercised deprecation; tag only on Jing's word.
  If not: watchlist alignment, say why 0.2 waits.
- **20 Convergence + basis v4.** Re-score tiers/gates/MCP-gap; if
  still below proof tier, present Jing the honest options
  (announce-as-draft, upstream-first, pause) with costs — do not
  default to loops 21–25 of readiness.

Watchlist: UCP 2027-01-08; Poppy/A2A/AP2/foundation/MCP 2027-01-20;
agentproto/WIMSE/ACP/Meta channel 2027-02-20; monthly thereafter.

## Appendix: source map

Brief `research/fundamentals-brief-2026-12-20.pdf` · reviews
`docs/reviews/cycle-1.md`…`cycle-15.md` · 0.2 `docs/0.2-PROPOSAL.md`
· kit `kit/core.mjs`, `kit/README-core.md` · pilot `docs/pilot/`,
`examples/pilot-partner/` · audits BRIEF-COMPLIANCE,
CONFORMANCE-BY-BINDING, KNOWN-ISSUES, PUBLIC-TREE-HYGIENE, WATCHLIST,
PUBLISHING, SANDBOX, EXTERNAL-REVIEW · gates `spec/ROBUSTNESS.md` ·
Core `spec/CORE-PROFILE.md`, builds `examples/core-independent*/` ·
upstream drafts `docs/upstream/` (not submitted).
