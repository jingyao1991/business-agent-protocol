# Business Agent Protocol — Iteration Basis for Loops 6–10

Date: 2026-12-20. Status: basis document for the next five
adversarial iteration loops. Cycles 1–5 push confirmed: final head
`fb965a2`, 128 commits, CI #102 and Pages #95 green (2026-12-20). Sources: fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`, research cut-off
2026-12-20), `docs/reviews/cycle-1.md` … `cycle-5.md`,
`docs/BRIEF-COMPLIANCE.md`, `docs/CONFORMANCE-BY-BINDING.md`,
`spec/ROBUSTNESS.md` §4 gates, `docs/PUBLIC-TREE-HYGIENE.md`,
`docs/WATCHLIST.md`.

**How to use this document.** Each loop (6–10) starts by re-reading this
basis, attacks the current revision against the goal and brief, fixes
P0/P1 findings with tests, verifies with a full sweep, pushes, and
appends its review (`docs/reviews/cycle-N.md`). This basis is updated at
the end of each loop: state, evidence, remaining ranked work, gates, and
decisions. Claims in this document must never outrun dated evidence.

---

## 1. Goal and brief (the fixed point)

**Goal.** Design and set the standard for a general protocol businesses
implement so personal agents integrate first-party — instead of bespoke
connectors or browser automation — positioned as the **business contract
layer** (capabilities, quote → approve → execute → receipt, payments,
disputes), as a **profile/extension and hosted layer over Poppy, A2A,
MCP, and UCP/AP2**, not a competing new wire protocol. The contract
layer, vertical schemas, manifest compiler, and gateway are the
small-business wedge. Growth is by publishing in the community and
finding first adopters. The general core is the standard to hold onto;
verticals follow as profiles and must not fork or weaken it.

**Brief direction (fundamentals brief, §bottom line + §6–§7).**

- Do not design a new wire protocol. The caller-agent → business-agent
  slot is claimed by Poppy 1.0 (Sierra + Meta, frozen 2026-11-14).
- Front door: **Poppy 1.0** (discovery, sessions, OAuth sign-in,
  conversation, human handoff).
- Agent-to-agent, vendor-neutral: **A2A 1.0** (Agent Card, task model) —
  publish this too; foundation-governed hedge.
- Tools/data: **MCP** (and OpenAPI).
- Commerce/payments: **UCP, then AP2/ACP**. Reuse, never reinvent.
- Original contribution: the small-business layer none cover well —
  vertical task schemas (bookings, quotes, service requests), a
  conformance profile, and a hosted implementation that makes a small
  business compliant in minutes.
- One internal capability model, published through several standard
  bindings (the UCP pattern). Custom semantics ship as
  domain-namespaced extensions with JSON Schema and independent major
  version. Must-ignore everywhere. Every write idempotent by request
  ID. Inbound agent content is untrusted data; tokens/keys never enter
  model context. Signed-out operation works with zero OAuth setup.
- Unclaimed ground: service businesses (appointments/quotes/local
  services), implementation burden (hosted layer), B2B agents (A2A
  side), one model every channel, voice (open, unstandardized).

**Two deliberate, documented deviations** (must converge upstream or
become liabilities — cycle 5 verdict):

1. BAP defines commitment primitives (discovery doc, capability/quote/
   approval/receipt, Ed25519 approval signatures, grants, event
   subscriptions) because Poppy 1.0 has no signed approvals, receipts,
   or capability contract (its roadmap #1/#2). Formats must align when
   Poppy ships signed approvals/payments.
2. Simulated payments (authorization bound to commitment hash + cap,
   mock provider, refund machine, dispute evidence) where the brief
   says "Nothing. Wait." Keep simulated; align format when AP2/Poppy
   payments land; Gate C before any live money.

**Standing constraints from Jing.**

- Robustness before announce: protocol is premature; harness/robustness
  first. Announce drafts and design-partner list parked behind
  hardening gates; nobody contacted.
- Address all identified gaps; break work down carefully; frequent
  check-ins; very clear commit messages; non-stopping progress.
- Stick to the PDF; adversarial review each revision; iterate at least
  5 loops (cycles 1–5 done; this basis seeds loops 6–10).
- Honest claims always: Draft 0.1, zero adopters, payments simulated,
  Muse does not natively speak BAP yet, never "certified."

---

## 2. State after cycles 1–5

Repository: `github.com/jingyao1991/business-agent-protocol` (public),
docs site `jingyao1991.github.io/business-agent-protocol`. Draft 0.1,
zero adopters. Architecture board and approval-UX screens exist in
Figma (external artifacts, 2026-12-20).

**What exists (all same-author, self-tested unless dated otherwise).**

- **Core contract layer**: signed discovery
  (`/.well-known/business-agent.json`), typed capabilities,
  quote → approve → execute → receipt with hash-bound single-use
  approval, idempotent execute, cancel/dispute with signed ownership,
  graceful gaps, scopes with change/reversibility/personal-data hints,
  AI/human disclosure + handoff, must-ignore with safety exception,
  extension negotiation, version/deprecation policy mirroring MCP
  lifecycle.
- **Manifest compiler**: one capability manifest → BAP discovery,
  `poppy.json`, A2A Agent Card, MCP tool list, OpenAPI 3.1,
  UCP profile stub. Deterministic, identity anchors agree across
  bindings, refuses silent commitments, never holds private keys.
  Servers serve `openapi.json` live (cycle 5).
- **Bindings/adapters**: PAP mapping (spec-only, no live session), A2A
  adapter (Agent Card + task lifecycle, 1.0/0.3 dialects, never
  auto-approve), MCP stdio adapter (never auto-approve).
- **Servers**: reference (TypeScript), independent seller example
  ("Maren & Oak"), multi-tenant hosted gateway prototype (delegated
  keys, domain-control proof required in production, webhooks with
  retry/DLQ, outbound SSRF guard), verified registry prototype
  (validator-checked listings, signed expiring badges, no pay-to-rank).
- **Trust/robustness**: persistent signing keys (0600/KMS injection),
  rotation/revocation drill, append-only JSONL state with fsync,
  crash recovery, compaction/snapshot; signer-authority binding
  (self-asserted / platform CIMD / Web Bot Auth, fail-closed, pinned
  snapshot resolution); mandates/delegation; grants with consent proof
  and atomic revocation cascade; event subscriptions with challenge
  verification, sequenced replay with gap detection; inbound rate
  limiting and state caps; fault injection, load smoke, interop +
  canonicalization fuzz.
- **Verticals**: appointments profile (8 capabilities: catalog,
  availability, reserve, reschedule, cancel, status, quote request,
  handoff — spec + examples + validator, no reference server); retail
  seller example.
- **SDKs/kit**: TypeScript and Python SDKs (zero-dep), agent-executable
  implementation kit, conformance validator L1–L4, adversarial /
  fault / persistence / key-lifecycle / grants / cycle harnesses in CI.
- **Docs**: brief-compliance audit, conformance-by-binding checklist,
  watchlist with re-check dates, upstream Poppy/A2A extension proposal
  drafts (local, not submitted), public-tree hygiene inventory,
  cycle 1–5 reviews.

**Cycle-by-cycle summary.**

| Cycle | Attack focus | Headline fixes | Verification |
|---|---|---|---|
| 1 | Security exploitation, spec contradictions, adoption/overclaims | A2A confused deputy closed; cross-origin token leak in adapters/SDKs; registry SSRF/DoS; double-booking; quickstart; stale claims | Adversarial 279/279 |
| 2 | Consent/money binding P0s | Single worst-case cap, exact-equality rule; payment-auth binding; must-ignore object classes; silent-commitment closure; receipt-ID hardening | Cycle-2 harness 46/46; sweep 26/26; adversarial 300/300 |
| 3 | Signer authority, mandates, grant consent, canonical floats, authenticated reads | First-class `signer` (CIMD/Web Bot Auth, fail-closed); principal-signed mandates; grant terms-hash consent; canonical-safe parameters; signed reads option | Cycle-3 harness 61/61; sweep 27/27 |
| 4 | Inbound abuse, challenge SSRF, consistency, wire API, versioning, llms.txt | Rate limits/state caps; pinned outbound; L/T ladders canonical; signed event envelope; revocation timeline table; OpenAPI binding; `protocol_version` + `capability_hash` | Harnesses 56+79+40; sweep 32/32 |
| 5 | Whole system vs brief/goal (final) | Serve OpenAPI live; JSONL compaction; reserved events emitted; claims audit; hygiene inventory | Harnesses 39+73+110; sweep 35/35 |

**Final verdict (cycle 5).** Hardened Draft 0.1 with the right brief
shape — one manifest, many bindings, contract layer + vertical schemas
+ hosted gateway — and copy that no longer outruns tests. Not
announce-ready by its own gates. The next unit of progress is one
independent implementation or deep external review plus Jing's
decisions, not another same-author cycle. Loops 6–10 therefore serve
that proof: close Gate A, make independent implementation possible and
attractive, and keep robustness work subordinate to external evidence.

---

## 3. Verified evidence (dated; claim only this)

- **Poppy upstream validator, offline, 2026-12-20**: generated
  `poppy.json` (both example manifests + adapter example) — 8 passed /
  0 failed / 0 warnings / 6 skipped (network-only), exit 0, upstream
  `1eef4ec` targeting PAP 1.0. Discovery-document shape only; live
  Poppy surface untested. Claim: "Poppy 1.0 discovery document passes
  upstream offline validator 2026-12-20" — never "Poppy certified."
- **A2A official SDK client interop, 2026-12-20**: `@a2a-js/sdk`
  1.3.0, 1.0 and v0.3 compat transports, quote → input-required →
  approve → receipt → cancel; 3 SDK-found bugs fixed; adapter 58/58
  after cycle 1. SDK interop, not the official A2A conformance suite
  (not run).
- **Full local regression sweep, cycle 5**: 35/35 CI steps green
  locally (Node 24 vs CI Node 22, python shimmed) — schemas 22/22,
  profiles 26/26, compiler 24/24, demo L4 31/31, MCP 35, A2A 58,
  TS SDK 70, Python SDK 74, registry 50, seller 36, gateway 43,
  domain-control 44, outbound 84, adversarial 300/300, faults 81,
  interop 7/7, key-lifecycle 27, persistence 63, fundamentals 22,
  webhook-retry 18, replay 78, load 25, payment 25, subscriptions 93,
  grants 126, cycle2 46, cycle3 61, cycle4 56/79/40,
  cycle5 39/73/110, site 892 links + 6/6.
- **Brief compliance**: every §7 deliverable exists in some form;
  gaps are evidence/implementation, not missing documents
  (`docs/BRIEF-COMPLIANCE.md`).
- **Secret scan (pattern grep, local tree, 2026-12-20)**: clean except
  test fixtures; not a substitute for gitleaks/trufflehog over full
  history pre-announce.

**Not evidence** (do not claim): independent implementation, external
review, live Poppy session/sign-in, A2A conformance suite, MCP
real-host run, UCP validation, real payment rail, real user approval,
production deployment, adopters.

---

## 4. Remaining work, ranked

### P0 — binding constraints

1. **Zero independent implementations/adopters.** Every proof is
   same-author. Binding constraint on every gate. (Cycles 1–5, brief
   D4, Gate B.)
2. **Public-tree exposure.** Private outreach/announce material in tree
   (`docs/design-partners/OUTREACH-LIST.md`, `research/beauty-outreach.md`,
   `docs/announce/` drafts, brief PDF redistribution question,
   unsubmitted upstream proposals + unverified domain). If already
   public, deletion does not unpublish. Decision before announce
   (`docs/PUBLIC-TREE-HYGIENE.md`).
3. **Identity authority specified, not live.** Self-asserted keys are
   the default profile; live CIMD/Web Bot Auth resolution (fetch, SSRF
   guard, cache, continuity pinning) unbuilt — pinned snapshot only;
   adapters/SDKs sign self-asserted and are refused by
   authority-required businesses. No Poppy session/OAuth-PKCE
   implementation; OAuth issuer burden must land in hosted gateway.
4. **Payments simulated; deviation convergence.** AP2 mandate
   alignment, Poppy signed-approvals/payments format alignment when
   they land (watchlist). No real rail, no legal review.
5. **Gate A blockers**: ES256/RS256 in schema/spec without
   implementation or vectors (implement or remove); no ≥50-vector
   cross-language canonicalization suite as named artifact;
   known-issue list not published as such; validator version not
   pinned in badges; hygiene P0 undecided.

### P1 — interoperability/adoption

6. Live Poppy surface (serve `poppy.json` + session/sign-in/
   conversations/tasks/feedback) and live upstream run; A2A official
   conformance suite; MCP remote HTTP + OAuth resource binding and
   2026-07-28 audit; upstream OpenAPI validator run.
7. Appointments reference server (profile is spec-only) + hours field;
   standalone versioned extension schemas per vertical capability;
   caller trust-policy table; handoff routing policy;
   instruction-injection conformance test (brief C7).
8. 0.2 breaking items queued: `protocol_version` required,
   `signed_at` inside signed body, ES256/RS256 decision. CHANGELOG at
   first tagged release; deprecation exercised once before 1.0.
9. Multi-party shares/sub-receipts; per-IP limits behind proxies;
   T2/T3 attestation evidence workflows; validator-side
   capability-hash checks against live businesses; error-code registry
   file; validator test-mode mandate.
10. Domain control of `businessagentprotocol.org` not evidenced
    in-repo — verify before upstream submission or namespace claims.
11. Approval-surface usability/accessibility review by qualified
    reviewers (Figma screens exist, unreviewed); rendering-record
    evidence in dispute; mandate legal authority.
12. Registry production-grade hardening; incident/key-compromise drill
    with a partner; privacy suite completion.

### P2 — follow first design partners

13. Reserved event types with stated reasons (`quote.expiring`,
    `receipt.delayed/shipped/delivered/price_changed/modified`,
    `payment.failed`, `subscription.renewing`,
    `business.policy_changed`) — emit only when real transitions exist.
14. B2B-specific semantics; Meta Business Agent channel check; voice
    exploration (only if Jing confirms scope); general service-request
    profile beyond appointments; site pages for gateway/manifest/A2A/
    SDKs; governance institution depth (proposals process, patent
    policy) as neutrality becomes the bottleneck.

---

## 5. Gates (spec/ROBUSTNESS.md §4 — cumulative, evidence-based)

- **Gate A — broad announcement: NOT passed.** Claims audit done, CI
  green; blockers in §4 P0.5 + hygiene decision. Announcement copy is
  honest; the gate is not.
- **Gate B — design partners (sandbox): NOT passed.** Most technical
  items exist (persistent state/keys + rotation drill, signer
  authority binding, fault injection, webhook lifecycle, version
  rules, rate limits, compaction). Blockers: Gate A; no independent
  implementation/deep external review; live CIMD/Web Bot Auth
  unimplemented; adapter/SDK platform-authority configuration missing;
  error-code registry + validator test-mode not evidenced. Sandbox
  conversations are a Jing call; claiming Gate B is not available.
- **Gate C — live money / real users: NOT passed, not close.**
  Simulated payments only, no legal review, no approval-surface
  usability/accessibility review, registry prototype-grade, no
  partner incident drill, privacy suite partial.
- **Gate D — 1.0: NOT passed.** Needs Gate C, ≥2 independent
  implementations, ≥3 production design partners ≥90 days,
  multi-party hardened or explicitly deferred, multi-maintainer
  governance + patent policy, deprecation exercised once.

Maturity reminder: nothing is M4 (production-proven); almost nothing
is M3 (adversarially tested with independent implementation/reviewer).
Ratings are about evidence, not document length.

---

## 6. Decisions for Jing (carry into every loop until resolved)

1. **Public tree**: accept publication / history-rewrite / fresh repo;
   whether cycle reviews + hygiene doc stay public as deliberate
   transparency or move private. Before announce.
2. **Name/framing**: keep "Business Agent Protocol" or reframe as
   profile/kit per brief §6 (subtitle reframe is the low-cost middle
   option).
3. **First vertical**: confirm appointments; fund an appointments
   reference server or wait for a partner. (Retail/beauty material
   pulls the other way publicly.)
4. **Upstream**: submit Poppy/A2A extension drafts (needs domain
   control evidence + live-surface work) or hold until Gate B evidence.
5. **Announce timing vs Gate A**: close Gate A first (recommended) or
   announce explicitly as pre-Gate-A draft seeking reviewers.
6. **Design partners**: approve outreach batches only after hygiene
   decision; nobody has been contacted.
7. **Watchlist cadence**: monthly sweep as scheduled reminder vs
   manual. First dates: UCP re-check 2027-01-08; Poppy/A2A/AP2/
   foundation 2027-01-20; IETF agentproto/WIMSE 2027-02-20.
8. **Voice scope**: confirm "caller agent" ≠ phone/voice, or voice
   becomes an explicit exploration track.

---

## 7. Loop protocol (loops 6–10)

Each loop, in order:

1. **Re-read basis**: this document, latest cycle review, brief
   compliance, conformance-by-binding, watchlist (check re-check
   dates due).
2. **Adversarial review of the current revision** against goal +
   brief: security exploitation, spec/schema contradictions,
   adoption/overclaims. Rank findings P0/P1/P2 with evidence
   (file/test/command). No runtime PoC claimed unless actually run.
3. **Fix P0/P1 same loop where feasible**, with tests in CI. Global
   rules over per-server improvisation; all three servers + SDKs +
   adapters + schemas + specs move together or divergence is recorded.
4. **Verify**: full CI sweep locally in CI order + demos + manifest
   compiles + docs site link check; upstream validators when the loop
   touches a binding. Record exact counts and dates; update claim
   surfaces (README, llms.txt, announce drafts, site) in the same loop.
5. **Push** in small batches with very clear commit messages; verify
   CI/Pages green on final head. Intermediate-commit CI failures from
   split pushes are expected — final head is the verdict; investigate
   any final failure from the actual log before calling done.
6. **Write the review** (`docs/reviews/cycle-N.md`): attacks, fixes,
   verification counts, remaining ranked work, gate status, decisions
   surfaced. Update this basis (state, evidence, remaining, gates,
   decisions) — it is the iteration basis, not a frozen report.
7. **Check in with Jing**: headline verdict, what changed, gate
   movement, decisions needed. No silent gaps; report each loop as it
   lands.

**Stop/redirect rules.** If a loop produces only same-author hardening
with no gate movement and no external-evidence progress, say so and
redirect to independent-implementation enablement or Jing decisions.
Robustness serves the proof; it does not substitute for it. Never
contact design partners, submit upstream, or post announce material
without Jing's explicit approval for that batch.

---

## 8. Per-loop focus proposals (6–10)

Proposals, re-ranked each loop by findings and Jing decisions:

- **Loop 6 — Close Gate A + hygiene execution.** Execute Jing's
  public-tree decision; ES256/RS256 implement-or-remove; ≥50-vector
  canonicalization suite artifact; publish known-issues list; pin
  validator version in badges; real secret scan over full history;
  claims re-audit. Exit: Gate A passed or explicitly waived by Jing.
- **Loop 7 — Independent-implementation enablement.** Appointments
  reference server + hours; standalone versioned extension schemas;
  caller trust-policy + handoff routing docs; instruction-injection
  conformance test; kit walkthrough timed end-to-end by a fresh
  agent/human; error-code registry; validator test-mode. Exit: a
  stranger can implement L3/L4 from docs+kit alone (tested).
- **Loop 8 — Live bindings.** Live Poppy surface + upstream live run;
  A2A conformance suite; MCP remote HTTP/OAuth + 2026-07-28 audit;
  upstream OpenAPI validator; live CIMD/Web Bot Auth resolution +
  adapter/SDK platform authority. Exit: dated upstream evidence per
  binding, claim rules updated.
- **Loop 9 — External proof.** Independent implementation or deep
  external review (recruit via announce/design-partner path Jing
  approves); upstream extension submission if domain + evidence
  ready; approval-surface usability/accessibility review. Exit:
  Gate B evidence or honest blocker report.
- **Loop 10 — Convergence + 0.2.** Align formats with whatever
  Poppy/AP2/A2A/UCP shipped (watchlist); 0.2 breaking items
  (`protocol_version` required, `signed_at` in signed body);
  multi-party hardened or explicitly deferred; CHANGELOG + first
  tagged release; deprecation exercised. Exit: 0.2 draft with
  migration notes, gates re-scored.

Watchlist checkpoints inside the loops: UCP 2027-01-08,
Poppy/A2A/AP2/foundation 2027-01-20, agentproto/WIMSE 2027-02-20,
monthly sweep thereafter.

---

## Appendix: source map

- Brief: `research/fundamentals-brief-2026-12-20.pdf`
- Reviews: `docs/reviews/cycle-1.md` … `cycle-5.md` (+ cycle-4 tracks)
- Audits: `docs/BRIEF-COMPLIANCE.md`, `docs/CONFORMANCE-BY-BINDING.md`,
  `docs/PUBLIC-TREE-HYGIENE.md`, `docs/WATCHLIST.md`
- Gates/maturity: `spec/ROBUSTNESS.md`, `docs/HARDENING-PLAN.md`
- Upstream drafts: `docs/upstream/poppy-extension-proposal.md`,
  `docs/upstream/a2a-extension-proposal.md` (not submitted)

---

## Loop 6 amendment (2026-12-20, adoption redirect)

Jing redirected loop 6 from Gate A/hygiene to MCP-adoption comparison
(`docs/reviews/cycle-6.md`). Shipped: inspector CLI `tools/bap.mjs`
(14/14), verified 5-minute quickstart `examples/quickstart/` (3/3,
CI-timed), SDK ergonomics helpers TS+Python (76/76, 78/78). Ranked
adoption blockers: no host, unpublished SDKs, no real business,
expensive first success. Gate A blockers and hygiene decision remain
open and binding; distribution (publish SDKs → seed registry →
appointments server → core-profile minimalism → design-partner
sandbox) is the next progress unit.
