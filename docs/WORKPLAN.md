# Merchant Agent Protocol — Workplan

Status: living plan, started 2026-12-19. Owner: maintainer (Jing) + Muse.
Repo: github.com/jingyao1991/merchant-agent-protocol (public, Apache-2.0).

## How to use this plan

- Work is broken into **phases**, each phase into **small checkable units**.
  Every unit maps to **one commit** in the commit plan (§Commit plan) with
  an exact, clear message. Check code in frequently: a unit is done when
  its commit is pushed and its acceptance criteria pass — not when a big
  branch eventually merges.
- **Commit rules:** one logical change per commit; message format
  `type(scope): imperative summary` (types: `spec`, `schema`, `feat`,
  `test`, `docs`, `chore`, `fix`); body explains *why* + acceptance check
  run; never commit broken validator/reference demo on `main`; spec text
  and the schemas/code that implement it land in adjacent commits, spec
  first.
- **Definition of done, every phase:** acceptance criteria checked,
  validator + reference demo green in CI, README/repo-map updated if the
  phase added a surface, open questions either answered or explicitly
  carried into the next phase.
- Phases 0–4 are the **announceable core** (public draft people can
  implement and verify). Phases 5–8 turn a draft into an ecosystem.
  Phase order is dependency order; units within a phase may parallelize.

## Gap coverage map

Every gap identified in review, and where it is closed:

| # | Gap | Closed in |
|---|-----|-----------|
| 1 | No schemas (prose-only spec) | Phase 1 |
| 2 | Identity/trust hand-waved; registry model | Phase 4 (spec), Phase 7 (registry) |
| 3 | Liability defaults ungrounded | Phase 4 (defaults + evidence), Phase 8 (legal review w/ partners) |
| 4 | Payments binding vague | Phase 1 (approval/mandate schema), Phase 5 (AP2 adapter) |
| 5 | Approval UX unspecified; delegation, limits | Phase 4 (approval spec), Phase 2 (reference client rendering) |
| 6 | Multi-party actions missing | Phase 4 — `spec/MULTIPARTY-AND-FAILURE.md` Part A |
| 7 | Push/events undefined | Phase 4 — `spec/EVENTS-AND-LIFECYCLE.md` |
| 8 | Reputation/abuse economics thin | Phase 4 (policies), Phase 7 (registry reputation) |
| 9 | Offline/queued + unknown-outcome failure | Phase 4 — `spec/MULTIPARTY-AND-FAILURE.md` Part B |
| 10 | Governance, patents, versioning | Phase 3 (GOVERNANCE.md), Phase 8 (foundation) |
| — | Discoverability (machine/developer/community) | Phase 3 (llms.txt/docs), Phase 4 (`spec/DISCOVERY-AND-VERIFICATION.md` Part A), Phase 5 (adapters), Phase 7 (registry) |
| — | Verifiability (does it do what it claims) | Phase 2 (reference impl), Phase 3→6 (validator L1–L4, adversarial battery, badges) |

---

## Phase 0 — Repo foundation ✅ (done 2026-12-19)

- [x] Public repo created; README, ROADMAP, LICENSE (Apache-2.0)
- [x] `spec/CORE.md` draft 0.1, `spec/OVERVIEW.md`, `spec/POSITIONING-VS-PAP.md`
- [x] Research: PAP deep dive, market landscape, adoption strategy
- Acceptance: repo public, README renders, license detected. ✔

## Phase 1 — Schemas (gap #1, #4)

Machine-readable shapes for everything CORE.md describes in prose.

- [ ] `schemas/discovery.schema.json` — well-known document
- [ ] `schemas/capability.schema.json` — typed capability + pricing/commitment metadata
- [ ] `schemas/quote.schema.json` — commitment, hash, signature, expiry, cancellation
- [ ] `schemas/approval.schema.json` — approval/mandate, share + delegation fields
- [ ] `schemas/receipt.schema.json` — signed receipt, dispute window, sub-receipts
- [ ] `schemas/event.schema.json` — lifecycle event envelope (EVENTS-AND-LIFECYCLE §2)
- [ ] `schemas/error.schema.json` — error taxonomy object
- [ ] `schemas/dispute-evidence.schema.json` — evidence bundle
- [ ] `examples/` — one valid example per schema (restaurant reservation flow end-to-end)
- [ ] `tools/validate_schemas.py` — validates every example; CI runs it
- [ ] Canonicalization + hashing note (RFC 8785 JCS, SHA-256) in `spec/CORE.md` or `schemas/README.md`; test vectors for commitment_hash

**Acceptance:** validator script exits 0 on all examples; a deliberately
broken example fails; schemas cross-reference via `$id`
(`https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/…`); hash test vectors
reproduce in Python and TypeScript.

## Phase 2 — Reference implementation (verifiability floor)

Zero-dependency TypeScript, both sides, appointment/reservation example.

- [ ] `reference/typescript/` business server: discovery, capabilities,
      quote (signed), approve-verify, execute (idempotent), receipt (signed)
- [ ] Agent client: discover → verify → propose → render commitment for
      approval → execute → verify receipt
- [ ] Approval rendering rules implemented in client (exact commitment,
      price, cancellation, data released — gap #5 groundwork)
- [ ] Demo script: start server, run client end-to-end, print transcript
- [ ] `reference/typescript/README.md` — run in <5 minutes, no deps

**Acceptance:** demo runs green from a clean clone with only Node;
tampered approval and duplicate execute are rejected/deduplicated in demo
checks; server payloads validate against Phase 1 schemas.

## Phase 3 — Docs and announceable surface (discoverability, governance)

- [ ] Launch-quality README (problem, layer diagram, 60-second flow,
      conformance levels, honest status: draft, no adopters yet)
- [ ] `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`
      (proposal process, versioning/deprecation, patent/licensing stance,
      foundation intent — gap #10), `SECURITY.md` (threat model summary,
      disclosure policy)
- [ ] `llms.txt` + Markdown-everywhere docs structure
- [ ] `docs/ANNOUNCE.md` — launch post draft, call for design partners
      (appointment/reservation SaaS + agent builders)
- [ ] GitHub hygiene: topics, description, Discussions enabled, issue
      templates (ambiguity report, design partner, spec proposal)

**Acceptance:** a stranger can answer "what is Merchant Agent Protocol, what exists, what
doesn't, how do I implement/verify/contribute" from README alone; no claim
in docs exceeds what code/schemas prove; announce draft reviewed by Jing
before anything is posted anywhere.

## Phase 4 — Gap specs (gaps #2–#9 specified)

- [x] `spec/EVENTS-AND-LIFECYCLE.md` — push/webhooks, ordering, replay,
      signing, subscription, delivery guarantees (gap #7)
- [x] `spec/MULTIPARTY-AND-FAILURE.md` — group/split/delegated approval
      (gap #6); partial execution, unknown outcome, idempotency,
      compensation, offline/queued (gap #9)
- [x] `spec/DISCOVERY-AND-VERIFICATION.md` — discoverability layers,
      conformance L1–L4 criteria, validator, badges, adversarial tests
      (gaps #2, discoverability, verifiability)
- [ ] `spec/APPROVAL-AND-CONSENT.md` — approval UX requirements, what the
      user sees/signs, accessibility, delegated approval + limits,
      standing instructions (gap #5)
- [ ] `spec/PAYMENTS-AND-LIABILITY.md` — payment binding to commitment
      hash/share, holds/escrow, refunds, liability defaults per failure
      mode, dispute evidence rules (gaps #3, #4)
- [ ] `spec/TRUST-AND-ABUSE.md` — attestation tiers T0–T4 (canonical ladder, TRUST-AND-IDENTITY §2),
      reputation portability, proof-of-intent/deposits, rate-limit policy
      (gaps #2, #8)
- [ ] CORE.md updated to reference companion specs; open-questions list
      pruned to what genuinely remains open

**Acceptance:** each companion spec is normative (RFC 2119 keywords),
consistent with CORE + schemas (field names match), and lists conformance
hooks; no gap from the coverage map is left without a spec home.

## Phase 5 — Adapters (meet agents where they are)

- [ ] PAP adapter spec + notes (Merchant Agent Protocol over PAP session; session ≠ consent)
- [ ] MCP binding: capability → tool mapping, generated from schemas
- [ ] OpenAPI generation from schemas
- [ ] AP2 mandate binding for payment authorization
- [ ] ARD/AI Catalog entry format + registration guide
- [ ] UCP/ACP coexistence note (one system of record per transaction)

**Acceptance:** each adapter spec states which core guarantees it
preserves and what it must refuse/hand off; MCP binding demo runs against
reference server.

## Phase 6 — Conformance validator, full battery (verifiability with teeth)

- [ ] `conformance/` CLI: `merchant-agent-protocol-validate <url> --level L1..L4 [--profile …]`,
      JSON + human report, spec references per check
- [ ] L1–L2 checks (discovery, schemas, binding quotes)
- [ ] L3 checks (approval binding, idempotency, unknown-outcome,
      payment cap, signed receipt, status polling)
- [ ] L4 checks (lifecycle ops, webhooks + replay, multi-party, rotation)
- [ ] Adversarial battery: replay, approval reuse/tamper, quote tamper,
      event forgery/reorder/duplicate/gap, spam/hold-squatting,
      consent-expansion, data-minimization probes
- [ ] Fault injection: duplicate execute, timeout-then-retry, partial
      fulfilment, threshold-miss group action, expired-quote execute
- [ ] Sandbox/test-mode requirement spec for businesses under test
- [ ] CI: reference implementation passes claimed level on every commit

**Acceptance:** validator passes reference implementation, fails a
deliberately non-conforming stub on each adversarial check; report format
stable and versioned; no secret tests — registry runs this exact validator.

## Phase 7 — Verified registry + badges (discoverability flywheel)

- [ ] Registry service: listing gated on live validator pass, signed
      entries, profile/service-area search
- [ ] Badge issuance/expiry (90-day), automatic re-verification,
      lapse/suspension states, public report links
- [ ] Identity attestation tiers T2/T3 verification workflow (legal entity / licensing)
- [ ] Dispute-outcome aggregates feeding registry record (privacy-preserving)
- [ ] Anti-spam: domain proof + live endpoint + re-test; no pay-to-list

**Acceptance:** a business can go implement → validate → listed → badge
without human gatekeeping; a broken endpoint loses its badge
automatically; PA can verify badge freshness from signed record.

## Phase 8 — Design partners, profiles, governance hardening

- [ ] Recruit 5–10 implementing design partners (vertical SaaS /
      reservation platforms first, agent builders second); weekly
      ambiguity-log review; spec fixes land as small commits
- [ ] First vertical profile: `restaurant-reservations` (schemas, policies,
      conformance checks); second: local services / appointments
- [ ] Legal review: liability defaults, delegated approval, payments
- [ ] Implementation skill (agent-executable kit) + TS/Python SDKs on
      npm/PyPI; docs site with quickstarts; time-to-first-quote tracked
- [ ] Community: Discussions/Discord, working group cadence, proposal
      process exercised on real changes; 2027 venue submissions
      (AGNTCon+MCPCon, LangChain Interrupt, AI Engineer)
- [ ] Foundation handoff criteria + timeline when neutrality bottlenecks

**Acceptance:** ≥2 independent implementations interoperate (business +
agent from different codebases pass validator against each other); design
partners named only with their consent and only once implemented.

---

## Commit plan

Small, frequent, in order. Push after each; CI green before the next
depends on it. (Phase 0 commits already landed: initial root/spec/research
uploads.) Exact messages:

### Phase 1 — Schemas
1. `schema(discovery): add well-known discovery document schema`
2. `schema(capability): add typed capability schema with pricing and commitment metadata`
3. `schema(quote): add signed quote/commitment schema with hash and expiry`
4. `schema(approval): add approval/mandate schema with share and delegation fields`
5. `schema(receipt): add signed receipt and sub-receipt schema`
6. `schema(event): add lifecycle event envelope schema`
7. `schema(error): add standard error taxonomy schema`
8. `schema(dispute): add dispute evidence bundle schema`
9. `docs(examples): add valid example payloads for every schema`
10. `test(schemas): add example validation script and CI check`
11. `spec(core): define canonical JSON hashing and signature test vectors`

### Phase 2 — Reference implementation
12. `feat(reference): add zero-dependency TypeScript business server`
13. `feat(reference): add agent client with commitment approval rendering`
14. `feat(reference): sign quotes and receipts, verify approvals by hash`
15. `feat(reference): make execute idempotent and outcome queryable`
16. `test(reference): add end-to-end demo script and tamper/duplicate checks`
17. `docs(reference): add run-from-clean-clone README`

### Phase 3 — Docs / announce
18. `docs(readme): rewrite as launch-quality protocol README`
19. `docs(governance): add CONTRIBUTING, GOVERNANCE, CODE_OF_CONDUCT`
20. `docs(security): add threat model summary and disclosure policy`
21. `docs(discovery): add llms.txt agent-readable protocol map`
22. `docs(announce): draft launch post and design-partner call`
23. `chore(repo): add issue templates and repository topics`

### Phase 4 — Gap specs
24. `spec(events): define lifecycle events, webhooks, ordering, replay`
25. `spec(multiparty): define group actions, split payment, delegated approval`
26. `spec(failure): define idempotency, unknown-outcome, compensation, queued actions`
27. `spec(discovery): define discoverability layers and adapter rules`
28. `spec(verification): define conformance levels, validator, badges, adversarial tests`
29. `spec(approval): define approval UX, consent, standing instructions`
30. `spec(payments): define payment binding, holds, liability defaults`
31. `spec(trust): define attestation tiers T0-T4, abuse economics`
32. `spec(core): cross-reference companion specs and prune open questions`

### Phase 5 — Adapters
33. `spec(adapter-pap): define Merchant Agent Protocol over PAP sessions, session is not consent`
34. `feat(adapter-mcp): generate MCP tool binding from capability schemas`
35. `feat(adapter-openapi): generate OpenAPI description from schemas`
36. `spec(adapter-ap2): bind AP2 payment mandates to commitment hash`
37. `docs(discovery): add ARD/AI Catalog registration guide`

### Phase 6 — Conformance
38. `feat(conformance): add validator CLI with JSON and human reports`
39. `test(conformance): add L1-L2 discovery and quotable checks`
40. `test(conformance): add L3 transactable checks`
41. `test(conformance): add L4 lifecycle, webhook, multi-party checks`
42. `test(conformance): add adversarial battery (replay, tamper, forgery, spam)`
43. `test(conformance): add fault injection (timeout, partial, threshold-miss)`
44. `chore(ci): run validator against reference implementation on every commit`

### Phase 7 — Registry
45. `feat(registry): add verified listing gated on live validator pass`
46. `feat(registry): add signed badges with expiry and re-verification`
47. `feat(registry): add identity attestation tiers T2-T3 workflow`
48. `feat(registry): feed dispute aggregates into registry record`

### Phase 8 — Partners / profiles / ecosystem
49. `spec(profile): add restaurant-reservations vertical profile`
50. `docs(partners): add design-partner onboarding and ambiguity log`
51. `feat(sdk): publish TypeScript and Python SDKs generated from schemas`
52. `docs(kit): add agent-executable implementation skill`
53. `docs(governance): publish foundation handoff criteria`

## Risks and mitigations (tracked, reviewed weekly)

- **Platform absorption** (PAP roadmap items #1–2 are Merchant Agent Protocol territory):
  move fast, align formats (AP2 mandates), interoperate rather than fork.
- **Chicken-and-egg adoption:** platform-shaped first adopters (vertical
  SaaS), verified-registry distribution value, adapter discoverability.
- **Spec-only death:** every spec phase paired with schemas/code/validator
  commits; reference implementation is the oracle in CI.
- **Liability ambiguity:** defaults + evidence bundles now, legal review
  with design partners in Phase 8; never claim more than conformance proves.
- **Registry spam/gatekeeping:** verification-gated listing, expiring
  badges, T0 participation always allowed, reputation exportable.
