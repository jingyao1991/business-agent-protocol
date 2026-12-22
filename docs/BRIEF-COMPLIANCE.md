# Brief compliance audit

Audit date: 2026-12-20. Source: `research/fundamentals-brief-2026-12-20.pdf`
(research cut-off 2026-12-20), audited line by line against this repo.
Scope: §7 constraints + deliverables, plus the §5 fundamentals, §6
recommended shape, and §6 three decisions the brief says to make first.

Legend: ✅ done, evidence in repo · 🟡 partial / spec-only / self-tested
only · ⬜ not done · ⚠️ tension with the brief (deliberate or drift).

**Headline:** every §7 deliverable exists in some form. The gaps are
not missing documents — they are (1) upstream evidence is thin and
local: Poppy live guest surface 79/79 local checks (loop 11,
2026-12-20) with the upstream kit validator offline on the
live-generated `poppy.json` (8/0/0/6; CONFORMANCE-BY-BINDING §2) and
A2A official-SDK interop, but no HTTPS deployment, live validator,
sign-in, or real Poppy/MCP host run yet; (2) identity/
auth is specified as composition — guest Poppy session verification
is implemented, sign-in OAuth/PKCE is not; (3) public framing still says "protocol" where
the brief recommends "profile/kit" (decision for Jing, §4 below).

## 1. §7 Constraints

| # | Brief constraint | Status | Evidence | Gap |
|---|---|---|---|---|
| C1 | Do not define new transport, identity, authorization, or conversation primitives | ⚠️🟡 | Transport: plain HTTPS/JSON throughout; adapters ride Poppy (`adapters/pap/`), A2A (`adapters/a2a/`), MCP (`adapters/mcp/`). Conversation: `conversation_policy`, disclosure/handoff in discovery + support endpoint, no new conversation wire format claimed. | Merchant Agent Protocol *does* define its own discovery doc (`/.well-known/merchant-agent-protocol.json`), capability/quote/approval/receipt objects, Ed25519 approval signatures, grants (`spec/GRANTS-AND-REVOCATION.md`), and event subscriptions — i.e. new authorization/commitment primitives. Justification on record: Poppy 1.0 has no signed approvals, receipts, or capability contract (its roadmap #1/#2), so the contract layer is the claimed contribution (`spec/POSITIONING-VS-PAP.md`). This is a deliberate, documented deviation, not drift — but it must keep being justified against Poppy's roadmap (WATCHLIST row 2), and formats must align when Poppy ships signed approvals/payments. |
| C2 | Conform to Poppy 1.0, A2A 1.0.x, MCP 2026-07-28 as written | 🟡 | Poppy: manifest-generated `poppy.json`, identity-anchor match, live guest surface (`adapters/pap/server.mjs`, 79/79 local checks, loop 11) with guest session verification + operations mapping (`adapters/pap/mapping.md`, `docs/CONFORMANCE-BY-BINDING.md` §2). A2A: Agent Card + task lifecycle, 58/58 internal, 1.0 + 0.3 dialects, official `@a2a-js/sdk` 1.3.0 client interop 2026-12-20 (`adapters/a2a/test.mjs`). MCP: stdio 35/35 + streamable HTTP 57/57 (`adapters/mcp/`). | Poppy upstream validator executed offline 2026-12-20 on compiler-generated and live-generated `poppy.json`: 8 pass / 0 fail / 0 warn / 6 network-skips, exit 0, upstream `1eef4ec` (CONFORMANCE-BY-BINDING §2/§7). Still no HTTPS deployment, live validator, sign-in/OAuth, or real PAP agent/host; no real MCP host run (HTTP transport exists, protocol-tested 57/57; no OAuth resource binding, no audit vs 2026-07-28 stateless core/extensions framework). A2A: SDK interop, not conformance suite; no streaming/push/JWS-signed card/gRPC (declared absent on card). |
| C3 | One internal capability manifest; generate poppy.json, Agent Card, MCP tool lists, UCP profile where commerce applies | ✅🟡 | `schemas/manifest.schema.json`, `tools/compile_manifest.mjs`, `docs/MANIFEST.md`; examples `examples/manifest/maren-and-oak.manifest.json` (retail) + `northwind-appointments.manifest.json`; `tools/compile_manifest.test.mjs` 27/27 (determinism, must-ignore, identity anchors, no-silent-commitment). UCP emitted only where commerce applies (retail on / appointments off, tested). | UCP output is an explicit **stub**, not a validated UCP profile — do not publish as live `/.well-known/ucp` (CONFORMANCE-BY-BINDING §5). OpenAPI 3.1 document generated from the manifest since cycle 4 (`openapi.json`: core lifecycle + capability operations, approval semantics in `x-merchant-agent-protocol`); reference/seller/gateway servers serve it live at `/merchant-agent-protocol/openapi.json` since cycle 5 (`conformance/cycle5-openapi.mjs` 39/39), advertised in signed discovery. Generated docs advertise; serving endpoints behind them are the implementer's job (claim rule, CONFORMANCE-BY-BINDING §8). |
| C4 | All custom semantics as extensions under a domain we control, each with JSON Schema + independent major version | 🟡 | Extension naming: reverse-domain keys, profile namespacing, independent profile semver (`spec/PROFILES-AND-EXTENSIONS.md` §4/§6); upstream drafts use `jingyao1991.github.io/merchant-agent-protocol/appointments` and `https://jingyao1991.github.io/merchant-agent-protocol/a2a/extensions/business-commitment/v0.1` (`docs/upstream/`); schemas under `https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/`. | **Domain control of jingyao1991.github.io/merchant-agent-protocol is not evidenced in-repo** — the namespace is used as if owned. Verify registration/control before any upstream submission (Jing decision, §4). Appointments semantics ship as a profile with capability examples validated against core schemas, not as standalone per-extension JSON Schemas with their own `$id`/major version. Core semantics (quote/approval/receipt) are not extensions at all — see C1. |
| C5 | Must-ignore rule everywhere | ✅ | `spec/MUST-IGNORE-AND-VERSIONING.md` §1–§3 (unknown fields/enums/events/extensions ignored; safety exception: price/consent/safety/identity-bearing unknowns refused, `merchant-agent-protocol.validation.unknown_critical_field`); extension negotiation headers; `conformance/fundamentals.mjs` 22/22; cycle-2 reconciliation (MUST-IGNORE §2.1): descriptive unknowns ignored, commitment-object unknowns refused, manifest compiler rejects unknown consent-bearing capability fields instead of silently dropping them. | Safety exception is a deliberate strengthening over Poppy's plain must-ignore — documented and tested, keep. Cross-binding must-ignore (unknown A2A/MCP/Poppy fields) relies on upstream behavior, untested until C2 runs. |
| C6 | Every write idempotent by request ID | ✅🟡 | Idempotent execute incl. dropped-response, duplicate delivery, concurrent race, restart replay (`conformance/faults.mjs` 81/81, `persistence-test.mjs` 63/63); approval single-use/replay-rejected (`adversarial.mjs` 265/265); webhook/event dedup by `event_id`. | Idempotency is keyed per operation (`idempotency_key` on execute/cancel/payment) rather than one universal request-ID on every POST as Poppy conversation requires; quote/approve rely on single-use + nonce semantics instead. Equivalent safety, different shape — note when aligning with Poppy operations extension. |
| C7 | Inbound agent content is untrusted data; tokens/keys out of model context | ✅🟡 | `SECURITY.md` threat model; SSRF-guarded outbound (`gateway/outbound.mjs`, 84/84); data-minimization + over-collection rejection (adversarial suite); key custody (`docs/KEY-CUSTODY.md`, private keys never in manifest/repo, `.gitignore` seatbelt); MCP/A2A adapters never log bearer tokens, never auto-approve. | "Content is data, never instructions" is adopted normatively in upstream draft + SECURITY.md but there is no conformance test that feeds instruction-bearing business/agent content through a client and asserts non-execution. Add to adversarial suite. |
| C8 | Signed-out (anonymous) operation with zero OAuth setup: hours, services, availability, policies | 🟡 | Guest flow spec'd (`adapters/pap/README.md`: session header only, no OAuth token); anonymous capabilities in appointments profile: `appointment.list_services`, `search_availability`, `status`, `request_handoff` carry `approval_requirement: "none"` and profile validator enforces anonymous caps collect no user data (`tools/validate_profiles.py` 26/26); graceful gaps + policies in discovery. | No explicit **hours** capability/field in appointments profile or manifest examples (policies exist, hours don't). Anonymous path is proven against our own servers, not against a Poppy signed-out interface check (upstream kit covers this — C2). Hosted gateway still requires admin token + domain proof for onboarding (correct for the business side; anonymous is the caller side). |

## 2. §7 Deliverables

| # | Brief deliverable | Status | Evidence | Gap |
|---|---|---|---|---|
| D1 | Capability manifest schema + mappings to each published format | ✅ | `schemas/manifest.schema.json`; compiler emits Merchant Agent Protocol discovery, `poppy.json`, `agent-card.json`, `mcp-tools.json`, `openapi.json`, `ucp-profile.json`; mapping documented `docs/MANIFEST.md`; schema suite 22/22 (`tools/validate_schemas.py`). | UCP mapping is stub-shaped (C3); OpenAPI mapping generated since cycle 4 and served live by all three servers since cycle 5 (39/39). |
| D2 | Default scope vocabulary with descriptions + change/personal-data hints | ✅ | `spec/SCOPES.md`: bookings/orders/account/messages + payments/events/receipts, each with `change`/`reversibility`/`personal_data` hints (brief asks change + personal-data; reversibility added); capability `scopes[]` + discovery `scopes_supported` in schemas; least-privilege + destructive-scope rules. | Scope ids use dotted form (`bookings.create`) vs Poppy example colon form (`orders:read`) — generated poppy.json passed upstream offline schema check 2026-12-20; live scope-hint semantics still unverified (C2). |
| D3 | First-vertical extension schemas: service catalog, availability, booking create/change/cancel, quote request, handoff | ✅🟡 | `profiles/appointments/`: 8 capabilities — `list_services` (catalog), `search_availability`, `reserve` (create), `reschedule` (change), `cancel`, `status`, `request_quote`, `request_handoff`; `capabilities.example.json` + `quote.example.json`; profile validator 26/26 enforces the required set, anonymous/commitment rules. | Schemas are capability examples validated against core capability schema, not standalone versioned JSON Schemas per extension (C4). No reference server implements the full appointments profile end-to-end (reference server is generic; seller is retail) — profile is spec+examples+validator, not running code. Hours/intake: intake fields in catalog, hours missing (C8). |
| D4 | Conformance checklist per binding + test plan vs public Poppy/A2A validators | ✅🟡 | `docs/CONFORMANCE-BY-BINDING.md`: per-binding checklist (Merchant Agent Protocol core, Poppy, A2A, MCP, UCP, payments) with honest ✅/🟡/⬜, §7 ordered test plan (Poppy kit validator → A2A SDK interop → UCP check → MCP host), claim rules. Registry badges from live validator pass, 90-day expiry (`registry/`). | Test plan **partially executed**: Poppy live guest surface 79/79 + offline validator 8/0/0/6 on live-generated `poppy.json` and A2A SDK interop, all 2026-12-20; HTTPS/live validator/sign-in/real Poppy host, MCP real host, and UCP validation still not run — remaining biggest brief gap. Claims stay "self-tested" beyond those dated checks. Zero independent implementations (named in-doc as the real proof missing). |
| D5 | Version + deprecation policy mirroring MCP lifecycle | ✅ | `spec/MUST-IGNORE-AND-VERSIONING.md` §4–§5: additive within major, capability semver, draft→RC→stable→deprecated (≥12mo sunset, 6mo pre-1.0)→removed, archival verification indefinite; extension negotiation §3. | Policy exists; no release has exercised it (Draft 0.1, no changelog file yet — add CHANGELOG.md at first tagged release). |
| D6 | Watch list with re-check dates: Poppy 1.1 + payments, A2A 1.1, UCP next, IETF agentproto, Poppy foundation move | ✅ | `docs/WATCHLIST.md`: 13 rows incl. all five named items with dates (UCP 2027-01-08; Poppy/A2A/AP2/foundation 2027-01-20; agentproto/WIMSE 2027-02-20), monthly sweep cadence, re-check log seeded 2026-12-20. | Watchlist is a document, not a scheduled job — re-checks depend on maintainer remembering. Consider a monthly reminder cron (Jing decision). |

## 3. §5 fundamentals + §6 recommended shape (spot audit)

| Brief item | Status | Evidence / gap |
|---|---|---|
| §5.1 Discover from domain, domain control = root of trust | ✅ | Signed `/.well-known/merchant-agent-protocol.json`; gateway onboarding requires DNS-TXT/well-known domain-control proof in production (`gateway/domain-control.test.mjs` 44/44); identity anchors must agree across bindings (compiler-enforced). |
| §5.2 Compose, don't invent (HTTPS/JSON/JSON Schema/OAuth/JWT/SSE) | 🟡 | HTTPS/JSON/JSON Schema yes. OAuth/JWT: composed on paper (PAP session JWT + OAuth token carriage spec'd), not implemented. SSE: events are webhook + replay polling; no SSE stream. See C1/C2. |
| §5.3 Identity by published keys, no per-business registration | 🟡 | Business identity by published Ed25519 keys + rotation/revocation ✅ (`conformance/key-lifecycle.mjs` 27/27). Caller-agent identity is a self-asserted key in approval extensions — **not** Poppy CIMD (HTTPS client-ID URL + key set) or Web Bot Auth; platform key resolution unresolved. Biggest identity gap vs brief. |
| §5.4 Least-privilege human-readable scopes, anonymous possible, pairwise IDs | ✅🟡 | `spec/SCOPES.md`; pairwise pseudonymous IDs in core invariants; anonymous caps (C8). Human-readable scope descriptions exist in spec table; check generated poppy.json carries descriptions + hints (C2 run). |
| §5.5 One capability model, many bindings | ✅ | Manifest compiler (D1); approval semantics carried into A2A/MCP metadata, never dropped. |
| §5.6 Namespaced extensions, negotiation, ignorable | ✅🟡 | PROFILES-AND-EXTENSIONS §4 + MUST-IGNORE §3. Domain ownership unverified (C4). |
| §5.7 Must-ignore | ✅ | C5. |
| §5.8 Stateless, idempotent writes, long work as tasks+events | ✅🟡 | C6; signed lifecycle events, subscriptions + replay (`event-subscriptions.mjs` 93/93, `event-replay.mjs` 78/78). A2A task model in adapter; Merchant Agent Protocol core itself is request/response + events, not task-shaped. |
| §5.9 Humans in loop: handoff, disclosure, approval of exact terms | ✅ | `spec/APPROVAL-UX.md`; AI/human disclosure + handoff in discovery/support; hash-bound approval; Figma approval screens (external, 2026-12-20). Owner-operated routing rules: callback window in handoff capability; notify-owner mechanics are gateway/webhook, not a routing policy doc. |
| §5.10 Other party's content is data; audience-bound tokens; secrets out of model context | 🟡 | C7. Audience-bound tokens: spec'd for PAP carriage, not implemented/tested. |
| §5.11 Governance: Apache-2.0, public tracker, conformance suite, foundation path | ✅🟡 | Apache-2.0 `LICENSE`; `GOVERNANCE.md` neutrality + foundation intent; conformance suites in CI. Public issue tracker = GitHub repo (templates exist). Foundation move correctly deferred until neutrality is the bottleneck (WATCHLIST row 10). |
| §6 Discovery generated from one source | ✅ | D1. |
| §6 Caller trust policy (anonymous / signed-in / blocked) | 🟡 | Pieces exist (guest vs signed-in carriage, scope gating, SSRF/rate limits, abuse economics in TRUST-AND-IDENTITY) but no single trust-policy table mapping caller class → treatment as brief §6 asks. Small doc gap — fixable. |
| §6 Consent/auth = OAuth+PKCE exactly as Poppy profiles it | ⬜🟡 | Spec'd as reuse; no OAuth issuer/client implementation in repo. Hosted gateway is where this must land (brief: small business will never build an OAuth issuer). |
| §6 Conversation: nothing new on the wire | ✅🟡 | No Merchant Agent Protocol conversation protocol defined; support endpoint + disclosure/handoff only. Poppy conversation endpoints not implemented (adapter is mapping spec). |
| §6 Structured actions: MCP tools + OpenAPI, standard definitions per vertical | 🟡 | MCP ✅ (stdio). OpenAPI ✅ generated from manifest (cycle 4) and served live by reference/seller/gateway (cycle 5, 39/39). Per-vertical tool definitions: appointments capabilities exist; MCP tool list generated from manifest, not hand-tuned per vertical. |
| §6 Vertical semantics: UCP for shopping/food/lodging; ours = appointments etc. as extensions | ✅🟡 | Appointments profile (D3); retail seller example deliberately non-UCP checkout (stub). Food/lodging not attempted — correct per brief. Service-request/intake beyond appointments: intake fields only; no general service-request profile yet. |
| §6 Payments: UCP checkout, AP2 mandates, follow Poppy roadmap — "Nothing. Wait." | ⚠️🟡 | We built more than "wait": payment authorization bound to commitment hash + cap, mock provider, refund machine, dispute evidence (`payments/`, `conformance/payment-hardening.mjs` 25/25). Simulated only, no live rails, AP2 mandate alignment ⬜. Defensible as contract-layer semantics, but brief explicitly says reuse/wait — keep simulated, align format when AP2/Poppy payments land (WATCHLIST rows 2/8), Gate C before live money. |
| §6 Human handoff routing for owner-operated business | 🟡 | Handoff capability + callback window + webhook notify; no explicit routing policy (who notified, escalation, hours). Small doc gap. |
| §6 Conformance: Poppy/A2A validators + our suite and badge | 🟡 | Our suite + badge ✅ (registry, expiring). Poppy offline validator ✅ 2026-12-20; live/A2A/MCP upstream ⬜ (D4). |
| §6 Unclaimed ground: service businesses | ✅ | Appointments wedge chosen and built (D3). |
| §6 Unclaimed: implementation burden → hosted layer | ✅🟡 | `gateway/` multi-tenant hosted prototype + domain proof + webhooks; `kit/` agent-executable implementation kit; SDKs TS/Python. Not a deployed service; "compliant in minutes" unproven with a real business. |
| §6 Unclaimed: B2B agents via A2A side | 🟡 | A2A adapter exists; no B2B-specific semantics (supplier/partner/marketplace) beyond generic lifecycle. |
| §6 One model every channel (Meta Merchant Agent Protocol via HTTP/MCP) | 🟡 | MCP/HTTP binding exists; no Meta Merchant Agent Protocol channel check (WATCHLIST row 13). |
| §6 Voice | ⬜ | Not addressed. Brief flags as open/unstandardized — correctly out of scope unless Jing says "caller" meant voice. |

## 4. Decisions needing Jing

1. **Name and framing (§6 decision 1).** Brief: calling it a "protocol"
   invites comparison with Poppy/A2A; "profile" or "kit" signals
   compatibility. Repo still leads with "Merchant Agent Protocol — a
   first-party protocol businesses can implement" (README) while
   MANIFEST/CONFORMANCE docs use profile framing. Options: (a) keep
   name, reframe subtitle as conformance profile + extensions over
   Poppy/A2A/MCP/UCP; (b) rename surface to profile/kit language
   throughout; (c) keep protocol framing deliberately (contract-layer
   claim). Affects README, announce drafts, upstream proposals.
2. **First vertical (§6 decision 2).** De facto chosen: appointments/
   reservations (profile built, wedge in README/announce). Needs
   explicit confirmation as *the* first vertical before generalizing
   (retail seller example + beauty outreach drafts pull the other
   way). Also: fund a running appointments reference server (D3 gap)
   or keep profile spec-only until a design partner?
3. **Standards participation / upstream submission (§6 decision 3).**
   Drafts ready, **not submitted**: `docs/upstream/poppy-extension-proposal.md`,
   `docs/upstream/a2a-extension-proposal.md`. Submitting needs:
   jingyao1991.github.io/merchant-agent-protocol domain control verified (C4), upstream
   validator runs first (D4 — A2A draft itself flags this), and
   Jing's go-ahead on public attribution/timing. Nobody contacted.
4. **Watchlist cadence ownership (D6):** monthly sweep as a scheduled
   reminder vs manual. First dates: UCP 2027-01-08, Poppy/A2A
   2027-01-20.
5. **Voice scope (§6):** confirm "caller agent" ≠ phone/voice, or
   voice becomes an explicit exploration track.

## 5. Priority gap order (audit recommendation)

1. Finish upstream validators (D4/C2): Poppy offline check done
   2026-12-20 (pass, no fixes needed); remaining live Poppy surface
   run, A2A official SDK interop, MCP real-host check.
2. Caller identity alignment (§5.3): CIMD-style published-key agent
   identity or explicit documented deviation with resolution path.
3. OAuth/PKCE carriage implementation in gateway (§6 consent) —
   hosted layer is the brief's answer to implementation burden.
4. ~~Serve generated OpenAPI from reference/seller/gateway~~ Done cycle 5 (39/39); remaining: upstream OpenAPI validator run.
5. Appointments reference server + hours field (D3/C8).
6. Small docs: caller trust-policy table, handoff routing policy,
   CHANGELOG.md at first tag, instruction-injection conformance test
   (C7).

## 6. Fixes made during this audit

- This document (`docs/BRIEF-COMPLIANCE.md`), linked from README repo
  map and `llms.txt`.
- README status block: stale schema count (17/17 → 22/22, verified
  `tools/validate_schemas.py`) and adapter list now includes A2A.
