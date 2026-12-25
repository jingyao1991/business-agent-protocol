# Merchant Agent Protocol

> **Renamed 2026-12-20/21.** This project was developed briefly as
> "Business Agent Protocol (BAP)", then "Counterbound" (2026-12-20),
> and renamed to **Merchant Agent Protocol** (2026-12-21) before any
> publish/announce — first to avoid collision with Enna's Business
> Agent Protocol (businessagentprotocol.org, draft 0.1, 2026-10-10, a
> different project), then for a descriptive name people can place
> instantly. No abbreviation is used ("MAP" is ambiguous); write the
> name out. Schema namespace is
> `https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/`
> (interim, until an owned domain is registered). Historical reviews
> under `docs/reviews/` keep the old names with a banner; see
> [docs/RENAME.md](docs/RENAME.md).

[![CI](https://github.com/jingyao1991/merchant-agent-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/jingyao1991/merchant-agent-protocol/actions/workflows/ci.yml)

**Binding quotes, approved deals, signed receipts — how a business
contracts with a customer's agent.** A first-party protocol businesses
can implement so personal agents can transact with them directly, with
user approval bound to the exact deal, instead of scraping websites or
driving a browser. "Merchant" here means any business selling goods
*or services* — appointments, reservations, home services, and local
services are the wedge, not just retail checkout.

> **Status: Draft 0.1 — design draft, seeking criticism and (pre-Gate-B,
> sandbox-only) design-partner conversations.** Hardening Gates A/B
> ([spec/ROBUSTNESS.md](spec/ROBUSTNESS.md) §4) are **not yet passed**;
> nobody has been contacted and nothing here is production-ready.
> Started 2026-12-19. There are **no adopters yet** and the spec will change.
> What exists today: a core spec draft, research, JSON Schemas (validated
> 22/22), a TypeScript reference implementation (business server + agent
> client), an in-repo conformance validator (shares no code with the
> reference server; self-tested, not third-party certification) passing
> 31/31 checks at L4 against it (live responses validated 40/40 against
> the schemas),
> TypeScript and Python SDKs, an agent-executable implementation kit,
> PAP/A2A/MCP adapters, and a verified-registry prototype with signed,
> expiring badges. Payments are simulated only (no live rails); there
> are zero unaffiliated independent implementations (a spec-only
> in-repo test build, `examples/core-independent/`, passed validator L3
> on 2026-12-20 — evidence the Core Profile is implementable, not an
> adopter). Upstream evidence so far:
> Poppy live guest surface (loop 11, 2026-12-20) 79/79 local
> checks, upstream kit validator offline on the live-generated
> `poppy.json` (8 passed / 0 failed / 0 warnings / 6 network-skips;
> no HTTPS deployment, live validator, sign-in/OAuth, or real PAP
> host/agent), and
> the A2A adapter interoperates with the official `@a2a-js/sdk` 1.3.0
> client (2026-12-20; A2A conformance suite not run). Never claim
> "Poppy/A2A/UCP certified" — see
> [docs/CONFORMANCE-BY-BINDING.md](docs/CONFORMANCE-BY-BINDING.md) §8.
> If you build appointment/reservation software or personal agents, we want
> your criticism before this hardens. See [Status](#status) and
> [How to contribute](#how-to-contribute).

## Quickstart

**See it run (about a second).** Requires **Node ≥ 22.6** (native
TypeScript type stripping) — no `npm install`, no dependencies:

```bash
git clone https://github.com/jingyao1991/merchant-agent-protocol
cd merchant-agent-protocol
bash reference/typescript/demo.sh
```

**Poke at a business / transact in 5 minutes:**
[examples/quickstart/](examples/quickstart/) — inspector
(`node tools/merchant-agent-protocol.mjs dry-run <base-url>`, verified approval preview,
never approves) plus a ~40-line agent; verified in CI so it cannot rot.
**Design-partner sandbox:** `node tools/sandbox.mjs` starts the reference,
seller, and appointments businesses locally in one command — see
[docs/SANDBOX.md](docs/SANDBOX.md) (simulated payments, zero adopters).

**SDKs:** not yet published — `npm install @merchant-agent-protocol/sdk`
and `pip install merchant-agent-protocol` do **not** work yet (names
unclaimed as of 2026-12-22, publish pending maintainer accounts; see
[docs/PUBLISHING.md](docs/PUBLISHING.md)). Until then use the repo-local
SDKs in [sdk/typescript/](sdk/typescript/) / [sdk/python/](sdk/python/)
or a locally packed tarball/wheel.

That starts the reference business server, drives the full
discover → quote → approve → execute → receipt lifecycle with the agent
client, then runs the in-repo conformance validator (shares no code with the reference server; self-tested) against it
(31/31 checks, level L4) and exits green — or fails loudly.

**Small business? Don't implement the protocol yourself.** Two paths
exist today, both prototypes (Draft 0.1, no adopters, simulated
payments — a design-partner proposition, not a hosted service you can
sign up for yet):

1. **Describe yourself once with a capability manifest.**
   [docs/MANIFEST.md](docs/MANIFEST.md): one manifest compiles into the
   discovery documents agents look for (Merchant Agent Protocol `merchant-agent-protocol.json`, PAP
   `poppy.json`, A2A agent card, MCP tool list, OpenAPI 3.1 document,
   and — commerce only — a UCP profile **stub** that must not be
   published as live checkout support). Generated documents advertise;
   they do not implement the endpoints behind them. Start from the worked
   examples in [examples/manifest/](examples/manifest/) and compile with
   `node tools/compile_manifest.mjs <your-manifest.json> --out dist/well-known`.
   The generated documents advertise capabilities; something still has to
   serve the actions behind them — that's path 2, or your own server.
2. **Onboard with a hosted gateway.** [gateway/](gateway/) is a
   multi-tenant prototype of the Shopify-pattern pass-through: a brand
   onboards once, the gateway operates its Merchant Agent Protocol (signed
   discovery on the brand's own domain, delegated signing key, binding
   quotes, signed receipts, order webhooks back into the brand's
   systems), and the brand keeps its domain, customer, pricing, and
   terms. Design and honest production gaps: [docs/GATEWAY.md](docs/GATEWAY.md).

**Implementing it yourself** (business, vertical SaaS, or agent)? Hand
your coding agent [kit/SKILL.md](kit/SKILL.md), or start from the
reference server in [reference/typescript/](reference/typescript/) and
the SDKs in [sdk/typescript/](sdk/typescript/) /
[sdk/python/](sdk/python/). See [How to implement](#how-to-implement).

**You do not need to build or run an OAuth server to start.** That
burden is real in PAP-style session layers, so Merchant Agent Protocol names it plainly:
account linking (OAuth-style) is **optional and capability-scoped**, and
**anonymous/guest mode is a first-class path** — discovery and search
need no identity at all, and guest transactions (per-business
pseudonymous ID + signed, hash-bound approval + token-referenced payment
authorization) must be supported for capabilities that don't legally
require identity. Add OAuth/PAP sign-in only if you want account access
(past receipts, stored payment methods); a session is never consent, and
it never replaces per-commitment approval. See
[spec/TRUST-AND-IDENTITY.md](spec/TRUST-AND-IDENTITY.md) §4.

> **"Binding" is a protocol commitment, not yet a legal conclusion.**
> A signed quote binds the business *as a matter of Merchant Agent Protocol conformance* —
> honour the price/terms until expiry or fail validation and owe the
> draft liability defaults. Whether a signed quote is a legally
> enforceable offer and hash-bound approval a legal acceptance, in which
> jurisdictions, is an open legal-review item blocking 1.0
> ([spec/PAYMENTS-AND-LIABILITY.md](spec/PAYMENTS-AND-LIABILITY.md) §10).
> Nothing here is legal advice; consumer-protection and payment-network
> rules override protocol defaults where they apply.

## The problem

Personal agents are becoming how people get things done: book the table,
reschedule the dentist, order the part, dispute the charge. But today an
agent reaches a business through one of two bad doors:

1. **Bespoke connectors** — one-off integrations that don't scale to the long
   tail of businesses, and that every agent platform must rebuild.
2. **Browser automation** — fragile, slow, and adversarial by construction.
   The agent pretends to be a human clicking a website. The business gets no
   control over how it's represented, no shared consent model, no verifiable
   record of what was agreed, and every UI change breaks the flow.

Neither door answers the questions a real transaction needs answered:

- Who is this business, cryptographically? Who is this agent, and for whom?
- What exactly is being offered, at what price, until when — and is that
  offer **binding**?
- Did the user approve *this* deal, at *this* price — or something vaguely
  similar?
- What proof does each side hold afterwards, and how do modify / cancel /
  refund / dispute work as first-class operations instead of support tickets?

Merchant Agent Protocol is a protocol for answering those questions the same way for every
business and every agent.

## What Merchant Agent Protocol is

Merchant Agent Protocol is the **business contract layer** for personal agents. A business
publishes one signed discovery document describing who it is and what agents
may do. It advertises **typed capabilities** (search, quote, reserve, order,
pay, modify, cancel, support, …) with schemas, pricing, and policies. Every
consequential action runs the same lifecycle:

```
Propose → Quote → Approve → Execute → Receipt → Follow-up
```

- **Quote** — the business returns a *signed, binding commitment*: exact
  price, terms, expiry, cancellation policy, data required.
- **Approve** — the user approves the *hash of that exact commitment* on
  their agent's surface. Approval cannot be reused for a different payload.
- **Execute** — the agent submits approval + payment authorization (bound to
  the same commitment hash and amount cap); execution is idempotent.
- **Receipt** — the business returns a *signed receipt*: what happened,
  amount, terms, references, dispute window, support route.
- **Follow-up** — status, modification, cancellation, refund, and support
  all reference the receipt. Disputes are settled from an evidence bundle:
  discovery document version + quote + approval + receipt.

Around that core: scoped, revocable consent; data minimization (the business
receives only the fields the approved action needs, and never raw user
identity by default); an optional merchant-agent-protocol conversation channel that
can advise and negotiate but **cannot expand consent**; abuse/reputation
economics for scarce actions (holds, deposits, proof of user intent); and
conformance levels so "we support Merchant Agent Protocol" is a testable claim, not a logo.

## What Merchant Agent Protocol is not

- **Not a replacement for MCP.** MCP is tool transport; Merchant Agent Protocol capabilities can
  be exposed over MCP, OpenAPI, or plain HTTPS.
- **Not a replacement for the Personal Agent Protocol (PAP / "Poppy").**
  PAP is the session/identity layer — discovery, sign-in, sessions spanning
  web, APIs, and company-agent conversations. Merchant Agent Protocol is designed to run *over*
  PAP sessions (or plain OAuth) and adds what PAP doesn't cover: typed
  capabilities with commitment semantics, approval bound to an exact payload,
  payments bound to commitments, signed receipts, dispute/liability defaults,
  and conformance. See [spec/POSITIONING-VS-PAP.md](spec/POSITIONING-VS-PAP.md).
- **Not a retail checkout protocol.** UCP/ACP cover commerce checkout; Merchant Agent Protocol
  is the *general* contract layer, starting where checkout protocols don't
  go — appointments, reservations, local services, and the rest of the
  non-cart economy.
- **Not a payment network, identity provider, or agent framework.** Merchant Agent Protocol
  binds existing payment authorization (e.g. AP2-style mandates, card
  wallets, bank, invoicing, escrow) to commitments; it doesn't move money
  itself. It composes with OAuth/OIDC rather than replacing them.
- **Not a walled garden.** No single platform owns it — see
  [Governance](#governance-and-neutrality).

## Where Merchant Agent Protocol sits

```
┌─────────────────────────────────────────────────────────────────┐
│  User ── approves exact commitment hash ──►  Personal Agent     │
└─────────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────▼───────────────────────────────────┐
│  MERCHANT AGENT PROTOCOL  (this repo)                           │
│  discovery · typed capabilities · quote → approve → execute     │
│  → signed receipt · modify/cancel/dispute · conformance         │
└──────┬──────────────────┬──────────────────┬────────────────────┘
       │                  │                  │
┌──────▼───────┐  ┌───────▼────────┐  ┌──────▼──────────────────┐
│ Session /    │  │ Tool / API     │  │ Payments / mandates     │
│ identity     │  │ transport      │  │                         │
│ PAP · OAuth  │  │ MCP · OpenAPI  │  │ AP2 · wallets · bank    │
│ OIDC         │  │ HTTPS          │  │ escrow / holds          │
└──────┬───────┘  └───────┬────────┘  └──────┬──────────────────┘
       │                  │                  │
┌──────▼──────────────────▼──────────────────▼────────────────────┐
│  Business (optionally via its own business agent)               │
│  vertical SaaS · marketplace · direct implementation            │
└─────────────────────────────────────────────────────────────────┘

Adjacent, not replaced:  A2A (agent↔agent messaging) ·
UCP/ACP (retail checkout) · Visa TAP etc. (agent legitimacy)
```

## The 60-second version

A user tells their agent: *"Book a table for two at Trattoria Example,
Friday 7pm, quiet corner if possible."*

**1. Discover.** The agent fetches the business's signed discovery document
(shapes below are abbreviated; normative shapes are in [schemas/](schemas/)):

```json
GET https://trattoria.example.com/.well-known/merchant-agent-protocol.json
{
  "merchant_agent_protocol_version": "0.1",
  "protocol_versions": ["0.1"],
  "business": { "legal_name": "Trattoria Example LLC", "domain": "trattoria.example.com" },
  "signing_keys": [{ "key_id": "2026-12", "algorithm": "Ed25519",
                     "public_key": "<base64url raw key>", "status": "active" }],
  "endpoints": {
    "capabilities": "https://trattoria.example.com/merchant-agent-protocol/capabilities",
    "actions": "https://trattoria.example.com/merchant-agent-protocol/actions"
  },
  "supported_action_types": ["reserve", "cancel"],
  "conformance_level": "L3",
  "policies": { "data_use_url": "https://trattoria.example.com/privacy" },
  "human_fallback": { "url": "https://trattoria.example.com/reserve" },
  "updated_at": "2026-12-19T23:00:00Z",
  "signature": { "algorithm": "Ed25519", "key_id": "2026-12", "value": "…" }
}
```

**2. Quote.** The agent proposes; the business returns a signed, binding
quote — exact price, terms, expiry, cancellation policy:

```json
POST /merchant-agent-protocol/actions/quote
{ "capability_id": "restaurant.reserve_table",
  "parameters": { "party_size": 2, "starts_at": "2026-12-25T19:00:00-08:00" } }

→ 200 {
  "quote_id": "11111111-1111-4111-8111-111111111111",
  "capability_id": "restaurant.reserve_table",
  "business": { "domain": "trattoria.example.com" },
  "status": "quoted",
  "parameters": { "party_size": 2, "starts_at": "2026-12-25T19:00:00-08:00" },
  "price": { "amount_minor": 2000, "currency": "USD" },
  "line_items": [{ "description": "Reservation deposit", "quantity": 1,
                   "amount": { "amount_minor": 2000, "currency": "USD" } }],
  "expires_at": "2026-12-19T23:20:00Z",
  "terms": { "summary": "Table for 2, Fri Dec 25 2026, 7:00 PM PT",
             "cancellation_policy": "Free cancellation until 2 hours before seating." },
  "commitment_hash": { "algorithm": "sha-256", "value": "9f2c…" },
  "signature": { "algorithm": "Ed25519", "key_id": "2026-12", "value": "…" }
}
```

**3. Approve.** The agent shows the user exactly that quote. The user
approves *its commitment hash* — approval for this table, this time, this
cancellation policy, and nothing else:

```json
POST /merchant-agent-protocol/actions/approve
{
  "approval_id": "22222222-2222-4222-8222-222222222222",
  "quote_id": "11111111-1111-4111-8111-111111111111",
  "capability_id": "restaurant.reserve_table",
  "commitment_hash": { "algorithm": "sha-256", "value": "9f2c…" },
  "approver": { "type": "user", "pseudonymous_id": "usr_7f3a9c2e", "platform": "…" },
  "single_use": true,
  "approval_method": "explicit_confirmation",
  "signature": { "algorithm": "Ed25519", "key_id": "agent-2026", "value": "…" }
}
```

**4. Execute → Receipt.** Execution is idempotent; the business returns a
signed receipt both sides can verify later — including in a dispute:

```json
POST /merchant-agent-protocol/actions/execute
{ "quote_id": "11111111-1111-4111-8111-111111111111",
  "approval_id": "22222222-2222-4222-8222-222222222222",
  "idempotency_key": "exec_01J…" }

→ 201 {
  "receipt_id": "33333333-3333-4333-8333-333333333333",
  "quote_id": "11111111-1111-4111-8111-111111111111",
  "commitment_hash": { "algorithm": "sha-256", "value": "9f2c…" },
  "status": "completed",
  "outcome": { "summary": "Table for 2 reserved.", "details": { "confirmation_code": "TE-4821" } },
  "amount_charged": { "amount_minor": 2000, "currency": "USD" },
  "dispute": { "window_ends_at": "2027-01-24T00:00:00Z",
               "route_url": "https://trattoria.example.com/merchant-agent-protocol/actions/dispute" },
  "signature": { "algorithm": "Ed25519", "key_id": "2026-12", "value": "…" }
}
```

Modify, cancel, refund, and dispute are then operations *on the receipt* —
not a phone call, not a screenshot of a confirmation page. Full lifecycle,
error taxonomy, and liability defaults are in
[spec/CORE.md](spec/CORE.md); machine-readable shapes are in
[schemas/](schemas/).

## Conformance levels

"Supports Merchant Agent Protocol" should mean something checkable. Levels are cumulative, and
each is verified by the public conformance suite in
[conformance/](conformance/) — claims are meant to be re-tested, not
self-declared once and forgotten.

| Level | Name | Means |
|-------|------|-------|
| **L1** | Discoverable | Signed `/.well-known/merchant-agent-protocol.json`, valid identity/keys, capability list with schemas |
| **L2** | Quotable | Binding signed quotes with price, terms, expiry, cancellation policy; standard error taxonomy |
| **L3** | Transactable | Approval-hash verification, idempotent execute, payment authorization bound to commitment, signed receipts |
| **L4** | Full lifecycle | Modify / cancel / refund / dispute on receipts, lifecycle event webhooks, support conversation, reputation/abuse policies |

First implementation? Build the [Merchant Agent Protocol Core Profile](spec/CORE-PROFILE.md) —
the minimal weekend-implementable subset (discovery, capabilities,
quote → approve → execute → receipt, canonicalization/signing, errors,
must-ignore), with grants, mandates, subscriptions/events, multi-party,
payment rails, and lifecycle follow-up explicitly extension-tier. The Core
Profile is what you build first; L1–L4 above is what you may claim after a
current validator pass — it is not a level and confers none.

## How to implement

> ⚠️ Draft 0.1: interfaces will change. Build to learn and to shape the
> spec, not yet to depend on it in production.

**Businesses / vertical SaaS** — if a coding agent is doing the work,
point it at [kit/SKILL.md](kit/SKILL.md): an agent-executable
implementation skill (survey → level choice → keys → lifecycle →
validate → report, with a checklist and report template). Otherwise the
fastest path is the reference implementation, then the conformance suite:

1. Read [spec/CORE.md](spec/CORE.md) (15 minutes),
   [spec/OVERVIEW.md](spec/OVERVIEW.md), and — for the minimal first build —
   [spec/CORE-PROFILE.md](spec/CORE-PROFILE.md) (subset, extension-tier
   table, checklist, honest time estimate).
2. Start from the TypeScript reference business server in
   [reference/typescript/](reference/typescript/) and the worked examples in
   [examples/](examples/).
3. Validate your payloads against [schemas/](schemas/) (capability, quote /
   commitment, approval, receipt, lifecycle events, dispute evidence bundle).
4. Run [conformance/](conformance/) against your endpoint and fix until
   your target level passes. Publish your discovery document.

**Agent builders** — implement the client side of the same lifecycle:
discover → verify signature → propose → render the exact commitment for
approval → execute idempotently → store and verify the receipt. The
reference client in [reference/typescript/](reference/typescript/) and the
examples in [examples/](examples/) show the flow end to end — or start from
the zero-dependency SDKs in [sdk/typescript/](sdk/typescript/) and
[sdk/python/](sdk/python/), which verify signatures and refuse
hash-mismatched approvals locally. Agents can also read
[llms.txt](llms.txt) for a compact map of this repo.

**Everyone** — if the spec is ambiguous, that's a bug in the spec. File an
issue; ambiguity reports from implementers are the most valuable contribution
right now.

## Repo map

| Path | What's there |
|------|--------------|
| [spec/CORE.md](spec/CORE.md) | Normative core specification, Draft 0.1 |
| [spec/CORE-PROFILE.md](spec/CORE-PROFILE.md) | Merchant Agent Protocol Core Profile: minimal weekend-implementable subset, extension-tier table, claim rules vs L1–L4, checklist, time estimate |
| [spec/OVERVIEW.md](spec/OVERVIEW.md) | Actors and end-to-end flow at a glance |
| [spec/POSITIONING-VS-PAP.md](spec/POSITIONING-VS-PAP.md) | How Merchant Agent Protocol relates to PAP/Poppy — interoperate, don't fork |
| [spec/GRANTS-AND-REVOCATION.md](spec/GRANTS-AND-REVOCATION.md) | Scoped expiring grants, binding rules, spending-cap accounting, revocation cascade + audit |
| [spec/TRANSPORT-BINDING.md](spec/TRANSPORT-BINDING.md) | Normative HTTPS/JSON transport binding: endpoints/methods, version negotiation on the wire, size limits, TLS/origins/redirects, headers, idempotency |
| [schemas/](schemas/) | JSON Schemas: capability, quote/commitment, approval, receipt, lifecycle, dispute bundle |
| [reference/typescript/](reference/typescript/) | Reference implementation — business server + agent client |
| [conformance/](conformance/) | Public conformance test suite and validator (L1–L4) |
| [kit/](kit/) | Agent-executable implementation skill, checklist, report template |
| [sdk/typescript/](sdk/typescript/) | Zero-dependency TypeScript SDK (123/123 checks, Ed25519/ES256/RS256) |
| [sdk/python/](sdk/python/) | Stdlib-only Python SDK (196/196 checks incl. vector suites) |
| [docs/MANIFEST.md](docs/MANIFEST.md) | Capability manifest: describe a business once, compile Merchant Agent Protocol/PAP/A2A/MCP discovery documents |
| [gateway/](gateway/) | Hosted-gateway prototype: multi-tenant pass-through so small brands onboard once instead of implementing Merchant Agent Protocol |
| [adapters/](adapters/) | PAP/Poppy live guest surface (79/79 local checks, loop 11; no HTTPS/live validator/sign-in/real PAP host yet), A2A bridge (58/58; official SDK client interop 2026-12-20) and MCP bridges (stdio 35/35, streamable HTTP 57/57; no real MCP host run yet) |
| [registry/](registry/) | Verified-registry prototype: verified-only listings, signed expiring badges, 4 labelled reference seed entries, zero adopters (113/113 checks) |
| [examples/](examples/) | Example discovery documents and action flows |
| [research/](research/) | PAP deep dive, market landscape, adoption strategy |
| [ROADMAP.md](ROADMAP.md) | Thesis, wedge, build sequence, risks |
| [docs/ANNOUNCE.md](docs/ANNOUNCE.md) | Draft launch announcement |
| [docs/CONFORMANCE-BY-BINDING.md](docs/CONFORMANCE-BY-BINDING.md) | Per-binding conformance checklist (Poppy/A2A/MCP/UCP/Merchant Agent Protocol core) + upstream validator test plan |
| [docs/WATCHLIST.md](docs/WATCHLIST.md) | Upstream standards watchlist with re-check dates (Poppy 1.1/payments, A2A 1.1, UCP, IETF agentproto, foundations) |
| [docs/BRIEF-COMPLIANCE.md](docs/BRIEF-COMPLIANCE.md) | Line-by-line audit vs the fundamentals brief (§5–§7): status, evidence, gaps, open decisions |
| [docs/SANDBOX.md](docs/SANDBOX.md) | One-command local design-partner sandbox (reference + seller + appointments) |
| [docs/pilot/](docs/pilot/RUNBOOK.md) | Loop 14 pilot readiness pack (runbook, onboarding → L3, demo script, metrics/feedback, risk/consent); sandbox-only, Gates A/B not passed, nobody contacted |
| [docs/EXTERNAL-REVIEW.md](docs/EXTERNAL-REVIEW.md) | Unaffiliated-proof packet: threat model, 30-min/2h/weekend review paths, human-time study protocol |
| [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md) | Published known issues, ranked, with gates blocked (2026-12-20) |
| [llms.txt](llms.txt) | Compact protocol summary for agents |

## Status

- **Draft 0.1, published for discussion.** Core spec, positioning, and
  research are in this repo, along with validated JSON Schemas, a
  TypeScript reference implementation, a conformance validator
  (31/31 at L4 against the reference server), TypeScript/Python SDKs,
  an implementation kit, PAP/A2A/MCP adapters, and a verified-registry
  prototype. SDKs are not yet published to npm/PyPI, and the registry
  is a prototype (in-memory store), not a hosted service.
- **No adopters yet.** No business runs Merchant Agent Protocol in production, no agent platform
  has committed to it, payments are simulated only (mock provider, no
  live rails, no AP2 mandate alignment yet), and nothing here is a
  standard until independent implementations interoperate — there are
  zero so far. Upstream checks are limited to the Poppy live guest
  surface (79/79 local checks) plus the upstream kit validator run
  offline on its live-generated `poppy.json` (8/0/0/6; no HTTPS
  deployment, live validator, sign-in, or real PAP host) and A2A
  official-SDK client interop (all 2026-12-20; see
  docs/CONFORMANCE-BY-BINDING.md). We'd rather
  say that plainly than inflate it.
- **Wedge:** appointment/reservation businesses via vertical SaaS first
  (quote/hold/cancel/receipt pain, simpler payments), local-services
  marketplaces second. Retail checkout is deliberately *not* the beachhead.
- **Seeking design partners (pre-Gate-B, sandbox only):** 5–10 implementing
  partners — vertical SaaS / SMB platforms (one integration, thousands of
  businesses) and agent builders willing to implement the client side and
  break the spec. Gates A/B are not yet passed (see
  [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md)); conversations are inbound
  criticism and sandbox evaluation, not a production commitment.
- **Known open questions:** registry/trust attestation model, payment
  liability allocation, agent reputation portability, offline/queued
  actions, multi-party actions (group bookings/orders), approval-surface
  accessibility. See the end of [spec/CORE.md](spec/CORE.md).

## Governance and neutrality

A protocol owned by one platform is a product feature. Merchant Agent Protocol is intended to be
nobody's moat:

- **Open licensing:** Apache-2.0 for code and schemas; spec text intended
  for CC-BY. Implement it without asking, including commercially, including
  in competition with its authors.
- **Open process:** changes via public proposals and discussion — see
  [GOVERNANCE.md](GOVERNANCE.md). No private spec drops; if it isn't in
  this repo, it isn't Merchant Agent Protocol.
- **Interoperate first:** Merchant Agent Protocol composes with PAP, MCP, AP2, UCP rather than
  competing at their layers. Where an existing format fits (e.g. payment
  mandates), reuse it.
- **Foundation intent:** if adoption makes neutrality the bottleneck, the
  intent is to hand governance to a neutral foundation, as MCP, A2A, and
  AP2 did. That commitment is stated now, while it's cheap, so it can be
  held against us later.
- **Verified, not listed:** the registry prototype only lists businesses
  that pass live conformance probing; badges are signed, expire after
  90 days, and lapse or suspend on failed re-verification. Probing a
  production/undeclared endpoint is read-only (discovery/capabilities;
  quote probes are gated because a quote may hold capacity), so such a
  listing caps at L1 — transactable levels are earned only against a
  signed `environment:"test"` sandbox endpoint. No
  pay-to-list, no pay-to-rank, no logo walls of non-implementers.

## How to contribute

- **Implementers:** build against the draft, file ambiguity/bug reports,
  send PRs against schemas and the reference implementation.
- **Design partners:** if you run appointment/reservation or local-services
  software, or build personal agents, open an issue titled
  `Design partner: <your thing>` and tell us where the lifecycle breaks for
  your reality.
- **Spec critics:** the threat model ([SECURITY.md](SECURITY.md)),
  liability defaults, and consent model especially need adversarial review.

See [CONTRIBUTING.md](CONTRIBUTING.md) for process,
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community norms, and
[GOVERNANCE.md](GOVERNANCE.md) for how decisions get made.

## License

Apache-2.0 — see [LICENSE](LICENSE).
