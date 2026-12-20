# Business Agent Protocol (BAP)

[![CI](https://github.com/jingyao1991/business-agent-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/jingyao1991/business-agent-protocol/actions/workflows/ci.yml)

**A first-party protocol businesses can implement so personal agents can
transact with them directly — with binding quotes, user approval bound to the
exact deal, and signed receipts — instead of scraping websites or driving a
browser.**

> **Status: Draft 0.1 — design draft, seeking design partners.**
> Started 2026-12-19. There are **no adopters yet** and the spec will change.
> What exists today: a core spec draft, research, JSON Schemas (validated
> 17/17), a TypeScript reference implementation (business server + agent
> client), an independent conformance validator passing 31/31 checks
> at L4 against it (live responses validated 38/38 against the schemas),
> TypeScript and Python SDKs, an agent-executable implementation kit,
> PAP/MCP adapters, and a verified-registry prototype with signed,
> expiring badges.
> If you build appointment/reservation software or personal agents, we want
> your criticism before this hardens. See [Status](#status) and
> [How to contribute](#how-to-contribute).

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

BAP is a protocol for answering those questions the same way for every
business and every agent.

## What BAP is

BAP is the **business contract layer** for personal agents. A business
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
identity by default); an optional business-agent conversation channel that
can advise and negotiate but **cannot expand consent**; abuse/reputation
economics for scarce actions (holds, deposits, proof of user intent); and
conformance levels so "we support BAP" is a testable claim, not a logo.

## What BAP is not

- **Not a replacement for MCP.** MCP is tool transport; BAP capabilities can
  be exposed over MCP, OpenAPI, or plain HTTPS.
- **Not a replacement for the Personal Agent Protocol (PAP / "Poppy").**
  PAP is the session/identity layer — discovery, sign-in, sessions spanning
  web, APIs, and company-agent conversations. BAP is designed to run *over*
  PAP sessions (or plain OAuth) and adds what PAP doesn't cover: typed
  capabilities with commitment semantics, approval bound to an exact payload,
  payments bound to commitments, signed receipts, dispute/liability defaults,
  and conformance. See [spec/POSITIONING-VS-PAP.md](spec/POSITIONING-VS-PAP.md).
- **Not a retail checkout protocol.** UCP/ACP cover commerce checkout; BAP
  is the *general* contract layer, starting where checkout protocols don't
  go — appointments, reservations, local services, and the rest of the
  non-cart economy.
- **Not a payment network, identity provider, or agent framework.** BAP
  binds existing payment authorization (e.g. AP2-style mandates, card
  wallets, bank, invoicing, escrow) to commitments; it doesn't move money
  itself. It composes with OAuth/OIDC rather than replacing them.
- **Not a walled garden.** No single platform owns it — see
  [Governance](#governance-and-neutrality).

## Where BAP sits

```
┌─────────────────────────────────────────────────────────────────┐
│  User ── approves exact commitment hash ──►  Personal Agent     │
└─────────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────▼───────────────────────────────────┐
│  BUSINESS AGENT PROTOCOL  (this repo)                           │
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
│  Business (optionally via its own Business Agent)               │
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
GET https://trattoria.example.com/.well-known/business-agent.json
{
  "bap_version": "0.1",
  "protocol_versions": ["0.1"],
  "business": { "legal_name": "Trattoria Example LLC", "domain": "trattoria.example.com" },
  "signing_keys": [{ "key_id": "2026-12", "algorithm": "Ed25519",
                     "public_key": "<base64url raw key>", "status": "active" }],
  "endpoints": {
    "capabilities": "https://trattoria.example.com/bap/capabilities",
    "actions": "https://trattoria.example.com/bap/actions"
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
POST /bap/actions/quote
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
POST /bap/actions/approve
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
POST /bap/actions/execute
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
               "route_url": "https://trattoria.example.com/bap/actions/dispute" },
  "signature": { "algorithm": "Ed25519", "key_id": "2026-12", "value": "…" }
}
```

Modify, cancel, refund, and dispute are then operations *on the receipt* —
not a phone call, not a screenshot of a confirmation page. Full lifecycle,
error taxonomy, and liability defaults are in
[spec/CORE.md](spec/CORE.md); machine-readable shapes are in
[schemas/](schemas/).

## Conformance levels

"Supports BAP" should mean something checkable. Levels are cumulative, and
each is verified by the public conformance suite in
[conformance/](conformance/) — claims are meant to be re-tested, not
self-declared once and forgotten.

| Level | Name | Means |
|-------|------|-------|
| **L1** | Discoverable | Signed `/.well-known/business-agent.json`, valid identity/keys, capability list with schemas |
| **L2** | Quotable | Binding signed quotes with price, terms, expiry, cancellation policy; standard error taxonomy |
| **L3** | Transactable | Approval-hash verification, idempotent execute, payment authorization bound to commitment, signed receipts |
| **L4** | Full lifecycle | Modify / cancel / refund / dispute on receipts, lifecycle event webhooks, support conversation, reputation/abuse policies |

## How to implement

> ⚠️ Draft 0.1: interfaces will change. Build to learn and to shape the
> spec, not yet to depend on it in production.

**Businesses / vertical SaaS** — if a coding agent is doing the work,
point it at [kit/SKILL.md](kit/SKILL.md): an agent-executable
implementation skill (survey → level choice → keys → lifecycle →
validate → report, with a checklist and report template). Otherwise the
fastest path is the reference implementation, then the conformance suite:

1. Read [spec/CORE.md](spec/CORE.md) (15 minutes) and
   [spec/OVERVIEW.md](spec/OVERVIEW.md).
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
| [spec/OVERVIEW.md](spec/OVERVIEW.md) | Actors and end-to-end flow at a glance |
| [spec/POSITIONING-VS-PAP.md](spec/POSITIONING-VS-PAP.md) | How BAP relates to PAP/Poppy — interoperate, don't fork |
| [schemas/](schemas/) | JSON Schemas: capability, quote/commitment, approval, receipt, lifecycle, dispute bundle |
| [reference/typescript/](reference/typescript/) | Reference implementation — business server + agent client |
| [conformance/](conformance/) | Public conformance test suite and validator (L1–L4) |
| [kit/](kit/) | Agent-executable implementation skill, checklist, report template |
| [sdk/typescript/](sdk/typescript/) | Zero-dependency TypeScript SDK (18/18 lifecycle checks) |
| [sdk/python/](sdk/python/) | Stdlib-only Python SDK (24/24 lifecycle checks) |
| [adapters/](adapters/) | PAP session mapping and MCP bridge |
| [registry/](registry/) | Verified-registry prototype: verified-only listings, signed expiring badges (32/32 checks) |
| [examples/](examples/) | Example discovery documents and action flows |
| [research/](research/) | PAP deep dive, market landscape, adoption strategy |
| [ROADMAP.md](ROADMAP.md) | Thesis, wedge, build sequence, risks |
| [docs/ANNOUNCE.md](docs/ANNOUNCE.md) | Draft launch announcement |
| [docs/CONFORMANCE-BY-BINDING.md](docs/CONFORMANCE-BY-BINDING.md) | Per-binding conformance checklist (Poppy/A2A/MCP/UCP/BAP core) + upstream validator test plan |
| [docs/WATCHLIST.md](docs/WATCHLIST.md) | Upstream standards watchlist with re-check dates (Poppy 1.1/payments, A2A 1.1, UCP, IETF agentproto, foundations) |
| [llms.txt](llms.txt) | Compact protocol summary for agents |

## Status

- **Draft 0.1, published for discussion.** Core spec, positioning, and
  research are in this repo, along with validated JSON Schemas, a
  TypeScript reference implementation, a conformance validator
  (31/31 at L4 against the reference server), TypeScript/Python SDKs,
  an implementation kit, PAP/MCP adapters, and a verified-registry
  prototype. SDKs are not yet published to npm/PyPI, and the registry
  is a prototype (in-memory store), not a hosted service.
- **No adopters yet.** No business runs BAP in production, no agent platform
  has committed to it, and nothing here is a standard until independent
  implementations interoperate. We'd rather say that plainly than inflate it.
- **Wedge:** appointment/reservation businesses via vertical SaaS first
  (quote/hold/cancel/receipt pain, simpler payments), local-services
  marketplaces second. Retail checkout is deliberately *not* the beachhead.
- **Seeking design partners:** 5–10 implementing partners — vertical
  SaaS / SMB platforms (one integration, thousands of businesses) and agent
  builders willing to implement the client side and break the spec.
- **Known open questions:** registry/trust attestation model, payment
  liability allocation, agent reputation portability, offline/queued
  actions, multi-party actions (group bookings/orders), approval-surface
  accessibility. See the end of [spec/CORE.md](spec/CORE.md).

## Governance and neutrality

A protocol owned by one platform is a product feature. BAP is intended to be
nobody's moat:

- **Open licensing:** Apache-2.0 for code and schemas; spec text intended
  for CC-BY. Implement it without asking, including commercially, including
  in competition with its authors.
- **Open process:** changes via public proposals and discussion — see
  [GOVERNANCE.md](GOVERNANCE.md). No private spec drops; if it isn't in
  this repo, it isn't BAP.
- **Interoperate first:** BAP composes with PAP, MCP, AP2, UCP rather than
  competing at their layers. Where an existing format fits (e.g. payment
  mandates), reuse it.
- **Foundation intent:** if adoption makes neutrality the bottleneck, the
  intent is to hand governance to a neutral foundation, as MCP, A2A, and
  AP2 did. That commitment is stated now, while it's cheap, so it can be
  held against us later.
- **Verified, not listed:** the registry prototype only lists businesses
  that pass live conformance probing; badges are signed, expire after
  90 days, and lapse or suspend on failed re-verification. No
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
