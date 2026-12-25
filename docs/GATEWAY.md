# Hosted Merchant Agent Protocol Gateway — design

Status: design draft, 2026-12-20. This document designs a **hosted
gateway entity** for the Merchant Agent Protocol: a pass-through
"super entry point" that independent brands onboard with once, so personal
agents can discover and transact with them directly — on the brand's own
domain, under the brand's own terms, without a marketplace in between.

> **Honest status, up front.** Merchant Agent Protocol is Draft 0.1 with zero adopters.
> **Muse does not speak Merchant Agent Protocol natively today**, and no agent platform has
> committed to it. The independent-seller demo
> ([`examples/independent-seller/`](../examples/independent-seller/README.md))
> plays Muse's role faithfully; it is not a live Muse integration. The
> gateway below is therefore a design-partner proposition — "help set the
> standard and be first discoverable when agents arrive" — not a promise
> of agent traffic. Any outreach that implies otherwise would destroy the
> trust this whole design exists to create.

## 1. The idea in one paragraph

An independent beauty brand does not want to sell on Amazon: no referral
cut, no counterfeit listings beside the real product, no renting its own
customers back. It has its own website. But when a customer asks their
personal agent (Muse, or any other) to *"find me a fragrance-free
moisturizer for eczema-prone skin under $60, from an independent brand"*,
the agent today can only scrape the site, drive a browser, or default to a
marketplace that has a connector. The gateway fixes the supply side: the
brand connects its store (Shopify, WooCommerce, or manual catalog) once;
the gateway operates a **Merchant Agent Protocol** for the brand — signed discovery
document on the brand's domain, typed capabilities (`product.search`,
`product.order`, `order.cancel`, `order.status`, `shop.support`), binding
signed quotes, hash-bound user approval, signed receipts — and lists the
brand in a verified registry agents can search by capability. The brand
keeps its domain, its customer, its pricing, and its terms. The gateway
is plumbing, not a marketplace: it never owns the listing, the customer
relationship, or (in the MVP) the money.

This is the Shopify pattern applied to the agent channel: brands do not
implement protocols; platforms do. One gateway integration onboards
thousands of brands; one registry gives every personal agent a single
place to find them.

## 2. Why a gateway, why not each brand implementing Merchant Agent Protocol

Merchant Agent Protocol is implementable by a single business — the reference implementation
and [implementation kit](../kit/SKILL.md) exist for exactly that. But the
long tail will not do it, for the same reason most brands did not build
their own checkout:

- **Key management and uptime.** Signed discovery, key rotation/revocation
  ([TRUST-AND-IDENTITY](../spec/TRUST-AND-IDENTITY.md) §1.3), quote holds,
  idempotent execute, lifecycle webhooks, and dispute evidence retention
  are an always-on obligation, not a one-time integration.
- **Conformance is a moving target.** Badges expire (90 days) and lapse
  unless re-proven. Someone has to keep the endpoint passing the public
  validator as the spec evolves from 0.1 toward 1.0.
- **Discovery is a network problem.** A lone `merchant-agent-protocol.json` helps
  an agent that already knows the domain. Being *found* — searched by
  capability, category, ingredient constraints, service area — needs a
  registry with verified listings, and registries need supply density to
  be worth an agent platform's integration effort.
- **Payments and tax are already solved elsewhere.** The brand's existing
  stack (Shopify Payments/Stripe, WooCommerce + gateway, tax service)
  should stay the system of record; the gateway binds agent approval to
  that stack instead of replacing it.

The gateway is therefore not a workaround for a protocol failure. It is
the distribution shape the protocol was designed for: delegation is a
first-class concept in the spec (§5 below), registries are plural and
optional, and direct implementation remains available to any brand that
outgrows the gateway — with its domain, keys, and receipts portable.

## 3. Value proposition, beauty first

Beauty is the wedge vertical for the gateway (see
[`research/beauty-outreach.md`](../research/beauty-outreach.md) for the
target list). The fit is specific, not generic:

- **Discovery is advice-shaped.** "What's safe for eczema / rosacea /
  pregnancy / my shade / my routine?" is exactly what people ask personal
  agents — and exactly where a marketplace listing is the worst answer:
  counterfeit risk, stale shade ranges, no ingredient authority. The
  brand's own catalog, with structured attributes (ingredients, skin
  type, shade, fragrance-free, vegan), is the verified answer.
- **Trust is the brand.** Independent beauty sells on transparency —
  published costs, ingredient decks, founder credibility. Merchant Agent Protocol's signed
  quote and signed receipt are that ethos in machine-readable form: the
  agent can verify the exact total, terms, and seller identity instead of
  trusting a scraped page.
- **Replenishment is agent-native.** Serums run out on a schedule.
  Standing mandates with per-charge caps
  ([PAYMENTS-AND-LIABILITY](../spec/PAYMENTS-AND-LIABILITY.md) §3) let an
  agent reorder the exact SKU, at the approved price ceiling, with a
  receipt every time — no subscription trap, no marketplace Subscribe &
  Save lock-in.
- **Counterfeit defence.** A signed discovery document anchored in the
  brand's domain lets an agent distinguish the real store from
  marketplace counterfeits — a stated pain for DTC-only brands.
- **Appointments attach later.** Salons, spas, and med-spas in the same
  brand ecosystem map to the appointments profile (reserve / reschedule /
  cancel, deposits, no-show terms) already in the repo. One gateway,
  retail + services.

For the brand, the pitch in one line: **skip the marketplace cut and
rules; your own site, discovered by personal agents, you set the exact
deal terms, signed receipts protect both sides, we handle the protocol.**

What the gateway must never promise in v1: live Muse traffic, ranking in
any agent's answers, or sales volume. What it can promise: a conforming,
verified, discoverable endpoint; design-partner voice in the spec; and
being first in the registry when agent platforms integrate.

## 4. Architecture

```
                        ┌────────────────────────────────────────┐
  Customer ──asks──►    │  Personal agent (Muse, others)        │
                        │  approval surface: exact quote + hash  │
                        └───────┬──────────────────┬─────────────┘
                                │ 1. search        │ 2. transact
                                ▼                  ▼
                    ┌───────────────────┐  ┌──────────────────────────────┐
                    │ Verified registry │  │ Brand domain                 │
                    │ capability search │  │ /.well-known/                │
                    │ signed badges     │  │   merchant-agent-protocol.json        │
                    │ (expiring,        │  │   (brand-signed, delegates   │
                    │  re-verified)     │  │    to gateway keys)          │
                    └───────────────────┘  └──────────────┬───────────────┘
                                                          │ endpoints
                                                          ▼
   ┌──────────────────────────────────────────────────────────────────────┐
   │ HOSTED Merchant Agent Protocol GATEWAY                                                   │
   │                                                                      │
   │  Per-brand Merchant Agent Protocol          Catalog sync                      │
   │  · discovery + capabilities        · Shopify / WooCommerce APIs      │
   │  · quote (holds, tax, shipping)    · manual CSV / dashboard          │
   │  · approval verification           · inventory + variant freshness   │
   │  · idempotent execute                                                │
   │  · receipts, status, cancel        Order forwarding                  │
   │  · support / dispute evidence      · create order in brand's store   │
   │                                    · webhooks: paid/shipped/         │
   │  Signing (delegated keys, HSM/KMS)   delivered/refunded → lifecycle  │
   │  Abuse controls (rate limits,      Analytics (agent demand,          │
   │   proof-of-intent, holds)            quotes, conversion, disputes)   │
   └──────────────┬───────────────────────────────┬───────────────────────┘
                  │ payment authorization         │ order + fulfillment
                  ▼ (token refs only, cap-bound)  ▼
        ┌───────────────────┐            ┌────────────────────────────┐
        │ Brand's payment   │            │ Brand's store              │
        │ stack (Stripe /   │            │ Shopify / WooCommerce /    │
        │ Shopify Payments) │            │ manual fulfilment          │
        │ brand = merchant  │            │ brand = seller of record   │
        │ of record         │            └────────────────────────────┘
        └───────────────────┘
```

Design principles:

1. **The brand is the business; the gateway is its delegate.** Identity
   anchors in the brand's domain and keys. Delegation is explicit,
   scoped, expiring, and revocable (spec §1.4). "Platform signed it" is
   never indistinguishable from "the business signed it."
2. **The gateway never touches funds in the MVP.** Payment authorization
   is bound to the commitment hash and amount cap; capture happens on the
   brand's existing payment stack, brand as merchant of record. This
   avoids money-transmission licensing and keeps chargeback/tax posture
   where it already is. (Escrow/holds via a licensed partner are a later,
   deliberate step — see §10.)
3. **One catalog, one inventory truth.** The gateway syncs from the
   brand's store and writes orders back into it. There is no parallel
   marketplace feed to reconcile; a unit sold to a human and a unit held
   by an agent quote draw on the same stock, with holds counted.
4. **Conformance is continuously proven.** Every hosted endpoint runs the
   public validator on a schedule; registry badges expire and lapse
   automatically. The gateway sells verified status, so it must be the
   first to lose it when an endpoint breaks.
5. **Exit is a feature.** A brand can leave with its domain, discovery
   document, key history, catalog mapping, and receipt archive, and
   self-host or move to another gateway/registry. Registries are plural;
   direct discovery always works without us. Portability is the
   anti-marketplace guarantee, stated contractually.

### 4.1 Brand domain delegation

The discovery document MUST be served from the brand's domain
(`https://<brand-domain>/.well-known/merchant-agent-protocol.json`) with
`business.domain` matching the serving host — that is the identity anchor
(TRUST-AND-IDENTITY §1.1). Three hosting shapes, in preference order:

| Shape | How | Trade-off |
|---|---|---|
| **A. Brand-hosted discovery, gateway endpoints** (preferred) | Brand (or its Shopify/Woo app install) serves the signed discovery document; `endpoints` point at the gateway; document contains a signed `delegations[]` entry for gateway keys | Strongest identity story; needs one static file / app install on brand side |
| **B. Reverse-proxied well-known + `/merchant-agent-protocol/*`** | Brand DNS/CDN routes `/.well-known/merchant-agent-protocol.json` and `/merchant-agent-protocol/*` to the gateway (CNAME / worker / app proxy) | Zero brand code after DNS; brand must trust gateway to serve its identity document — mitigate with brand-signed document the gateway cannot alter |
| **C. Gateway subdomain per brand** (`brand.gateway.example`) | Gateway hosts everything under its own domain | Fastest demo, weakest identity: `business.domain` would be the gateway's, not the brand's. Acceptable for sandbox/preview only, never the production claim |

In all shapes the discovery document is **signed by a brand key** and
carries the delegation. The gateway cannot mint a brand identity, widen
its own scope, or extend its own delegation — those require a new
brand-signed document. Revocation is republishing the document without
the delegation (plus key revocation per spec §1.3); the gateway must
honour it immediately for new quotes once published/seen, under the
single normative timeline (`spec/GRANTS-AND-REVOCATION.md` §5.1,
1-hour stale-discovery-cache bound).

PAP coexistence: where a brand also publishes `poppy.json`, the gateway
can generate both documents from the same source of truth, cross-advertise
the Merchant Agent Protocol endpoint via the PAP extension, and require identity-anchor match
between them (see [`adapters/pap/`](../adapters/pap/README.md)). Merchant Agent Protocol runs
over PAP sessions where they exist; it does not fork them.

### 4.2 Catalog sync

Sources, in build order:

1. **Shopify** (the default DTC beauty stack): products, variants
   (shade/size), prices, inventory, metafields for structured attributes
   (ingredients, skin type, concerns), shipping zones, tax settings.
   Sync via Admin API + webhooks (`products/update`,
   `inventory_levels/update`, `orders/*`); full resync nightly and on
   demand. Draft orders / order creation API for write-back (§4.5).
2. **WooCommerce**: REST API + webhooks, same mapping. The open-source,
   no-platform-fee ethos matches the independent-brand pitch.
3. **Manual**: CSV upload + dashboard editing for the smallest brands and
   for services (appointment types, durations, deposit policies). Manual
   catalogs get shorter quote holds and explicit staleness timestamps —
   the quote must never promise inventory the gateway cannot verify.

Freshness rules: search results carry availability as of sync time;
quotes re-check inventory at quote time and **hold** units until quote
expiry (counting other live holds), returning
`merchant-agent-protocol.capacity.insufficient_inventory` with the available count rather
than overselling. Price/shipping/tax in a quote are binding once signed;
if sync data was stale, that is the gateway/brand's loss, not a licence
to re-price at execute (PAYMENTS-AND-LIABILITY §2).

Structured attributes are the beauty-specific work: a shared attribute
schema (ingredients INCI list, fragrance-free, vegan, cruelty-free, skin
types, concerns, shade family/undertones, SPF, actives with
concentrations) mapped from Shopify metafields/tags. This is what makes
registry search answer "fragrance-free moisturizer for eczema-prone skin"
instead of keyword-matching product titles. Attribute claims are the
brand's assertions, signed in quotes; the gateway must not embellish
them, and regulated claims (drug claims, SPF) stay the brand's legal
responsibility (§6).

### 4.3 Hosted merchant-agent-protocol endpoint per brand

Each brand gets an isolated tenant implementing the full lifecycle, as in
the independent-seller example, generalised:

- `GET /.well-known/merchant-agent-protocol.json` — brand-signed discovery,
  delegation, policies (data use, retention, abuse/rate limits, human
  fallback), conformance level claim.
- `GET /merchant-agent-protocol/capabilities` — typed capabilities with input/output schemas:
  `product.search`, `product.order`, `order.cancel`, `order.status`,
  `shop.support`; appointments profile capabilities where applicable.
- `POST /merchant-agent-protocol/actions/search` — anonymous, no identity required, live
  availability, honest sold-outs.
- `POST /merchant-agent-protocol/actions/quote` — signed binding quote: line items (goods,
  shipping, tax), exact total = payment cap, cancellation/refund terms,
  inventory hold with expiry, data required, commitment hash.
- `POST /merchant-agent-protocol/actions/approve` — verifies user approval bound to the
  commitment hash, single-use, pseudonymous approver; wrong hash is
  rejected, always.
- `POST /merchant-agent-protocol/actions/execute` — idempotent; verifies approval + payment
  authorization share the commitment hash and cap; creates the order in
  the brand's store; returns signed receipt.
- `GET /merchant-agent-protocol/actions/status/:receiptId`, `POST /merchant-agent-protocol/actions/cancel`,
  `POST /merchant-agent-protocol/actions/dispute`, `POST /merchant-agent-protocol/actions/support` — follow-up
  on the receipt: lifecycle events (signed, hash-chained), cancel with
  refund per quoted terms, dispute evidence bundle, support conversation
  that can advise but never expand consent.

Multi-tenancy requirements: per-brand keys, rate limits, abuse policies,
and data isolation; no cross-brand data sharing for ranking or analytics
without explicit opt-in; per-brand kill switch (pause quoting, honour
existing receipts) for incidents and brand exits.

### 4.4 Signing key delegation and custody

Options, presented to the brand as an explicit choice with consequences:

| Option | Who holds brand key | Gateway signs with | Fit |
|---|---|---|---|
| **1. Brand-held key, gateway delegate keys** (preferred) | Brand (or its password manager / KMS) | Gateway keys named in brand-signed `delegations[]`, scoped (`quote`, `execute`, `receipt`, …), expiring | Brands with any technical capacity; strongest story: gateway can be fired by republishing one document |
| **2. Gateway-custodied brand key** | Gateway HSM/KMS, per-brand key, exportable on exit | Brand key directly | Smallest brands; requires contractual + technical guarantees: key export, audit log of every signature, no signing outside Merchant Agent Protocol lifecycle |
| **3. Threshold / co-signing** (later) | Split brand + gateway | Both, for high-value quotes | Prestige/high-AOV brands once volume justifies it |

Non-negotiables in all options: Ed25519 per spec; rotation with overlap
and published key history retained ≥ dispute window; revocation path
tested during onboarding, not invented during an incident; every gateway
signature logged with the object hash it signed, exportable to the brand;
compromise duties per PAYMENTS-AND-LIABILITY §7 (revoke, notify
counterparties with unexecuted commitments, freeze mandate execution).

### 4.5 Payments binding and order forwarding

- **Authorization, not custody.** The personal agent presents approval +
  payment authorization (wallet/AP2-mandate token reference, never raw
  credentials) bound to the same commitment hash, capped at the quote
  total. The gateway verifies binding and cap, then captures/holds on
  the **brand's** payment stack (Shopify Payments/Stripe/Woo gateway),
  brand as merchant of record. Deposit-then-balance plans are supported
  with the cap always equal to the quote total.
- **Order write-back.** Execute creates the order in the brand's store
  (Shopify order/draft-order completion, WooCommerce order, or manual
  dashboard + email/webhook for manual catalogs) tagged as agent-originated
  with receipt ID, pseudonymous buyer ID, and the data fields the user
  consented to release (shipping address only after approval). The brand
  fulfils exactly as it fulfils a web order.
- **Status webhooks in.** Paid / shipped / delivered / refunded events
  from the store become signed Merchant Agent Protocol lifecycle events referencing the
  receipt, so the personal agent can answer "where is my order?" without
  scraping. Refunds execute on the original instrument per quoted terms;
  free-window cancellations auto-refund.
- **Tax and shipping truth.** Quote line items itemise tax and shipping
  from the brand's configured zones/rates or a tax service; who remits
  is stated in the commitment. Marketplace-facilitator tax rules do not
  apply — the brand is the seller — which is precisely the independence
  being sold, and precisely why onboarding includes a tax-configuration
  check.
- **Failure semantics.** If order creation fails after capture, automatic
  refund/release + lifecycle event, no exceptions (spec §2.3). Idempotency
  keys derive end-to-end so retries cannot double-charge or double-order.

### 4.6 Registry listing and personal-agent discovery

The gateway operates (or partners with) a verified registry implementing
[`registry/`](../registry/README.md): listing is earned by passing the
public conformance validator against the live endpoint, badges are signed
and expire in 90 days, re-verification lapses/suspends automatically,
search is by capability/action type/profile/attributes, ordering is never
pay-to-rank in trust surfaces.

Discovery paths for a personal agent, in order of directness:

1. **Direct**: agent knows the brand domain → fetches
   `/.well-known/merchant-agent-protocol.json`. No registry, no gateway permission
   needed. This must always work; it is the anti-gatekeeper property.
2. **Registry search**: agent queries the registry ("beauty,
   fragrance-free moisturizer, ships to CA, L3+") → verified listings with
   badge freshness → direct transact with the brand endpoint.
3. **Federated catalogs**: registry exports signed snapshots / ARD-AI
   Catalog entries so other catalogs can index brands without a silo.
4. **Adapters**: PAP sessions carry Merchant Agent Protocol calls where the brand has Poppy;
   an MCP bridge exposes gateway brands as tools to MCP hosts today
   (approval still hash-bound, never auto-approved — see
   [`adapters/mcp/`](../adapters/mcp/README.md)). Adapters are how agents
   meet Merchant Agent Protocol before native support; they must never degrade silently
   (session ≠ consent, tool success ≠ transaction success).

The "super entry point" is therefore two-sided: **one onboarding for
brands, one search surface for agents** — while the transaction itself
remains brand-to-user, signed end to end. If the gateway disappeared,
brands keep their domains, documents, and receipts, and agents keep
direct discovery. That sentence must remain true at every scale, or we
have rebuilt the marketplace with better cryptography.

### 4.7 Analytics

What brands cannot see today and the gateway can legitimately show them:

- Agent demand: searches by attribute/concern, no-result queries
  ("fragrance-free SPF 50 under $40" with zero matches = product gap),
  quote→approval conversion, abandonment at approval (price? terms?
  shipping?), repeat/replenishment rate, dispute rate and reasons.
- Conformance health: validator pass/fail history, badge expiry,
  endpoint latency/errors, key rotation status.
- Demand provenance in aggregate: which agent platforms, which
  capabilities — never raw user identity, never cross-brand customer
  data. Pseudonymous IDs are per-brand by construction; analytics must
  not become a re-identification side channel.

Analytics is a retention feature, not a data business. Selling or
pooling brand/customer data would violate the pitch and the spec's data
minimization; it is contractually excluded.

### 4.8 Domain-control proof before delegation

Implemented in the gateway prototype (`gateway/server.mjs`, tested by
`gateway/domain-control.test.mjs`). Production is the default: a tenant
cannot claim a domain — and an unverified tenant restored from state is
not served or listed — until domain control is proven. The only bypass
is the explicit `GATEWAY_DEV_MODE=1` flag for local demos/fixtures; it is
refused when `NODE_ENV=production`, dev tenants carry
`domain_control.status: "unverified"` and no `domain_control`
verification claim in discovery, and production also requires
`GATEWAY_ADMIN_TOKEN`.

Flow:

1. Operator: `POST /admin/domain-challenges {domain, method}` where
   `method` is `dns_txt` (default) or `well_known`. The response shows a
   256-bit token **once**, with exact publication instructions. Only its
   SHA-256 hash is stored (including in the append-only state file).
2. Brand publishes either:
   - DNS TXT at `_merchant-agent-protocol-challenge.<domain>` with value
     `merchant-agent-protocol-domain-verification=<token>`, or
   - HTTPS `/.well-known/merchant-agent-protocol-challenge.txt` on the claimed
     domain with that value (or the bare token) as the body. Redirects
     are not proof; the claimed domain must serve it directly.
3. Operator: `POST /admin/domain-challenges/:challenge_id/verify`. The
   gateway resolves DNS TXT (chunked records reassembled) or fetches the
   well-known file (5s timeout, 16 KiB cap, non-public resolved
   addresses refused as an SSRF guard).
4. Operator onboards with `domain_challenge_id` in the
   `POST /admin/brands` body. Challenges are bound to one domain +
   method + gateway, expire after 24 hours by default
   (`GATEWAY_DOMAIN_CHALLENGE_TTL_MS`), allow a bounded number of verify
   attempts (`GATEWAY_DOMAIN_CHALLENGE_MAX_ATTEMPTS`, default 10), and
   are **consumed atomically with onboarding** in the same durable state
   record — replay, cross-domain use, and restart resurrection all fail.
   For a pre-existing unverified tenant (dev-mode or legacy state),
   verification instead attaches proof to that tenant and consumes the
   challenge in one record.
5. Proof is recorded on the tenant (`domain_control: {status, method,
   verified_at, reverify_by, challenge_id, evidence}`), published in
   discovery as a `domain_control` verification claim expiring at
   `reverify_by` (90 days; re-prove quarterly), and surfaced in
   `/discover` and admin summaries. After `reverify_by`, production
   serving/listing stops until a fresh challenge is verified.

What this proves — and does not: control of DNS or the HTTPS origin at
verification time. It does **not** prove legal identity, trademark
rights, licence/insurance, or catalog truth; those are higher
attestation tiers (§5) plus the signed delegation contract and
countersignature still required before real money (§4.4, §6).

Testability: `GATEWAY_DOMAIN_VERIFICATION_MOCK=1` plus
`GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE=<path>` injects a mock resolver.
The JSON file is re-read on every verification, so a test issues a
challenge, writes the evidence a brand would publish
(`{dns_txt: {"_merchant-agent-protocol-challenge.example.com": [["merchant-agent-protocol-domain-verification=…"]]},
well_known: {"example.com": "…"}}`), then verifies. Mock mode is refused
under `NODE_ENV=production`.

The well-known fetch is IP-pinned via `identity/guarded-fetch.mjs`
(validated public addresses, SNI/cert against the claimed domain,
redirects refused — cycle 22 closed the check-then-fetch TOCTOU).
Residual production hardening: add challenge-issuance rate
limits/audit log per operator; alert before `reverify_by`; and treat a
domain transfer or DNS-provider change as a re-verification trigger.


### 4.9 Outbound callback safety (SSRF + fairness)

Every URL the gateway POSTs to on someone else's say-so — the brand's
order `webhook_url` today, PA subscription endpoints (EVENTS §4) when
implemented — is attacker-controlled. Without a guard, onboarding a
brand is a licence to make the gateway POST signed JSON, with retries,
to cloud-metadata or intranet addresses from inside its network.

Implemented in `gateway/outbound.mjs` (zero-dependency, shared by any
future callback surface):

- **Registration:** production requires https, port 443, no embedded
  credentials/fragment, a public DNS name or public IP literal
  (obfuscated IPv4 — hex/decimal/octal/short forms — and v4-mapped IPv6
  are normalized before classification), and DNS answers that are all
  public. Private, loopback, link-local (including
  `169.254.169.254`), CGNAT, documentation/benchmarking, multicast,
  reserved, and IPv6 transition ranges embedding an IPv4 address are
  refused; one non-public answer poisons the set. Rejection is
  `400 merchant-agent-protocol.validation.invalid_webhook_url` with a stable code, and runs
  before the domain-control challenge is consumed.
- **Every delivery attempt** re-validates and re-resolves (an endpoint
  that rebinds to a private address after onboarding is blocked as
  `ssrf_blocked: …` and never connected to), pins the socket to the
  validated addresses with TLS SNI/certificate verification against
  the hostname and no connection pooling — so there is no
  check-then-fetch DNS-rebinding window — and never follows redirects
  (3xx = failed attempt; a moved endpoint re-registers and is
  re-validated). Response bodies are drained under a cap; one overall
  deadline bounds each attempt.
- **Per-endpoint rate limiting:** token bucket + concurrency cap keyed
  by endpoint and by tenant+endpoint (defaults 60/min sustained, burst
  10, 4 concurrent). Deferral reschedules without consuming retry
  budget, so fairness never dead-letters a legitimate event; a shared
  receiver cannot be flooded by many tenants and one tenant cannot
  starve others.
- **Dev mode** (`GATEWAY_DEV_MODE=1`, refused in production) relaxes
  scheme/port/address rules for local fixtures only; redirect refusal
  and rate limiting still apply. Tests inject DNS answers via a mock
  resolver file re-read per resolution, which is also how rebinding is
  simulated (`gateway/outbound.test.mjs`, 84 checks).

Residual: rate-limit buckets are process-local (durable queue needed
at scale), and production should still run behind an egress firewall
that denies metadata/private destinations as defence-in-depth — the
guard makes the application correct, the firewall bounds the blast
radius if it ever isn't.

## 5. Trust model

Layered per TRUST-AND-IDENTITY: TLS + signed discovery on the brand
domain (floor), key continuity with pinning, optional attestation tiers
(legal entity, licence/insurance where relevant, conformance), behaviour
evidence (receipts, dispute outcomes, re-tests). The gateway adds
operational trust — uptime, correct quoting, honest inventory — but must
not become a trust *requirement*: a personal agent must be able to verify
brand identity, quote, approval, and receipt without trusting the
gateway's say-so, because every object is signed and hash-chained.

Separation of duties to protect neutrality:

- **Protocol governance** (spec, validator) stays open and, if adoption
  warrants, foundation-bound — not controlled by the gateway's commercial
  interests. The gateway is one implementer among others, including
  competitors.
- **Registry** claims are issued by running the public validator;
  methodology, keys, and revocation lists are published; other registries
  can list the same brands. The gateway's own brands get no badge
  shortcut — if anything, they should be re-tested more often.
- **No pay-to-rank** in trust/conformance surfaces. Paid placement, if it
  ever exists, is labelled advertising and cannot alter level, tier, or
  verified ordering.

## 6. Liability split

Protocol defaults are in
[PAYMENTS-AND-LIABILITY](../spec/PAYMENTS-AND-LIABILITY.md) §6 (legal
review still required before 1.0; this section is the gateway-specific
allocation to be contracted, not legal advice):

| Scenario | Brand | Gateway | Agent platform | User |
|---|---|---|---|---|
| Quote dishonoured (stale price/inventory sync) | Bound to user: honour or refund | **Indemnifies brand** if gateway sync/quoting caused it | — | — |
| Charge above cap / wrong hash | Refund excess | Liable if gateway executed it | Liable if it signed over-cap authorization | Never |
| Product defect / not as described / regulated claim | **Liable** (seller of record) | — (must not embellish attributes) | — | — |
| Order never forwarded / forwarded twice | Refund if captured | **Liable**; idempotency + auto-refund duties | — | Never |
| Approval forged / platform key compromised | Protected if verification was correct | Protected if verification was correct | **Liable**; compromise duties | Not bound |
| Gateway key compromised, bad quotes signed | Bound to users under delegation; recourse vs gateway | **Liable**; revoke, notify, freeze mandates | — | Protected by cap/hash |
| Brand key compromised | **Liable**; revocation duties | Must honour revocation immediately | — | Protected by cap/hash |
| User no-show / late cancel (appointments) | Keeps declared fee only | Evidence + fee capture per terms | — | Declared fee |
| Registry badge false (endpoint actually non-conforming) | Liable for own conduct | **Liable as registry operator** per published methodology | — | — |
| Data breach (shipping addresses, order data) | Controller for customer data | Processor; breach notice + security duties | Controller for user data it released | — |

Contracting notes: delegation does not transfer the brand's liability to
the user (spec §1.4) — the gateway's indemnities run to the brand. Data
roles (controller/processor) and retention must be explicit; evidence
bundles (discovery version + quote + approval + receipt) are retained
for the dispute window and exportable to brand, user agent, and payment
provider for representment.

## 7. Onboarding flow (target: under one day)

Design-partner onboarding is concierge; self-serve comes later. The
<1-day clock assumes Shopify/Woo and a responsive founder/ops lead:

1. **Fit + terms (30 min).** Confirm catalog, shipping/tax configuration,
   cancellation/return policy, deposit/no-show policy if services.
   Agree pricing tier, key custody option, data terms, exit/portability.
2. **Connect store (15 min).** Install app / API credentials (least
   privilege: read catalog/inventory, create orders, read fulfilment).
   Initial catalog sync; map structured attributes; flag missing data
   (weights for shipping, shade variants, ingredient lists).
3. **Identity (30 min).** Prove domain control (§4.8: DNS TXT or
   well-known challenge, consumed by onboarding); generate brand key
   (option 1 or 2, §4.4); publish brand-signed discovery document with
   gateway delegation (shape A or B, §4.1); verify from outside: domain
   match, signature, delegation scope.
4. **Policy configuration (30 min).** Quote hold duration, proof-of-intent
   rung, rate limits, free-cancel window, refund SLA, support route,
   human fallback URL. Defaults from the beauty profile; brand approves
   every number that can appear in a quote.
5. **Sandbox transact (1 hour).** Test-mode endpoint: search → quote →
   approve → execute → cancel/refund with test payment; brand watches
   the order land in its store and the receipt verify. Run public
   conformance validator; fix until L3 (L4 if cancel/dispute/support
   wired).
6. **Registry listing (15 min).** Submit domain; registry verifies live
   endpoint; badge issued at achieved level; brand adds badge/link to
   site if it wishes.
7. **Go live + monitor.** Production quoting enabled behind per-brand
   limits (max quote value, daily order cap) that relax with behaviour
   history. First-week daily review: quotes, approvals, disputes,
   sync freshness.

Blockers that legitimately exceed a day: custom storefronts, regulated
claims review, tax configuration gaps, brand legal review of delegation/
liability terms. Say so in outreach; "<1 day" is the happy path, not a
guarantee.

## 8. Pricing

Marketplace comparison is the anchor. Marketplaces typically take a
referral percentage in the mid-teens or higher on beauty, plus fulfilment/
advertising spend to stay visible, and own the customer relationship and
the data. The gateway must be structurally cheaper and must not recreate
pay-to-play visibility:

| Model | Shape | Pros | Cons / risks |
|---|---|---|---|
| **SaaS only** | Flat monthly per brand (tiered by catalog size / capabilities), no transaction fee | Cleanest anti-marketplace story; predictable; no incentive to inflate quotes | No upside if agent channel explodes; small brands price-sensitive before traffic exists |
| **SaaS + small %** (recommended) | Low base (e.g. design partners free/low during draft phase) + low-single-digit % of agent-originated GMV, capped | Aligns gateway with brand success; still a fraction of marketplace cut; cap prevents success tax | % must never influence registry ranking; requires trustworthy GMV attribution (receipts make this auditable) |
| **% only** | No base, higher % | Zero friction onboarding | Gateway bears all risk pre-traffic; drifts toward marketplace incentives |
| **Platform wholesale** | Shopify/Woo/booking platform pays per active merchant or revenue share | Distribution at scale; one deal = thousands of brands | Platform dependency; platform may build it natively (§9) |

Illustrative design-partner pricing (to validate, not a quote): free
during Draft 0.1 design partnership in exchange for feedback and logo
permission; then a base tier in the tens of dollars/month for small
catalogs, scaling with capabilities (appointments, support, analytics),
plus ~2–3% of agent-originated GMV capped per order. The exact numbers
matter less than the commitments: **no fee for discovery/search, no
pay-to-rank, no customer-data monetisation, price changes with notice,
exit without penalty and with data/keys.**

Unit-economics honesty: pre-agent-traffic, this is a subsidised
design-partner programme, not a business. Revenue follows agent-platform
adoption; costs (hosting, support, conformance ops, security) arrive
first. Budget accordingly and do not let pricing pressure corrupt the
registry's neutrality.

## 9. Moat and risks

**Moat, if any:** supply density in a vertical (beauty catalogs with
structured attributes agents can actually reason over), verified-registry
trust earned by expiring badges and public re-tests, operational
excellence (quote accuracy, inventory truth, dispute evidence), and
design-partner relationships that shape the spec. Not the protocol
itself — it is open, and competitors implementing it is success, not
failure. Not lock-in — portability is contractual.

**Risks:**

- **Muse (or another platform) adopts Merchant Agent Protocol natively.** Best case for the
  protocol; gateway becomes one supply aggregator among others, competing
  on vertical depth and ops. If Muse instead builds a closed connector
  programme for beauty, gateway brands still have direct discovery +
  other agents + adapters — but the pitch weakens. Mitigation: be the
  easiest path for Muse to integrate (registry API, MCP bridge, clean
  conformance), not a toll booth in front of it.
- **PAP absorbs the contract layer.** PAP's roadmap already lists signed
  approvals and payments. If Sierra/Meta ship those, Merchant Agent Protocol must align
  formats and interoperate (already the design) — gateway value shifts to
  vertical catalogs, registry verification, and ops. Mitigation: adapter
  first, never fork; track PAP releases and re-validate.
- **Shopify builds it.** Shopify auto-publishing discovery per store (as
  with Poppy/UCP patterns) would commoditise basic hosting overnight.
  Mitigation: multi-platform (Woo/manual/services), beauty attribute
  depth, independent registry trust, and being the design partner Shopify
  merchants ask for by name. Also: pitch Shopify as a platform partner
  early; wholesale (§8) beats being crushed by default settings.
- **UCP/ACP cover retail checkout well enough.** Merchant Agent Protocol deliberately does
  not compete head-on with checkout protocols; gateway retail must
  interoperate (one system of record, never silent degradation) and win
  on advice-shaped discovery, replenishment mandates, services attach,
  and independence — not on cart mechanics.
- **Chicken-and-egg.** Brands won't pay without agent traffic; agents
  won't integrate without supply. Mitigation: design partners free,
  concierge onboarding, demo-driven outreach, platform-shaped targets in
  parallel, success measured in signed design partners and verified
  endpoints — not GMV — until an agent platform integrates.
- **Trust incident.** One gateway-signed bad quote, one counterfeit brand
  onboarded, one data leak, and the verified badge is worthless.
  Mitigation: brand verification before listing (legal entity tier),
  per-brand limits, signature audit logs, incident playbooks, public
  suspension when warranted — including of our own hosted brands.
- **Regulatory.** Payments (never touch funds in MVP), tax, beauty/drug
  claims, privacy, accessibility of approval surfaces. Legal review list
  in PAYMENTS-AND-LIABILITY §10 applies with gateway-specific additions
  (delegation contracts, registry liability, data processing).

## 10. MVP scope vs later

**MVP (design partners, beauty retail):**

- Shopify + manual catalog sync; WooCommerce next.
- Per-brand endpoint at L3 (discoverable, quotable, transactable) with
  cancel/status; support/dispute evidence to reach L4 where feasible.
- Domain-control proof before delegation (§4.8, implemented);
  brand-signed discovery + delegation (shapes A/B), key custody options
  1–2, rotation/revocation runbook.
- Payments on brand's stack, cap/hash binding, deposit-then-balance,
  auto-refund on failure; order write-back + fulfilment webhooks.
- Registry listing with expiring badge; capability/attribute search API
  for agents; MCP bridge for agent hosts today; PAP coexistence docs.
- Concierge onboarding (<1 day happy path), per-brand limits, analytics
  basics (demand, conversion, conformance health).
- 5–10 design partners from Tier 1 beauty list; success = verified
  endpoints, spec feedback, referenceable stories. Not GMV.

**Later, in rough order:**

- WooCommerce + BigCommerce; appointments profile for salons/spas
  (booking-platform partnerships); replenishment mandates.
- Self-serve onboarding; attribute-schema tooling; shade/routine
  recommendation data quality programme.
- Escrow/holds via licensed partner for high-value/services; AP2 mandate
  carrying; wallet integrations as agent platforms standardise.
- Threshold co-signing; legal_identity/licensing attestation tiers (T2/T3);
  reputation credentials across brands (portable, user-held).
- Federated registry snapshots / ARD export; multiple independent
  registries listing gateway brands.
- Platform wholesale deals (Shopify/Woo/booking platforms); additional
  verticals only after beauty density is real.

**Explicitly not building:** a consumer marketplace/storefront, paid
ranking, a proprietary checkout, custody of funds, a closed connector
programme, or any feature that makes direct brand discovery worse than
gateway discovery. Each of those trades the thesis for revenue.

## 11. Naming options

The entity needs a name that says *direct + verified + agent-ready*
without claiming Muse affiliation or marketplace vibes. Candidates to
trademark/domain-check (availability not verified):

- **Directline** / **Direct Line** — brand-to-agent, no middleman cut.
- **Wellknown** — after `/.well-known/`; developer-flavoured, memorable.
- **Signed & Sealed** — quotes/receipts; consumer-friendly, beauty-fit.
- **Counterparty** — the contract-layer idea; serious, B2B.
- **Open Counter** — the beauty counter, opened to agents. (Beauty-first
  name; may limit vertical expansion.)
- **Provenance** — verified origin, anti-counterfeit; prestige fit.
- **Agentfront** — storefront for agents; clear, maybe too literal.
- **Merchant Agent Protocol Gateway** as the descriptive fallback until a brand name earns
  its keep; protocol name stays neutral regardless.

Naming constraints: no "Muse" in the name (no affiliation to imply), no
"marketplace/mall/shop" (wrong model), pronounceable by a founder on a
podcast, .com or credible alternative available.

## 12. Open questions

- Which agent platform integrates first, and what registry/search API
  shape do they actually want? (Design-partner conversations with agent
  builders are as important as brand outreach.)
- Shopify app vs. direct API partnership: app-store distribution and
  review timelines vs. wholesale deal.
- Attribute schema governance: who owns beauty attribute definitions so
  search stays comparable across brands without becoming a gate?
- Pricing validation with Tier 1 founders: SaaS tolerance pre-traffic,
  % cap expectations, free-design-partner terms.
- Legal: delegation contract template, registry liability, data roles,
  claims responsibility — counsel review before first paid brand.
- When does the gateway operator's registry need independent governance
  to be credible to competing gateways and agent platforms?

## References

- Protocol: [`spec/CORE.md`](../spec/CORE.md),
  [`spec/TRUST-AND-IDENTITY.md`](../spec/TRUST-AND-IDENTITY.md),
  [`spec/PAYMENTS-AND-LIABILITY.md`](../spec/PAYMENTS-AND-LIABILITY.md),
  [`spec/DISCOVERY-AND-VERIFICATION.md`](../spec/DISCOVERY-AND-VERIFICATION.md),
  [`spec/PROFILES-AND-EXTENSIONS.md`](../spec/PROFILES-AND-EXTENSIONS.md)
- Running code: [`examples/independent-seller/`](../examples/independent-seller/README.md),
  [`registry/`](../registry/README.md),
  [`conformance/`](../conformance/README.md),
  [`adapters/pap/`](../adapters/pap/README.md),
  [`adapters/mcp/`](../adapters/mcp/README.md), [`kit/`](../kit/SKILL.md)
- Market: [`research/beauty-outreach.md`](../research/beauty-outreach.md),
  [`research/market-landscape.md`](../research/market-landscape.md),
  [`research/adoption-strategy.md`](../research/adoption-strategy.md),
  [`ROADMAP.md`](../ROADMAP.md)
