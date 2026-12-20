# Hosted Gateway — the pass-through entity

A multi-tenant prototype of the business you build *on top of* the Business
Agent Protocol: independent brands onboard once with the gateway and become
discoverable and transactable by personal agents (Muse, and any agent that
speaks BAP) — without implementing the protocol themselves, and without
selling through Amazon or any marketplace.

> **Status: prototype.** Tenant state is in-memory by default; set
> `BAP_STATE_FILE=/path/state.jsonl` for append-only JSONL persistence
> (fsynced transaction per mutation, replayed on startup — tenants,
> delegated keys, quotes, approvals/consumed, receipts, orders,
> idempotency, inventory, events and webhook log survive SIGKILL; torn
> final line truncated; file is `0600` and holds delegated private keys,
> protect like a secret; single-process only, no compaction). Simulated
> payments. It demonstrates the multi-tenant semantics end-to-end and passes
> the public conformance validator at **L4 per hosted brand**. Production
> gaps are listed honestly below.

Tenant delegated keys persist via `GATEWAY_KEY_FILE` (`0600`, generated
once; re-onboarding a domain after restart reuses its keys), with
`POST /admin/brands/:domain/rotate-key` and `/revoke-key` admin endpoints.
Unset = ephemeral dev keys. See [`docs/KEY-CUSTODY.md`](../docs/KEY-CUSTODY.md).

## Why a gateway, not a connector

A connector is Muse-side distribution: the platform builds and approves it,
the brand is a tenant. You cannot insert yourself as a pass-through
connector for arbitrary brands.

The gateway is the Shopify-pattern play instead: brands don't implement
protocols, platforms do. The brand keeps its domain, brand, customer, and
margin. The gateway provides:

- a hosted business agent (discovery, capabilities, search, binding quote,
  hash-bound approval, idempotent execute, signed receipt, status, cancel,
  dispute, support) under the brand's delegation;
- a delegated signing key per brand, so every quote/receipt is signed as
  the brand, with the gateway named as delegate;
- registry-style discovery (`GET /discover`) so agents can find hosted
  brands by capability and keyword — an entry point, never a gatekeeper:
  agents can always go straight to a brand's own well-known document;
- signed order webhooks into the brand's own systems (fulfillment, CRM,
  email), with a per-brand delivery log;
- the approval/receipt/dispute plumbing, inventory holds, and error
  taxonomy, identical for every tenant.

Pitch to a brand: *"Skip the marketplace cut and rules. Your own site,
discovered by Muse and other personal agents, you set the exact deal
terms, signed receipts protect both sides. We handle the protocol."*
Honest caveat until Muse speaks BAP natively: this is design partnership —
be first discoverable and help set the standard — not live Muse traffic.

## Architecture

```
                        ┌────────────────────────────────────────────┐
   Brand (beauty, DTC)  │              Hosted gateway                │
   ───────────────────  │                                            │
   POST /admin/brands ──┼─► tenant silo per brand:                   │
   {domain, name,       │     catalog copy · delegated Ed25519 key   │
    catalog[],          │     quotes · approvals · receipts · orders │
    webhook_url}        │     idempotency · events · webhook log     │
                        │                                            │
   order webhooks ◄─────┼─  signed order.created / order.cancelled   │
   (brand's systems)    │                                            │
                        │   GET /discover?capability=&q=             │
   Personal agent ──────┼─► GET /brands/:domain/.well-known/         │
   (Muse)               │        business-agent.json   (signed)      │
                        │   POST /brands/:domain/bap/actions/        │
                        │        search · quote · approve · execute  │
                        │        cancel · dispute · support          │
                        │   GET  .../receipts/:id · .../status/:id   │
                        └────────────────────────────────────────────┘
   Human shopper ───────► GET /brands/:domain/  (mini storefront)
```

**Delegation** (`spec/TRUST-AND-IDENTITY.md` §1.4): onboarding generates a
per-brand delegated signing key held by the gateway. The brand's signed
discovery document names the **brand's domain** as the business identity,
publishes the delegated key, and records the delegation (delegate domain,
scope, validity window) in the gateway extension. Canonical endpoint URLs
live on the brand domain (`https://<brand>/bap/...`); in production the
brand points `/.well-known/business-agent.json` and `/bap/*` at the gateway
(CNAME / reverse proxy), so agents discover the brand on its own domain.
The `/brands/:domain/` prefix is how this prototype routes tenants on one
host. **Delegation does not transfer liability** — the brand remains bound
by quotes/receipts issued under its delegation; the gateway is liable to
the brand under their contract and to agents for misrepresenting scope.

**Tenant isolation** is structural: each brand is a separate silo (catalog,
inventory, key, quotes, approvals, receipts, orders, idempotency keys,
events, webhook log). A quote issued for brand A cannot be approved or
executed at brand B; brand A's receipt is invisible at brand B; identical
SKUs in two catalogs have independent price and inventory. The test suite
probes all of these.

**Discovery** (`GET /discover?capability=product.order&q=serum`) is the
gateway's own directory of hosted brands, alphabetical, no pay-to-rank.
It is *not* independent verification: a brand should also be submitted to
a verified registry (see `../registry/`) for an expiring conformance
badge, and agents should verify the brand's discovery signature themselves
— the demo and test both do.

## Run it

```bash
cd gateway
node demo.mjs    # narrated: onboard 2 beauty brands, Muse discovers + buys
node test.mjs    # 43 checks: onboarding, discovery, purchase, isolation,
                 # wrong-hash rejection, webhooks, suspension
PORT=8792 GATEWAY_ADMIN_TOKEN=secret node server.mjs
```

Onboard a brand:

```bash
curl -X POST localhost:8792/admin/brands \
  -H 'x-admin-token: secret' -H 'content-type: application/json' -d '{
  "domain": "lumiere-skin.example.com",
  "name": "Lumière Skin",
  "webhook_url": "https://lumiere-skin.example.com/hooks/orders",
  "catalog": [
    {"sku": "vitamin-c-serum", "name": "Vitamin C Brightening Serum",
     "description": "15% stabilized vitamin C, 30ml.",
     "price_minor": 6800, "inventory": 40, "tags": ["serum", "vitamin-c"]}
  ]}'
```

Then verify the hosted brand like any BAP business:

```bash
node ../conformance/validate.mjs \
  http://127.0.0.1:8792/brands/lumiere-skin.example.com --require L4
# 27/27 checks passed — level achieved: L4
```

### API surface

| Route | Who | What |
|---|---|---|
| `POST /admin/brands` | operator | Onboard `{domain, name, catalog[], webhook_url?, …}` → tenant + delegated key |
| `GET /admin/brands` · `GET /admin/brands/:domain` | operator | List / inspect tenants (catalog, inventory, orders) |
| `GET /admin/brands/:domain/webhooks` | operator | Order webhook log (payload, status, attempts) |
| `POST /admin/brands/:domain/suspend` · `/activate` | operator | Remove / restore a brand from discovery + actions |
| `GET /discover?capability=&action_type=&profile=&q=` | agents | Registry-style directory of hosted brands |
| `GET /brands/:domain/.well-known/business-agent.json` | agents | Signed discovery (brand identity, delegated key) |
| `GET /brands/:domain/bap/capabilities` | agents | Typed capabilities (`product.order` first) |
| `POST /brands/:domain/bap/actions/search` | agents | Catalog search, no identity required |
| `POST …/quote` → `…/approve` → `…/execute` | agents | Binding signed quote → hash-bound approval → idempotent order |
| `GET …/receipts/:id` · `GET …/status/:id` | agents | Signed receipt; status + signed lifecycle events |
| `POST …/cancel` · `…/dispute` · `…/support` | agents | Refund+restock; evidence bundle; support ticket |
| `GET /brands/:domain/` | humans | Mini storefront from the same catalog |

Admin routes require `x-admin-token` when `GATEWAY_ADMIN_TOKEN` is set
(always set it outside local demos). Optional brand fields: `legal_name`,
`support_email`, `vertical_profiles` (default `["retail","beauty"]`),
`currency`, `shipping_minor`, `free_shipping_threshold_minor`,
`cancellation_policy`, `refund_policy`.

Order webhooks (`order.created`, `order.cancelled`) are signed with the
brand's delegated key, so the brand's systems can verify them against the
public key from onboarding/discovery. Every order event is logged per
brand whether or not a `webhook_url` is configured (`logged` vs
`pending`/`delivered`/`failed`).

## Production gaps

What stands between this prototype and a real gateway business:

1. **Domain-control proof before delegation.** Anyone can currently claim
   any domain. Production: DNS TXT / well-known challenge, brand
   countersignature on the delegation, KYC/legal-entity checks, and a
   signed delegation contract (liability, fees, termination, key handover).
2. **Key custody.** Ephemeral in-process keys → KMS/HSM per tenant,
   rotation/revocation per `spec/TRUST-AND-IDENTITY.md`, key-history
   retention for the dispute window, break-glass and offboarding (brand
   leaves with its identity intact — the anti-lock-in promise).
3. **Persistence & scale.** Optional single-process JSONL store
   (`BAP_STATE_FILE`) → durable per-tenant database storage with locking/
   multi-writer safety, compaction, backups and encryption at rest;
   quote-hold expiry jobs, idempotency retention, multi-region serving,
   custom-domain TLS for brand endpoints. Pending webhook deliveries are
   restored as `pending` but not redelivered on startup.
4. **Real catalog/inventory sync.** Onboarding payload → Shopify/WooCommerce
   connectors and webhooks keeping price/inventory truthful; oversell
   protection across the brand's own storefront and agent channel.
5. **Payments.** Simulated authorization → PSP integration (card wallets,
   AP2 mandates), capture/refund/chargeback evidence bound to the
   commitment hash, tax calculation/remittance, shipping-rate engines.
6. **Fulfillment loop.** Order webhook → brand fulfillment status back into
   lifecycle events (shipped/delivered), returns, address validation.
7. **Webhook reliability.** Fire-and-forget → durable queue, retries with
   backoff, dead-letter view, replay protection timestamps.
8. **Abuse & fairness.** Rate limits per agent/brand, proof-of-intent for
   scarce inventory, spam/fraud screening, suspension appeals; discovery
   ranking policy published and pay-to-rank-free.
9. **Operator surface.** Admin token → RBAC, audit log, brand self-serve
   dashboard (catalog, orders, agent-originated demand analytics — the
   data brands can't see today), billing (flat SaaS vs take-rate; take-rate
   must stay well under marketplace fees to keep the pitch honest).
10. **Trust & compliance.** Independent registry verification per brand,
    privacy/data-processing terms (pseudonymous buyers, address release
    only after approval), accessibility of approval rendering, legal review
    of liability defaults before 1.0.
11. **Agent-side adoption.** The gateway is only as valuable as the agents
    that query it: Muse native BAP support is the prize; until then, PAP
    and MCP adapters (`../adapters/`) are the bridge, and design-partner
    brands are the proof.

## Files

- `server.mjs` — the gateway (zero dependencies, Node ≥ 18)
- `demo.mjs` — narrated operator → Muse → brand demonstration
- `test.mjs` — end-to-end test (43 checks)
- `package.json` — `npm start` / `npm demo` / `npm test`
