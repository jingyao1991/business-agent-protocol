# Hosted Gateway — the pass-through entity

A multi-tenant prototype of the business you build *on top of* the Business
Agent Protocol: independent brands onboard once with the gateway and become
discoverable and transactable by personal agents (Muse, and any agent that
speaks Merchant Agent Protocol) — without implementing the protocol themselves, and without
selling through Amazon or any marketplace.

> **Status: prototype.** Tenant state is in-memory by default; set
> `MERCHANT_AGENT_PROTOCOL_STATE_FILE=/path/state.jsonl` for append-only JSONL persistence
> (fsynced transaction per mutation, replayed on startup — tenants,
> delegated keys, quotes, approvals/consumed, receipts, orders,
> idempotency, inventory, events, webhook log, PA event subscriptions
> and their deliveries, grants/audit/grant events, invalidated
> approvals and voided payment authorizations survive SIGKILL; torn
> final line truncated; file is `0600` and holds delegated private keys,
> protect like a secret; single-process only). Compaction: at
> `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES` (default 16 MiB) or
> `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS` tail records (default 10000; `0` disables
> a trigger), checked before an append and on startup, the log is
> atomically rewritten (0600 tmp + fsync + rename + directory fsync) as
> one checksummed snapshot of the full durable state (every tenant silo
> incl. delegated keys and domain-control proof, plus domain
> challenges); later records append as the tail, and snapshot+tail
> replay equals full-log replay. A crash before the rename leaves the
> old log intact; a torn/corrupt snapshot fails startup loudly. The
> snapshot contains delegated private keys and subscription secrets —
> the file stays `0600`. Honest limits: single process (state file must
> be a regular file, not a symlink), whole state held and replayed in
> memory (the snapshot is one large JSON line), no encryption at rest,
> older binaries cannot read a compacted log. Simulated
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

- a hosted Merchant Agent Protocol (discovery, capabilities, search, binding quote,
  hash-bound approval, idempotent execute, signed receipt, status, cancel,
  dispute, support) under the brand's delegation;
- a delegated signing key per brand, so every quote/receipt is signed as
  the brand, with the gateway named as delegate;
- registry-style discovery (`GET /discover`) so agents can find hosted
  brands by capability and keyword — an entry point, never a gatekeeper:
  agents can always go straight to a brand's own well-known document;
- signed order webhooks into the brand's own systems (fulfillment, CRM,
  email), with a per-brand delivery log;
- PA event subscriptions (EVENTS §4): a personal agent registers an
  endpoint per brand, proves ownership via a signed challenge, and
  receives that brand's signed lifecycle events for its own approvals;
- standing consent grants: a user (via their personal agent) issues a
  scoped, expiring, revocable grant per brand — scopes, capabilities,
  data fields, cumulative spending cap, purpose — and revoking it
  cascades to bound subscriptions, pending approvals, and uncaptured
  payment authorizations, with signed events and an audit log;
- the approval/receipt/dispute plumbing, inventory holds, and error
  taxonomy, identical for every tenant.

Pitch to a brand: *"Skip the marketplace cut and rules. Your own site,
discovered by Muse and other personal agents, you set the exact deal
terms, signed receipts protect both sides. We handle the protocol."*
Honest caveat until Muse speaks Merchant Agent Protocol natively: this is design partnership —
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
   PA event subs  ◄─────┼─  signed lifecycle events (EVENTS §4)       │
   (agent endpoint)     │                                            │
                        │   GET /discover?capability=&q=             │
   Personal agent ──────┼─► GET /brands/:domain/.well-known/         │
   (Muse)               │        merchant-agent-protocol.json   (signed)      │
                        │   POST /brands/:domain/merchant-agent-protocol/actions/        │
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
live on the brand domain (`https://<brand>/merchant-agent-protocol/...`); in production the
brand points `/.well-known/merchant-agent-protocol.json` and `/merchant-agent-protocol/*` at the gateway
(CNAME / reverse proxy), so agents discover the brand on its own domain.
The `/brands/:domain/` prefix is how this prototype routes tenants on one
host. **Delegation does not transfer liability** — the brand remains bound
by quotes/receipts issued under its delegation; the gateway is liable to
the brand under their contract and to agents for misrepresenting scope.

**Tenant isolation** is structural: each brand is a separate silo (catalog,
inventory, key, quotes, approvals, receipts, orders, idempotency keys,
events, webhook log, event subscriptions/deliveries, grants/audit).
A quote issued for brand A cannot be approved or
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
node domain-control.test.mjs
                 # 44 checks: production domain proof (DNS TXT + well-known),
                 # dev-mode gate, replay/expiry/attempts, restart, migration
node outbound.test.mjs
                 # 84 checks: webhook SSRF guard (https/public-DNS/pinned/
                 # no-redirect, mock resolver) + per-endpoint rate limiting
PORT=8792 GATEWAY_ADMIN_TOKEN=secret node server.mjs
```

Production is the default: onboarding requires domain-control proof
(`docs/GATEWAY.md` §4.8). Issue a challenge, publish the token, verify,
then onboard with the challenge id:

```bash
# 1. Issue (token shown once; only its hash is stored)
curl -X POST localhost:8792/admin/domain-challenges \
  -H 'x-admin-token: <admin-token>' -H 'content-type: application/json' \
  -d '{"domain":"brand.example","method":"dns_txt"}'
#    -> publish TXT _merchant-agent-protocol-challenge.brand.example =
#       merchant-agent-protocol-domain-verification=<token>
#       (or method well_known: serve that value at
#        https://brand.example/.well-known/merchant-agent-protocol-challenge.txt)
# 2. Verify
curl -X POST localhost:8792/admin/domain-challenges/<challenge_id>/verify \
  -H 'x-admin-token: <admin-token>' -H 'content-type: application/json' -d '{}'
# 3. Onboard with "domain_challenge_id":"<challenge_id>" (consumed atomically)
```

Local demos/fixtures with fictional domains use the explicit bypass
`GATEWAY_DEV_MODE=1` (refused under `NODE_ENV=production`; dev tenants are
marked unverified and carry no verification claim). Tests inject evidence
via the mock resolver (`GATEWAY_DOMAIN_VERIFICATION_MOCK=1` +
`GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE`, re-read per verification; also
refused under `NODE_ENV=production`).

Onboard a brand (production shape; add the verified challenge id):

```bash
curl -X POST localhost:8792/admin/brands \
  -H 'x-admin-token: secret' -H 'content-type: application/json' -d '{
  "domain": "lumiere-skin.example.com",
  "domain_challenge_id": "<verified-challenge-id>",
  "name": "Lumière Skin",
  "webhook_url": "https://lumiere-skin.example.com/hooks/orders",
  "catalog": [
    {"sku": "vitamin-c-serum", "name": "Vitamin C Brightening Serum",
     "description": "15% stabilized vitamin C, 30ml.",
     "price_minor": 6800, "inventory": 40, "tags": ["serum", "vitamin-c"]}
  ]}'
```

Then verify the hosted brand like any Merchant Agent Protocol business:

```bash
node ../conformance/validate.mjs \
  http://127.0.0.1:8792/brands/lumiere-skin.example.com --require L4
# 27/27 checks passed — level achieved: L4
```

### API surface

| Route | Who | What |
|---|---|---|
| `POST /admin/domain-challenges` | operator | Issue domain-control challenge `{domain, method: dns_txt\|well_known}` → token (once) + publish instructions |
| `POST /admin/domain-challenges/:id/verify` | operator | Resolve DNS TXT / fetch well-known file; mark verified (or attach to existing unverified tenant) |
| `POST /admin/brands` | operator | Onboard `{domain, domain_challenge_id, name, catalog[], webhook_url?, …}` → tenant + delegated key (challenge consumed; proof required outside explicit dev mode) |
| `GET /admin/brands` · `GET /admin/brands/:domain` | operator | List / inspect tenants (catalog, inventory, orders) |
| `GET /admin/brands/:domain/webhooks` | operator | Order webhook log (payload, status, attempts, history) |
| `GET /admin/brands/:domain/webhooks/dead-letter` | operator | Dead-lettered webhooks awaiting redrive |
| `POST /admin/brands/:domain/webhooks/:event_id/redrive` | operator | Redrive a dead-lettered webhook (fresh attempt budget) |
| `POST /admin/brands/:domain/suspend` · `/activate` | operator | Remove / restore a brand from discovery + actions |
| `GET /discover?capability=&action_type=&profile=&q=` | agents | Registry-style directory of hosted brands |
| `GET /brands/:domain/.well-known/merchant-agent-protocol.json` | agents | Signed discovery (brand identity, delegated key) |
| `GET /brands/:domain/merchant-agent-protocol/capabilities` | agents | Typed capabilities (`product.order` first) |
| `POST /brands/:domain/merchant-agent-protocol/actions/search` | agents | Catalog search, no identity required |
| `POST …/quote` → `…/approve` → `…/execute` | agents | Binding signed quote → hash-bound approval → idempotent order |
| `GET …/receipts/:id` · `GET …/status/:id` | agents | Signed receipt; status + signed lifecycle events + `last_sequence` |
| `GET /brands/:domain/merchant-agent-protocol/events?subject=receipt:<id>` | agents | Event replay (§8), tenant-isolated. Event replay (EVENTS §8): `GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N` or `?since=<RFC3339>`, cursor pagination, 30-day retention (`policies.event_retention_days`) with explicit gap reporting and dedup guidance. Set `MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` to require bearer + `events.read` scope; without it, subject replay uses the receipt-ID capability and cross-subject `since` fails closed. |
| `POST …/cancel` · `…/dispute` · `…/support` | agents | Refund+restock; evidence bundle; support ticket |
| `POST /brands/:domain/merchant-agent-protocol/events/subscriptions` | agents | Register a PA event subscription (EVENTS §4): signed registration, synchronous ownership challenge, `201` + one-time `management_token` |
| `GET /brands/:domain/merchant-agent-protocol/events/subscriptions?subscriber_id=&platform=` | agents | List the subscriber's subscriptions (Bearer management token of any of them, this tenant) with delivery counts |
| `POST …/events/subscriptions/:id/renew` · `DELETE …/events/subscriptions/:id` | agents | Renew (re-challenge if expired) / delete a subscription (Bearer management token) |
| `POST /brands/:domain/merchant-agent-protocol/grants` | agents | Issue a standing consent grant (signed like subscription registration) → `201 {grant, management_token}` |
| `GET /brands/:domain/merchant-agent-protocol/grants?grantor_id=&platform=` | agents | List the grantor's grants in this tenant (Bearer management token of any of them) |
| `POST …/merchant-agent-protocol/grants/:id/revoke` · `DELETE …/merchant-agent-protocol/grants/:id/revoke` | agents | Revoke a grant + cascade (Bearer management token, optional `{reason}`, idempotent) |
| `GET …/merchant-agent-protocol/grants/:id/audit` | agents | Grant audit log (Bearer management token) |
| `GET /brands/:domain/` | humans | Mini storefront from the same catalog |

Admin routes require `x-admin-token`; `GATEWAY_ADMIN_TOKEN` is mandatory
outside explicit `GATEWAY_DEV_MODE=1`. Optional brand fields: `legal_name`,
`support_email`, `vertical_profiles` (default `["retail","beauty"]`),
`currency`, `shipping_minor`, `free_shipping_threshold_minor`,
`cancellation_policy`, `refund_policy`.

Order webhooks (`order.created`, `order.cancelled`) are signed with the
brand's delegated key, so the brand's systems can verify them against the
public key from onboarding/discovery. Every order event is logged per
brand whether or not a `webhook_url` is configured (`logged` vs
`pending`/`delivered`/`dead_letter`).

Delivery follows `spec/EVENTS-AND-LIFECYCLE.md` §5: at-least-once, retry
with backoff + jitter (default schedule 1m, 5m, 30m, 2h, 6h, 24h, then
daily ×2 — >72h before giving up), `429` + `Retry-After` honoured as a
floor, 10s attempt timeout, byte-identical signed payload on every retry
(receivers dedup by `event_id`; `Merchant-Agent-Protocol-Event-Id`/`Merchant-Agent-Protocol-Event-Type`/
`Merchant-Agent-Protocol-Signature` headers mirror the envelope). After max attempts the entry
is **dead-lettered** — parked in the log with full attempt history, listed
at `GET …/webhooks/dead-letter`, and redrivable via
`POST …/webhooks/:event_id/redrive` — never silently dropped. With
`MERCHANT_AGENT_PROTOCOL_STATE_FILE`, attempt state persists per attempt and pending retries
are rescheduled on startup (overdue ones fire immediately); dead-lettered
entries stay parked across restart. Tuning: `GATEWAY_WEBHOOK_RETRY_DELAYS_MS`
(comma list), `GATEWAY_WEBHOOK_MAX_ATTEMPTS`, `GATEWAY_WEBHOOK_TIMEOUT_MS`,
`GATEWAY_WEBHOOK_JITTER_RATIO`. Proven by
`conformance/webhook-retry.mjs` (18 checks, CI). Note this is the
gateway→brand order webhook; PA-facing subscriptions are the separate
engine below — the two share neither timers, retry state, nor rate
limiter, and a failing PA endpoint never blocks or fails execute/cancel.

**PA event subscriptions** (`spec/EVENTS-AND-LIFECYCLE.md` §4, per brand
at `/brands/:domain/merchant-agent-protocol/events/subscriptions`, advertised as
`endpoints.webhooks` in the brand's discovery document): registration is
signed like an approval (agent key in the reference extension, canonical
body, signed `requested_at` ±5 min (cycle 21; `signature.signed_at`
advisory only), single-use nonce per tenant), scoped
(`events.read` required, `receipts.read` optional, nothing else),
pattern-filtered (`*`, `<namespace>.*`, or exact type in the
quote/approval/execution/receipt/cancellation/order/business
namespaces), and optionally subject-filtered to receipts whose approval
names this subscriber and was signed by the registration key — delivery
matching applies that same approval binding, so a subscription only ever
observes its own approver's subjects in that tenant, with no
pre-activation backfill. The pending subscription is persisted first,
then ownership is proven synchronously: a signed
`business.subscription_challenge` event whose nonce the endpoint must
echo exactly in a 2xx JSON body (`{challenge_nonce}` or `{nonce}`,
16 KiB cap, no redirects, `MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS`, default 5s);
failure persists `challenge_failed`, returns `422
merchant-agent-protocol.policy.subscription_challenge_failed`, and never delivers. Success
returns `201` with a `management_token` shown once (only its SHA-256
hash is stored) for list/renew/delete; subscriptions expire (default
30 days, max 90), renewal of an expired subscription re-challenges
before delivery resumes, and deletion tombstones + cancels timers.
Delivery POSTs the signed lifecycle envelope as-is with
`Merchant-Agent-Protocol-Event-Id`/`Merchant-Agent-Protocol-Event-Type`/`Merchant-Agent-Protocol-Signature`/`Merchant-Agent-Protocol-Subscription-Id`
(plus `Merchant-Agent-Protocol-Subscription-Secret` when registered), retries on the §5
schedule (`MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS` comma list,
`MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS` default 10s, `429` + `Retry-After` as a
floor), then dead-letters; entries and outcomes persist in the state
log, pending deliveries resume on startup, and a startup scan recreates
deliveries for post-activation events that lack a record (crash between
commit and delivery record) without backfilling earlier or
expired-gap events. Suspended/unverified tenants gate these routes
exactly like the action routes.

**Grants + revocation cascade** (per brand at `/brands/:domain/merchant-agent-protocol/grants`,
advertised as `endpoints.grants` in the brand's discovery document, with
`orders.read` and `payments.authorize` in `scopes_supported`): issuance is
signed like event-subscription registration (agent key in the reference
extension, canonical body, signed `requested_at` ±5 min (cycle 21),
single-use nonce per
tenant + grantor + agent key). The signed grant document
(`schemas/grant.schema.json`, re-signed with current status/usage on every
read) bounds standing permission — scopes (subset of `orders.read`,
`orders.create`, `orders.cancel`, `messages.send`, `events.read`,
`receipts.read`, `payments.authorize`), `capability_ids` (subset of the
brand's capabilities; empty = all scope-covered), `data_fields`, a
cumulative `spending_cap` (required with `payments.authorize`), `purpose`,
and expiry (default 30 days, max 90; `expired` is computed, renewal is a
new grant). A grant never replaces hash-bound per-transaction approval:
an approval (and/or its `payment_authorization`) may name `grant_id` —
the two must match when either is present — and is then enforced against
the grant in that tenant: active/unexpired (`403 grant_revoked` /
`410 grant_expired`), grantor = approver, same agent key, capability
covered, required scopes covered (else `403 grant_scope_exceeded`),
consented data fields within the grant, `payments.authorize` for payment,
and the spending cap as `cap − spent (executed bound approvals, at quote
price) − reserved (pending bound approvals, at quote price)`, with the
payment `amount_cap` never above the spending cap (else
`403 grant_spending_cap_exceeded`). Execute re-checks the grant;
idempotent replay of an already-executed order still returns first.
PA event subscriptions may also bind `grant_id` (active grant,
subscriber = grantor, same agent key, subscription scopes a subset),
re-checked on renew, and delivery requires the bound grant to still be
active/unexpired. Revocation (`POST`/`DELETE …/grants/:id/revoke`,
Bearer management token, optional `{reason}`, idempotent — a second
revoke returns the recorded cascade) is one atomic state record: bound
PA subscriptions are deleted and their timers cancelled, their pending
deliveries cancelled (`last_error: grant_revoked`), pending bound
approvals invalidated (execute then fails `403 approval_invalidated`;
the quote may be superseded by a fresh approval), and those approvals'
uncaptured payment authorizations voided (reuse fails
`402 payment_authorization_voided`). Signed `business.grant_issued` /
`business.grant_revoked` / `business.grant_cascade_completed` events
(subject `{business, grant_id}`, global tenant sequence, hash-chained
per grant) replay via `GET …/merchant-agent-protocol/events?subject=grant:<id>` with the
grant's Bearer token or the events auth, and are included in cross-subject
`since` replay; the persisted audit log is at `GET …/grants/:id/audit`.
**Brand order webhooks are not grant-bound:** the tenant `webhook_url`
is brand-configured infrastructure, so revocation never stops order
webhooks into the brand's own systems — only PA event subscriptions
cascade. Grants, audit, grant events, invalidations, and voids persist
in the state log (`grant_issued` / atomic `grant_revoked` records);
pre-grant state files replay unchanged.

**Outbound SSRF guard + fairness** (`outbound.mjs`, EVENTS §4.1/§5):
`webhook_url` is attacker-controlled input, so production onboarding
requires https on port 443, no embedded credentials, a public DNS name
or public IP literal (obfuscated IPv4 and v4-mapped IPv6 forms are
normalized before classification), and DNS answers that are *all*
public — private/loopback/link-local (incl. `169.254.169.254`
metadata)/CGNAT/multicast/reserved answers reject the URL with
`400 merchant-agent-protocol.validation.invalid_webhook_url` (stable `code` in
`field_errors`), before the domain-control challenge is consumed.
Every delivery attempt re-resolves and re-checks, pins the socket to
the validated addresses (TLS SNI/certificate still verified against
the hostname, no connection pooling, no DNS-rebinding window), and
never follows redirects — a 3xx is a failed attempt, and an endpoint
that rebinds to a private address after onboarding is blocked as
`ssrf_blocked: …` without ever connecting. Deliveries are rate-limited
per endpoint (token bucket + concurrency cap, keyed by endpoint and by
tenant+endpoint so a shared receiver can't be flooded and one tenant
can't starve others; defaults 60/min sustained, burst 10, 4 concurrent;
`GATEWAY_WEBHOOK_RATE_LIMIT`, `GATEWAY_WEBHOOK_RATE_WINDOW_MS`,
`GATEWAY_WEBHOOK_RATE_BURST`,
`GATEWAY_WEBHOOK_MAX_CONCURRENT_PER_ENDPOINT`). Deferral reschedules
without consuming a retry attempt (`deferrals`/`deferral_reason` in the
webhook log; deferral state is in-memory only, never appended to the
state file — cycle 22 disk-fill bound). Explicit `GATEWAY_DEV_MODE=1` relaxes scheme/port/address
rules for local `http://127.0.0.1:<port>` fixtures only; redirect
refusal and rate limiting still apply. Tests inject DNS via
`GATEWAY_OUTBOUND_DNS_MOCK=1` + `GATEWAY_OUTBOUND_DNS_MOCK_FILE`
(`{"hooks.example.com": ["93.184.216.34"]}`, re-read per resolution so
rebinding can be simulated; refused under `NODE_ENV=production`).
Proven by `outbound.test.mjs` (84 checks, CI). PA subscription endpoints
(EVENTS §4) share this public-address policy, DNS mock, pinned-socket
delivery, redirect refusal, and per-endpoint rate limiting, with their
contract shape instead of the brand-webhook one: https on port 443 with
a public hostname, no credentials/fragment, private/reserved/loopback
literals and DNS answers rejected as `400
merchant-agent-protocol.validation.invalid_endpoint`, re-resolved, re-checked, and
socket-pinned before the challenge and every delivery attempt. Loopback
http endpoints require explicit dev mode (`GATEWAY_DEV_MODE=1` or
`MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1`, refused under `NODE_ENV=production`),
and challenges are rate-limited per endpoint and per agent. Inbound
requests are token-bucket rate-limited per IP by route class
(read/quote/write/admin-writes) and per agent for signed writes, with
per-tenant live-quote/retained-state caps and TTL eviction, all
env-tunable (`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_*`, `MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES*`,
`MERCHANT_AGENT_PROTOCOL_STATE_MAX_*`, `MERCHANT_AGENT_PROTOCOL_*_RETENTION_MS`; see
`docs/reviews/cycle-4-track-a.md`).

## Production gaps

What stands between this prototype and a real gateway business:

1. **Delegation authority beyond domain control.** DNS TXT / well-known
   challenge proof is implemented (production default, §4.8 of
   `docs/GATEWAY.md`); still missing: brand countersignature on the
   delegation, KYC/legal-entity and trademark checks, a signed delegation
   contract (liability, fees, termination, key handover), challenge
   issuance rate limits/audit and reverify-by alerting. (IP-pinned
   well-known fetching landed in cycle 22.)
2. **Key custody.** Ephemeral in-process keys → KMS/HSM per tenant,
   rotation/revocation per `spec/TRUST-AND-IDENTITY.md`, key-history
   retention for the dispute window, break-glass and offboarding (brand
   leaves with its identity intact — the anti-lock-in promise).
3. **Persistence & scale.** Optional single-process JSONL store
   (`MERCHANT_AGENT_PROTOCOL_STATE_FILE`, with snapshot compaction) → durable per-tenant
   database storage with locking/multi-writer safety, backups and
   encryption at rest;
   quote-hold expiry jobs, idempotency retention, multi-region serving,
   custom-domain TLS for brand endpoints. (Pending webhook retries do
   resume on startup from the state file; see webhook delivery above.)
4. **Real catalog/inventory sync.** Onboarding payload → Shopify/WooCommerce
   connectors and webhooks keeping price/inventory truthful; oversell
   protection across the brand's own storefront and agent channel.
5. **Payments.** Simulated authorization → PSP integration (card wallets,
   AP2 mandates), capture/refund/chargeback evidence bound to the
   commitment hash, tax calculation/remittance, shipping-rate engines.
6. **Fulfillment loop.** Order webhook → brand fulfillment status back into
   lifecycle events (shipped/delivered), returns, address validation.
7. **Webhook reliability.** Retry/backoff/DLQ/redrive/restart-resume,
   SSRF guard (https/public-DNS/pinned/no-redirect), per-endpoint rate
   limiting, and PA subscription registration/challenge/delivery
   (EVENTS §4) are implemented (above); production still needs a
   durable multi-process queue (rate-limit buckets are process-local),
   egress firewalling as defence-in-depth, a redrive/operator surface
   for dead-lettered subscription deliveries, and challenge-issuance
   rate limits.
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
    that query it: Muse native Merchant Agent Protocol support is the prize; until then, PAP
    and MCP adapters (`../adapters/`) are the bridge, and design-partner
    brands are the proof.

## Files

- `server.mjs` — the gateway (zero dependencies, Node ≥ 18)
- `outbound.mjs` — SSRF guard + per-endpoint rate limiter for callbacks
- `outbound.test.mjs` — outbound guard test (84 checks, mock resolver)
- `demo.mjs` — narrated operator → Muse → brand demonstration
- `test.mjs` — end-to-end test (43 checks, explicit dev mode fixtures)
- `domain-control.test.mjs` — domain-control proof test (44 checks, production mode + mock resolver)
- `package.json` — `npm start` / `npm demo` / `npm test`

## Secure defaults (cycle-17)

Environment is posture, not just a discovery declaration
(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=test|production`, gateway-wide;
`NODE_ENV=production` defaults to production). Test accepts only sandbox
payment tokens (`tok_test_*`/`tok_sandbox_*`); production refuses them.
Production implies authenticated receipt/status reads and platform-bound
signer authority (setting either `MERCHANT_AGENT_PROTOCOL_REQUIRE_*` flag
to `0` refuses startup), refuses `GATEWAY_DEV_MODE` and the mock domain
resolver, and requires `MERCHANT_AGENT_PROTOCOL_STATE_FILE`,
`GATEWAY_KEY_FILE` (persistent tenant keys), `GATEWAY_ADMIN_TOKEN`,
`MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE`, and
`MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` — startup fails naming whatever is
missing. The server binds `127.0.0.1` unless `HOST` is explicitly set
(`HOST=0.0.0.0` opts into network exposure; production still belongs
behind a TLS reverse proxy). Signed writes must pass per-(IP+agent-key),
per-agent, and per-IP-across-all-keys token buckets, so rotating free
keypairs from one address cannot multiply the allowance
(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_*` / `_SIGNED_IP_*`).
Proven by `conformance/cycle17-secure-defaults.mjs`. Per-tenant
environment (review R9) remains a residual: one declaration covers every
brand on this gateway.
