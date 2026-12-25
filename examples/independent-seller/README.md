# Maren & Oak — an independent seller on the Merchant Agent Protocol

A real, runnable example of the thing Merchant Agent Protocol exists for:

> Maren makes handmade ceramics. She does **not** want to sell on Amazon —
> no marketplace cut, no race-to-the-bottom listing, no renting her own
> customers back. She has her own website. Behind that website sits her
> **Merchant Agent Protocol**: software that speaks for the shop. When a customer
> tells their personal agent (e.g. Muse) *"find me a handmade stoneware mug
> under $50"*, Muse can discover Maren & Oak directly, search her live
> inventory, get a signed binding quote, show the customer the exact total,
> and — only after the customer approves that exact deal — place the order.
> No connector to build, no website to scrape, no browser to drive, and no
> marketplace in between.

One zero-dependency Node process serves both audiences from **one catalog
and one inventory**:

| Audience | Surface | What they get |
|---|---|---|
| Humans | `GET /` ([`storefront.html`](storefront.html)) | The shop window: products, prices, live availability |
| Personal agents | `GET /.well-known/merchant-agent-protocol.json` | Signed discovery: identity, keys, endpoints, policies |
| Personal agents | `GET /merchant-agent-protocol/capabilities` | Typed capabilities with input/output schemas |
| Personal agents | `POST /merchant-agent-protocol/actions/search` | `product.search` — live catalog search, no identity required |
| Personal agents | `POST /merchant-agent-protocol/actions/quote` | `product.order` — signed binding quote, inventory held |
| Personal agents | `POST /merchant-agent-protocol/actions/approve` | User approval bound to the quote's commitment hash |
| Personal agents | `POST /merchant-agent-protocol/actions/execute` | Idempotent order placement, signed receipt |
| Personal agents | `GET /merchant-agent-protocol/actions/status/:receiptId` | Fulfillment status + signed lifecycle events + `last_sequence` |
| Personal agents | `GET /merchant-agent-protocol/events?subject=receipt:<id>` | Event replay (EVENTS §8): `GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N`, `?subject=grant:<id>` (grant management token, or events-token auth), or `?since=<RFC3339>` (cross-subject, includes grant lifecycle events), cursor pagination, 30-day retention (`policies.event_retention_days`) with explicit gap reporting and dedup guidance. Set `MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` to require bearer + `events.read` scope; without it, receipt replay uses the receipt-ID capability and cross-subject `since` fails closed. |
| Personal agents | `POST /merchant-agent-protocol/events/subscriptions` | PA event subscription (EVENTS §4): signed registration (agent key, signed `requested_at` ±5m freshness — `signature.signed_at` advisory only, cycle 21 — `events.read` scope, optional `grant_id` binding), endpoint ownership challenge, then signed lifecycle webhooks with retry/backoff, 429/Retry-After, dead-lettering and restart resume. `GET` lists, `POST …/:id/renew` extends (re-challenge after expiry, bound grant re-checked), `DELETE …/:id` removes — management via the bearer token returned once at registration. Advertised as `endpoints.webhooks` in discovery. |
| Personal agents | `POST /merchant-agent-protocol/grants` | Scoped grant: signed issuance (agent key, signed `requested_at` ±5m, like a subscription) of standing consent — scopes (`orders.read/create/cancel`, `messages.send`, `events.read`, `receipts.read`, `payments.authorize`), optional capability restriction, data fields, spending cap (required with `payments.authorize`), purpose, expiry (default 30 days, max 90). Returns the business-signed grant document (with live spent/reserved/remaining usage) plus a management token shown once. `GET /merchant-agent-protocol/grants?grantor_id=&platform=` lists a grantor's grants with any of their management tokens; `GET /merchant-agent-protocol/grants/:id/audit` returns the audit trail. Advertised as `endpoints.grants` in discovery. |
| Personal agents | `POST /merchant-agent-protocol/grants/:id/revoke` | Revoke a grant (`DELETE /merchant-agent-protocol/grants/:id` too; optional `{reason}`, idempotent) and cascade: bound subscriptions are deleted, their pending deliveries cancelled, pending bound approvals invalidated, and those approvals' payment authorizations voided — one atomic, audited transaction emitting signed `business.grant_revoked` / `business.grant_cascade_completed` events. Approvals and payment authorizations bind via `grant_id` (both must match) and are validated against the grant's scopes, capabilities, data fields, and spending cap at approve time and re-checked at execute time. |
| Personal agents | `POST /merchant-agent-protocol/actions/cancel` | Cancel before shipment, full refund, restock |
| Personal agents | `POST /merchant-agent-protocol/actions/support` | `shop.support` — talk to the studio's agent; Maren can join |
| Personal agents | `POST /merchant-agent-protocol/actions/dispute` | Evidence bundle (discovery, quote, approval, receipt, events) |

Because the storefront and the Merchant Agent Protocol read the same inventory, a
piece sold to a person disappears for agents and vice versa. There is no
marketplace feed to keep in sync — the website *is* the integration.

## Run it

```bash
cd examples/independent-seller

node server.mjs          # shop + Merchant Agent Protocol on http://127.0.0.1:8791
# in another terminal:
node agent-client.mjs    # simulated Muse: discover -> search -> quote -> approve -> execute
node test.mjs            # end-to-end test (36 checks), spawns its own server
```

Then open <http://127.0.0.1:8791/> for the human storefront, and
<http://127.0.0.1:8791/.well-known/merchant-agent-protocol.json> for what an agent sees.

Verify it like a skeptic — the repo's independent conformance validator and
live schema checker both pass against this example:

```bash
node ../../conformance/validate.mjs http://127.0.0.1:8791 --require L4   # 27/27, L4
python3 ../../tools/validate_live.py http://127.0.0.1:8791               # 38/38
```

## The demonstration, step by step

`agent-client.mjs` plays the personal agent. Condensed from a real run:

```text
1. Discover the seller (no connector, no marketplace listing)
  ✓ signed discovery verifies — Maren & Oak (marenandoak.example.com), conformance L4
2. Read typed capabilities
  capabilities: product.order (order), product.search (search),
                order.cancel (cancel), order.status (support), shop.support (support)
3. Search the live catalog for "mug" (no identity shared)
  - Speckled Stoneware Mug — $42.00, 24 available
4. Request a binding quote (price + shipping + tax fixed, inventory held)
  ✓ quote signature verifies
  ✓ commitment_hash recomputes from the quote
  1 × Speckled Stoneware Mug: $42.00
  1 × Shipping (standard): $9.00
  1 × Sales tax (CA 8.63%): $3.62
  total $54.62, held until …
5. User approves the exact deal on the PA surface (simulated)
  ┌ Approve purchase from Maren & Oak?
  │ 1 × Speckled Stoneware Mug — $54.62 total including shipping and CA tax. …
  │ Free cancellation with a full refund until the order ships …
  └ [Approve $54.62]  [Decline]
  ✓ approval recorded, bound to the commitment hash (single-use)
6. Execute idempotently; shipping address released only now, after approval
  ✓ signed receipt: order MO-…, charged $54.62
7. Follow up by receipt
  status: completed (processing), ships by …, events:
  quote.issued -> approval.recorded -> execution.completed -> receipt.issued
```

## How the pieces map to the protocol

- **Discovery, not a listing.** Muse finds the shop the way it finds any Merchant Agent Protocol
  business: the signed document at `/.well-known/merchant-agent-protocol.json`
  (identity anchored in domain + Ed25519 key), optionally via a
  [verified registry](../../registry/README.md) listing whose badge is
  earned by passing the conformance validator and expires unless re-proven.
  Maren never applied to a marketplace or paid for placement.
- **Search is free and anonymous.** `product.search` needs no identity and
  returns live availability — including honest sold-outs (the one-of-one
  wood-fired vase). Discovery data is the catalog itself, not an ad.
- **The quote is the contract.** `product.order` returns a signed, binding
  quote: line items for goods, shipping (free standard over $150), and
  destination tax; exact total; cancellation/refund terms; a 15-minute
  inventory hold so the last teapot can't be sold twice while the customer
  decides. Its `commitment_hash` is what the user approves.
- **Approval is bound to the deal.** The personal agent presents the quote's
  own summary and terms; the user's approval signs the commitment hash,
  single-use, with a payment authorization capped at the quote total.
  Approval for a different total — even by a cent — is rejected
  (`merchant-agent-protocol.consent.commitment_hash_mismatch`). Conversation with
  `shop.support` can advise, but can never expand consent: any change is a
  new quote → approve → execute cycle.
- **Payment plans without open-ended authorization.** `payment_plan: "full"`
  charges on execute; `"deposit"` charges 30% on execute and the balance on
  fulfillment (`deposit_then_balance`) — but the authorized cap is always
  the quote total, never more.
- **Data minimization.** Search shares nothing; quoting shares only a
  destination region (for tax); the shipping address is released by the
  personal agent only after approval, and the buyer is a pseudonymous ID,
  not a raw identity handed to every shop they browse.
- **Receipts and follow-up.** Execution is idempotent (retries can't
  double-charge or double-decrement) and returns a signed receipt.
  Status, cancel-with-refund-and-restock, support, and dispute evidence all
  reference that receipt. Lifecycle events are signed and hash-chained.
- **Event subscriptions, not polling-only.** A personal agent registers a
  webhook endpoint with a signed request (same agent key as its approvals,
  `events.read` scope, optional per-receipt subject filter); the shop
  challenges the endpoint to echo a nonce before activating, and only ever
  delivers events about receipts whose approver + agent key match the
  subscriber. Endpoints must be HTTPS on port 443 with a public hostname
  and must not resolve to private/reserved/loopback addresses;
  challenge/delivery sockets are pinned to the validated addresses (no
  DNS-rebinding TOCTOU, no redirects), loopback http requires the dev
  opt-in `MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1` (refused in production), and
  challenges are rate-limited per endpoint and per agent. Inbound
  requests are token-bucket rate-limited per IP by route class and per
  agent for signed writes, with live-quote/retained-state caps and TTL
  eviction, all env-tunable (`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_*`, `MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES*`,
  `MERCHANT_AGENT_PROTOCOL_STATE_MAX_*`, `MERCHANT_AGENT_PROTOCOL_*_RETENTION_MS`; see
  `docs/reviews/cycle-4-track-a.md`). Delivery is at-least-once with
  persisted attempt state; subscriptions expire (≤90 days, renewable) and
  the management token is stored only as a hash. Tune with
  `MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS`, `MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS`, and
  `MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS` (comma-separated retry delays).
- **Grants are standing consent with a kill switch.** A user can grant
  their agent scoped, capped, expiring permission up front (`POST
  /merchant-agent-protocol/grants`, signed by the agent key, nonce replay-protected per
  grantor + agent key) instead of approving from scratch every time:
  scopes, an optional capability list, the exact data fields that may be
  released, and a spending cap that bound approvals reserve against and
  executions spend from (`usage` on the signed grant document shows
  spent/reserved/remaining). Approvals, payment authorizations, and
  subscriptions bind to a grant with `grant_id`; anything beyond the
  grant — capability, required scopes, data fields, cap, another
  grantor, another agent key — is refused (`grant_scope_exceeded`,
  `grant_spending_cap_exceeded`, …), and execute/renew/delivery re-check
  that the grant is still active. Revoking (`POST /merchant-agent-protocol/grants/:id/revoke`
  or `DELETE`, management token, idempotent) cascades in one audited
  transaction: bound subscriptions stop, their pending deliveries are
  cancelled, pending bound approvals are invalidated (a fresh approval
  may supersede one on a still-valid quote), and their payment
  authorizations are voided so they can never be reused. Every step is
  in `GET /merchant-agent-protocol/grants/:id/audit` and in the signed, hash-chained
  `business.grant_issued` / `business.grant_revoked` /
  `business.grant_cascade_completed` events (replayable via
  `GET /merchant-agent-protocol/events?subject=grant:<id>`).
- **Sold out is a first-class answer.** Quoting more than available —
  counting units held by other live quotes — returns
  `merchant-agent-protocol.capacity.insufficient_inventory` with the available count, so an
  agent can tell its user the truth instead of failing at checkout.

## Files

- [`server.mjs`](server.mjs) — the shop: storefront, catalog, inventory,
  and the Merchant Agent Protocol Merchant Agent Protocol. Zero dependencies, Node ≥ 18.
- [`storefront.html`](storefront.html) — human shop window; renders the same
  `/api/products` data agents search, and advertises the discovery document.
- [`agent-client.mjs`](agent-client.mjs) — simulated personal agent (Muse's
  side of the conversation), verifying every signature it receives.
- [`test.mjs`](test.mjs) — 36 end-to-end checks: storefront, discovery,
  search, quote math/hold/hash, wrong-hash rejection, execute/idempotency,
  status/support/dispute, cancel/refund/restock, deposit plan, sold-out.

## What a production version adds

This example is deliberately small — simulated payment authorization — so
the protocol semantics stay visible. State is in-memory by default; set
`MERCHANT_AGENT_PROTOCOL_STATE_FILE=/path/state.jsonl` for append-only JSONL persistence
(fsynced transaction per mutation, replayed on startup: quotes/holds,
approvals/consumed, receipts, orders, idempotency, inventory, events,
event subscriptions/deliveries — pending webhook deliveries resume, and a
scan re-enqueues post-activation events that have no delivery record —
and grants, including each revocation cascade as a single atomic record
(stopped subscriptions, cancelled deliveries, invalidated approvals,
voided payment authorizations, audit, grant events); pre-grant state
files replay unchanged. All of it survives SIGKILL; torn final line
truncated). The file holds the signing
key (`0600` — protect like a secret). Compaction: at
`MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES` (default 16 MiB) or `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS`
tail records (default 10000; `0` disables a trigger), checked before an
append and on startup, the log is atomically rewritten (0600 tmp + fsync
+ rename + directory fsync) as meta + one checksummed snapshot of the
full durable state (inventory included); later records append as the
tail, and snapshot+tail replay equals full-log replay. A crash before
the rename leaves the old log intact; a torn/corrupt snapshot fails
startup loudly. The snapshot contains the signing key and subscription
secrets — the file stays `0600`. Limits: single process (state file must
be a regular file, not a symlink), whole state held and replayed in
memory (the snapshot is one large JSON line), no encryption at rest, and
older binaries cannot read a compacted log. Signing keys
already persist via `MERCHANT_AGENT_PROTOCOL_KEY_FILE` / `MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` (rotation per
[`docs/KEY-CUSTODY.md`](../../docs/KEY-CUSTODY.md)); without either, an
ephemeral dev key is used. Maren's real deployment would: serve HTTPS on
her own domain; move state to a real database (the JSONL store is a
single-process bridge); take real payment via a wallet/provider token bound to the
commitment hash; authenticate cancel/status to the buyer; compute tax with
a real tax service; emit the remaining lifecycle event types (shipped,
delivered) through the subscription webhooks per
[`spec/EVENTS-AND-LIFECYCLE.md`](../../spec/EVENTS-AND-LIFECYCLE.md); and
list in a verified registry so agents can find her by capability, not just
by domain. None of that changes the wire protocol demonstrated here — which
is the point: an independent seller can implement it once, on her own site,
and every conforming personal agent can shop there.

## Secure defaults (cycle-17)

Environment is posture, not just a discovery declaration
(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=test|production`; `NODE_ENV=production`
defaults to production). Test accepts only sandbox payment tokens
(`tok_test_*`/`tok_sandbox_*`); production refuses them. Production
implies authenticated receipt/status reads and platform-bound signer
authority (setting either `MERCHANT_AGENT_PROTOCOL_REQUIRE_*` flag to `0`
refuses startup), and requires `MERCHANT_AGENT_PROTOCOL_STATE_FILE`
(persistent state; its meta record persists the signing key unless
explicit key custody supersedes it),
`MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE`, and
`MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` — startup fails naming whatever is
missing. The server binds `127.0.0.1` unless `HOST` is explicitly set
(`HOST=0.0.0.0` opts into network exposure; production still belongs
behind a TLS reverse proxy). Signed writes must pass per-(IP+agent-key),
per-agent, and per-IP-across-all-keys token buckets, so rotating free
keypairs from one address cannot multiply the allowance
(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_*` / `_SIGNED_IP_*`).
Proven by `conformance/cycle17-secure-defaults.mjs`.
