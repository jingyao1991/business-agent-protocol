# Maren & Oak — an independent seller on the Business Agent Protocol

A real, runnable example of the thing BAP exists for:

> Maren makes handmade ceramics. She does **not** want to sell on Amazon —
> no marketplace cut, no race-to-the-bottom listing, no renting her own
> customers back. She has her own website. Behind that website sits her
> **business agent**: software that speaks for the shop. When a customer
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
| Personal agents | `GET /.well-known/business-agent.json` | Signed discovery: identity, keys, endpoints, policies |
| Personal agents | `GET /bap/capabilities` | Typed capabilities with input/output schemas |
| Personal agents | `POST /bap/actions/search` | `product.search` — live catalog search, no identity required |
| Personal agents | `POST /bap/actions/quote` | `product.order` — signed binding quote, inventory held |
| Personal agents | `POST /bap/actions/approve` | User approval bound to the quote's commitment hash |
| Personal agents | `POST /bap/actions/execute` | Idempotent order placement, signed receipt |
| Personal agents | `GET /bap/actions/status/:receiptId` | Fulfillment status + signed lifecycle events + `last_sequence` |
| Personal agents | `GET /bap/events?subject=receipt:<id>` | Event replay (EVENTS §8): `GET /bap/events?subject=receipt:<id>&after_sequence=N` or `?since=<RFC3339>`, cursor pagination, 30-day retention (`policies.event_retention_days`) with explicit gap reporting and dedup guidance. Set `BAP_EVENTS_TOKEN` to require bearer + `events.read` scope; without it, subject replay uses the receipt-ID capability and cross-subject `since` fails closed. |
| Personal agents | `POST /bap/events/subscriptions` | PA event subscription (EVENTS §4): signed registration (agent key, `events.read` scope), endpoint ownership challenge, then signed lifecycle webhooks with retry/backoff, 429/Retry-After, dead-lettering and restart resume. `GET` lists, `POST …/:id/renew` extends (re-challenge after expiry), `DELETE …/:id` removes — management via the bearer token returned once at registration. Advertised as `endpoints.webhooks` in discovery. |
| Personal agents | `POST /bap/actions/cancel` | Cancel before shipment, full refund, restock |
| Personal agents | `POST /bap/actions/support` | `shop.support` — talk to the studio's agent; Maren can join |
| Personal agents | `POST /bap/actions/dispute` | Evidence bundle (discovery, quote, approval, receipt, events) |

Because the storefront and the business agent read the same inventory, a
piece sold to a person disappears for agents and vice versa. There is no
marketplace feed to keep in sync — the website *is* the integration.

## Run it

```bash
cd examples/independent-seller

node server.mjs          # shop + business agent on http://127.0.0.1:8791
# in another terminal:
node agent-client.mjs    # simulated Muse: discover -> search -> quote -> approve -> execute
node test.mjs            # end-to-end test (36 checks), spawns its own server
```

Then open <http://127.0.0.1:8791/> for the human storefront, and
<http://127.0.0.1:8791/.well-known/business-agent.json> for what an agent sees.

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

- **Discovery, not a listing.** Muse finds the shop the way it finds any BAP
  business: the signed document at `/.well-known/business-agent.json`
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
  (`bap.consent.commitment_hash_mismatch`). Conversation with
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
  subscriber. Endpoints must be HTTPS (http loopback excepted) and must not
  resolve to private/reserved addresses. Delivery is at-least-once with
  persisted attempt state; subscriptions expire (≤90 days, renewable) and
  the management token is stored only as a hash. Tune with
  `BAP_EVENT_CHALLENGE_TIMEOUT_MS`, `BAP_EVENT_DELIVERY_TIMEOUT_MS`, and
  `BAP_EVENT_DELIVERY_RETRY_DELAYS_MS` (comma-separated retry delays).
- **Sold out is a first-class answer.** Quoting more than available —
  counting units held by other live quotes — returns
  `bap.capacity.insufficient_inventory` with the available count, so an
  agent can tell its user the truth instead of failing at checkout.

## Files

- [`server.mjs`](server.mjs) — the shop: storefront, catalog, inventory,
  and the BAP business agent. Zero dependencies, Node ≥ 18.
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
`BAP_STATE_FILE=/path/state.jsonl` for append-only JSONL persistence
(fsynced transaction per mutation, replayed on startup: quotes/holds,
approvals/consumed, receipts, orders, idempotency, inventory, events, and
event subscriptions/deliveries — pending webhook deliveries resume, and a
scan re-enqueues post-activation events that have no delivery record —
survive SIGKILL; torn final line truncated). The file holds the signing
key (`0600` — protect like a secret). Limits: single process, no
compaction, whole-log replay, no encryption at rest. Signing keys
already persist via `BAP_KEY_FILE` / `BAP_PRIVATE_KEY_PEM` (rotation per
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
