# Northwind Studio — appointments reference business

A runnable reference implementation of the
[appointments profile](../../profiles/appointments/README.md) on the
Merchant Agent Protocol: a studio that sells time (haircut, consultation,
massage, custom event styling) and lets a personal agent discover it,
search real slot inventory, get a signed binding quote, and — only after
the user approves that exact deal — book, reschedule, or cancel. No
connector, no scraping, no marketplace.

Zero-dependency Node (`.mjs`, Node ≥ 18), one process, patterns reused
from [`examples/independent-seller/`](../independent-seller/server.mjs)
(canonical JSON, Ed25519 signing, hash-bound approvals, idempotent
execute, signed lifecycle events + replay, ownership proofs).

## Run it

```bash
cd examples/appointments
node server.mjs     # studio + Merchant Agent Protocol on http://127.0.0.1:8793
node test.mjs       # end-to-end test (54 checks), spawns its own servers
```

Verify it like a skeptic — the repo's independent conformance validator
and live schema checker both pass against this example:

```bash
node ../../conformance/validate.mjs http://127.0.0.1:8793 --require L4
# 31/31 checks passed — level achieved: L4
python3 ../../tools/validate_live.py http://127.0.0.1:8793
# 40/40 live checks passed
```

The validator quotes `appointment.reserve` with its `example_input`
(`payment_plan: "full"`, like the seller example). The default plan is
`deposit`; the deposit path — capture ≤ declared deposit, balance due at
the appointment — is exercised end-to-end in `test.mjs`.

## The eight capabilities

| Capability | Route | Approval | Notes |
|---|---|---|---|
| `appointment.list_services` | `POST /merchant-agent-protocol/actions/search` | none | Public catalog; custom styling declares `bookable_online: false` + alternatives |
| `appointment.search_availability` | `POST /merchant-agent-protocol/actions/search` | none | Indicative slots (studio hours, America/Los_Angeles); holds nothing, binds no price, needs no user data |
| `appointment.reserve` | `POST /merchant-agent-protocol/actions/quote` | user | Signed quote **holds the provider slot** until expiry (300s default, 900s profile cap) |
| `appointment.reschedule` | `POST /merchant-agent-protocol/actions/quote` | user | New quote cycle; new slot held, original released only on execute — abandonment leaves the booking intact; same `booking_reference`. Quote request must be signed by the booking owner's agent key (cycle 20) |
| `appointment.cancel` | `POST /merchant-agent-protocol/actions/quote` | user | Quote states exact refund/fee before approval; already-cancelled returns the original cancellation receipt to the proven owner. Quote request must be signed by the booking owner's agent key (cycle 20) |
| `appointment.status` | `POST /merchant-agent-protocol/actions/invoke` | none (authenticated) | Signed ownership proof (same approver/agent key as the booking); status + signed lifecycle events |
| `appointment.request_quote` | `POST /merchant-agent-protocol/actions/quote` | user | `quote_issued` (binding quote, slot held), `pending_review` + `respond_by` for custom/intake work, or `refused` + alternatives |
| `appointment.request_handoff` | `POST /merchant-agent-protocol/actions/invoke` | none | Ticket, disclosed `ai_agent` participant, realistic next-business-day callback window |

Committing capabilities all follow the core lifecycle:
**Quote → Approve (exact `commitment_hash`) → Execute (idempotent) →
signed Receipt**. Core endpoints sit alongside: signed discovery at
`/.well-known/merchant-agent-protocol.json` (declares `vertical_profiles:
["appointments"]`, capability hashes), `GET /merchant-agent-protocol/capabilities`,
`GET /merchant-agent-protocol/openapi.json` (shared manifest-compiler builder; capability
operations dispatch at `POST /merchant-agent-protocol/capabilities/<id>`),
`POST /merchant-agent-protocol/actions/approve|execute|cancel|dispute`,
`GET /merchant-agent-protocol/actions/receipts/:id`, `GET /merchant-agent-protocol/actions/status/:receiptId`,
and event replay at `GET /merchant-agent-protocol/events?subject=receipt:<id>` (or
`subject=quote:<id>` for `quote.expired`). Receipt/status/receipt-event
reads require authenticated read headers (cycle 20, discovery
`policies.authenticated_reads: true`); a receipt id alone discloses
nothing and existence is masked before proof.

## Money: deposit, fees, and the worst case

The quote `price` is always the **full** price. Example haircut:

| | Amount |
|---|---|
| Total price (taxes included) | $45.00 |
| Deposit captured on execute (`payment_plan: "deposit"`, default) | $20.00, credited against the price |
| Balance due at the appointment | $25.00 |
| Free cancel/reschedule until | 2 hours before start, full refund of amounts captured |
| Late-cancel fee (exact, fixed in the quote) | $22.50 (50% of price) |
| No-show fee (15-minute grace, evidence required) | $22.50 |
| `payment.amount_cap` — worst case ever captured | **$45.00** |

Attending, late-cancelling, and no-showing are **alternatives within
the cap, never stacked beyond it**. If amounts already captured exceed
the fee, the difference is refunded; if they fall short (deposit $20 <
fee $22.50), only the $2.50 shortfall may be captured. Approval
`scope.max_amount` and the payment authorization cap must each **exactly
equal** `amount_cap` (cap equality), the authorization purpose must match
the timing (`deposit` vs `full_payment`), and one authorization funds one
commitment. Terms appear in prose (`terms.summary` /
`terms.cancellation_policy`) **and** in the machine-readable
`extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"]` block (service,
deposit, balance, late-cancel, no-show, check-in, worst case), per
profile §4. `payment_plan: "full"` captures the whole price on execute
instead of a deposit; the cap and fee rules are unchanged.

## Slot inventory

A provider slot is occupied by confirmed bookings **and** live quote
holds; either blocks a second quote with
`merchant-agent-protocol.capacity.slot_unavailable` — never a silent substitution of time,
provider, or service. Holds lapse with the quote (`quote.expired` is
emitted exactly once and is replayable). Quote creation accepts an
optional top-level `idempotency_key`: same key + same payload returns
the same live quote and its single hold. Execute is idempotent the same
way (same key + payload → same receipt, no double capture; key reuse
with a different payload is refused).

## Honest limitations

This is a reference example, not a production booking system:

- **In-memory state.** Restart loses quotes/bookings/receipts. The
  seller example shows the JSONL persistence pattern to copy.
- **Signing key** is ephemeral unless `MERCHANT_AGENT_PROTOCOL_KEY_FILE` or
  `MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` (+ `MERCHANT_AGENT_PROTOCOL_KEY_ID`) is set — see
  [`docs/KEY-CUSTODY.md`](../../docs/KEY-CUSTODY.md).
- **Payments are simulated**: token references only, no rail. Capture /
  refund amounts are computed and recorded on receipts and events.
- **No grants or event subscriptions/webhooks** (declared in discovery
  `graceful_gaps`; those OpenAPI paths answer `501` with the
  alternative). Poll `appointment.status` or replay events instead.
- **No-show determination** happens at the studio check-in log, outside
  this API; the quote fixes the exact fee/grace/evidence rule that
  bounds any such capture. Business-initiated time changes are not
  modelled — they must arrive as a user-approved reschedule quote.
- Copying this directory standalone also means copying
  `tools/compile_manifest.mjs` (the OpenAPI builder import) and adjusting
  the path. Serve behind HTTPS on the business domain in production.

## Secure defaults (cycle-17)

This example **refuses production**: it has in-memory state, no
authenticated receipt/status reads, and no signer-authority resolution,
so `MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production` (or
`NODE_ENV=production`, which defaults to it) fails startup naming those
gaps instead of declaring a posture it cannot honour. Use the reference,
seller, or gateway server for production posture. In test (the only
environment served) only sandbox payment tokens
(`tok_test_*`/`tok_sandbox_*`) are accepted, the server binds `127.0.0.1`
unless `HOST` is explicitly set (`HOST=0.0.0.0` opts into network
exposure), and the declared rate limits are enforced: per-IP buckets by
route class plus per-(IP+agent-key), per-agent, and
per-IP-across-all-keys signed-write buckets
(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_*`). Proven by
`conformance/cycle17-secure-defaults.mjs`.
