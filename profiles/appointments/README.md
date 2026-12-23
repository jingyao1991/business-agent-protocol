# Appointments Profile — Merchant Agent Protocol (Draft 0.1)

Status: Draft for discussion. 2026-12-20. Profile version `0.1`;
capability version `0.1.0`.

This profile covers businesses that sell time with a person or resource:
salons, clinics, studios, repair and home services, consultations,
classes. It layers on the core protocol ([`spec/CORE.md`](../../spec/CORE.md)
§13): it adds capability ids, parameter shapes, quote terms, and lifecycle
rules for appointments, and never weakens core consent, receipt, identity,
or payment rules. Where this profile and the core disagree, the core wins.

Keywords MUST / SHOULD / MAY are normative (RFC 2119).

Examples in this directory are the worked reference for this profile:
[`capabilities.example.json`](capabilities.example.json) (the eight
capabilities below, for the fictional Northwind Studio) and
[`quote.example.json`](quote.example.json) (a binding reserve quote with
deposit, late-cancel, and no-show terms). Both validate against
[`schemas/`](../../schemas/) — run `python3 tools/validate_profiles.py`.
The quote example's `commitment_hash` is real (recomputed by that tool per
[`spec/CANONICALIZATION.md`](../../spec/CANONICALIZATION.md)); its
`signature.value` is illustrative only, like the examples in
[`examples/`](../../examples/).

## 1. Declaring the profile

A business claiming this profile MUST:

- list `"appointments"` in `vertical_profiles` in its discovery document
  and on every capability below;
- advertise all eight capabilities in §2 (a business that cannot reschedule
  online is not conforming at L4 — see §7);
- publish its service catalog through `appointment.list_services`
  (ids, durations, indicative prices, intake requirements), so a
  personal agent (PA) never has to guess a `service_id`.

## 2. Capabilities

| Capability id | Core `action_type` | Approval | Binding quote | Idempotency |
|---|---|---|---|---|
| `appointment.search_availability` | `search` | `none` | No | Not required |
| `appointment.reserve` | `reserve` | `user_approval` | Yes, slot held | Required |
| `appointment.reschedule` | `modify` | `user_approval` | Yes, new slot held | Required |
| `appointment.cancel` | `cancel` | `user_approval` | Yes (exact refund/fee) | Required |
| `appointment.status` | `support` | `none` (authenticated) | No | Not required |
| `appointment.list_services` | `search` | `none` | No | Not required |
| `appointment.request_quote` | `quote` | `user_approval` | Yes (may be async) | Required |
| `appointment.request_handoff` | `support` | `none` (authenticated) | No | Not required |

Committing capabilities follow the core action lifecycle (CORE §7) where they commit:
Propose → Quote → Approve (exact `commitment_hash`) → Execute
(idempotent) → signed Receipt → follow-up referencing the receipt.

### 2.1 `appointment.search_availability`

Parameters: `service_id` (required), `window_start`, `window_end`
(required, RFC 3339 date-times with offset), optional `party_size`,
`provider_id`, `location_id`.

Returns `slots[]`, each with `slot_id`, `service_id`, `starts_at`,
`ends_at`, `timezone` (IANA name, e.g. `America/Los_Angeles`), optional
`provider_id`, `location_id`, `party_size_max`, and `indicative_price`.

- Search is free, requires no approval, and MUST NOT require any user
  data (`data_required` is empty).
- Results are **indicative only**: availability and indicative price do
  not bind the business and hold nothing. Only a signed quote binds.
  A PA MUST NOT present a slot as booked or priced-finally from search
  results alone.
- `slot_id`, when returned, is an opaque handle the PA MAY pass to
  `appointment.reserve`; the business MUST still validate the slot at
  quote time (search results go stale).

### 2.2 `appointment.reserve`

Parameters: `service_id` and `starts_at` (required), optional `slot_id`,
`provider_id`, `location_id`, `party_size` (default 1).

- The quote MUST hold the slot for the quote's lifetime
  (`commitment.hold_duration_seconds`, and `hold.expires_at` =
  quote `expires_at`). A held slot MUST NOT be quoted to another PA
  until the hold lapses or the quote is executed/withdrawn. Hold
  duration SHOULD be 300 seconds; it MUST NOT exceed 900 seconds
  (scarce-inventory squatting is an abuse vector, CORE §11).
- If the slot is taken between search and quote, the business MUST
  return `merchant-agent-protocol.capacity.slot_unavailable` — never silently substitute a
  different time, provider, or service.
- Execution returns a signed receipt whose outcome carries
  `booking_reference`, `service_id`, `starts_at` (and SHOULD carry
  `ends_at`, `timezone`). The booking reference is the human-facing
  handle; the receipt id is the protocol handle. Both MUST be stable
  for the life of the booking, including across reschedules.

### 2.3 `appointment.reschedule`

Parameters: `receipt_id` (required, the original booking's receipt),
`new_starts_at` (required), optional `new_slot_id`, `provider_id`,
`location_id`, `booking_reference`.

- Reschedule is a **new Quote → Approve → Execute cycle** referencing the
  original receipt — never an in-place edit, and never a
  cancel-then-rebook the user could be stranded between.
- The swap MUST be atomic from the user's perspective: the new slot is
  held by the reschedule quote, and the original slot is released only
  after the reschedule executes successfully. A failed or abandoned
  reschedule leaves the original booking fully intact.
- The reschedule quote MUST state the exact price delta (which may be
  zero), any reschedule/late fee, and the new cancellation deadline.
  Approval is required even for a zero-delta move: the user is approving
  a new time, not just money.
- Execute issues a new signed receipt (new receipt id, same
  `booking_reference`) whose outcome records `previous_starts_at`; the
  original receipt is superseded, not deleted, and remains valid
  dispute evidence.
- Ownership before disclosure (cycle 20): the quote request MUST be
  signed by the booking owner's agent key (signed quote request,
  TRUST-AND-IDENTITY §6.5). An unsigned request, an unknown receipt,
  and a not-owned receipt are masked identically
  (`receipt_ownership_required` / `receipt_not_owned`); a receipt id
  alone discloses no booking reference, times, or fee.

### 2.4 `appointment.cancel`

Parameters: `receipt_id` (required), optional `booking_reference`,
`reason_code` (`user_request`, `schedule_change`, `illness`, `other`).

- Cancellation goes through Quote → Approve → Execute so the user sees
  the **exact refund and exact fee before approving**. The cancellation
  quote's `price` is the fee to be kept (zero inside the free-cancel
  window); its terms MUST state the refund amount and timing.
- The fee MUST NOT exceed what the original booking quote declared.
  Undeclared fees MUST NOT be captured
  ([`spec/PAYMENTS-AND-LIABILITY.md`](../../spec/PAYMENTS-AND-LIABILITY.md) §5.1).
- Inside the free-cancel window, refund of deposit and any captured
  amounts MUST auto-approve in full (PAYMENTS §5.1) and settle to the
  original payment method within the refund SLA declared in the
  original quote.
- Execute issues a signed cancellation receipt referencing the original
  receipt; cancelling an already-cancelled booking MUST return the
  original cancellation receipt (idempotent), not an error or a second
  refund.
- Ownership before disclosure (cycle 20): as reschedule — signed quote
  request from the booking owner's agent key, existence masked; the
  already-cancelled receipt is returned only to the proven owner.

### 2.5 `appointment.status`

Parameters: `receipt_id` (required), optional `booking_reference`.

- Read-only follow-up: current `status` (`confirmed`, `rescheduled`,
  `cancelled`, `checked_in`, `completed`, `no_show`), service, start/end,
  timezone, plus the signed lifecycle events for the booking.
- No approval and no charge, but the business MUST authenticate that the
  requester owns the booking (grant/session or per-receipt capability
  token); a receipt id alone is not a bearer credential for other
  users' bookings. Unknown or not-owned receipts return
  `merchant-agent-protocol.validation.unknown_receipt` / `merchant-agent-protocol.policy.receipt_not_owned`
  without leaking which bookings exist. The same authentication applies
  to every read of the booking (cycle 20): core GET receipt/status
  routes and receipt-subject event replay require the signed read
  headers of TRUST-AND-IDENTITY §4.5 (`receipt.read` / `status.read` /
  `events.read`, advertised `policies.authenticated_reads: true`) and
  mask existence before proof; they MUST NOT be a receipt-UUID bypass
  around this capability.
- Status MUST reflect reality promptly: a business-side cancellation or
  delay that only appears in status polling, with no lifecycle event
  (§6), is non-conforming at L4.

### 2.6 `appointment.list_services` (service catalog)

Anonymous, no user data, no approval — signed-out operation with zero
OAuth setup. Returns `services[]` (`service_id`, `name`,
`duration_minutes`, `indicative_price` + `price_model`
fixed/from/quoted, locations/providers, `party_size_max`,
`intake_fields`, `bookable_online`), `catalog_version`, `updated_at`.
Indicative prices MUST NOT be presented as final; only a signed quote
binds. Services not bookable online MUST say so (`bookable_online:
false`) and route via `appointment.request_quote` or handoff — the
graceful-gaps rule, not a dead end.

### 2.7 `appointment.request_quote` (quote request)

For custom/intake services where price cannot be quoted from a slot
alone (repair, consultation, events). Parameters: `service_id`
(required), optional `description`, preferred window, `location_id`,
`party_size`, declared `intake` fields only (§5). The business returns
`quote_issued`, `pending_review` (with `respond_by`; the signed quote
arrives via lifecycle event / status poll), or `refused` with reason and
alternatives. An issued quote is a normal binding Merchant Agent Protocol quote stating
total price, deposit, free-cancel deadline, late-cancel/no-show fees,
and `amount_cap` (§4); nothing is booked or charged until the user
approves its exact `commitment_hash`. Intake data MUST NOT be used to
expand consent or retained beyond the declared purpose if refused.

### 2.8 `appointment.request_handoff` (human handoff)

Parameters: `reason_code` (required), optional `receipt_id` /
`booking_reference`, `preferred_contact`, `summary`. Returns
`ticket_id`, disclosed `participant.kind` (`ai_agent`/`human`), status
(`pending_human`/`with_human`/`callback_scheduled`), and a callback
window when scheduled — owner-operated businesses declare realistic
windows, never instant-human theatre. Handoff is a disclosed state
transition (support-message schema), never expands consent, and a human
in the loop still cannot approve a commitment on the user's behalf:
commitments return through Quote → Approve → Execute.

## 3. Parameters and time

- All date-times are RFC 3339 with explicit offset. The quote MUST also
  state the business-local `timezone` (IANA) for the appointment, so
  "10:00" is unambiguous to the user and across DST transitions. If the
  offset and timezone disagree, the business MUST reject or correct at
  quote time, never book a different instant than quoted.
- `starts_at` in the past, or inside a business-declared minimum lead
  time, MUST be rejected at quote time with a validation error naming
  the field — not quoted and then refused at execute.
- Duration is part of the commitment: the quote states `ends_at` or
  `duration_minutes` (see the extension in §4). Extending a booked
  appointment's duration or price after execution requires a new
  approved quote (CORE §10; EVENTS §3 price-change rule).

## 4. Quote terms: price, deposit, late-cancel, no-show

The signed quote is the whole deal the user approves. For
`appointment.reserve` (and, mutatis mutandis, reschedule/cancel) it MUST
state, in `terms.summary` / `terms.cancellation_policy` prose **and** in
the machine-readable extension below:

- **Total price** (`price`, line items, `taxes_included`). This is the
  full price of the appointment, not just the amount charged today.
- **Deposit**, if any: amount, due on execute, credited against the
  price, and the instant until which it is refundable. Deposit capture
  MUST NOT exceed the deposit amount; `payment.timing` is
  `deposit_then_balance` and the balance amount/due point is stated.
- **Free-cancel deadline** (`terms.cancellation_deadline`): cancelling or
  rescheduling at or before it costs nothing and refunds the deposit.
- **Late-cancel fee**: exact amount (minor units) for cancelling after
  the deadline. A percentage MAY be shown in prose, but the quote MUST
  fix the exact amount for this booking.
- **No-show fee and grace period**: exact amount, and how late the user
  may check in before it applies (`grace_minutes`). No-show fees may be
  captured only if declared here, within `payment.amount_cap`, and
  evidenced (check-in log reference) per PAYMENTS §5.1.
- **Worst case**: `payment.amount_cap` MUST cover the maximum that can
  ever be captured under the quote (deposit, balance, and fees are
  alternatives within the cap, never stacked beyond it). Nothing may be
  captured above the cap, and no fee not declared in the quote may be
  captured at all.

Machine-readable form lives in the namespaced extension
`extensions["io.github.jingyao1991.merchant-agent-protocol.appointments"]` (the quote schema
is closed; extensions MUST NOT weaken core rules). The worked example:

```json
"extensions": {
  "io.github.jingyao1991.merchant-agent-protocol.appointments": {
    "profile_version": "0.1",
    "service": {"service_id": "haircut", "name": "Haircut",
                "duration_minutes": 45, "provider_id": "provider_ada",
                "location_id": "studio_downtown",
                "timezone": "America/Los_Angeles",
                "starts_at": "2026-12-22T10:00:00-08:00",
                "ends_at": "2026-12-22T10:45:00-08:00"},
    "deposit": {"amount": {"amount_minor": 2000, "currency": "USD"},
                "due": "on_execute", "credited_against_price": true,
                "refundable_until": "2026-12-22T08:00:00-08:00"},
    "balance_due": {"amount": {"amount_minor": 2500, "currency": "USD"},
                    "due": "on_fulfillment"},
    "late_cancel": {"deadline": "2026-12-22T08:00:00-08:00",
                    "fee": {"amount_minor": 2250, "currency": "USD"}},
    "no_show": {"grace_minutes": 15,
                "fee": {"amount_minor": 2250, "currency": "USD"},
                "evidence_required": true},
    "check_in": {"earliest_minutes_before_start": 15,
                 "latest_minutes_after_start": 15}
  }
}
```

Rules for the extension: money is integer minor units (canonicalization
subset); if prose terms and the extension disagree, the business MUST
NOT execute — the conflict blocks approval exactly like a
summary/structured-field conflict in approval rendering. A PA that does
not understand the extension can still transact safely from core fields
alone (`price`, `terms`, `payment.amount_cap`); the extension exists so
agents can compare policies and compute worst cases without parsing
prose.

Businesses MAY offer no-deposit bookings (`payment.required: false`,
`methods: ["none"]`, cap zero) — but then late-cancel/no-show fees
cannot be captured under that quote, and the quote MUST say so rather
than implying a card will be charged later.

## 5. Data minimization

- `appointment.search_availability`: no user data, ever.
- Reserve/reschedule/cancel/status: `user.pseudonymous_id` is the only
  required field. Raw identity (legal name, government id, date of
  birth) MUST NOT be required to book an ordinary appointment.
- `contact.email` / `contact.phone` MAY be declared **optional**
  (`required: false`) for reminders and change notices, with purpose
  and retention stated. A booking MUST complete without them.
- Service-specific intake (e.g. health history for a clinic, vehicle
  details for a repair shop) MUST be declared field-by-field in
  `data_required` with purpose and retention, released only under the
  user's grant + approval (CORE §5). Blanket "profile access" is
  non-conforming. Regulated intake (health, finance) additionally
  follows the applicable vertical's rules; this profile does not
  authorize collecting it by default.
- Retention SHOULD be ≤ 90 days past the appointment for booking data,
  except records the business must keep for tax/dispute purposes, which
  MUST be declared.

## 6. Lifecycle events

Businesses emit signed, hash-chained lifecycle events per
[`spec/EVENTS-AND-LIFECYCLE.md`](../../spec/EVENTS-AND-LIFECYCLE.md).
Core event types (`schemas/lifecycle-event.schema.json`) map to
appointment state as follows; payloads MUST include the fields shown.

| Moment | Core event | Payload additions |
|---|---|---|
| Quote issued / lapsed | `quote.issued` / `quote.expired` | `expires_at` |
| Approval recorded | `approval.recorded` | `approval_id` |
| Booking executed | `execution.completed`, then `receipt.issued` | `booking_reference`, `starts_at`, `status: "confirmed"` |
| Reschedule executed | `modification.completed`, then `receipt.issued` | `previous_starts_at`, `starts_at`, new `receipt_id` |
| Cancel requested / done | `cancellation.requested` / `cancellation.completed` | `cancelled_by`, `refund`, `fee_charged` |
| Refund settled | `refund.issued` | `amount`, `refund_ref` |
| Business delays/moves appointment | `modification.requested` (proposal) | `previous_starts_at`, `proposed_starts_at`, `reason_code` |
| No-show determined | `execution.failed` | `reason_code: "no_show"`, `fee_charged`, evidence reference |
| Appointment completed | `execution.completed` (fulfilment) | `status: "completed"`, `completed_at` |

- A business-initiated time change is a **proposal**, never a fait
  accompli: it takes effect only through a user-approved reschedule
  quote. If the business cannot honour the booked time and the user
  declines alternatives, the business MUST cancel with full refund
  (including deposit), not keep the fee.
- Reminder events (e.g. 24h/1h before) are OPTIONAL and, if sent, MUST
  use a profile-namespaced type and MUST NOT be a condition of the
  booking (a missed reminder never converts a no-show fee on).
- Events about a booking MUST be queryable via `appointment.status`
  even if webhook delivery failed (status polling is the reliability
  floor, EVENTS §9).

## 7. Conformance additions

Profile conformance layers on core levels (DISCOVERY-AND-VERIFICATION
§6); a claim reads e.g. "L3 + appointments profile v0.1, validator
x.y.z, verified <date>".

- **L1 + appointments**: discovery declares the profile; all eight
  capabilities listed, schema-valid, with typed input/output schemas;
  catalog and availability work anonymously with no user data.
- **L2 + appointments**: search returns slots without demanding user
  data; reserve quotes are binding, hold the slot, and state deposit /
  late-cancel / no-show terms exactly (prose + extension, no conflict);
  a second quote for a held slot fails with
  `merchant-agent-protocol.capacity.slot_unavailable`.
- **L3 + appointments**: reserve executes idempotently against the
  approved hash; deposit capture ≤ declared deposit and total capture
  ≤ `amount_cap` in every validator scenario; receipt carries booking
  reference and start time; status reflects the booking.
- **L4 + appointments**: reschedule is atomic (original survives a
  failed reschedule), cancel quotes exact refund/fee and refunds inside
  the free-cancel window auto-approve, business-initiated changes are
  proposals, lifecycle events are signed/sequenced/replayable, and
  no-show/late fees are captured only as declared and evidenced.

The validator books in a declared test mode/sandbox with test payment
instruments (DISCOVERY §7); businesses MUST provide one so conformance
testing never consumes real inventory or money.

## 8. Mapping to the reference implementation

The reference business ([`reference/typescript/`](../../reference/typescript/),
"Northwind Studio") is an appointments business and implements the core
of this profile today:

| Profile element | Reference server |
|---|---|
| `appointment.reserve` | Implemented as `CAPABILITY_ID = "appointment.reserve"`, `action_type: "reserve"`, `vertical_profiles: ["appointments"]` |
| Services | `haircut` $45.00 / 45 min, `consultation` $90.00 / 60 min; price × `party_size` (1–4) |
| Quote + hold | Signed binding quote, 5-minute TTL (`hold_duration_seconds: 300`), slot held via booked-slot set; conflicts return `merchant-agent-protocol.capacity.slot_unavailable` |
| Cancellation terms | "Free cancellation until 2 hours before start; then 50% fee" — the same policy the examples here fix to exact amounts |
| Data required | `user.pseudonymous_id` only (90-day retention) — this profile's minimum |
| Cancel / status / dispute | Idempotent cancel issuing a signed cancellation receipt; status by receipt id with signed lifecycle events; dispute evidence bundle |
| Events | `quote.issued`, `approval.recorded`, `execution.completed`, `receipt.issued`, `cancellation.completed` |

Deliberate gaps in the reference (documented simplifications, not profile
waivers): no `appointment.search_availability`, `appointment.reschedule`,
or `appointment.cancel`/`appointment.status` as advertised capabilities
(cancel/status exist as core endpoints), no deposit split (full price
captured `on_execute`), no no-show handling, ephemeral signing key and
in-memory state. The examples in this directory show the full profile
shape a production implementation should advertise; the reference proves
the reserve lifecycle end-to-end and passes L4 core conformance
(`conformance/validate.mjs`, 27/27).

## 9. Open questions

- Waitlists: a `appointment.waitlist` capability (notify-and-hold when a
  slot opens) — needs proof-of-intent rules so waitlists can't be used
  to squat inventory.
- Recurring appointments (weekly class, standing haircut): series
  booking vs. per-occurrence quotes, and cancellation of one occurrence
  vs. the series. Until specified, each occurrence is its own booking.
- Multi-party appointments (group class, family booking): roles and
  split payment per MULTIPARTY-AND-FAILURE; `party_size` here covers
  one payer only.
- Provider choice as a commitment: when `provider_id` is quoted, is a
  provider substitution a business-fault cancellation or a reschedule
  proposal? Draft position: substitution without approval = proposal
  (§6), user may cancel free.
