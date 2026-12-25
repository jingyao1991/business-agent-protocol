# Merchant Agent Protocol — Events and Lifecycle (Draft 0.1)

Status: Draft for discussion. 2026-12-19.
Normative companion to [CORE.md](CORE.md) §7 (Action lifecycle) and §5
(Connection and consent). Keywords MUST / MUST NOT / SHOULD / SHOULD NOT / MAY
are per RFC 2119 / RFC 8174.

## 1. Purpose and scope

A receipt is not the end of a transaction. Flights are delayed, orders ship,
prices change, reservations are cancelled by the business, refunds settle.
This document specifies how a Business notifies a Personal Agent (PA) of
post-execution state changes, and how the PA can recover the truth when
notifications are missed, duplicated, reordered, or forged.

Design principles:

1. **Events are notifications, not the source of truth.** The signed receipt
   plus the status endpoint (§9) is authoritative. An event tells the PA
   "something changed; here is the new state, signed" — a PA that misses
   every event MUST still be able to reconstruct current state by polling.
2. **At-least-once delivery, exactly-once effect.** Businesses retry;
   PAs deduplicate. No event may require exactly-once transport.
3. **No consent expansion by event.** An event MUST NOT create a new charge,
   a new commitment, or release new user data. Anything requiring consent
   goes through Quote → Approve → Execute (CORE §7) and references the
   originating receipt.
4. **Events are signed and replay-resistant** (§6), because a forged
   "cancelled" or "refund issued" event is a fraud vector.

## 2. Event envelope

Every event is a single JSON object with this envelope. The normative
wire shape is `schemas/lifecycle-event.schema.json`; this section and
the schema are the same envelope (cycle 4 — an earlier draft of this
section described a different one: `type`/`data`/`previous_sequence`,
per-subject sequence from 1, signature as a bare string. That envelope
is withdrawn; no server ever emitted it). Field names are normative;
unknown fields MUST be ignored by receivers (forward compatibility),
unknown `event_type` values MUST be stored/ignored, not error.

```json
{
  "event_id": "44444444-4444-4444-8444-444444444444",
  "event_type": "receipt.issued",
  "occurred_at": "2026-12-20T15:04:05Z",
  "sequence": 7,
  "actor": { "type": "business", "id": "trattoria.example.com" },
  "subject": {
    "quote_id": "11111111-1111-4111-8111-111111111111",
    "receipt_id": "33333333-3333-4333-8333-333333333333",
    "capability_id": "restaurant.reserve_table",
    "business": { "domain": "trattoria.example.com",
                  "legal_name": "Trattoria Example LLC" }
  },
  "previous_event_hash": { "algorithm": "sha-256", "value": "b2c3…" },
  "event_hash": { "algorithm": "sha-256", "value": "a1b2…" },
  "payload": { "receipt_id": "33333333-3333-4333-8333-333333333333",
               "status": "completed" },
  "signature": { "algorithm": "Ed25519", "key_id": "trattoria-2026-01",
                 "value": "base64url…", "signed_at": "2026-12-20T15:04:05Z" }
}
```

Rules:

- `event_id`: globally unique UUID, opaque, MUST NOT be reused by the
  business for a different event. Primary dedup key (§7).
- `event_type`: dotted core/profile type (§3). There is no `type` field.
- `occurred_at`: RFC 3339 UTC, when the state change happened at the
  business — not when delivery was attempted. Delivery time is transport
  metadata, never a substitute. It is the signed body timestamp for
  freshness/archival key-validity judgement; `signature.signed_at` is
  advisory only (CANONICALIZATION.md).
- `actor`: who caused the event (`business` in the reference profile).
- `subject`: MUST identify what the event is about — a receipt subject
  `{quote_id, receipt_id, capability_id, business}`, a quote subject
  `{quote_id, capability_id, business}` (no receipt exists yet;
  `quote.expired`), a grant subject `{grant_id, business}`
  (`business.grant_*` events), a subscription subject
  `{subscription_id, business}` (`subscription.cancelled`), or a
  business subject `{business}` (`business.key_rotated`, and the
  subscription challenge). The hash chain is per subject: a quote
  subject and the receipt subject later created from that quote are
  different subjects with different chains. Events about nothing in
  particular are not Merchant Agent Protocol events; use the conversation channel (CORE §8).
  `subject.business.domain` MUST match the business the subject belongs
  to.
- `sequence`: **global per-business** (per-tenant on a hosted gateway)
  monotonic integer **starting at 0**, incremented by exactly 1 per
  stored event across *all* subjects. It is not per-subject: a subject's
  events are a subsequence, and gaps between a subject's sequence
  numbers are other subjects' events, not missing events. Subject-level
  gap detection is the hash chain (below), never `sequence + 1` (§7).
  The one exception is `business.subscription_challenge` (§4.1): not
  stored, not replayed, not part of any chain, carrying `sequence: 0`
  as a sentinel.
- `previous_event_hash`: `event_hash` of the previous event **on the
  same subject**, or `null` for the subject's first event. Required
  (nullable): a missing field is malformed; `null` asserts chain start.
- `event_hash`: SHA-256 hash object over the canonical envelope with
  `event_hash` and `signature` removed.
- `payload`: event-type-specific data (§3); canonical-safe values only
  (integers, never floats — the envelope is signed and hashed). There
  is no `data` field.
- `signature`: **REQUIRED, never optional** — the standard signature
  object `{algorithm, key_id, value, signed_at}` over the canonical
  JSON of the envelope with `signature` removed, using a key published
  in the discovery document (`signature.key_id` identifies the key;
  there is no `kid` field). An unsigned event is not a Merchant Agent Protocol event:
  receivers MUST reject it and MUST NOT change state or pass it through
  unverified (§6.1). Optional fields: `correlation_id`, `extensions`.

## 3. Event types (core registry)

Core types are namespaced `quote.*`, `approval.*`, `execution.*`,
`receipt.*`, `cancellation.*`, `refund.*`, `payment.*`,
`subscription.*`, `business.*`. Vertical profiles MAY add types under
their profile namespace (e.g. `travel.flight_delayed`); they MUST NOT
redefine core types. A profile type that is really a core state change
MUST also emit the core event (e.g. a flight delay emits
`receipt.status_changed` with `payload.detail_type:
"travel.flight_delayed"`), so a PA with no profile knowledge still
learns the state changed. One transition, one canonical type name:
`receipt.issued` (not `receipt.created`), `cancellation.completed`
(not `receipt.cancelled`), `refund.issued` (not `payment.refunded`) —
the names the reference/seller/gateway servers emit are the canonical
ones, and the withdrawn synonyms MUST NOT be emitted.

Emitted in Draft 0.1 (reference, independent seller, gateway, except
where a row says otherwise). Every emitted type below is signed,
globally sequenced, hash-chained per subject, persisted with the
transition that caused it, delivered to matching subscriptions (§4),
and replayable (§8) — there is no second-class event path:

| Type | When | Required `payload` |
|------|------|--------------------|
| `quote.issued` | Quote issued as part of an execution flow | `price` |
| `quote.expired` | Quote lapsed unexecuted (quote subject; emitted exactly once, by the expiry sweep or on first approve/execute touch after `expires_at`, whichever comes first; `occurred_at` is the lapse instant) | `quote_id`, `expired_at` |
| `approval.recorded` | Approval recorded against the quote | `approval_id` |
| `execution.completed` | Execute succeeded | `status` |
| `payment.captured` | Authorized amount captured on execute, between `execution.completed` and `receipt.issued`; `amount` is the amount actually charged now (the deposit, where the quote splits payment), not the cap | `amount` (money object), `payment_ref` |
| `receipt.issued` | Signed receipt issued (mirrors the execute response; for async execute, this is the completion signal) | `receipt_id`, `status` |
| `cancellation.completed` | Cancellation completed by either party | `cancellation_receipt_id`, `status: "cancelled"`, `refund` (money object) |
| `refund.issued` | Refund issued with a cancellation (full or partial) | `refund` (money object) |
| `subscription.cancelled` | An event subscription ends (subscription subject): deleted by the subscriber (`cancelled_by: "subscriber"`) or stopped by a grant-revocation cascade (`cancelled_by: "grant_revocation"`, `grant_id` included). Never delivered to the subscription it ends — a stopped subscription receives nothing further (§4.1, GRANTS §5.1); other live subscriptions of the same subscriber + agent key receive it, and it is always replayable (§8) | `subscription_id`, `effective_at`, `cancelled_by` |
| `business.grant_issued` | Standing grant issued (grant subject) | `grant_id`, `status: "active"` |
| `business.grant_revoked` | Standing grant revoked (grant subject) | `grant_id`, `status: "revoked"`, `revoked_at` |
| `business.grant_cascade_completed` | Revocation cascade finished (grant subject) | `grant_id`, `status: "revoked"`, `cascade` summary |
| `business.key_rotated` | Signing key rotation (business subject; also published in discovery doc). Emitted by the hosted gateway, whose admin rotate/revoke-active-key operations are a real runtime transition, signed with the new key; the reference/seller rotate by operator key-file/env change across a restart, so they emit nothing — discovery is authoritative either way (§6.3) | `new_key_id`, `old_key_id`, `valid_from` |
| `business.subscription_challenge` | Endpoint-ownership challenge (§4.1); not stored/replayed, `sequence: 0` sentinel | `subscription_id`, `challenge_nonce`, `endpoint`, `challenge_expires_at` |

Reserved core types (specified, not yet emitted by the Draft 0.1
servers because no corresponding transition exists in them; emit
exactly these names when the transition exists — never fake-emit a
reserved type for a transition that did not happen). Cycle 21: each
reserved type's required `payload` below is schema-enforced by a
per-type conditional in `schemas/lifecycle-event.schema.json`
(including the subject identifier each type needs), with receiver
fixtures in `conformance/fixtures/reserved-events.json` proven by
`conformance/cycle21-version-events.mjs` — the shape is pinned before
any producer exists, so the first emitter cannot drift from the table.
Extra payload fields remain allowed (canonical values, must-ignore);
unknown event types remain unconstrained beyond the envelope.

| Type | When | Required `payload` | Why still reserved in Draft 0.1 |
|------|------|--------------------|---------------------------------|
| `quote.expiring` | Hold/quote expiry is near (business-declared lead time) | `expires_at` | No declared lead time, and a quote has no bound subscriber/approver identity before approval to scope delivery to; `quote.expired` is emitted instead |
| `receipt.status_changed` | Any status transition not covered by a more specific type | `status`, `previous_status` | The only receipt status transition the servers cause is cancellation, which `cancellation.completed` already covers — emitting both would double-report one transition, so it MUST NOT accompany a more specific event for the same transition |
| `receipt.delayed` | Fulfilment time moved later (flight, delivery, appointment) | `previous_starts_at`, `new_starts_at` (or `new_eta`), `reason_code` | No fulfilment rescheduling transition |
| `receipt.shipped` | Goods left the business | `carrier`, `tracking_ref`, `eta` if known | Orders stay `processing`; no ship transition (an estimated ship date is not a shipment) |
| `receipt.delivered` | Goods/service delivered | `delivered_at`, `proof_ref` if any | No delivery/completion transition |
| `receipt.price_changed` | Price of a *future/recurring* charge changed, or a quoted-but-unexecuted price is withdrawn | `previous_price`, `new_price`, `effective_at`, `requires_approval` (bool) | No repricing transition; quoted prices bind until expiry |
| `receipt.modified` | Terms changed via an approved modify action | `modifying_receipt_id`, `changed_fields` | No modify action; changes go through a new quote |
| `payment.failed` | A scheduled/recurring charge failed | `amount`, `reason_code`, `retry_at` if any, `action_required` (bool: true when the user must act, e.g. update the payment method; `reason_code` says why) | No scheduled/recurring charge and no processor capture attempt that can fail; an invalid authorization at execute is a rejected request, not a failed charge |
| `subscription.renewing` | Renewal charge upcoming (lead time per profile/policy) | `renews_at`, `price` | No commercial (paid) subscription or renewal charge; event-subscription expiry/renewal is a registration lifetime, not a charge |
| `business.policy_changed` | Material policy change affecting existing receipts/grants | `policy`, `effective_at`, `summary_url` | No policy-mutation operation; policies are static server configuration |

Normative constraints:

- `receipt.price_changed` with `requires_approval: true` MUST NOT take
  effect for that user until a new Quote → Approve cycle completes; the
  event is a proposal trigger, not a fait accompli. Price changes to an
  already-executed, already-paid commitment are prohibited outright: the
  signed quote binds (CORE §10). A business that cannot honour a price
  MUST emit `cancellation.completed` with refund, not silently reprice.
- `cancellation.completed` by the business MUST state the refund
  (amount, method, expected settlement) in `payload.refund`, or
  explicitly `refund: null` with a `reason_code` the user can dispute.
- `reason_code` values come from the error taxonomy (CORE §10) extended
  with lifecycle codes (`capacity`, `weather`, `carrier`, `user_request`,
  `payment`, `policy`, `force_majeure`, `other`). Free-text `reason` MAY
  accompany, never replace, the code.

## 4. Subscription

Events are delivered to endpoints the PA registers. There is no implicit
subscription from having transacted.

### 4.1 Registering

```
POST /merchant-agent-protocol/events/subscriptions
{
  "endpoint": "https://agent.example/merchant-agent-protocol/events",
  "event_types": ["receipt.*", "payment.*"],   // or ["*"]
  "subject_filter": { "receipt_ids": ["r_01J9…"] },  // optional; omit = all subjects for this grant
  "secret_ref": "…",                            // see §6.2
  "expires_at": "2027-01-19T00:00:00Z"          // optional, max 90 days
}
→ 201 { "subscription_id": "sub_01J9…", "expires_at": "…", "signing_key_id": "2026-12" }
```

- Subscriptions are scoped to a connection/grant (CORE §5). A business MUST
  only send events about subjects belonging to that grant's user. Guest
  transactions: the PA registers a per-receipt subscription using the
  receipt ID + a capability token issued in the execute response; no
  account link required.
- Endpoint MUST be HTTPS with a publicly valid certificate. Callback
  URLs are attacker-controlled: businesses MUST apply an SSRF guard at
  registration and before every delivery attempt — HTTPS only (port 443
  unless the deployment explicitly allows otherwise), no embedded
  credentials, hostname resolving only to public addresses (private,
  loopback, link-local including cloud-metadata, CGNAT, multicast and
  reserved ranges refused; one non-public DNS answer poisons the set),
  connection pinned to the validated addresses with certificate
  verification against the hostname (no DNS-rebinding window), and
  redirects never followed (a 3xx is a delivery failure; a moved
  endpoint re-registers). The same guard applies to any business-side
  callback URL (e.g. gateway order webhooks). Businesses
  MUST verify endpoint ownership before first delivery (challenge-response:
  POST a `business.subscription_challenge` event containing a nonce; the
  endpoint echoes it in the 2xx body) to prevent event-spam amplification
  against third parties.
- Subscriptions expire (max 90 days, renewable) and die on grant
  revocation under the single normative timeline
  (GRANTS-AND-REVOCATION.md §5.1): bound subscriptions are tombstoned
  and pending deliveries cancelled in the revocation commit, no new
  delivery attempt starts after commit, and distributed deployments
  MUST stop delivery within 5 minutes of revocation acceptance.
  Revocation MUST NOT delete the PA's ability to poll status for
  existing receipts during the dispute window.
- A PA MAY register multiple endpoints (e.g. phone + server); each is an
  independent subscription with independent retry state.

- **Registration freshness (cycle 21):** the signed registration body
  MUST carry `requested_at` inside the signed body, within ±5 minutes
  of business time; stale/future/missing is refused
  (`invalid_subscription_signature`). `signature.signed_at` is
  unauthenticated advisory (KNOWN-ISSUES #5) and MUST NOT be consulted —
  rewriting it cannot resurrect a captured registration, and a stale
  `signed_at` does not reject a fresh signed request. Draft 0.1
  wire-tightening (zero adopters; CHANGELOG): pre-cycle-21 bodies
  without `requested_at` are refused; SDK
  `buildSubscriptionRequest`/`build_subscription_request` stamp it.
  List/renew/delete are management-token bearer calls, not signed
  requests, and carry no `requested_at`.

### 4.2 Managing

`GET /merchant-agent-protocol/events/subscriptions` lists the grant's subscriptions;
`DELETE /merchant-agent-protocol/events/subscriptions/{id}` removes one. Businesses MUST NOT
require the conversation channel or a human UI for either.

> Implementation note (Draft 0.1): registration, signed challenge,
> list/renew/delete, scoped signed delivery with retry/dead-letter, and
> persistence are implemented in the reference server, independent
> seller, and hosted gateway (per tenant), proven by
> `conformance/event-subscriptions.mjs`. Subscribable namespaces are
> the core namespaces of §3 (`quote`, `approval`, `execution`,
> `receipt`, `cancellation`, `refund`, `payment`, `subscription`,
> `business`, plus the servers' `order` alias namespace): a pattern in
> any other namespace is refused as out of scope. Delivery scoping by
> subject: receipt/quote events go only to subscriptions whose
> subscriber + agent key match the approval behind the subject (a
> quote with no recorded approval has no owner and is delivered to
> nobody — it remains replayable by quote id); `subscription.cancelled`
> goes to the ended subscription's owner's other live subscriptions,
> never to the ended one; business-subject events go to every live
> subscription of the business/tenant. A `subject_filter` of receipt
> ids matches receipt subjects only. The reserved/emitted event types
> of §3 are proven by `conformance/cycle5-events.mjs`. Registration is signed by the
> PA agent key and bound to the approval's pseudonymous identity + key;
> management uses a one-time-returned bearer token (hash stored);
> renewal of an expired subscription re-runs the challenge.
> Subscriptions may bind to a grant (`grant_id`); revoking the grant
> stops bound subscriptions and cancels pending deliveries in the
> same commit (GRANTS-AND-REVOCATION.md §5, `conformance/grants.mjs`).

## 5. Delivery

- Transport: HTTPS POST of the envelope JSON, `Content-Type:
  application/json`, headers `Merchant-Agent-Protocol-Event-Id`, `Merchant-Agent-Protocol-Event-Type`,
  `Merchant-Agent-Protocol-Subscription-Id`, and `Merchant-Agent-Protocol-Signature` carrying the envelope
  `signature.value` for cheap pre-filtering; the envelope signature
  object is authoritative.
- Success: any 2xx within 10 seconds. Response body is ignored except for
  the subscription challenge (§4.1).
- Failure (non-2xx, timeout, TLS error): retry with exponential backoff and
  jitter — RECOMMENDED schedule: 1m, 5m, 30m, 2h, 6h, 24h, then daily —
  for at least 72 hours from first attempt. After that the business MAY
  stop retrying that event but MUST retain it for replay (§8) for at least
  30 days or the dispute window, whichever is longer.
- Deliveries for the same subject SHOULD be attempted in global
  `sequence` order (the subject subsequence),
  but retries make strict ordering impossible; receivers MUST NOT assume
  arrival order (§7). Deliveries for different subjects are independent —
  one failing endpoint/subject MUST NOT head-of-line block others beyond
  per-endpoint fairness limits.
- Businesses MUST rate-limit deliveries per endpoint (sustained rate,
  burst and concurrency caps) and honour `429` + `Retry-After` from the
  PA. Rate-limit deferral is not a delivery attempt and MUST NOT
  consume retry budget or dead-letter an event.
- Payload size: events are notifications, not data dumps. Envelope SHOULD
  stay under 64 KB; large attachments are referenced by signed URL.

- Dead-lettering: after the retry window the business MUST retain the
  event in an operator-visible dead-letter state (attempt history, last
  error) with a redrive path, rather than dropping it; retention/replay
  (§8) still applies. Redrive reuses the same `event_id`/envelope so
  receiver dedup covers it.

> Implementation note (Draft 0.1): the hosted gateway's brand order
> webhooks (`gateway/`) implement this section's delivery semantics —
> backoff schedule above, jitter, Retry-After floor, dead-letter +
> redrive, restart resume from persisted attempt state — proven by
> `conformance/webhook-retry.mjs`, with the SSRF guard above and
> per-endpoint rate limiting in `gateway/outbound.mjs` (proven by
> `gateway/outbound.test.mjs`, mock-resolver DNS cases included);
> replay (§8) is implemented in all
> three servers (see §8 note). Subscription registration/challenge (§4)
> for PA endpoints is implemented in all three servers (see §4 note);
> status polling (§9) remains the floor.

## 6. Signing, authentication, replay protection

### 6.1 Business → PA (events)

- Every event is signed as in §2 — signature REQUIRED. The PA MUST
  verify: signature present and valid under a key currently (or
  recently, §6.3) published in the discovery document, resolved by
  `signature.key_id`; `subject.business.domain` matches the business
  the subject belongs to; `occurred_at` is not implausibly in the
  future (>5 min skew); `event_id` not seen before (§7 dedup). An
  unsigned event fails verification by definition.
- An event failing verification MUST NOT change PA state. It SHOULD be
  logged for abuse reporting; repeated forgeries SHOULD trigger
  re-verification of the discovery document.

### 6.2 Endpoint authentication

Signature verification is the authentication. Additionally, a subscription
MAY carry a shared secret (PA-generated, delivered over the authenticated
connection at registration) sent as `Merchant-Agent-Protocol-Subscription-Secret` header, so
the PA can cheaply reject junk before signature verification. The secret
never substitutes for the signature.

### 6.3 Key rotation

Discovery documents publish current + previous keys with validity windows.
Events signed with a key valid at `occurred_at` MUST verify for at least
30 days after rotation. `business.key_rotated` is a courtesy notification;
the discovery document is authoritative. Compromised-key revocation is via
discovery document update + registry notice (see
DISCOVERY-AND-VERIFICATION.md); PAs MUST re-fetch discovery on signature
failure before rejecting an otherwise plausible event, at most once per
hour per business (anti-amplification).

### 6.4 PA → Business (subscription management, replay requests)

Authenticated under the connection/grant (CORE §4–5): signed requests or
the session mechanism of the transport binding
([TRANSPORT-BINDING.md](TRANSPORT-BINDING.md); PAP session, OAuth bearer +
DPoP, etc.). Replay/status requests for a receipt MUST be authorized for
that receipt's user — event history is personal data.

## 7. Ordering and deduplication (receiver rules)

`sequence` is global per business (§2), so a subject's events arrive as
a subsequence with normal gaps. Per subject, the PA tracks the last
applied event's `event_hash` and `sequence`.

- Dedup key is `event_id` (primary); `(subject, sequence)` is the
  second line of defence. An already-seen `event_id`, or an event whose
  `sequence` is ≤ the last applied sequence *for that subject*, is a
  duplicate/stale delivery: acknowledge (2xx), do not re-apply.
- Chain check: an event whose `previous_event_hash` equals the last
  applied `event_hash` for the subject (or is `null` for the subject's
  first event) is the next event — apply it, whatever its global
  sequence gap. A larger sequence with a matching chain link is not a
  gap.
- Gap: `previous_event_hash` does not match the last applied hash —
  an intermediate subject event is missing (or the event is forged /
  from a forked chain). The PA SHOULD buffer briefly (RECOMMENDED up
  to 60s) awaiting the missing link, then fetch via replay (§8) or
  poll status (§9) and apply the authoritative state. A gap MUST NOT
  block applying later *terminal* events (`cancellation.completed`,
  `receipt.delivered`) after a status poll confirms them.
- State application MUST be idempotent and monotonic in the lifecycle state
  machine: e.g. a delayed `receipt.status_changed: confirmed` arriving
  after `cancellation.completed` MUST NOT resurrect the receipt. Terminal
  states (`cancelled`, `delivered`, `refunded`-complete, `expired`) are
  absorbing except via a new modifying receipt.

## 8. Replay

```
GET /merchant-agent-protocol/events?subject=receipt:r_01J9…&after_sequence=6&limit=100
→ 200 { "events": [ …envelopes in sequence order… ], "next_cursor": "…" }
```

Subject selectors: `receipt:<receipt_id>`, `quote:<quote_id>` (the
quote subject only — `quote.expired`, not the receipt events of an
executed quote), `subscription:<subscription_id>`, `grant:<grant_id>`,
and `business` (business-subject events such as
`business.key_rotated`). Authorization follows the subject (§6.4):
receipt/quote ids are unguessable capabilities only in the guest/test
flow (authenticated reads off, declared in discovery); under
authenticated reads (TRUST-AND-IDENTITY §4.5, cycle 21) receipt- and
quote-subject replay require the signed owner proof (`events.read`
over `receipt_id` / `quote_id`; an unapproved quote binds to its
signed quote-request key, an unsigned unapproved quote is not
replayable by UUID), subscription/grant replay requires that record's
management token (a deleted subscription's token still authorizes
reading its `subscription.cancelled` event), and business-subject
events carry no personal data (key ids are already in the public
discovery document). A configured events token + `events.read` scope
authorizes any subject and is required for cross-subject `since`
replay. Missing/invalid proof MUST mask subject existence (same
401/403 for existent-but-not-yours and nonexistent ids).

- Returns retained events (§5: ≥30 days / dispute window) for subjects the
  grant owns. Cursor pagination; `after_sequence` is exclusive.
- Also supported: `GET /merchant-agent-protocol/events?since=<RFC3339>` across the grant's
  subjects, for PA catch-up after downtime. Businesses MAY cap the window
  (RECOMMENDED ≥30 days) and MUST document the cap in the discovery doc
  (`policies.event_retention_days`).
- Replay responses carry the same signed envelopes as original delivery —
  byte-identical `event_id`, `sequence`, `event_hash`, `signature` — so dedup works
  across push and pull.
- Pagination: `limit` (RECOMMENDED default 100, max 500) plus an opaque
  `next_cursor` bound to the query (subject or `since` window); a cursor
  replayed against a different query MUST be refused, not silently
  reinterpreted. `next_cursor: null` + `has_more: false` ends the walk.
- The response MUST make completeness checkable: `retention`
  (`event_retention_days`, `retained_from`, earliest/latest available
  sequence) and a `gap` object. If the requested `after_sequence`/`since`
  reaches before the retention window, `gap.detected` is true with the
  missing range and the recovery path (poll status §9, mark sequences up
  to the fetched state applied, resume replay) — a truncated replay MUST
  NOT look like a complete one.
- Dedup guidance is part of the contract (§7): deduplicate on `event_id`,
  second line `(subject, sequence)`; `sequence <= last_applied` is
  already applied. Businesses SHOULD restate this in the replay response
  so a fresh PA implementation cannot get it wrong.
- Authorization (§6.4): subject-scoped replay is authorized for that
  subject's owner (guest/test flow: unguessable ID; authenticated
  reads: signed owner proof per TRUST-AND-IDENTITY §4.5); cross-subject
  `since` replay MUST require a grant-scoped credential carrying an
  events-read scope (default vocabulary: `events.read`, SCOPES.md) and
  MUST fail closed when none is configured — it must never enumerate
  other customers' events.
- Sequence numbering is the §2 global per-business sequence (from 0):
  `after_sequence` is an exclusive global-sequence cursor, subject
  replay returns that subject's subsequence in sequence order, and
  subject completeness is proven by `previous_event_hash` chain
  continuity plus the `retention`/`gap` reporting above — not by
  consecutive sequence numbers.

> Implementation note (Draft 0.1): replay is implemented in the reference
> server, independent seller, and hosted gateway (`GET /merchant-agent-protocol/events`,
> per-brand on the gateway), proven by `conformance/event-replay.mjs` —
> subject + `since` queries, cursor pagination, gap/retention reporting,
> auth/scope fail-closed, and byte-identical envelopes across a
> SIGKILL restart from `MERCHANT_AGENT_PROTOCOL_STATE_FILE`. Quote/subscription/business
> subject replay and the §3 emitted types are proven by
> `conformance/cycle5-events.mjs`, including exactly-once
> `quote.expired` across restarts (a quote that lapses while the
> server is down is emitted once by the startup sweep, never twice). Prototype auth: optional
> `MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` bearer + `events.read` scope header; without it,
> subject replay uses the receipt-ID capability model of status polling
> and cross-subject replay is refused. Production binds replay to the
> grant/OAuth session (§6.4).

## 9. Status polling (the floor)

```
GET /merchant-agent-protocol/receipts/{receipt_id}
→ 200 { "receipt": { …current signed state… }, "last_sequence": 7,
        "status": "confirmed", "lifecycle_events": [ …signed envelopes… ],
        "updated_at": "…" }
```

- MUST be available at every conformance level ≥ L3, with or without
  webhooks. Conformance L4 requires webhooks in addition, never instead.
- Response includes `last_sequence`: the global sequence (§2) of the
  subject's most recent event, or `null` if it has none — so a PA can
  detect missed events (compare with its last applied sequence/hash
  for the subject) and decide whether replay is worthwhile.
- Polling rate limits MUST be declared in the discovery document and MUST
  permit at least 1 request/minute/receipt sustained — polling is the
  reliability floor, not a loophole to close.

## 10. Delivery guarantees, stated honestly

- **Guaranteed:** at-least-once attempt for ≥72h; retention + replay
  ≥30 days/dispute window; signed, sequenced, deduplicable envelopes;
  authoritative status always pollable.
- **Not guaranteed:** exactly-once delivery, arrival order, delivery to
  an endpoint that is down >72h (recover via replay/poll), sub-minute
  latency. Businesses SHOULD deliver within 60s of occurrence under
  normal operation and MUST declare typical latency in the discovery doc
  if they cannot.
- A business that emits an event contradicting its signed receipt (e.g.
  `cancellation.completed` for a receipt it later claims is valid) is bound by
  the signed event in dispute evidence, same as quotes/receipts (CORE §10).

## 11. Privacy and data minimization

- Event payloads contain only what the PA needs to act: status, times,
  amounts, references. No raw user identity, no other customers' data, no
  marketing content. `business.policy_changed` and similar MUST NOT be
  used as a promotional channel; PAs MAY drop subscriptions that abuse it,
  and conformance tests check payload discipline.
- Tracking references, confirmation codes, and support URLs in events are
  secrets-equivalent: endpoints and logs MUST treat them as such.

## 12. Conformance hooks

- Conformance L3: status polling (§9), `receipt.issued` semantics for
  async execute, signed hash-chained envelopes (§2) in status responses.
- Conformance L4: subscriptions, signed webhook delivery with retries, replay,
  core event types for every state transition the business can cause,
  gap/duplicate handling demonstrated against the validator's fault
  injection (duplicate, reorder, delay, forge — see
  DISCOVERY-AND-VERIFICATION.md §7).

## Open questions

- Server-sent events / WebSocket binding for always-on agents (webhook
  first; a pull-stream binding can reuse the same envelope).
- Cross-business event aggregation privacy (PA-side concern; out of scope).
- Event retention vs. data-deletion requests after dispute window closes.
