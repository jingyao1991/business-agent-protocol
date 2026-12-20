# Business Agent Protocol — Events and Lifecycle (Draft 0.1)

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

Every event is a single JSON object with this envelope. Field names are
normative; unknown fields MUST be ignored by receivers (forward
compatibility), unknown `type` values MUST be stored/ignored, not error.

```json
{
  "bap_version": "0.1",
  "event_id": "evt_01J9Z3K7Q8M2N4P6R8T0V2X4Z6",
  "type": "receipt.status_changed",
  "occurred_at": "2026-12-20T15:04:05Z",
  "business": { "domain": "trattoria.example.com", "legal_name": "Trattoria Example LLC" },
  "subject": {
    "receipt_id": "r_01J9…",
    "quote_id": "q_01J9…",
    "commitment_hash": {"algorithm": "sha-256", "value": "9f2c…"}
  },
  "sequence": 7,
  "previous_sequence": 6,
  "data": { "status": "confirmed", "previous_status": "pending" },
  "signature": "base64url(Ed25519 over canonical JSON of all fields except signature)"
}
```

Rules:

- `event_id`: globally unique, opaque, MUST NOT be reused by the business
  for a different event. ULID/UUIDv7 RECOMMENDED (sortable, no coordination).
- `occurred_at`: RFC 3339 UTC, when the state change happened at the
  business — not when delivery was attempted. Delivery time is transport
  metadata, never a substitute.
- `subject`: MUST identify the receipt (or quote, for pre-execution events
  such as quote expiry) the event is about. Events about nothing in
  particular are not BAP events; use the conversation channel (CORE §8).
- `sequence`: per-subject monotonic integer starting at 1, incremented by
  exactly 1 per event on that subject. This is the ordering primitive (§7).
- `signature`: over the canonical JSON (RFC 8785 JCS) of the envelope with
  `signature` removed, using a key published in the discovery document.
  `kid` identifies the key. Receivers MUST verify before acting (§6).

## 3. Event types (core registry)

Core types are namespaced `receipt.*`, `quote.*`, `payment.*`,
`subscription.*`, `business.*`. Vertical profiles MAY add types under their
profile namespace (e.g. `travel.flight_delayed`); they MUST NOT redefine
core types. A profile type that is really a core state change MUST also emit
the core event (e.g. a flight delay emits `receipt.status_changed` with
`data.detail_type: "travel.flight_delayed"`), so a PA with no profile
knowledge still learns the state changed.

| Type | When | Required `data` |
|------|------|-----------------|
| `quote.expiring` | Hold/quote expiry is near (business-declared lead time) | `expires_at` |
| `quote.expired` | Quote lapsed unexecuted | `expired_at` |
| `receipt.created` | Execute succeeded (mirrors the execute response; for async execute, this is the completion signal) | `status`, `confirmation_code` if any |
| `receipt.status_changed` | Any status transition not covered by a more specific type | `status`, `previous_status` |
| `receipt.delayed` | Fulfilment time moved later (flight, delivery, appointment) | `previous_starts_at`, `new_starts_at` (or `new_eta`), `reason_code` |
| `receipt.shipped` | Goods left the business | `carrier`, `tracking_ref`, `eta` if known |
| `receipt.delivered` | Goods/service delivered | `delivered_at`, `proof_ref` if any |
| `receipt.price_changed` | Price of a *future/recurring* charge changed, or a quoted-but-unexecuted price is withdrawn | `previous_price`, `new_price`, `effective_at`, `requires_approval` (bool) |
| `receipt.cancelled` | Cancelled by either party | `cancelled_by` (`user`/`business`/`system`), `reason_code`, `refund` object or `null` |
| `receipt.modified` | Terms changed via an approved modify action | `modifying_receipt_id`, `changed_fields` |
| `payment.captured` | Authorized amount captured | `amount`, `payment_ref` |
| `payment.refunded` | Refund issued (full or partial) | `amount`, `refund_ref`, `expected_settlement_by` |
| `payment.failed` | A scheduled/recurring charge failed | `amount`, `reason_code`, `retry_at` if any, `action_required` |
| `subscription.renewing` | Renewal charge upcoming (lead time per profile/policy) | `renews_at`, `price` |
| `subscription.cancelled` | Subscription ends | `effective_at`, `cancelled_by` |
| `business.policy_changed` | Material policy change affecting existing receipts/grants | `policy`, `effective_at`, `summary_url` |
| `business.key_rotated` | Signing key rotation (also published in discovery doc) | `new_kid`, `old_kid`, `valid_from` |

Normative constraints:

- `receipt.price_changed` with `requires_approval: true` MUST NOT take
  effect for that user until a new Quote → Approve cycle completes; the
  event is a proposal trigger, not a fait accompli. Price changes to an
  already-executed, already-paid commitment are prohibited outright: the
  signed quote binds (CORE §10). A business that cannot honour a price
  MUST emit `receipt.cancelled` with refund, not silently reprice.
- `receipt.cancelled` by the business MUST state the refund (amount,
  method, expected settlement) or explicitly `refund: null` with a
  `reason_code` the user can dispute.
- `reason_code` values come from the error taxonomy (CORE §10) extended
  with lifecycle codes (`capacity`, `weather`, `carrier`, `user_request`,
  `payment`, `policy`, `force_majeure`, `other`). Free-text `reason` MAY
  accompany, never replace, the code.

## 4. Subscription

Events are delivered to endpoints the PA registers. There is no implicit
subscription from having transacted.

### 4.1 Registering

```
POST /bap/events/subscriptions
{
  "endpoint": "https://agent.example/bap/events",
  "event_types": ["receipt.*", "payment.*"],   // or ["*"]
  "subject_filter": { "receipt_ids": ["r_01J9…"] },  // optional; omit = all subjects for this grant
  "secret_ref": "…",                            // see §6.2
  "expires_at": "2027-01-19T00:00:00Z"          // optional, max 90 days
}
→ 201 { "subscription_id": "sub_01J9…", "expires_at": "…", "signing_kid": "2026-12" }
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
- Subscriptions expire (max 90 days, renewable) and die immediately on
  grant revocation. Revocation MUST stop delivery within 5 minutes and
  MUST NOT delete the PA's ability to poll status for existing receipts
  during the dispute window.
- A PA MAY register multiple endpoints (e.g. phone + server); each is an
  independent subscription with independent retry state.

### 4.2 Managing

`GET /bap/events/subscriptions` lists the grant's subscriptions;
`DELETE /bap/events/subscriptions/{id}` removes one. Businesses MUST NOT
require the conversation channel or a human UI for either.

> Implementation note (Draft 0.1): registration, signed challenge,
> list/renew/delete, scoped signed delivery with retry/dead-letter, and
> persistence are implemented in the reference server, independent
> seller, and hosted gateway (per tenant), proven by
> `conformance/event-subscriptions.mjs`. Registration is signed by the
> PA agent key and bound to the approval's pseudonymous identity + key;
> management uses a one-time-returned bearer token (hash stored);
> renewal of an expired subscription re-runs the challenge. Grant
> revocation has no grant object in the prototypes yet — unsubscribe
> and expiry are the implemented stop paths.

## 5. Delivery

- Transport: HTTPS POST of the envelope JSON, `Content-Type:
  application/json`, headers `BAP-Event-Id`, `BAP-Event-Type`,
  `BAP-Signature` (mirroring the envelope signature for cheap pre-filtering;
  the envelope signature is authoritative).
- Success: any 2xx within 10 seconds. Response body is ignored except for
  the subscription challenge (§4.1).
- Failure (non-2xx, timeout, TLS error): retry with exponential backoff and
  jitter — RECOMMENDED schedule: 1m, 5m, 30m, 2h, 6h, 24h, then daily —
  for at least 72 hours from first attempt. After that the business MAY
  stop retrying that event but MUST retain it for replay (§8) for at least
  30 days or the dispute window, whichever is longer.
- Deliveries for the same subject SHOULD be attempted in `sequence` order,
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
> for PA endpoints is the remaining unimplemented piece; status polling
> (§9) remains the floor.

## 6. Signing, authentication, replay protection

### 6.1 Business → PA (events)

- Every event is signed as in §2. The PA MUST verify: signature valid under
  a key currently (or recently, §6.3) published in the discovery document;
  `business.domain` matches the business the subject belongs to;
  `occurred_at` is not implausibly in the future (>5 min skew); `event_id`
  not seen before (§7 dedup).
- An event failing verification MUST NOT change PA state. It SHOULD be
  logged for abuse reporting; repeated forgeries SHOULD trigger
  re-verification of the discovery document.

### 6.2 Endpoint authentication

Signature verification is the authentication. Additionally, a subscription
MAY carry a shared secret (PA-generated, delivered over the authenticated
connection at registration) sent as `BAP-Subscription-Secret` header, so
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
the session mechanism of the transport binding (PAP session, OAuth bearer +
DPoP, etc.). Replay/status requests for a receipt MUST be authorized for
that receipt's user — event history is personal data.

## 7. Ordering and deduplication (receiver rules)

Per subject, the PA tracks `last_applied_sequence`.

- `sequence == last_applied + 1`: apply, advance.
- `sequence <= last_applied`: duplicate or stale — acknowledge (2xx),
  do not re-apply. Dedup key is `(subject, sequence)`; `event_id` dedup
  is a second line of defence.
- `sequence > last_applied + 1`: gap. The PA SHOULD buffer the event
  briefly (RECOMMENDED up to 60s) awaiting the missing sequence, then
  either fetch via replay (§8) or poll status (§9) and apply the
  authoritative state, marking sequences up to the fetched state as
  applied. A gap MUST NOT block applying later *terminal* events
  (`receipt.cancelled`, `receipt.delivered`) after a status poll confirms
  them.
- State application MUST be idempotent and monotonic in the lifecycle state
  machine: e.g. a delayed `receipt.status_changed: confirmed` arriving
  after `receipt.cancelled` MUST NOT resurrect the receipt. Terminal
  states (`cancelled`, `delivered`, `refunded`-complete, `expired`) are
  absorbing except via a new modifying receipt.

## 8. Replay

```
GET /bap/events?subject=receipt:r_01J9…&after_sequence=6&limit=100
→ 200 { "events": [ …envelopes in sequence order… ], "next_cursor": "…" }
```

- Returns retained events (§5: ≥30 days / dispute window) for subjects the
  grant owns. Cursor pagination; `after_sequence` is exclusive.
- Also supported: `GET /bap/events?since=<RFC3339>` across the grant's
  subjects, for PA catch-up after downtime. Businesses MAY cap the window
  (RECOMMENDED ≥30 days) and MUST document the cap in the discovery doc
  (`policies.event_retention_days`).
- Replay responses carry the same signed envelopes as original delivery —
  byte-identical `event_id`, `sequence`, `signature` — so dedup works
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
  receipt's user (guest flow: receipt ID + capability token); cross-subject
  `since` replay MUST require a grant-scoped credential carrying an
  events-read scope (default vocabulary: `events.read`, SCOPES.md) and
  MUST fail closed when none is configured — it must never enumerate
  other customers' events.
- Sequence numbering: §2 defines per-subject sequences; an implementation
  MAY use a global monotonic sequence instead provided per-subject order
  is the subsequence and the hash chain (`previous_event_hash`) still
  links each subject's events — gap detection then reads the global range
  plus chain continuity. (Draft 0.1 reference/seller/gateway do this,
  starting at 0.)

> Implementation note (Draft 0.1): replay is implemented in the reference
> server, independent seller, and hosted gateway (`GET /bap/events`,
> per-brand on the gateway), proven by `conformance/event-replay.mjs` —
> subject + `since` queries, cursor pagination, gap/retention reporting,
> auth/scope fail-closed, and byte-identical envelopes across a
> SIGKILL restart from `BAP_STATE_FILE`. Prototype auth: optional
> `BAP_EVENTS_TOKEN` bearer + `events.read` scope header; without it,
> subject replay uses the receipt-ID capability model of status polling
> and cross-subject replay is refused. Production binds replay to the
> grant/OAuth session (§6.4).

## 9. Status polling (the floor)

```
GET /bap/receipts/{receipt_id}
→ 200 { "receipt": { …current signed state… }, "last_sequence": 7,
        "status": "confirmed", "updated_at": "…" }
```

- MUST be available at every conformance level ≥ L3, with or without
  webhooks. L4 requires webhooks in addition, never instead.
- Response includes `last_sequence` so a PA can detect missed events and
  decide whether replay is worthwhile.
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
  `receipt.cancelled` for a receipt it later claims is valid) is bound by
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

- L3: status polling (§9), `receipt.created` semantics for async execute.
- L4: subscriptions, signed webhook delivery with retries, replay,
  core event types for every state transition the business can cause,
  gap/duplicate handling demonstrated against the validator's fault
  injection (duplicate, reorder, delay, forge — see
  DISCOVERY-AND-VERIFICATION.md §7).

## Open questions

- Server-sent events / WebSocket binding for always-on agents (webhook
  first; a pull-stream binding can reuse the same envelope).
- Cross-business event aggregation privacy (PA-side concern; out of scope).
- Event retention vs. data-deletion requests after dispute window closes.
