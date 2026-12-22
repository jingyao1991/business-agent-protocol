# Merchant Agent Protocol — Multi-Party Actions and Failure Semantics (Draft 0.1)

Status: Draft for discussion. 2026-12-19.
Normative companion to [CORE.md](CORE.md) §7 (Action lifecycle), §9
(Payments), §10 (Errors, disputes, liability). Keywords MUST / MUST NOT /
SHOULD / SHOULD NOT / MAY are per RFC 2119 / RFC 8174.

Two hard problems live here: (A) actions with more than one human in them —
group bookings, split payment, one approver for many; and (B) the fact
that networks fail mid-transaction, so "did it execute?" sometimes has no
immediate answer. Both are specified so that no party has to guess, and no
guess can cost the user money twice.

---

# Part A — Multi-party actions

## 1. Roles

A multi-party action has one **organizer** (the user whose PA proposes) and
zero or more **participants**. Each participant has a role, declared in the
quote:

| Role | Meaning | Approval needed |
|------|---------|-----------------|
| `approver` | Must approve the commitment (or their share of it) | Yes — own approval, §3 |
| `payer` | Pays a declared share | Yes — payment authorization for their share |
| `attendee` | Named on the booking/order, no payment | No (but data release rules apply, §5) |
| `beneficiary` | Receives the good/service (gift, booking for another) | No |

One person may hold several roles. The organizer is always at least an
`approver`. Participants are identified to the business by pseudonymous ID
+ only the data fields the capability declares (CORE §5); a participant's
PA is addressed via an invitation (§2), never by exposing raw identity to
the organizer or business beyond what each party consents to share.

## 2. Invitation flow

```
Organizer PA ──Propose (participants, shares)──► Business
Business ──Quote (group commitment, per-participant shares)──► Organizer PA
Organizer approves own share ──► Business creates group action: status=collecting
Business/Organizer PA ──Invitation (quote ref, share, expiry)──► each participant PA
Each participant approves/pays or declines ──► Business
Threshold met ──► Execute ──► Receipt (group) + per-participant sub-receipts
Threshold missed by deadline ──► Expire/abort per §4, all holds released
```

- The group quote is a normal signed quote (CORE §7) whose commitment
  includes: participant list with roles and shares, the **completion
  policy** (§4), the **collection deadline**, and what happens on partial
  completion. `commitment_hash` covers all of it — nobody approves a
  different deal than the one that executes.
- Invitations carry: business identity, quote reference + commitment hash,
  the invitee's own share and role, deadline, and a capability-scoped
  invitation token. An invitation MUST NOT reveal other participants'
  payment details; names/roles of co-participants are revealed only as the
  organizer and each participant consent (default: first name / display
  name for social actions like dinners; nothing for e.g. split purchases).
- Invitation delivery is out-of-band by design (the organizer's PA sends it
  through whatever channel connects the humans; the business MAY also send
  if it holds a consented channel). Merchant Agent Protocol standardizes the invitation
  *payload*, not the social graph.

## 3. Approvals and split payment

- Each `approver`/`payer` approves **their share of the exact commitment
  hash**: approval object = CORE approval + `share_id`. Approval of a share
  is not approval of the whole, and MUST NOT be presented as such.
- **Split payment:** each payer's payment authorization is bound to
  `commitment_hash + share_id` and capped at their share amount (CORE §9
  binding, per-share). The business MUST NOT charge any payer more than
  their approved share, MUST NOT charge a payer for another's defaulted
  share unless the quote's completion policy explicitly said so *and* that
  payer approved that term, and MUST itemize per-share captures on the
  group receipt.
- Shares may be fixed amounts, percentages, or itemized (each payer owns
  specific line items). Rounding: the quote MUST state who absorbs
  rounding residue (default: organizer), so shares sum exactly to total.
- **One approver, many beneficiaries** (parent books for family, assistant
  books for a team, employer pays): a single `approver`/`payer` with
  multiple `attendee`/`beneficiary` participants. Delegated approval —
  where the approver acts under a standing grant from another user
  (assistant, family member, employee) — MUST record the delegation chain
  in the approval (`approved_by`, `on_behalf_of`, grant reference, limits
  checked). The business sees that approval was delegated and under what
  limits; the receipt names the accountable approver. Spending-limit and
  capability-scope checks from the grant (CORE §5) apply at approval time,
  not just connection time.

## 4. Completion policies (declared in the quote, never improvised)

| Policy | Semantics |
|--------|-----------|
| `all_or_nothing` | Execute only when every required approval/payment is in by the deadline; otherwise abort, release all holds/authorizations, charge nobody. Default for group bookings. |
| `threshold` | Execute when a declared quorum (count or amount) is met; latecomers join by modify action if capacity remains. |
| `organizer_covers` | At deadline, organizer may approve covering shortfall — requires a *new* approval for the increased amount; never automatic. |
| `partial_fulfil` | Fulfil the shares that completed (e.g. ship paid items, seat paid attendees); unfulfilled shares expire uncharged. Only where the capability declares it safe. |

- Holds: inventory held during collection is bounded by the quote's hold
  expiry; businesses MAY require a deposit/hold from the organizer for
  scarce inventory (CORE §11), declared in the quote.
- Declines and silence are equivalent at deadline: not approved = not
  charged, not bound. A participant who declined MUST NOT be re-invited
  for the same quote more than once (anti-nagging), and declines are not
  reported to the business beyond count, unless the participant consents.
- After execution, changes are modify/cancel actions on the group receipt:
  removing a participant, transferring a share, or cancelling for all
  follow the quote's cancellation terms per share; one participant's
  cancellation MUST NOT silently reprice the others — repricing requires
  new approvals from those affected.

## 5. Data rules

- Attendee data (name on reservation, dietary needs, ticket holder) is
  released by each participant's own PA under their own consent, or by the
  organizer where the organizer legitimately holds it (booking for a child)
  — the receipt records which. Businesses MUST NOT use participant data
  for marketing absent that participant's own grant.
- Each participant receives a **sub-receipt**: their share, their payment,
  group confirmation reference, and their own modify/cancel/dispute route.
  The organizer receives the group receipt. Disputes are per-share unless
  the failure is group-wide.

---

# Part B — Failure semantics

## 6. Idempotency (normative, all mutating operations)

- Every mutating request (execute, modify, cancel, refund request,
  subscription create) MUST carry an `idempotency_key` generated by the
  PA, unique per intended operation (UUIDv7/ULID RECOMMENDED), scoped to
  (business, grant, capability).
- Same key + same payload → business MUST return the original result
  (same receipt, same status code semantics) without re-executing, for at
  least 24 hours, RECOMMENDED 7 days. Same key + *different* payload →
  `409 idempotency_conflict`; never execute the second payload under a
  reused key.
- The PA MUST generate the key before first transmission and MUST reuse it
  on every retry of that operation — including retries after timeout,
  crash, or app restart. Keys are therefore persisted by the PA *before*
  the request is sent (write-ahead), alongside the quote/approval they
  belong to.
- Idempotency covers the business's side effects: one key ⇒ at most one
  charge, one reservation, one shipment, however many times the request
  arrives.

## 7. Unknown outcome: timeouts and partial failure

The execute request can fail in three distinguishable ways, and one
indistinguishable way:

| Observation | Meaning | PA behaviour |
|-------------|---------|--------------|
| 2xx + signed receipt | Executed | Done; store receipt |
| 4xx with error taxonomy code | Not executed, will not execute as-is | Fix per error; new attempt = new key if payload changes |
| 5xx / `transient` error | Not executed (business asserts) | Retry same key after backoff |
| **Timeout / connection reset / no response** | **Unknown: may or may not have executed** | **Resolve, don't guess (§7.1)** |

### 7.1 Resolving unknown outcome

1. The PA MUST NOT issue a fresh execute with a new key for the same
   commitment until the unknown is resolved. (That is how users get
   charged twice and double-booked.)
2. Resolution, in order: (a) retry execute with the **same idempotency
   key** — safe by §6, returns original result if it executed; (b) query
   `GET /merchant-agent-protocol/actions/{quote_id}` / receipt status (EVENTS-AND-LIFECYCLE
   §9) which MUST report one of `not_executed`, `executing`, `executed`
   (+ receipt), `failed` (+ error), `compensated` (§8); (c) await
   `receipt.issued` event if subscribed.
3. Businesses MUST make execute outcome queryable by quote ID and by
   idempotency key for at least the dispute window. "We don't know either"
   is a conformance failure at L3+.
4. If the business reports `executing` beyond its declared SLA (capability
   metadata, CORE §6), the PA MAY escalate via support conversation
   referencing the quote; the user MUST be shown "confirming with
   business" state, never a false success or false failure.
5. Payment authorization in unknown-outcome limbo: authorization holds
   MUST auto-expire per payment-rail rules; a business MUST NOT capture
   against an execute it cannot produce a receipt for.

### 7.2 Async execution

Where execution is inherently asynchronous (manual review, carrier
booking), execute returns `202` with `status: executing` and an expected
completion bound; completion is signalled by `receipt.issued` /
`receipt.status_changed` event and is always pollable. Async is declared
in capability metadata, not sprung on the PA. Quote hold and payment
authorization lifetimes MUST cover the declared async window, or the quote
MUST say they don't and what then happens.

## 8. Partial execution and compensation

Multi-step fulfilment (flight + hotel, order with 3 items, group action
under `partial_fulfil`) can partially succeed. Rules:

- The quote declares **atomicity**: `atomic` (all-or-nothing; business
  compensates internally on partial failure) or `partial_allowed` with
  per-line pricing so partial outcomes are priceable. Default: `atomic`.
- On partial failure under `atomic`: business MUST compensate — refund
  captures, release holds, cancel sub-bookings — without requiring the
  user to ask, and emit events per line plus a final
  `receipt.status_changed: compensated` (or `cancelled` with refund).
  Compensation completion bound declared in capability metadata
  (RECOMMENDED ≤ 24h for refunds initiated, settlement per rail).
- On partial success under `partial_allowed`: receipt itemizes fulfilled
  vs. unfulfilled lines, charges only fulfilled lines (or refunds the
  rest immediately), and each unfulfilled line states its reason code.
- Compensation is not a favour; failure to compensate within the declared
  bound is `business_fault` in the error taxonomy and dispute evidence
  (quote + approval + partial receipt + missing compensation) is
  sufficient on its face (CORE §10).
- Rollback of the *user-visible* commitment vs. internal steps: Merchant Agent Protocol does
  not standardize business-internal transactions/sagas. It standardizes
  the observable contract: final state is one of executed-as-quoted,
  partially-executed-as-declared, or compensated-to-zero — never
  silently in between.

## 9. Offline and queued actions

PAs act from phones, planes, and dead zones; businesses go down for
maintenance. Queued intent is a first-class state, with consent guardrails:

- **Queued proposal:** PA may queue a Propose while offline; on reconnect
  it requests a fresh quote. Quotes are never queued — a stale quote is
  re-quoted, and if terms changed materially (price, time, cancellation),
  user re-approval is REQUIRED. Materiality thresholds may be set in the
  grant (e.g. "auto-approve ≤ $X, same terms"); absent such a grant,
  any change = re-approve.
- **Queued execute:** approval already given for an exact commitment hash
  may execute when connectivity returns, provided quote/hold not expired
  and approval not revoked in the interim. If the quote expired while
  queued, §7.1 resolution + re-quote applies; the PA MUST NOT execute
  against an expired quote hoping for the best.
- **Standing instructions** ("book the usual table when reservations open",
  "reorder when stock returns"): expressed as scoped grants with
  capability, price cap, counterparty, and expiry (CORE §5), executed
  under the same lifecycle; each execution still produces quote + receipt,
  and approval is the standing grant checked against the actual quote —
  if the quote exceeds grant bounds, it stops and asks. Standing grants
  MUST be listable/revocable in one place on the PA surface and MUST
  expire (RECOMMENDED ≤ 12 months, renewable).
- **Business-side queueing:** a business MAY accept execute into a queue
  (202 async, §7.2) but MUST NOT accept proposals it cannot quote within
  declared SLA; `503 transient` with `Retry-After` is the honest answer.

## 10. Error taxonomy additions

Extends CORE §10. Every error: `code`, `category`, human `message`,
`retryable` (bool), `retry_after` if applicable, `support_ref`.

`idempotency_conflict`, `quote_expired`, `approval_mismatch` (hash/share),
`insufficient_approval` (threshold unmet), `participant_declined`,
`capacity_lost` (hold expired, inventory gone — business_fault if hold was
valid), `payment_declined`, `payment_unknown`, `execution_unknown`
(transient, resolve per §7.1), `partially_executed`, `compensation_pending`,
`grant_exceeded` (standing instruction bounds), `revoked`.

## 11. Conformance hooks

- L3: idempotency (§6), unknown-outcome resolution (§7.1), outcome
  queryable by quote/key, atomicity declaration.
- L4: multi-party roles/shares/completion policies, sub-receipts,
  compensation bounds, queued/standing-instruction handling, delegated
  approval records.
- Validator fault injection (DISCOVERY-AND-VERIFICATION.md §7): duplicate
  execute, execute-timeout-then-retry, partial fulfilment, threshold-miss
  group action, expired-quote execute attempt. Passing means: no double
  charge, no double booking, no silent partial state, ever.

## Open questions

- Cross-business atomicity (flight on A + hotel on B as one commitment):
  explicitly out of scope for 0.1; PA orchestrates, each leg atomic,
  compensation per leg. Revisit with design partners.
- Participant identity portability across PAs (invitee uses a different
  agent platform): invitation payload is platform-neutral; discovery of
  invitee's PA is a social-layer problem Merchant Agent Protocol does not solve.
- Legal treatment of delegated approval across jurisdictions.
