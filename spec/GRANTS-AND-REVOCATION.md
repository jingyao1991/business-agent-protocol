# Grants and Revocation Cascade

Status: Draft 0.1 normative. Companion: [CORE.md](CORE.md) §5,
[SCOPES.md](SCOPES.md), [EVENTS-AND-LIFECYCLE.md](EVENTS-AND-LIFECYCLE.md),
[PAYMENTS-AND-LIABILITY.md](PAYMENTS-AND-LIABILITY.md),
[APPROVAL-UX.md](APPROVAL-UX.md). Wire shape:
`schemas/grant.schema.json`.

A **grant** is the standing-consent object CORE §5 always implied: a
scoped, expiring, revocable permission from one user (presented by
their personal agent) to one business. It bounds what the agent may do
without asking again — it never replaces the hash-bound approval of a
specific quote. A transaction under a grant still goes
Quote → Approve → Execute → Receipt; the grant is checked at approval
and again at execution.

## 1. The grant object

Fields (normative shape in the schema):

- `grant_id` — business-issued, `grant_<uuid>`.
- `status` — `active` | `revoked` | `expired`. `expired` is computed
  from `expires_at`; `revoked` is terminal and recorded.
- `grantor` — `{pseudonymous_id, platform}`; never raw user identity.
- `business` — the business the grant is issued to. A grant is valid
  at exactly one business (on a hosted gateway, exactly one tenant).
- `scopes` — scope ids (SCOPES.md) the grant covers.
- `capability_ids` — capabilities the grant is limited to; empty means
  every capability whose required scopes are covered.
- `data_fields` — data fields the PA may release under the grant.
  Approval `scope.data_fields_consented` MUST be a subset. Empty means
  no personal data fields are consented.
- `spending_cap` — cumulative money cap, or `null`. REQUIRED when
  `scopes` includes `payments.authorize`. Accounting (§4) counts
  executed charges plus reservations held by pending bound approvals.
- `purpose` — human-readable purpose shown at grant time.
- `issued_at`, `expires_at` — grants always expire. The reference
  profile caps lifetime at 90 days (default 30); renewal is a new
  grant with fresh consent, never a silent extension.
- `revoked_at`, `revocation_reason` — set on revocation.
- `agent_key_id` — the PA signing key the grant is bound to. Bound
  approvals and subscriptions MUST be signed by the same key: knowing a
  pseudonymous id is not enough to spend someone else's grant.
- `usage` — `{spent_minor, reserved_minor, remaining_minor, currency}`
  accounting snapshot at signing time.
- `signature` — the business signs the grant document as issued and as
  its status/usage changes, so the PA holds a verifiable record of the
  terms it consented to and of the revocation.

## 2. Issuing, listing, revoking

Discovery advertises `endpoints.grants`. The reference profile:

```
POST   /merchant-agent-protocol/grants                 issue (signed request)
GET    /merchant-agent-protocol/grants?grantor_id=&platform=   list (management token)
GET    /merchant-agent-protocol/grants/:id/audit       audit log (management token)
POST   /merchant-agent-protocol/grants/:id/revoke      revoke + cascade (management token)
DELETE /merchant-agent-protocol/grants/:id             same as revoke
```

- **Issue** is a signed request, like subscription registration: the
  agent signing key travels with the request, the signature covers the
  canonical body, and a nonce is replay-rejected per grantor + key.
  Freshness (cycle 21) is the **signed body `requested_at`** — required,
  within ±5 minutes of business time, stale/future/missing refused
  (`invalid_grant_signature`). `signature.signed_at` is unauthenticated
  advisory (KNOWN-ISSUES #5) and MUST NOT be consulted: rewriting it
  cannot resurrect a captured issuance request, and a stale `signed_at`
  does not reject a fresh signed request. This is a Draft 0.1
  wire-tightening (zero adopters; recorded in CHANGELOG): pre-cycle-21
  bodies without `requested_at` are refused, migration is to stamp it
  inside the signed body (SDK `buildGrantRequest`/`build_grant_request`).
  List/audit/revoke are management-token bearer calls, not signed
  requests, and carry no `requested_at`. Issuance additionally requires a
  **consent proof** (cycle 3): the request names the `business` it is
  for and carries `consent: {method, consented_at, terms_hash}` where
  `method` is `explicit_confirmation|biometric|passkey`, `consented_at`
  is within ±5 minutes, and `terms_hash` is the SHA-256 hash object over
  the canonical exact terms shown to the user — `{business, grantor,
  scopes, capability_ids, data_fields, spending_cap, purpose,
  expires_at}` (normalized: empty capability_ids, null spending_cap,
  ISO expiry). The agent signature proves key possession; the consent
  proof binds the user's agreement to those exact terms at that
  business. Missing/mismatched proof is refused
  (`merchant-agent-protocol.consent.grant_consent_invalid`) before issuance, and the consent
  (plus any `signer` authority, TRUST-AND-IDENTITY §4.4) is recorded on
  the signed grant document. Signer-authority policy
  (`policies.signer_authority_required`) applies to issuance as it does
  to approvals. The business MUST refuse scopes
  it does not support (`grant_scope_exceeded`), capabilities it does
  not offer, and a `payments.authorize` scope without a spending cap.
  The response is `201 {grant, management_token}`; the token is
  returned exactly once and only its hash is stored.
- **List** requires the management token of any grant belonging to
  that grantor (the subscription-list pattern) and returns that
  grantor's grants at this business, current status and usage signed.
- **Revoke** requires the grant's management token (a deployment MAY
  additionally accept a signed revocation request). Revocation is
  idempotent: revoking an already-revoked grant returns the original
  cascade summary and changes nothing. A business MUST NOT require a
  human UI, phone call, or conversation to revoke.
- **Audit** returns the append-only audit log for the grant (§6).

Guest transactions need no grant. A grant is required only when the PA
wants standing permission (subscriptions beyond one receipt, mandate
approvals, cumulative spending bounds) — and once an approval,
subscription, or payment authorization names a grant, the grant rules
below apply in full. Naming a grant you do not hold is an error, never
a silent downgrade to guest flow.

## 3. Binding: approval, subscription, payment

- **Approval** carries optional `grant_id`. When present the business
  MUST verify, before recording: grant exists at this business;
  `active` and unexpired (`grant_expired` 410 / `grant_revoked` 403);
  `grantor` equals the approver's pseudonymous id + platform; the
  approval signing key is the grant's agent key; the capability is
  allowed; the capability's required scopes ⊆ grant `scopes`
  (`grant_scope_exceeded` 403); consented data fields ⊆ grant
  `data_fields`; and the spending cap (§4). Execution re-checks the
  grant: a grant that expired or was revoked between approval and
  execution MUST NOT execute.
- **Payment authorization** carries optional `grant_id`, which MUST
  equal the approval's `grant_id` when either is present. Payment
  under a grant requires the `payments.authorize` scope, a cap
  currency matching the quote, and `amount_cap` within the grant
  spending cap. A voided authorization id (§5) MUST never be accepted
  again (`payment_authorization_voided`).
- **Event subscription** carries optional `grant_id`. When present:
  grant active/unexpired, subscriber = grantor, registration key =
  grant agent key, subscription scopes ⊆ grant scopes. Renewal
  re-checks the grant, and delivery checks it again before every
  attempt (defense in depth: even a missed cascade cannot deliver).
- Destructive/irreversible scopes in a grant do not waive per-action
  approval (SCOPES.md §3). A grant containing `orders.cancel` bounds
  *which* cancellations may be approved; it does not approve them.

## 4. Spending-cap accounting

`remaining = spending_cap − spent − reserved`, where `spent` and
`reserved` are accounted at the **amount cap** (the single worst-case
number, PAYMENTS-AND-LIABILITY §1.1), not the quote price: `spent` is
the sum of caps of executed bound approvals and `reserved` is the sum
of caps held by pending bound approvals (recorded, not executed, not
invalidated, not expired). Accounting at price would let concurrent
captures up to each cap collectively exceed the grant cap. A new bound
approval whose cap exceeds `remaining` MUST be refused
(`grant_spending_cap_exceeded`), so concurrent pending approvals
cannot collectively overspend the cap. Reservations release when the
approval executes (becoming spent), expires, or is invalidated.
Refunds do not restore cap headroom unless the business's published
policy says so — the cap bounds gross authorized spend by default.

## 5. Revocation cascade

Revoking a grant is one atomic state transition. In the same commit
that marks the grant `revoked`, the business MUST:

1. **Stop bound subscriptions** — every subscription bound to the
   grant that is not already deleted is tombstoned and its delivery
   timers cancelled. Pending deliveries for them are cancelled (not
   retried, not dead-lettered). Delivery stops in the same commit
   (reference profile); the normative outer bound for distributed
   deployments is 5 minutes from revocation acceptance (§5.1).
   Brand-configured order webhooks on a hosted gateway are the
   business's own configuration, not user consent, and are NOT
   stopped by a user grant revocation.
2. **Invalidate pending approvals** — bound approvals that are
   recorded but not executed and not expired are invalidated.
   Executing one returns `approval_invalidated`. The quote itself is
   not burned: a fresh approval (guest, or under a new grant) may
   supersede the invalidated one before quote expiry.
3. **Void uncaptured payment authorizations** — the payment
   authorizations carried by those invalidated approvals are voided
   and their ids permanently refused. Authorizations already captured
   by an execution are not voided — money that moved is unwound by
   refund/dispute, not by pretending the capture never happened.
4. **Emit signed events** — `business.grant_revoked` and
   `business.grant_cascade_completed` (payload carries the cascade
   summary), hash-chained per grant with global sequence numbers,
   replayable via `GET /merchant-agent-protocol/events?subject=grant:<id>` under the
   grant management token or the events credential, and included in
   authorized `since=` catch-up. `business.grant_issued` is emitted
   at issuance the same way.
5. **Write the audit log** (§6) — one entry per effect, in the same
   commit, so a crash cannot leave a revoked grant with a partial
   cascade or a cascade with no record.

What revocation does NOT do: cancel executed orders/bookings, delete
receipts, or remove the PA's ability to poll status and dispute
existing receipts during the dispute window (EVENTS §4.1). It stops
future consent, not history. Data already released under the grant is
governed by the business's retention policy and applicable law; the
grant record and audit log are retained as evidence of the consent
that was given and withdrawn.

The revoke response returns the signed revoked grant, the cascade
summary (`subscriptions_stopped`, `pending_deliveries_cancelled`,
`approvals_invalidated`, `payment_authorizations_voided`, `events`),
and the audit entries, so the PA can verify completeness without
trusting a bare "done".

### 5.1 Revocation timelines (single normative table)

Every revocation deadline in Merchant Agent Protocol is defined here and only here
(cycle 4). Other documents (TRUST-AND-IDENTITY, EVENTS-AND-LIFECYCLE,
PAYMENTS-AND-LIABILITY, APPROVAL-UX, KEY-CUSTODY, GATEWAY) point at
this table; where an older draft stated a different number — grant
webhook delivery "within 24h" vs "5 minutes" vs "immediately" — this
table supersedes it. "Commit" is the atomic state transition that
records the revocation at the party that holds the state; "outer
bound" is the maximum propagation delay a distributed deployment may
take before the effect is observable everywhere it must be. No
revocation has a 24-hour grace except the mandate row, where the
revoking party (the PA) and the enforcing party (the business) differ.

| Revoked thing | Effect | Deadline |
|---------------|--------|----------|
| Grant | New quotes/approvals/executions under it refused; future data release under it stops | Immediate at commit (execution re-checks, §3) |
| Grant | Pending bound approvals invalidated; uncaptured payment authorizations voided | Same commit (§5) |
| Grant | Bound subscriptions tombstoned, pending deliveries cancelled, no new delivery attempt starts | Same commit; outer bound 5 minutes from revocation acceptance |
| Subscription (delete/expiry) | Delivery stops | Same commit; outer bound 5 minutes |
| Mandate / delegation (APPROVAL-UX §§5–6) | PA stops issuing new quotes/approvals under it | Immediate at the PA |
| Mandate / delegation | Business refuses unexecuted commitments approved under it once notified; pending mandate approvals invalidated | On notice, outer bound 24 hours from revocation; executed receipts stand |
| Account-linking token | Future data release under the link stops; bound subscriptions as subscription row | Immediate at commit |
| Business/platform signing key (compromise/loss) | Updated discovery published marking key `revoked` with `revoked_at`; private key destroyed | Immediately on suspected compromise — no deliberate delay (TRUST-AND-IDENTITY §1.3, KEY-CUSTODY drill) |
| Signing key | Verifiers reject signatures at/after `revoked_at`; pre-`revoked_at` signatures remain verifiable, flagged in disputes | On seeing the updated discovery; stale-cache bound: discovery `Cache-Control` max-age ≤ 3600s, so a PA MUST NOT rely on a cached discovery older than 1 hour for a new commitment, and MUST re-fetch on signature failure (EVENTS §6.3) |
| Provider delegation (`delegations[]`) | Republishing discovery without the delegation revokes it; gateway honours it for new quotes | Immediate once published/seen; same 1-hour stale-cache bound as keys |
| Verification claim / conformance badge | Issuer revokes on failed re-test / material failure; suspension pending re-pass | Immediately on determination; claim treated as absent and attestation tier recomputed on seeing the revocation/expiry |
| Grant/mandate/key | Executed receipts, status polling, and dispute rights for existing receipts | Not revoked — retained for the dispute window |

## 6. Audit log

Append-only, per grant, persisted with the grant. Entries:
`{audit_id, grant_id, action, actor, occurred_at, details}` with
actions `grant.issued`, `grant.revoked`, `subscription.stopped`,
`delivery.cancelled`, `approval.invalidated`,
`payment_authorization.voided`, `cascade.completed`. The log is the
evidence bundle's answer to "what did this consent cover, when was it
withdrawn, and what stopped as a result" — businesses MUST NOT rewrite
or prune it inside the dispute/retention window.

## 7. Errors

Taxonomy codes (category.code): `consent.grant_not_found`,
`consent.grant_revoked`, `consent.grant_expired`,
`consent.grant_spending_cap_exceeded`,
`consent.approval_invalidated`, `policy.grant_scope_exceeded`,
`policy.invalid_management_token`,
`payment.payment_authorization_voided`,
`validation.invalid_grant` (malformed issue request),
`consent.grant_replay` (nonce reuse).

## Implementation note (Draft 0.1)

Implemented in the reference server, independent seller, and hosted
gateway (per tenant): signed issuance, list/audit/revoke, binding
checks on approval/payment/subscription, spending-cap accounting,
atomic cascade with events + audit, persistence across restart
(single grant_issued / grant_revoked state records). Proven by
`conformance/grants.mjs`. Issuance consent proof and signer-authority binding are implemented in
all three servers (cycle 3). Production deployments should additionally
bind issuance to the OAuth account-linking session (CORE §5) and resolve
PA platform keys live from platform discovery (CIMD/Web Bot Auth)
rather than the reference profile's pinned directory snapshot.
