# Merchant Agent Protocol — Payments and Liability (Draft 0.1)

Status: Draft for discussion. 2026-12-19. Normative companion to
[CORE.md](CORE.md) §§7, 9, 10. Keywords MUST/SHOULD/MAY per RFC 2119/8174.

> **Not legal advice.** Liability defaults here are *protocol defaults* —
> what conforming implementations agree to honour between themselves.
> They do not override consumer-protection, payments, or contract law in
> any jurisdiction, and several sections are explicitly marked
> **LEGAL REVIEW TODO** before 1.0.

Core principle: **Merchant Agent Protocol does not move money. Merchant Agent Protocol binds money movement to an
approved commitment.** Approval (user agreed to this deal) and payment
authorization (this instrument may be charged up to this cap for this deal)
are separate objects, bound to the same `commitment_hash`, so neither can
be silently widened without the other.

## 1. Objects

### 1.1 Payment authorization

```json
{
  "payment_authorization_id": "01J…",
  "quote_id": "q_01J…",
  "commitment_hash": {"algorithm": "sha-256", "value": "…"},
  "payer": {"pseudonymous_id": "…"},
  "payee": {"domain": "trattoria.example",
            "legal_name": "Trattoria Example LLC"},
  "amount_cap": {"amount": "20.00", "currency": "USD"},
  "purpose": "deposit | full-payment | hold | no-show-fee | subscription",
  "rail": "card-wallet | card | bank-debit | bank-transfer |
           escrow | invoice | ap2-mandate",
  "instrument_ref": "provider-token-reference",   // NEVER a raw PAN/account
  "valid_from": "2026-12-19T23:14:02-08:00",
  "valid_until": "2026-12-25T21:00:00-08:00",
  "mandate_ref": {"type": "ap2", "mandate_id": "…", "mandate_hash": {"algorithm": "sha-256", "value": "…"}},
  "signature": {"key_id": "…", "algorithm": "Ed25519", "value": "…"}
}
```

Rules:

- Raw payment credentials (PAN, bank account numbers, wallet secrets)
  MUST NOT appear in any Merchant Agent Protocol message. Only provider-issued token
  references. A business receiving raw credentials MUST reject and SHOULD
  report the sending platform as non-conforming.
- **Cap equality (cycle 2).** There is exactly one worst-case number in
  a deal: the quote's `payment.amount_cap` (price + declared fees/taxes
  maximum, same currency as price, `>= price`). The approval's
  `scope.max_amount` and the authorization's `amount_cap` MUST each
  **exactly equal** it — same amount, same currency. "At least the
  price" is non-conforming: three different caps mean three different
  deals, and the widest silently wins at capture time. Mismatch is
  refused before recording (`consent.cap_mismatch` /
  `payment.cap_mismatch`), so a rejected approval never burns the quote.
  Money is non-negative safe-integer minor units; refunds are positive
  amounts on refund records, never negative money. Grant accounting
  reserves/spends at the cap, not the price (GRANTS-AND-REVOCATION §4).
- A charge, hold, or capture above `amount_cap`, after `valid_until`, or
  against a different `commitment_hash` is unauthorised by definition.
- **Binding fields.** The authorization names its `purpose` and
  `valid_until` (`<=` approval and quote expiry). Embedded in an
  approval, it is covered by the approval signature; payer is the
  approver and payee is `approval.business` by definition, and explicit
  `payer`/`business`/`quote_id` fields, when present, MUST match them.
  A standalone authorization (not embedded) MUST carry its own PA
  platform signature plus explicit payer/payee. `status` at presentation
  is a claim only; the business records authoritative state, and the
  receipt references the funding authorization
  (`payment_authorization_id`) so evidence bundles cannot substitute a
  different authorization — bundle `payment_authorization` MUST deep-equal
  the approval's.
- The authorization MUST be signed by the PA platform key (directly, or
  via the enclosing approval signature); where the rail
  supports it (AP2 mandate, wallet cryptogram), the rail's own proof is
  attached via `mandate_ref`/instrument proof and verified by the payment
  provider, not by the business re-implementing rail cryptography.
- One authorization = one commitment. Reuse across quotes, businesses, or
  purposes MUST be rejected (`payment.authorization_reused`). Recurring
  payments require a mandate (§3), not reuse.

### 1.2 Charge / hold / capture records

Every money movement produces a signed record referenced from the receipt:

```json
{
  "payment_record_id": "01J…",
  "type": "hold | capture | charge | refund | release | void",
  "receipt_id": "r_01J…",
  "commitment_hash": {"algorithm": "sha-256", "value": "…"},
  "amount": {"amount": "20.00", "currency": "USD"},
  "rail_reference": "provider-transaction-id",
  "status": "pending | settled | failed | reversed",
  "created_at": "…",
  "signature": {"key_id": "…", "algorithm": "Ed25519", "value": "…"}
}
```

Amounts are decimal strings, never floats. Currency is ISO 4217.
Taxes/fees breakdown MUST be itemised in the commitment, not discovered
in the charge.

## 2. Binding rules (the anti-bait-and-switch core)

1. Execute MUST present approval + (where money moves) payment
   authorization with **identical** `commitment_hash`. Mismatch →
   `payment.binding_mismatch`, no execution, no charge.
2. The business MUST NOT charge more than the commitment's stated maximum,
   even if its own costs changed; its remedy is to quote again, not to
   capture more. (Metered/usage capabilities declare a cap + unit prices
   in the commitment; the cap binds.)
3. If execution fails after a hold/charge, the business MUST release/void/
   refund automatically within the rail's window and MUST emit a
   lifecycle event + updated payment record. Keeping money for an
   unexecuted commitment is `business_fault` per se.
4. Partial execution (some line items fulfilled) MAY capture only the
   fulfilled portion if the commitment declares partial-capture terms;
   otherwise all-or-nothing.
5. Idempotency: execute carries `idempotency_key`; a replayed execute
   MUST return the original receipt and MUST NOT double-charge. Payment
   provider idempotency keys SHOULD be derived from the Merchant Agent Protocol
   `idempotency_key` so retries are safe end to end.

## 3. Mandates and AP2 reuse

Standing permission to pay (subscriptions, repeat orders, delegated
spending) is a **mandate**, distinct from per-deal approval:

```json
{
  "mandate_id": "01J…",
  "grantor": {"pseudonymous_id": "…"},
  "grantee_domain": "trattoria.example",
  "scope": {"capabilities": ["reserve"], "max_per_charge": "50.00",
            "max_per_period": {"amount": "200.00", "period": "P1M"},
            "currency": "USD"},
  "valid_from": "…", "valid_until": "…",
  "revocation": {"endpoint": "https://…/merchant-agent-protocol/mandates/01J…/revoke"},
  "signature": {"…": "PA platform key, user-authenticated at grant time"}
}
```

- Where an AP2 (Agent Payments Protocol) mandate exists, Merchant Agent Protocol SHOULD carry
  it by reference (`mandate_ref`, §1.1) rather than re-defining mandate
  semantics: AP2 proves *payment* authorisation; Merchant Agent Protocol's approval proves
  *deal* authorisation. Implementations MUST verify both when both are
  present, and MUST NOT treat an AP2 mandate alone as approval of a
  specific commitment unless the mandate scope explicitly covers that
  capability, amount, and business (APPROVAL-UX §5).
- Mandates MUST be revocable by the user at any time, on the single
  normative timeline (GRANTS-AND-REVOCATION.md §5.1): immediate at the
  PA for new quotes/approvals; the business refuses unexecuted
  commitments on notice, outer bound 24 hours from revocation.
  Revocation MUST NOT retroactively invalidate executed receipts.
- Mandate grants and revocations are signed, timestamped, and retained
  for the dispute window (TRUST-AND-IDENTITY §7).

## 4. Rails

Merchant Agent Protocol is rail-agnostic; capabilities declare accepted rails, quotes state
the rail-specific terms. Minimum semantics per rail:

| Rail | Hold | Capture timing | Refund path | Notes |
|------|------|----------------|-------------|-------|
| `card-wallet` / `card` | Pre-auth hold | On execution/completion per commitment | Original instrument | Tokenised only; network rules still apply |
| `bank-debit` | Rarely; declare if unavailable | On execution | Original account | Longer settlement; declare finality time in quote |
| `bank-transfer` | No | User-push; execution MAY wait for settlement if declared | Return transfer | Quote MUST state settlement-wait policy |
| `escrow` | Funds to escrow holder | Released on completion/evidence | Escrow return | For high-value/services; escrow holder + release conditions named in commitment |
| `invoice` | No | Net terms declared in commitment | Credit note | B2B; credit risk is business's unless insured |
| `ap2-mandate` | Per underlying instrument | Per mandate | Per underlying instrument | §3 |

- A quote MUST state: rail, when capture happens (`on-execute |
  on-completion | on-no-show | scheduled`), hold amount/duration if any,
  and refund timing. "Card required, charged sometime" is non-conforming.
- Holds MUST auto-release at `hold_expires_at` or on cancellation,
  whichever is earlier, and the release MUST be a signed payment record.
- Currency conversion, if any, MUST be in the commitment (rate source +
  margin), never applied silently at capture.
- **LEGAL REVIEW TODO:** money-transmission / e-money licensing if any
  Merchant Agent Protocol component (registry, escrow coordinator) ever touches funds;
  design intent is that it never does. PSD2/SCA, Reg E/Z, and card-network
  agent-transaction rules mapping per rail and jurisdiction.

## 5. Refunds, cancellations, chargebacks

### 5.1 Refund state machine

```
requested ──► approved ──► submitted ──► settled
    │             │             │
    │             │             └──► failed ──► (retry / alternate rail,
    │             │                            user notified)
    │             └──► denied (with reason code + evidence, disputable)
    └──► auto-approved (cancellation inside free-cancel window,
                        business_fault, unexecuted commitment)
```

- Cancellation inside the commitment's free-cancel window MUST
  auto-approve a full refund of amounts captured for the cancelled
  commitment, minus only fees the commitment declared.
- Refunds go to the original instrument unless the rail makes that
  impossible, in which case the alternative MUST be user-approved.
- Every transition emits a lifecycle event and a signed payment record
  (§1.2) referencing `receipt_id`. Refund SLA (submission deadline) MUST
  be declared in the commitment; missing it is `business_fault`.
- Late-cancel / no-show fees MAY be captured only if declared in the
  commitment, within `amount_cap`, and evidenced (e.g. check-in log
  reference in the receipt update). Undeclared fees MUST NOT be captured.

### 5.2 Chargebacks and disputes

Merchant Agent Protocol's goal is to make chargebacks rare and, when they happen, decidable
from evidence rather than assertion. The **dispute evidence bundle**
(CORE §10) is:

```json
{
  "dispute_id": "01J…",
  "receipt_id": "r_01J…",
  "discovery_document": {"document_hash": {"algorithm": "sha-256", "value": "…"}, "merchant_agent_protocol_version": "0.1",
                         "archived_at": "…"},
  "quote": {"…": "full signed quote incl. commitment"},
  "approval": {"…": "full signed approval; method + mandate ref if any"},
  "payment_authorization": {"…": "cap, hash, rail ref; no raw credentials"},
  "receipt": {"…": "full signed receipt"},
  "payment_records": ["…"],
  "lifecycle_events": ["…"],
  "communications_ref": "hash of conversation transcript, if any"
}
```

- Businesses SHOULD present the bundle to their payment provider as
  representment evidence; PAs SHOULD present it to the user's issuer.
  A bundle whose signatures verify and whose hashes chain
  (quote → approval → authorization → receipt) is strong evidence the
  user approved this deal at this cap; a bundle with a broken chain is
  strong evidence they did not.
- In-protocol dispute SHOULD be attempted before chargeback where the
  commitment declares a dispute window and support route; this MUST NOT
  be used to delay or waive statutory chargeback/consumer rights.
  **LEGAL REVIEW TODO:** enforceability of "dispute-first" clauses by
  jurisdiction; assume unenforceable against consumers until reviewed.
- Dispute outcomes are signed records referencing the bundle hash and
  feed reputation credentials (TRUST-AND-IDENTITY §5).

## 6. Liability matrix (protocol defaults)

"Liable" = bears the loss / owes the refund between conforming parties,
absent contrary law or explicit contract. Evidence column = what decides
it. All rows **LEGAL REVIEW TODO** before 1.0.

| Scenario | Business | PA platform | User | Payment provider | Deciding evidence |
|----------|----------|-------------|------|------------------|-------------------|
| Quote dishonoured (price/terms changed at execute) | **Liable**: honour quote or refund all + declared remedy | — | — | — | Signed quote vs. capture |
| Charge above cap / after expiry / wrong hash | **Liable**: refund excess immediately | Liable if it signed the over-cap authorization | — | Per network rules | Authorization vs. payment record |
| User approved exact commitment, service delivered as committed | — | — | **Bound**: pays; no-show/late fees as declared | — | Hash-chained bundle |
| Agent error: PA executed a commitment the user never approved (no/invalid approval) | Must refund if it executed without valid approval | **Liable** to user; indemnifies business that verified properly | Not bound | Per network rules | Absent/invalid approval signature |
| Agent error: user approved, but PA misrepresented the deal on the approval surface | — if business delivered as quoted | **Liable** to user for the delta | Bound to business; recourse vs. platform | — | Approval surface record vs. commitment (APPROVAL-UX §7) |
| Forged approval (platform key compromised) | Protected if it verified signature + key status at execute time | **Liable**; key-compromise duties §7 | Not bound | Per network rules | Key history, revocation timestamps |
| Business never delivers / service not as committed | **Liable**: full refund | — | — | Chargeback backstop | Receipt vs. lifecycle/completion evidence |
| User no-show, fee declared + evidenced | Keeps declared fee only | — | **Liable** for declared fee | — | Commitment + no-show evidence |
| Fraud: stolen instrument used via PA | Protected if bundle verifies + rail proof valid | Liable if approval-surface auth was below declared strength | Per issuer/law (typically protected) | **Per network/issuer rules** | Rail proof, approval method |
| Duplicate charge (idempotency failure) | **Liable** if business-side; platform if PA retried with new key | (see left) | Never liable | Reversal mechanics | Idempotency keys, payment records |
| Delegate/provider (SaaS) issued bad quote under delegation | **Liable to user/PA** (delegation ≠ liability transfer) | — | — | — | Delegation scope + signed quote |
| Registry attested falsely (licence/conformance) | Liable for its own conduct | — | — | — | Registry's published methodology + claim; registry liability per its terms — **LEGAL REVIEW TODO** |
| Force majeure / impossibility | Refund unperformed portion | — | No fee for unperformed service | — | Lifecycle events, notices |

Defaults that MUST NOT be contracted away in Merchant Agent Protocol terms presented to
consumers: refund for unexecuted commitments, cap binding (§2.2),
approval-hash binding, and evidence-bundle availability. Whether even
these survive local law is a review item, not an assumption.

## 7. Key compromise and incident duties

- On suspected platform/business key compromise: revoke immediately
  (TRUST-AND-IDENTITY §1.3; timeline GRANTS-AND-REVOCATION.md §5.1 —
  publish at once, verifiers bounded by the 1-hour discovery-cache
  rule), notify counterparties with unexecuted commitments, and freeze
  mandate-based execution until re-keyed.
- Transactions signed before `revoked_at` stand unless individually
  disputed; transactions after MUST be rejected. The compromise window
  (earliest suspected time) SHOULD be published; liability for the window
  follows §6 "forged approval" row.
- Payment-provider incidents (token vault breach etc.) follow rail rules;
  Merchant Agent Protocol messages never contain raw credentials, so a Merchant-Agent-Protocol-layer breach
  SHOULD NOT yield chargeable instruments — a design property conformance
  tests MUST check (no PAN-shaped strings in any message).

## 8. Jurisdiction caveats

- Consumer rights (cooling-off, unfair-terms, chargeback, accessibility)
  vary and override protocol defaults. Commitments SHOULD declare
  `governing_law` and `service_jurisdiction`; a PA MUST surface mismatch
  with the user's jurisdiction when it affects cancellation/refund rights.
- Tax: commitment MUST itemise taxes and state who remits; marketplace/
  facilitator tax rules are vertical-profile territory.
  **LEGAL REVIEW TODO:** sales-tax/VAT treatment for agent-mediated sales.
- Regulated verticals (health, finance, legal, alcohol, age-restricted)
  add identity/licence requirements via profiles; core Merchant Agent Protocol MUST NOT be
  used to route around them.
- Data protection (GDPR/CCPA etc.): pseudonymous IDs and data minimisation
  help but do not by themselves establish compliance; retention defaults
  in discovery `policies` MUST be honoured and are auditable.
  **LEGAL REVIEW TODO:** controller/processor roles for PA, business,
  registry, delegate.

## 9. Errors introduced by this document

| Code | Meaning | Retry? |
|------|---------|--------|
| `payment.binding_mismatch` | Approval/authorization hash or cap mismatch | No — re-quote |
| `payment.authorization_reused` | Authorization presented twice / wrong commitment | No |
| `payment.cap_exceeded` | Capture attempted above `amount_cap` | No |
| `payment.authorization_expired` | Past `valid_until` | New authorization |
| `payment.rail_declined` | Provider declined (reason per rail) | Per rail |
| `payment.hold_expired` | Hold lapsed before capture | Re-quote/re-hold |
| `payment.refund_denied` | Refund denied with reason + evidence | Dispute |
| `dispute.evidence_incomplete` | Bundle missing/broken hash chain | Complete bundle |

## 10. Legal review TODO list (blocking for 1.0)

1. Enforceability of signed-quote-as-binding-offer and approval-as-acceptance
   by jurisdiction; e-signature statutes (ESIGN/UETA, eIDAS).
2. Liability matrix §6 vs. consumer-protection and payment-network rules;
   can platform indemnities be standardised?
3. Mandate/delegated-spending authority (APPROVAL-UX §6) and
   unauthorised-transaction allocation.
4. Registry/attester liability and safe harbours.
5. Money-transmission, escrow, and stored-value licensing boundaries.
6. Tax collection/remittance for agent-mediated transactions.
7. Data-protection roles, retention vs. evidence-retention conflict.
8. Accessibility and discrimination law for approval surfaces and
   abuse-escalation criteria.

## 11. Implementation note (Draft 0.1)

`payments/mock-provider.mjs` is the reference enforcement of §§1–2 and
§5: cap bound to one `commitment_hash`, single-use authorization,
idempotent capture, refund state machine with partial refunds, and
evidence-bundle assembly that verifies the hash chain before emitting
(a broken chain is `merchant-agent-protocol.dispute.evidence_incomplete` with a per-check
report). Proven by `conformance/payment-hardening.mjs` in CI. Wire
error codes are `merchant-agent-protocol.payment.<code>` / `merchant-agent-protocol.dispute.<code>`; §9 lists
the suffixes. Amounts on the wire are integer minor units
(`common.schema.json` `money`), superseding the decimal-string
illustration in §1. Mandates/AP2 (§3) and real rails remain
unimplemented; the mock moves no money.
