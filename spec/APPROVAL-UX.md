# Merchant Agent Protocol — Approval UX (Draft 0.1)

Status: Draft for discussion. 2026-12-19. Normative companion to
[CORE.md](CORE.md) §7 step 3. Keywords MUST/SHOULD/MAY per RFC 2119/8174.

Approval is where Merchant Agent Protocol's security model meets a human. Cryptographically,
the user approves a `commitment_hash`. Experientially, the user approves
*what the surface showed them*. This document binds those two together:
if the surface misrepresents the commitment, the approval is defective
and liability follows the platform (PAYMENTS-AND-LIABILITY §6), so the
surface requirements below are normative, not design guidance.

## 1. What the user sees

Before an `explicit` approval can be recorded, the PA surface MUST render,
from the signed commitment itself (never from business-supplied marketing
copy or conversation text):

1. **Who:** business display name + domain; attestation tier
   (T0–T4, TRUST-AND-IDENTITY §2) in plain language when T0/T1 or when
   tier is below the user's floor
   (TRUST-AND-IDENTITY §8). Delegate/provider identity if a delegate
   issued the quote ("via Reservations SaaS for Trattoria Example").
2. **What:** the commitment `summary` plus structured essentials for the
   capability (date/time with timezone, party size, items, location/
   service area). Times MUST be shown in the user's timezone with the
   business timezone noted when they differ.
3. **How much, worst case:** total price, itemised taxes/fees, amount
   charged now vs. held vs. due later, deposit/no-show/late-cancel fees,
   and the `amount_cap` — phrased as "You will not be charged more than
   $X for this booking."
4. **Until when / how to undo:** quote expiry countdown, free-cancel
   deadline, cancellation fee schedule, modify/refund route.
5. **Data released:** exact fields from `data_required` that will be sent
   (e.g. "Your name and mobile number"), each field named, none hidden
   under "and other information."
6. **Recurrence:** if the commitment creates a subscription/mandate,
   amount, cadence, end/renewal terms, and how to cancel — as a separate,
   explicit opt-in, never pre-checked or bundled into a one-off approval.

The surface MUST NOT: pre-select approval, use countdown pressure beyond
the factual quote expiry, hide fees behind expansion that the approve
action does not require opening (fees affecting worst case must be
visible without interaction), or present conversation/negotiation text
as if it were commitment terms. If summary and structured fields
conflict, the PA MUST block approval and report
`approval.commitment_inconsistent` — the business must re-quote.

### 1.1 Rendering record

At approval time the PA MUST store a rendering record: commitment hash,
the exact field values rendered (or a hash of the rendered payload +
template version), surface type, timestamp, authentication method. This
record is the evidence in "the agent misrepresented the deal" disputes
and MUST be retained for the dispute window. It is held by the PA and
disclosed to the user on request and in disputes; it MUST NOT be sent to
the business by default (it may contain user-context data).

## 2. What the user signs

The user does not sign raw hashes. The PA, after user confirmation,
creates and platform-signs the approval object:

```json
{
  "approval_id": "01J…",
  "quote_id": "q_01J…",
  "commitment_hash": {"algorithm": "sha-256", "value": "…"},
  "approver": {"type": "user | delegate | mandate",
               "pseudonymous_id": "…", "platform": "agent.example"},
  "approval_method": "explicit | mandate | delegated",
  "mandate_id": null,
  "delegation_id": null,
  "data_released": ["display_name", "phone"],
  "approved_at": "2026-12-19T23:14:02-08:00",
  "expires_at": "2026-12-19T23:20:00-08:00",
  "auth_strength": "device-biometric | password | session | none",
  "signature": {"key_id": "…", "algorithm": "Ed25519", "value": "…"}
}
```

- `expires_at` MUST NOT exceed the quote's expiry. An approval presented
  after `expires_at` MUST be rejected (`approval.expired`).
- `auth_strength` MUST truthfully reflect the confirmation used.
  Businesses MAY declare minimum auth strength per capability/value in
  advance; the PA MUST step up authentication or refuse, never overstate.
- Where the platform supports user-held keys (passkeys/WebAuthn), the
  approval SHOULD additionally carry a user signature over the commitment
  hash; this upgrades non-repudiation but MUST NOT be required for
  participation (platform signature + rendering record is the baseline).

## 3. Approval state machine and reuse prevention

```
            render            confirm             execute
  quoted ──────────► presented ──────► approved ──────────► consumed
     │                   │                │  │
     │ expiry            │ decline/       │  │ expiry (quote or approval)
     ▼                   ▼ timeout        ▼  ▼
  expired             declined         expired   (terminal; re-quote)
```

- **Single-use:** an approval is consumed by exactly one successful
  execute. A second execute with the same `approval_id` MUST return the
  original receipt if the `idempotency_key` matches, otherwise MUST be
  rejected (`approval.reused`). Approvals MUST NOT be transferable
  across quotes, businesses, users, or commitments — the hash binding
  makes this cryptographic, and businesses MUST verify it, not trust the
  PA's assertion.
- **Decline is free and final for that quote.** Declining MUST NOT incur
  fees, holds, or reputation penalty, and the PA MUST NOT re-present the
  identical commitment as if new (re-quoting with changed terms is a new
  presentation, labelled with what changed).
- **Timeout ≠ approval.** No response, app closed, notification ignored:
  the quote expires unapproved. There is no implicit consent path in Merchant Agent Protocol.
- **Changed terms = new approval.** Any change to price, time, fees,
  data required, or cancellation terms after approval requires a new
  quote and a new approval, even if the change favours the user.
  (Purely informational lifecycle updates on an executed receipt do not.)

## 4. Accessibility and surface requirements

Approval surfaces are consent surfaces; inaccessibility is a consent
defect.

- MUST meet WCAG 2.2 AA for the approval flow: full keyboard/screen-reader
  operability, focus order matching reading order, no colour-only
  meaning, target sizes, contrast.
- MUST offer a non-visual path with equivalent information (screen reader,
  voice): the §1 essentials read in full before confirmation, with the
  worst-case amount and cancellation terms not skippable by design.
- MUST support plain-language rendering: reading level appropriate to the
  user's settings, numbers also in words for high-value approvals
  (RECOMMENDED above a user/platform threshold), currency and timezone
  always explicit.
- MUST NOT use dark patterns: symmetric approve/decline prominence, no
  confirm-shaming, no disguised recurrence (§1.6), no fake urgency.
- Voice-only surfaces MUST require an unambiguous affirmative ("approve"
  / explicit confirmation phrase), MUST read back worst-case amount and
  date/time, and MUST offer "send me the details" deferral. Ambiguous
  utterances ("okay", "sure", silence) MUST NOT be recorded as approval
  for commitments above the platform's declared voice threshold.
- Approval requests MUST be rate-limited per user (platform policy) and
  batched where possible; approval fatigue is a security vulnerability.
  A PA SHOULD warn when a business generates repeated near-identical
  quotes requiring approval. Reference PA-side brake (cycle 18,
  `kit/core.mjs` `createApprovalGate`): per-business and global prompt
  budgets per hour, identical-commitment dedupe (a commitment already
  presented or declined is never re-prompted as new), and a decline
  cooldown for the same business+capability+amount. The gate never
  approves; over-budget prompts are batched/deferred, and the reason is
  the PA's own record, not a signal to the business.

Conformance: approval-surface requirements are tested by attestation +
spot audit (TRUST-AND-IDENTITY §4.3), not by the business-side suite.
Platforms claiming Merchant Agent Protocol conformance MUST publish their surface
attestation; businesses MAY set policy floors on it in advance.

## 5. Mandates: standing approval within limits

A mandate lets the PA approve without interrupting the user, inside
limits the user set while attentive. Mandate object: see
PAYMENTS-AND-LIABILITY §3; approval-relevant scope fields:

```json
"scope": {
  "capabilities": ["restaurant.reserve_table"],
  "businesses": {"allow": ["trattoria.example"], "min_attestation_tier": "T1"},
  "max_amount_cap": {"amount": "50.00", "currency": "USD"},
  "max_per_period": {"amount": "200.00", "period": "P1M"},
  "data_release_max": ["display_name", "phone"],
  "conditions": {"free_cancellation_required": true,
                 "no_recurrence": true, "max_no_show_fee": "20.00"}
}
```

Rules:

- Mandate creation is itself an `explicit` approval (§§1–2) showing the
  full scope in plain language, with expiry (RECOMMENDED ≤ 12 months,
  MUST be finite).
- Representation (cycle 3): the mandate travels on the approval as a
  principal-signed `mandate` object (`schemas/common.schema.json#/$defs/mandate`:
  `kind: standing_mandate|delegation`, principal, delegate+relationship
  for delegation, scope {capability_ids, business_domains, max_amount
  (money), data_fields, conditions}, validity window,
  `sub_delegation_allowed: false`, principal signing key + signature,
  `mandate_hash` over the mandate core). `approval_method` is
  `delegated_mandate` (the schema enum; earlier "mandate"/"delegated"
  spellings in this document are descriptive). A `delegated_mandate`
  approval without a mandate object, or a delegate approver without a
  delegation mandate, MUST be refused (`merchant-agent-protocol.consent.mandate_required`);
  tampered scope/hash/signature is `merchant-agent-protocol.consent.mandate_invalid`.
- A mandate approval (`approval_method: "delegated_mandate"`) is valid only if
  every scope dimension covers the commitment: capability, business/tier,
  amount cap, period budget remaining, data fields, conditions. Any
  dimension exceeded → fall back to explicit approval; the PA MUST NOT
  partially apply a mandate.
- The user MUST be notified of each mandate execution promptly (receipt
  delivery) with a one-action revoke/undo path where the commitment
  allows cancellation.
- Mandates MUST be listed, inspectable, and revocable in one place on the
  PA surface; revocation follows the single normative timeline
  (GRANTS-AND-REVOCATION.md §5.1): immediate at the PA for new
  quotes/approvals, business-side refusal of unexecuted commitments on
  notice within 24 hours, executed receipts stand.
- Mandates MUST NOT cover: first transaction with a T0 business above a
  platform-declared small threshold, regulated capabilities requiring
  explicit consent by profile/law, or commitments with recurrence unless
  recurrence is explicitly in scope.
- AP2 mandates (payment) and Merchant Agent Protocol mandates (deal) compose: both scopes
  must cover the commitment; neither substitutes for the other
  (PAYMENTS-AND-LIABILITY §3).

## 6. Delegated approval

Delegation = one human authorising another (or an assistant role) to
approve on their behalf: family member booking for a parent, employee
booking for a team, executive assistant, caregiver.

```json
{
  "delegation_id": "01J…",
  "principal": {"pseudonymous_id": "…"},
  "delegate": {"pseudonymous_id": "…", "relationship": "family | employee |
               assistant | caregiver | other"},
  "scope": {"…": "same shape as mandate scope, §5"},
  "valid_from": "…", "valid_until": "…",
  "principal_signature": {"…": "platform-signed at grant, explicit approval"},
  "revocation": {"endpoint": "…"}
}
```

- Granting delegation requires explicit approval by the principal showing
  scope, delegate identity, and expiry. Delegates MUST NOT sub-delegate
  unless the grant explicitly allows it (default: no), and sub-delegation
  MUST narrow, never widen, scope.
- Delegated approvals carry `approval_method: "delegated_mandate"`, the
  delegation `mandate` object (principal, delegate, relationship, scope),
  and the delegate's pseudonymous ID; the receipt MUST
  show both principal and delegate so the business and principal can audit
  who approved what.
- The principal MUST be notified of delegated executions (receipt copy)
  unless the grant explicitly suppresses per-transaction notice, and MUST
  be able to revoke instantly; revocation semantics and timelines as
  §5 / GRANTS-AND-REVOCATION.md §5.1.
- Businesses MUST accept conforming delegated approvals on equal footing
  unless a capability profile requires the principal personally (e.g.
  regulated/healthcare consent) — declared in advance.
- **LEGAL REVIEW TODO:** authority of delegates (minors, guardianship,
  employment), and liability allocation principal vs. delegate vs.
  platform (PAYMENTS-AND-LIABILITY §10.3). Protocol records *that*
  delegation was granted and used; it does not by itself create legal
  authority where none exists.

## 7. Spending limits and user controls

The PA MUST provide user-set controls, enforced before presentation and
before mandate execution:

- Per-transaction, per-day, per-period caps (overall and optionally per
  business/category); commitments above cap require explicit approval
  with step-up auth, or are blocked if the user chose hard caps.
- Category/business allow- and block-lists; minimum trust tier by
  category; maximum deposit/no-show exposure.
- "Always ask" list: capabilities/businesses where mandates/delegation
  never apply.
- Cooling-off: OPTIONAL user setting delaying execution of approvals
  above a threshold, with cancel during the delay; businesses see only a
  later execute, within quote expiry the PA must manage (re-quote if
  needed).

Limits are PA-side policy; businesses MUST NOT be able to probe a user's
limits (no oracle: a declined/expired quote reveals nothing about why).

## 8. Errors introduced by this document

| Code | Meaning | Retry? |
|------|---------|--------|
| `approval.expired` | Approval or quote expired before execute | Re-quote |
| `approval.reused` | Approval already consumed by another execute | No |
| `approval.binding_mismatch` | Approval hash ≠ quote commitment hash | No — re-quote |
| `approval.commitment_inconsistent` | Summary vs. structured fields conflict | Business re-quotes |
| `approval.auth_strength_insufficient` | Below capability's declared floor | Step up auth |
| `approval.mandate_scope_exceeded` | Mandate does not cover this commitment | Explicit approval |
| `approval.delegation_invalid` | Delegation expired/revoked/out of scope | Principal approval |
| `approval.declined` | User declined; terminal for that quote | New quote only |

## 9. Open questions

- Standard rendering-record format and audit process for platform
  attestation (who audits the auditors?).
- User-held-key approvals (passkeys) as default vs. option; recovery UX.
- Approval for multi-party commitments (group orders/bookings): multiple
  approvers, split caps — depends on multi-party core design.
- Children/teens and supported decision-making: profiles, not core.
- Cross-platform mandate portability when a user switches PA.
