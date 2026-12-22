# Mock payment provider (reference)

Zero-dependency simulation of the rail-side enforcement in
[`spec/PAYMENTS-AND-LIABILITY.md`](../spec/PAYMENTS-AND-LIABILITY.md).
Merchant Agent Protocol does not move money — this provider proves the binding rules a real
provider/business pair must enforce before money moves:

- **Authorize** — one authorization = one `commitment_hash`, `amount_cap`
  is the maximum chargeable, opaque token references only (PAN-shaped
  tokens rejected), duplicate authorization ids rejected.
- **Capture** — amount ≤ cap, identical hash and currency, before
  `valid_until`, **single-use** (partial capture consumes the
  authorization; the remainder is released), idempotent replay returns
  the original signed payment record with no double charge.
- **Void** — unused authorizations only.
- **Refund** — §5.1 state machine
  (`requested → approved|auto-approved|denied → submitted → settled|failed`),
  partial refunds accumulate and cumulative refunds never exceed the
  captured amount; denied/failed refunds move no money and consume no
  refundable balance; idempotent by key.
- **Evidence bundle** — `buildEvidenceBundle` assembles the §5.2
  chargeback bundle (discovery hash, signed quote/approval/receipt,
  payment authorization + signed payment records, lifecycle events)
  only after verifying the hash chain and cap; a broken chain throws
  `merchant-agent-protocol.dispute.evidence_incomplete` with a per-check report.

Payment records are Ed25519-signed over the canonical form; verify with
`verifyRecord(record, provider.key.public_key)`.

Errors use the wire taxonomy `merchant-agent-protocol.payment.<code>` (§9 lists the suffixes):
`binding_mismatch`, `authorization_reused`, `cap_exceeded`,
`authorization_expired`, `rail_declined`, `refund_denied`.

```bash
node conformance/payment-hardening.mjs   # 25 checks, also in CI
```

Not a payment service: no rails, no persistence, no mandates/AP2 yet
(§3), amounts are integer minor units per the schemas (the spec's
decimal-string illustration in §1 is superseded by `common.schema.json`
`money`). Legal-review TODOs in the spec still block 1.0.
