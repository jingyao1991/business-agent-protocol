# Merchant Agent Protocol Schemas (0.1)

JSON Schema draft 2020-12 documents for the Merchant Agent Protocol core
objects. Canonical `$id`s live under
`https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/`; cross-references use those
URIs and resolve locally in the validator (no network needed).

| Schema | Object |
|---|---|
| `discovery.schema.json` | `/.well-known/merchant-agent-protocol.json` — identity, signing keys, endpoints, policies, conformance level (signed) |
| `capability.schema.json` | A typed action with input/output schemas, pricing, commitment and approval semantics |
| `quote.schema.json` | Signed binding commitment: exact price, terms, expiry, cancellation, data required |
| `grant.schema.json` | Scoped, expiring, revocable standing consent: scopes, capabilities, data fields, spending cap, purpose (signed; revocation cascades) |
| `approval.schema.json` | User approval/mandate bound to one `commitment_hash`; single-use; payment authorization separate but hash- and cap-bound (token references only, never raw credentials) |
| `receipt.schema.json` | Signed record of what happened; follow-ups reference `receipt_id` |
| `lifecycle-event.schema.json` | Hash-chained lifecycle events (quote → approval → execution → receipt → modify/cancel/refund/dispute); reserved core types carry per-type payload conditionals (cycle 21, fixtures in `conformance/fixtures/reserved-events.json`) |
| `error.schema.json` | Standard error taxonomy: validation, consent, payment, capacity, policy, transient, business_fault, agent_fault |
| `support-message.schema.json` | Conversation/support turn with human/AI participant disclosure and handoff state |
| `dispute-evidence.schema.json` | Evidence bundle: discovery version relied on + embedded signed quote, approval, receipt, events |
| `common.schema.json` | Shared definitions (money in minor units, hash, signature, data fields, line items) — not a standalone message |

Conventions:

- Money is `{amount_minor, currency}` (ISO 4217); never floats.
- Namespace rule: `conformance_level` is `L1`–`L4` (conformance only);
  attestation tier is `T0`–`T4` (`common.schema.json#/$defs/attestation_tier`,
  assessed by PA/registry, never a discovery field). Lifecycle-event
  `signature` and `previous_event_hash` are required (signature never
  optional); `sequence` is global per business from 0.
- Every consequential object carries a `signature`
  (`{algorithm, key_id, value, signed_at}`, value base64url) over its
  canonical form with the `signature` field removed. Canonicalization,
  hashing, and key encoding (`public_key` = base64url raw key) are defined
  once in `spec/CANONICALIZATION.md`: the RFC 8785 (JCS) form restricted
  to the signed-object subset (sorted keys, integers only), byte-identical
  to RFC 8785 on that subset.
- These schemas are the normative wire shapes: the reference
  implementation, conformance validator, and `tools/validate_live.py` all
  emit/consume exactly these objects.
- Objects are closed (`additionalProperties: false`); use the `extensions`
  object with reverse-domain keys for additions. Extensions must not weaken
  core consent, identity, or receipt rules.
- Examples for every schema live in `../examples/` as one consistent flow
  (restaurant reservation: discovery → capability → quote → approval →
  receipt → event, plus error and dispute bundle).

Validate everything:

```sh
pip install jsonschema
python3 tools/validate_schemas.py   # schemas + examples, exits nonzero on failure
python3 tools/validate_live.py http://127.0.0.1:8787  # live server vs schemas
```
