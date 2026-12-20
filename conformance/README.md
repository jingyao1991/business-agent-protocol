# Conformance validator

Checks whether a business endpoint actually does what the
[Business Agent Protocol core spec](../spec/CORE.md) claims — the
"does it do what it claims" harness. Zero dependencies, Node >= 18.
The validator shares no code with the reference server: it re-implements
canonical-JSON hashing and Ed25519 verification independently
([`spec/CANONICALIZATION.md`](../spec/CANONICALIZATION.md) — the single
definition: RFC 8785 (JCS) restricted to the signed-object subset, i.e.
UTF-8, keys sorted lexicographically recursively, no whitespace, integers
only; `signature` is `{algorithm, key_id, value, signed_at}` over the
document minus `signature`; `commitment_hash` is
`{"algorithm":"sha-256","value":<hex>}` over the quote minus `signature`
and `commitment_hash`), so a pass
means the wire protocol agrees, not that two copies of the same code do.

## Usage

```bash
node validate.mjs <base-url> [--require L1|L2|L3|L4] [--json]

# against the reference implementation:
node ../reference/typescript/src/server.ts &   # :8787
node validate.mjs http://127.0.0.1:8787
```

Exit code is `0` when the achieved level meets `--require` (default `L4`),
`1` otherwise — suitable for CI. `--json` emits a machine-readable report
for registries/badges.

## What it checks (27 checks)

- **L1 Discoverable** — discovery document at
  `/.well-known/business-agent.json`; protocol versions; business identity
  with signing key; endpoints; policies/human fallback/support; discovery
  signature verifies against the published key.
- **L2 Quotable** — capabilities listed and typed (`capability_id`,
  input/output JSON Schemas, pricing, commitment, approval requirement,
  idempotency); binding quote with `parameters`, exact `price`,
  `line_items`, terms, and future expiry; `commitment_hash` equals
  `{sha-256, SHA-256 of the canonical quote minus
  signature/commitment_hash}`; quote signature verifies; an approval
  signed over the **wrong** commitment hash is rejected with a
  `bap.consent.*` error, and a correct schema-shaped agent-signed approval
  is accepted with its signature intact.
- **L3 Transactable** — execute with approval + payment authorization;
  receipt signature verifies; receipt amount/hash match the quote;
  idempotent replay returns the same receipt; receipt retrievable by id;
  errors use the standard taxonomy (unwrapped
  `{code:"bap.<category>.<code>", category, message, retryable,
  occurred_at}`; categories `validation`, `consent`, `payment`,
  `capacity`, `policy`, `transient`, `business_fault`, `agent_fault`);
  execute without an idempotency key is rejected.
- **L4 Full lifecycle** — status follow-up by receipt id with signed
  lifecycle events; dispute returns a schema-shaped evidence bundle
  (discovery hash + signed quote/approval/receipt); cancel issues a
  signed cancellation receipt and is idempotent; status reflects the
  cancellation.

For full JSON-Schema validation of every live response (not just the
conformance checks), run `python3 tools/validate_live.py <base-url>`.

The validator books and then cancels a real (example) appointment using the
capability's reference-extension `example_input`, with a randomized future slot — run it
against production endpoints only if that side effect is acceptable, or
point it at a sandbox.

## Level semantics

A level is achieved only if **every** check at that level and below passes.
Badges/registry listings should be tied to a fresh validator run and
expire — claims decay unless re-proven.
