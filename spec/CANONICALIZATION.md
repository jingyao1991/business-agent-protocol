# Canonicalization, Hashing, and Signing (Normative)

Status: normative note for Draft 0.1, 2026-12-19. This document is the
**single definition** of the exact byte strings that are hashed and signed
in BAP. Other documents (e.g. [TRUST-AND-IDENTITY.md](TRUST-AND-IDENTITY.md)
§1.2) reference this definition rather than restating it. An implementation
that canonicalizes differently will not interoperate: signature and
`commitment_hash` verification will fail. The reference implementation
(`reference/typescript/src/protocol.ts`), the conformance validator
(`conformance/validate.mjs`), and the live schema test
(`tools/validate_live.py`), and both SDKs implement these rules
independently; all must agree with this document, including the test
vector in §3. `tools/interop_test.py` proves it continuously: a
deterministic fuzz corpus (nested objects, Unicode including astral-plane
keys, key-order permutations, invalid-number/surrogate rejection) must
canonicalize byte-identically in Python and Node, alongside a
cross-implementation lifecycle matrix (SDKs × servers, MCP adapter,
registry).

Object shapes (field names, encodings) are defined by the normative JSON
Schemas in `schemas/`; this document defines only how those objects are
canonicalized, hashed, and signed.

## 1. Canonical JSON — a JCS-compatible subset

The BAP canonical form is the **RFC 8785 (JSON Canonicalization Scheme,
JCS) canonical form restricted to the subset of JSON that BAP signed and
hashed objects use**. On that subset, the rules below produce
byte-identical output to RFC 8785, so a conforming RFC 8785 implementation
and a conforming implementation of this section agree. The subset
restrictions are what make that true; they are normative:

- **Safe integers only**: non-integer numbers, and integers outside
  ±(2^53−1), MUST NOT appear in any signed or hashed object (quotes,
  approvals, receipts, lifecycle events, discovery documents), and
  canonicalizers MUST reject them rather than serialize them. Money is
  integer minor units (`amount_minor`); quantities and counts are
  integers. (RFC 8785's number serialization is ECMAScript's; the
  safe-integer subset avoids every cross-language float representation
  difference, including silent rounding of large integers by ECMAScript
  parsers. An integral value written with a fraction or exponent on the
  wire, e.g. `4500.0`, is the integer `4500` under ECMAScript number
  semantics and canonicalizes as `4500`.)
- Strings are Unicode; implementations MUST NOT emit lone surrogates,
  and canonicalizers MUST reject them in keys and values alike.

Given a JSON value in that subset, its canonical form is the UTF-8
encoding of a JSON text produced by these rules:

1. **Objects**: keys sorted lexicographically, recursively at every depth.
   "Lexicographically" means by UTF-16 code unit (JavaScript string
   comparison), matching RFC 8785 §3.2.3. Absent/`undefined` values are
   omitted.
2. **Arrays**: order preserved; elements canonicalized recursively.
3. **No whitespace**: no spaces, newlines, or indentation anywhere.
   Separators are exactly `,` and `:`.
4. **Strings**: serialized as JSON strings with the minimal escaping of
   RFC 8785 §3.2.2 (only `"`, `\`, and control characters U+0000–U+001F
   are escaped).
5. **Numbers**: safe integers serialized in plain decimal, no leading
   zeros, no exponent, `-0` serialized as `0`. Anything else is rejected
   (see the subset restrictions above), never approximated.
6. **Booleans and null**: `true`, `false`, `null`.
7. The resulting text is encoded as **UTF-8**; those bytes are the input
   to hashing and signing.

Example. The object

```json
{"quote_id":"11111111-1111-4111-8111-111111111111","capability_id":"appointment.reserve","status":"quoted","price":{"amount_minor":4500,"currency":"USD"},"parameters":{"party_size":1,"service_id":"haircut","starts_at":"2030-01-01T10:00:00.000Z"},"expires_at":"2030-01-01T10:05:00.000Z"}
```

canonicalizes to exactly:

```
{"capability_id":"appointment.reserve","expires_at":"2030-01-01T10:05:00.000Z","parameters":{"party_size":1,"service_id":"haircut","starts_at":"2030-01-01T10:00:00.000Z"},"price":{"amount_minor":4500,"currency":"USD"},"quote_id":"11111111-1111-4111-8111-111111111111","status":"quoted"}
```

## 2. Signing a document

Discovery documents, quotes, approvals, receipts, and lifecycle events
carry a top-level `signature` object of the schema shape
(`schemas/common.schema.json#/$defs/signature`):

```json
{"algorithm": "Ed25519", "key_id": "northwind-2026-1", "value": "<base64url>", "signed_at": "2026-12-19T18:00:00.000Z"}
```

`algorithm` is `Ed25519` (REQUIRED to verify, RECOMMENDED to sign; `ES256`
and `RS256` are permitted by the schema). `value` is the base64url-encoded
signature. Signing keys are published in the discovery document's
top-level `signing_keys[]` as
`{key_id, algorithm, public_key, use, status, valid_from, valid_until}`,
where **`public_key` is the base64url-encoded raw public key** for the
named algorithm (for Ed25519, the 32 raw bytes — the JWK `x` value).
This resolves the key-encoding question: no PEM, no JWK document required
on the wire.

To sign a document:

1. Remove the top-level `signature` field if present.
2. Canonicalize the remaining object (Section 1).
3. Sign the UTF-8 bytes with the named key and algorithm. Set `signature`
   to `{algorithm, key_id, value, signed_at}` with `value` base64url.

> **Adversarial-review note (cycle 1):** `signed_at` sits inside the
> removed `signature` object, so it is **unauthenticated** — anyone can
> rewrite it without invalidating the signature. It MUST therefore
> never govern key-revocation/retirement validity or freshness on its
> own. The governing timestamp is the signed body field
> (`issued_at`/`approved_at`/`executed_at`/`occurred_at` as applicable);
> `signed_at` is advisory diagnostics only. Moving it into the signed
> body is a 0.2 breaking change, tracked in docs/reviews/cycle-1.md.

To verify: remove `signature`, canonicalize the rest, and verify `value`
against those bytes with the public key identified by `key_id` (for
business documents, the key published in the discovery document's
`signing_keys`).

Note the consequence: a signature covers every other field, including
`commitment_hash` when present. Adding, removing, or changing any field
invalidates the signature.

Agent-signed approvals follow the same rule over the whole approval
object (minus `signature`) — the approval's `signature` is the approver
platform's and MUST NOT be overwritten by the business.

## 3. commitment_hash

A quote's `commitment_hash` binds the user's approval (and the payment
authorization) to the exact quoted commitment. It is the schema hash
object (`schemas/common.schema.json#/$defs/hash`):

```
commitment_hash = {"algorithm": "sha-256", "value": <lowercase hex>}
value = SHA-256 hex (lowercase) of the canonical quote object
        with the `signature` and `commitment_hash` fields removed
```

Both fields are excluded: `commitment_hash` cannot cover itself, and
`signature` is computed afterwards (over the quote including
`commitment_hash`, per Section 2). Every other quote field — capability,
`parameters`, `price`, `line_items`, expiry, terms, data required,
payment terms — is covered. Changing any of them changes the hash, so an
approval signed over one hash cannot be reused for a different quote.

Test vector: for the example object in Section 1 (a quote fragment without
`signature`/`commitment_hash` fields),

```
commitment_hash = {"algorithm":"sha-256","value":"0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8"}
```

Lifecycle events use the same hash object for `event_hash` (SHA-256 of
the canonical event with `signature` and `event_hash` removed) and
`previous_event_hash` chaining.

## 4. Verification order for agents and validators

1. Fetch the discovery document; verify its signature with its published
   key before trusting endpoints or keys.
2. On receiving a quote: recompute `commitment_hash` (Section 3) and
   verify the quote signature (Section 2) before presenting it for
   approval. Reject on any mismatch.
3. Sign the approval over the verified `commitment_hash` only.
4. On receiving a receipt: verify its signature and that its
   `commitment_hash` equals the approved quote's.

## 5. Canonical-safe profile for open objects (cycle 3)

Open objects inside signed/hashed documents — quote `parameters`,
`extensions` values — are schema-typed as recursive canonical-safe values
(`schemas/common.schema.json#/$defs/canonical_value`): null, boolean,
string, safe integer, or arrays/objects thereof. A schema-valid quote
can therefore never be uncanonicalizable: float parameters (e.g. a
`ratio: 0.25` or fractional quantity) are invalid at the schema layer,
and servers MUST additionally reject non-safe-integer numbers anywhere
in a signed request body (approval, grant issuance, quote parameters)
with `bap.validation.non_canonical_number` — a validation error naming
the field, never a misleading signature failure or a 500. Encode
fractions as integer minor units / basis points or as strings.

## Open questions

- Whether a future version adopts RFC 8785 wholesale (including
  non-integer numbers) once all signed-object producers are known to emit
  ECMAScript number serialization. Draft 0.1's integer-only subset is
  byte-compatible with RFC 8785, so this would be a widening, not a
  breaking change.
