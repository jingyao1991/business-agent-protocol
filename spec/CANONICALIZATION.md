# Canonicalization, Hashing, and Signing (Normative)

Status: normative note for Draft 0.1, 2026-12-19 (§2.1 algorithms and §6 vectors added 2026-12-20). This document is the
**single definition** of the exact byte strings that are hashed and signed
in Merchant Agent Protocol. Other documents (e.g. [TRUST-AND-IDENTITY.md](TRUST-AND-IDENTITY.md)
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
registry). The named vector artifacts are
`conformance/vectors/canonical.json` (73 cases, §6) and
`conformance/vectors/signatures.json` (17 cases, §2.1), run by
`conformance/canonical-vectors.mjs` and
`conformance/signature-vectors.mjs`.

Object shapes (field names, encodings) are defined by the normative JSON
Schemas in `schemas/`; this document defines only how those objects are
canonicalized, hashed, and signed.

## 1. Canonical JSON — a JCS-compatible subset

The Merchant Agent Protocol canonical form is the **RFC 8785 (JSON Canonicalization Scheme,
JCS) canonical form restricted to the subset of JSON that Merchant Agent Protocol signed and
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

`algorithm` is one of `Ed25519`, `ES256`, `RS256` (§2.1). `value` is the
strict unpadded base64url-encoded signature. Signing keys are published
in the discovery document's top-level `signing_keys[]` as
`{key_id, algorithm, public_key, use, status, valid_from, valid_until}`;
`public_key` encoding is defined per algorithm in §2.1. No PEM and no
JWK document is required on the wire.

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

### 2.1 Algorithms and key/signature encodings (2026-12-20)

The algorithm names are the JOSE names (RFC 7518), with JOSE signature
encodings. There are exactly three; `none` and every other value MUST
be refused wherever a signature or key is accepted.

| Algorithm | Status | Signature (`signature.value`) | Published `public_key` |
|---|---|---|---|
| `Ed25519` | REQUIRED to verify, RECOMMENDED to sign | 64 bytes (86 base64url chars) | 32 raw bytes (43 chars) — the JWK `x` value |
| `ES256` | OPTIONAL to sign; verifiers MUST verify it or refuse the document, never ignore the signature | ECDSA P-256 + SHA-256, JOSE raw `R\|\|S`, 64 bytes (86 chars); ASN.1 DER signatures MUST be rejected | DER SubjectPublicKeyInfo (SPKI, RFC 5280) naming EC P-256: 91 bytes (122 chars) |
| `RS256` | OPTIONAL to sign; same verifier rule | RSASSA-PKCS1-v1_5 + SHA-256, modulus-sized, ≥256 bytes (≥342 chars); PSS (`PS256`) MUST NOT verify as RS256 | DER SPKI naming RSA, modulus ≥ 2048 bits: ≥294 bytes (≥392 chars) |

Why SPKI for ES256/RS256 rather than JWK coordinates (`x`/`y`, `n`/`e`):
`public_key` is a single string field, and SPKI is the one standard
single-string encoding that carries the algorithm and curve/modulus
with the key, so a key cannot be silently reinterpreted under a
different algorithm or curve than it was published with. It imports
directly in Node (`createPublicKey({format:"der",type:"spki"})`),
Python `cryptography` (`load_der_public_key`), Go
(`x509.ParsePKIXPublicKey`), and Java (`X509EncodedKeySpec`). Ed25519
keeps its pre-existing raw encoding — changing it would break every
published key for no benefit, since the raw form is already
unambiguous at a fixed 32 bytes.

Encoding and verification rules (all normative):

- **Strict unpadded base64url** (RFC 4648 §5, no `=` padding) for both
  `public_key` and `signature.value`. Producers MUST NOT emit padding;
  verifiers MUST reject padding, non-alphabet characters, impossible
  lengths, and non-canonical trailing bits (re-encoding the decoded
  bytes must reproduce the string exactly). Lenient decoders (Node
  `Buffer`, Python `urlsafe_b64decode`) accept all of these; accepting
  them is a parser differential against strict verifiers.
- **Algorithm binding.** `signature.algorithm` MUST equal the
  `algorithm` of the published `signing_keys` entry identified by
  `key_id`; a mismatch MUST be rejected even if the signature would
  verify under some interpretation of the key bytes.
- **SPKI contents.** An ES256 SPKI MUST name `id-ecPublicKey` with the
  P-256 curve OID and an uncompressed on-curve point; other curves
  (e.g. P-384) MUST be rejected. An RS256 SPKI MUST name
  `rsaEncryption` with NULL parameters, an odd modulus of ≥ 2048 bits,
  and an odd public exponent ≥ 3. Trailing bytes after the SPKI, and
  non-canonical DER that does not round-trip, MUST be rejected.
- **Schema enforcement.** `schemas/common.schema.json` (signature,
  `signer_authority`, mandate `principal_signing_key`),
  `schemas/discovery.schema.json`, and `schemas/manifest.schema.json`
  (signing_keys) enforce the per-algorithm base64url lengths above
  with conditional (`if`/`then`) patterns. Length is all JSON Schema
  can check; SPKI contents and strict trailing bits are verifier
  duties, exercised by `conformance/vectors/signatures.json`.
- **Agent/principal key parity.** The same three algorithms and
  encodings apply to every key class: business `signing_keys`
  (discovery, quote, receipt, lifecycle event), presented agent keys
  (`agent_signing_key`, `signer_authority`), and mandate
  `principal_signing_key` / `principal_signature`. No key class is
  Ed25519-only. For a presented key, `signature.key_id` AND
  `signature.algorithm` MUST equal the key entry's `key_id` and
  `algorithm` (a key_id or algorithm mismatch fails even if the
  signature bytes would verify under some interpretation), and a
  presented `status`, when present, MUST be `active` for a live
  presentation. `signer_authority.algorithm` MUST additionally equal
  the resolved platform key's algorithm, and a standing mandate's
  principal key MUST be the approving agent key in algorithm and
  public_key alike.
- **Implementation state (2026-12-20).** The TypeScript SDK signs and
  verifies all three algorithms; the Python SDK verifies all three
  (stdlib-only, `signing.py`) and signs Ed25519; the conformance
  validator verifies all three for live businesses. The shared strict
  verifier (`identity/verify.mjs`) is wired into the registry,
  gateway, kit, PAP/MCP/A2A adapters, and the appointments/seller
  example servers; the reference TypeScript implementation carries a
  shared-equivalent verifier in `reference/typescript/src/protocol.ts`.
  Reference/example servers, adapters, and the gateway still sign
  Ed25519 (the RECOMMENDED algorithm) — signing choice, not a
  verification limit.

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
with `merchant-agent-protocol.validation.non_canonical_number` — a validation error naming
the field, never a misleading signature failure or a 500. Encode
fractions as integer minor units / basis points or as strings.

## 6. Vector artifacts (2026-12-20)

- `conformance/vectors/canonical.json` — 73 cases (55 valid, 18
  reject): UTF-16 key sorting incl. astral-plane keys where UTF-16 and
  code-point order differ, Unicode (combining marks are *not*
  normalized), minimal escaping incl. DEL/U+2028 non-escapes, safe-
  integer bounds, float/unsafe-integer rejection, and lone-surrogate
  rejection. Values a JSON file cannot carry losslessly (integers
  beyond float53, `4500.0`, `-0`, lone-surrogate `\u` escapes — a lone
  surrogate cannot appear literally in a UTF-8 file) are carried as
  raw JSON text in `input_json` and materialized by each runner's own
  parser. One case requires duplicate-key rejection at parse time
  (any depth, decoded-key comparison; producers MUST NOT emit
  duplicates and receivers MUST reject them with
  `merchant-agent-protocol.validation.duplicate_keys` before canonicalization).
- `conformance/vectors/signatures.json` — 17 verification cases:
  valid Ed25519/ES256/RS256 plus tampered, padded-base64url,
  algorithm-mismatch, `none`, DER-form ES256, P-384-as-ES256,
  1024-bit RS256, and PSS-as-RS256 rejections. No private keys are
  published; signing is exercised with fresh keys in the SDK tests.
- Runners: `conformance/canonical-vectors.mjs` (TypeScript SDK +
  reference implementation + Python SDK) and
  `conformance/signature-vectors.mjs` (TypeScript + Python SDKs).
  Both exit non-zero on any disagreement.

## Open questions

- Whether a future version adopts RFC 8785 wholesale (including
  non-integer numbers) once all signed-object producers are known to emit
  ECMAScript number serialization. Draft 0.1's integer-only subset is
  byte-compatible with RFC 8785, so this would be a widening, not a
  breaking change.
