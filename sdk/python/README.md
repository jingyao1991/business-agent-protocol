# Merchant Agent Protocol — Python SDK

Stdlib-only Python client for the [Merchant Agent Protocol](https://github.com/jingyao1991/merchant-agent-protocol/blob/main/README.md)
(Draft 0.1): discover a business, list its typed capabilities, get a
signed binding quote, record a user approval bound to the quote's
`commitment_hash`, execute idempotently, and verify the signed receipt.
Every business signature and the commitment hash are verified before an
object is trusted ([spec/CANONICALIZATION.md](https://github.com/jingyao1991/merchant-agent-protocol/blob/main/spec/CANONICALIZATION.md)).
Version negotiation is built in: `discover()` reads `protocol_versions`
from the signature-verified discovery document, selects the highest
mutual version (`client.negotiated_protocol_version`), sends it as the
`Merchant-Agent-Protocol-Protocol-Version` header on later requests,
and raises `MerchantAgentProtocolVersionError` — sending nothing
further — when there is no mutual version. Never a silent downgrade
(spec/TRANSPORT-BINDING.md §3).

No runtime dependencies. Python ≥ 3.9.

## Install

From this repository (not yet published to PyPI):

```bash
pip install -e sdk/python            # stdlib-only
pip install -e 'sdk/python[crypto]'  # + audited Ed25519 via `cryptography`
```

Or use it in place: `PYTHONPATH=sdk/python/src python3 your_agent.py`.

> **Signing backend.** If the `cryptography` package is installed, the
> SDK uses it for all Ed25519 operations — the recommended production
> path. Otherwise a bundled pure-Python RFC 8032 implementation is used
> so the SDK stays dependency-free; it is clearly marked in
> `ed25519.py`, is **not constant-time and not audited**, and should
> not protect long-lived production keys. Verifying businesses'
> signatures with the fallback does not expose your keys.

## Quickstart

Against the reference business server:

```bash
PORT=8787 node reference/typescript/src/server.ts &
```

```python
from merchant_agent_protocol import MerchantAgentProtocolClient

client = MerchantAgentProtocolClient("http://127.0.0.1:8787")  # ephemeral agent key, pseudonymous user

discovery = client.discover()          # signature verified against signing_keys
capabilities = client.capabilities()   # typed actions with input/output schemas
capability = capabilities[0]

quote = client.quote(capability["capability_id"], {
    "service_id": "haircut",
    "starts_at": "2030-01-01T10:00:00.000Z",
    "party_size": 1,
})
# quote["price"], quote["terms"], quote["expires_at"] are signed and binding;
# client.quote() already recomputed commitment_hash and verified the signature.

# Show the quote's price/terms to the user and get explicit confirmation
# (spec/APPROVAL-UX.md). approve() requires the exact hash explicitly and
# refuses to sign anything else. Never auto-approve.
approval = client.approve(
    quote,
    commitment_hash=quote["commitment_hash"],
    purpose="Reserve appointment",
    payment_authorization={            # token references only, never raw credentials
        "authorization_id": "auth_123",
        "method": "card_wallet",
        "provider": "your-wallet",
        "token_reference": "tok_...",
    },
)

receipt = client.execute(quote["quote_id"], approval["approval_id"])
# Signed receipt; signature and commitment_hash verified against the quote.

status = client.status(receipt["receipt_id"])   # signed lifecycle events verified
cancellation = client.cancel(receipt["receipt_id"])
```

For a real business, pass its origin instead:
`MerchantAgentProtocolClient("https://bistro.example")` — discovery is fetched from
`/.well-known/merchant-agent-protocol.json` and endpoints are taken from the
verified discovery document under endpoint-origin containment:
`base_url` must use https unless it is a loopback development base,
and discovery endpoints must be https and same-origin with it
(cross-origin/downgrade endpoints raise `MerchantAgentProtocolVerificationError` even
when validly signed). Against a loopback base, canonical endpoint
pathnames are rewritten onto the base origin (same host/port) and the
named public host is never contacted. Auth headers are sent only to
the base origin, and redirects are refused rather than followed.

Ergonomics helpers: `approval_preview(quote)`, `format_money(money)`,
and `simulated_payment_authorization()` (demo/test only).

## API

`MerchantAgentProtocolClient(base_url, *, keypair=None, agent_key_id=..., pseudonymous_id=None,
platform=..., timeout=10.0, headers=None)`

| Method | What it does |
|---|---|
| `discover()` | Fetch + verify discovery document; pins business signing keys |
| `capabilities()` | List typed capabilities |
| `quote(capability_id, parameters)` | Binding quote; recomputes `commitment_hash`, verifies signature |
| `approve(quote, *, commitment_hash, ...)` | Sign + record single-use approval bound to the explicit hash; verifies the recorded approval |
| `execute(quote_id, approval_id, *, idempotency_key=None)` | Idempotent execution; verifies receipt signature + hash |
| `receipt(receipt_id)` | Fetch + verify a signed receipt |
| `status(receipt_id)` | Follow-up status; verifies signed lifecycle events |
| `cancel(receipt_id, idempotency_key=None, approver=None, *, reason=None)` | Signed-ownership-proof cancellation (approver stored from `approve()` when available); verifies signed cancellation receipt |
| `dispute(receipt_id, idempotency_key=None, approver=None, *, reason=None, description=None)` | Signed-ownership-proof dispute; returns dispute/evidence response |

Errors: business error objects raise `MerchantAgentProtocolError` (with `.status`,
`.code` like `merchant-agent-protocol.consent.commitment_hash_mismatch`, `.category`,
`.body`); signature/hash mismatches raise `MerchantAgentProtocolVerificationError`
before anything is signed or trusted.

Primitives, for building businesses or validators:

```python
from merchant_agent_protocol import (
    canonicalize, canonical_json,   # JCS-compatible canonical form (bytes/str)
    commitment_hash, hashes_equal,  # quote commitment binding
    Ed25519KeyPair, generate_keypair,
    ed25519_sign, ed25519_verify,
    sign_document, verify_document, verify_with_signing_key, # Ed25519 sign; Ed25519/ES256/RS256 verify
    b64url_encode, b64url_decode,
)
```

## Test

Starts the TypeScript reference server as a subprocess and drives the
full lifecycle, plus the canonicalization/signature vector artifacts
(`conformance/vectors/`) and RFC 8032 Ed25519 vectors. Signing is
Ed25519-only; verification also accepts ES256/RS256 business keys
(spec/CANONICALIZATION.md §2.1):

```bash
python3 sdk/python/tests/test_sdk.py   # 24/24 checks
```

## Status and limits

Draft 0.1, tracking the protocol draft; expect breaking changes.
Guest flow only (pass `headers={"Authorization": "Bearer ..."}` to ride
an existing session, e.g. a PAP session — see
[adapters/pap](https://github.com/jingyao1991/merchant-agent-protocol/blob/main/adapters/pap/README.md)). The SDK verifies
signatures and hashes; full JSON-Schema validation of received objects
is available in `tools/validate_live.py`.
