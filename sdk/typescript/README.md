# @merchant-agent-protocol/sdk

Zero-dependency TypeScript SDK for the **Merchant Agent Protocol** (Draft 0.1):
discover a business, read its typed capabilities, get a signed binding quote,
approve the exact commitment, execute idempotently, and verify the signed
receipt. Every business signature and the quote's `commitment_hash` are
verified locally before anything is presented for approval or acted on.
Version negotiation is built in: `discover()` reads `protocol_versions`
from the signature-verified discovery document, selects the highest
mutual version (`client.negotiatedProtocolVersion`), sends it as the
`Merchant-Agent-Protocol-Protocol-Version` header on later requests,
and throws `MerchantAgentProtocolVersionError` — sending nothing
further — when there is no mutual version. Never a silent downgrade
(spec/TRANSPORT-BINDING.md §3).

Node ≥ 18, zero runtime dependencies — `node:crypto` and global `fetch`
only. The package ships a compiled `dist/` (ESM JavaScript + `.d.ts`);
TypeScript is a build-time devDependency only. Not yet published to npm
(see [docs/PUBLISHING.md](https://github.com/jingyao1991/merchant-agent-protocol/blob/main/docs/PUBLISHING.md)); from this repo:

```bash
cd sdk/typescript && npm install && npm run build   # emits dist/
```

Until it is published, the `@merchant-agent-protocol/sdk` import in the
quickstart below resolves only in a project that has installed a locally
packed tarball (`npm pack` in `sdk/typescript/`, then
`npm install /path/to/merchant-agent-protocol-sdk-0.1.0.tgz` in your
project) — a bare repo checkout does not put the package on your
`node_modules` path.

## Quickstart

```ts
import { MerchantAgentProtocolClient } from "@merchant-agent-protocol/sdk";

const client = new MerchantAgentProtocolClient({ baseUrl: "https://bistro.example.com" });

// 1. Discover (signature verified against the published signing key)
const discovery = await client.discover();
console.log(discovery.business.legal_name, discovery.conformance_level);

// 2. Typed capabilities
const capabilities = await client.capabilities();

// 3. Binding quote — signature, commitment hash, and expiry verified locally
const quote = await client.quote("appointment.reserve", {
  service_id: "haircut",
  starts_at: "2030-01-01T10:00:00Z",
  party_size: 1,
});
console.log(quote.price, quote.terms.summary); // render THIS for approval

// 4. Approve the exact commitment hash the user confirmed.
//    approve() refuses any other hash — there is no auto-approve path.
const approval = await client.approve({
  quote,
  commitmentHash: quote.commitment_hash, // the hash shown on your approval surface
  approver: { type: "user", pseudonymous_id: "user_8f3ka", platform: "my-agent" },
  purpose: "Reserve appointment",
  paymentAuthorization: {
    authorization_id: "auth_123",
    method: "card_wallet",
    provider: "my-wallet",
    token_reference: "tok_…", // token reference only, never raw credentials
    amount_cap: quote.payment.amount_cap, // canonical cap; scope cap must equal it too
    status: "authorized",
  },
});

// 5. Execute (idempotent — retry with the same key safely)
const receipt = await client.execute({
  quoteId: quote.quote_id,
  approvalId: approval.approval_id,
  idempotencyKey: "exec_…",
  expectedCommitmentHash: quote.commitment_hash,
});

// 6. Follow up by receipt
const status = await client.status(receipt.receipt_id);
const cancellation = await client.cancel(receipt.receipt_id);
```

Try it against the reference business in this repo:

```bash
cd reference/typescript && PORT=8787 node src/server.ts   # terminal 1
# point baseUrl at http://127.0.0.1:8787 in your code, or just run the test:
cd sdk/typescript && npm test   # spawns the reference server itself
```

Ergonomics helpers: `approvalPreview(quote)` (canonical approval-surface
rendering: price, max charge, terms, expiry, data, hash),
`formatMoney(money)`, and `simulatedPaymentAuthorization()` (demo/test
only — Draft 0.1 has no live rails).

## API

### `MerchantAgentProtocolClient`

```ts
new MerchantAgentProtocolClient({
  baseUrl,        // business base URL (required)
  agentKey,       // KeyPair for signing approvals; ephemeral if omitted
  bearerToken,    // optional pass-through (e.g. PAP/OAuth session token)
  headers,        // extra headers on every request
  fetch,          // custom fetch implementation
  timeoutMs,      // per-request timeout (default 15000)
})
```

| Method | What it does |
|---|---|
| `discover(force?)` | Fetch + verify the signed `/.well-known/merchant-agent-protocol.json` (cached). |
| `capabilities()` | Typed capability list from the discovery endpoints. |
| `quote(capabilityId, parameters)` | Binding quote; signature, `commitment_hash`, and expiry verified. Throws `MerchantAgentProtocolVerificationError` on any mismatch. |
| `approve({ quote, commitmentHash, approver, … })` | Signs a single-use approval bound to the exact hash, business, and canonical cap (`quote.payment.amount_cap`); fills payment binding fields. Refuses locally on any mismatch. |
| `execute({ quoteId, approvalId, idempotencyKey?, expectedCommitmentHash? })` | Idempotent execution; receipt signature (and hash, if given) verified. |
| `receipt(receiptId)` | Fetch a signed receipt, verifying its signature. |
| `status(receiptId)` | Status + lifecycle events for a receipt. |
| `cancel(receiptId, idempotencyKey?, approver?, reason?)` | Signed-ownership-proof cancellation (approver stored from `approve()` when available); returns the signed cancellation receipt. |
| `dispute(receiptId, idempotencyKey?, approver?, reason?, description?)` | Signed-ownership-proof dispute; returns the dispute/evidence response. |
| `verifyQuote(quote)` | Re-verify a quote you already hold (e.g. before rendering approval). |

Business errors throw `MerchantAgentProtocolError` carrying the schema-shaped error object
(`code`, `category`, `retryable`, HTTP `status`, raw `body`). Local
verification failures throw `MerchantAgentProtocolVerificationError` — never present or act on
a document that raises one.

### Crypto helpers

```ts
import {
  canonicalize,   // canonical JSON (spec/CANONICALIZATION.md)
  commitmentHash, // SHA-256 hash object over a quote minus signature/hash
  sha256Hash,
  hashesEqual,
  generateKeyPair,
  signingKey,     // discovery signing_keys entry for a key pair
  sign,           // sign a document (Ed25519/ES256/RS256), returns copy with signature
  verify,         // verify a signed document against a base64url public key
} from "@merchant-agent-protocol/sdk";
```

`signDocument` / `verifyDocument` / `canonical` are aliases;
`verifyWithSigningKey(doc, entry)` additionally binds `key_id` and
algorithm to the published entry. Signing keys on the wire are strict
unpadded base64url: raw 32 bytes for Ed25519 (JWK `x`), DER
SubjectPublicKeyInfo for ES256/RS256, per
`spec/CANONICALIZATION.md`.

### Types

Core object types mirror the normative JSON Schemas in `schemas/`:
`Discovery`, `Capability`, `Quote`, `Approval`, `Receipt`, `LifecycleEvent`,
`Status`, `Money`, `Hash`, `Signature`, `SigningKey`, `Approver`,
`PaymentAuthorization`, `MerchantAgentProtocolErrorObject`, and friends. They are compile-time
types; the SDK verifies signatures/hashes at runtime but does not perform
full JSON-Schema validation (see `tools/validate_live.py` and the
`conformance/` validator for that).

## Design notes & honest limits (Draft 0.1)

- **Approval is explicit.** `approve()` requires the exact commitment hash
  the user confirmed and re-verifies the quote first. The SDK has no
  auto-approve path; your approval surface must render the signed quote's
  terms (see `spec/APPROVAL-UX.md`) and pass back the hash it showed.
- **Agent key.** Approvals are signed with `agentKey` and the public key is
  carried in the `io.github.jingyao1991.merchant-agent-protocol.reference` extension so the
  business can verify. Production platforms should supply a stable key
  published in their own discovery document. The default ephemeral key is
  for development and tests.
- **Endpoint-origin containment.** `baseUrl` must use https unless it is
  a loopback development base. Discovery endpoints must be https and
  same-origin with `baseUrl` — cross-origin, subdomain, other-port, and
  http-downgrade endpoints throw `MerchantAgentProtocolVerificationError` at `discover()`
  even when validly signed. Against a loopback base, canonical endpoint
  pathnames are rewritten onto the base origin (same host/port) and the
  named public host is never contacted. The bearer token / custom auth
  headers are sent only to the base origin, and redirects are refused
  rather than followed.
- **Algorithms.** Ed25519 is RECOMMENDED to sign; ES256/RS256 are
  supported for businesses whose KMS/HSM cannot do Ed25519
  (`generateKeyPair(keyId, "ES256" | "RS256")`). Verification accepts
  exactly those three and rejects everything else, including `none`
  and padded base64url (spec/CANONICALIZATION.md §2.1).
- **Guest flow.** `bearerToken` is a pass-through seam for PAP/OAuth
  sessions; account linking itself is out of scope for the SDK.
- **Compiled dist.** `npm run build` compiles `src/*.ts` to `dist/`
  (ES2022 ESM + declarations, Node ≥ 18). In-repo development still runs
  the `.ts` source directly via Node ≥ 22.6 type stripping; only the
  test harness needs that newer Node.

## Test

```bash
npm test        # lifecycle test against the reference server (Node ≥ 22.6)
npm run test:dist   # build + plain-Node smoke test of dist/ (Node ≥ 18)
```

Spawns the reference server on a random port and drives the full lifecycle
through `MerchantAgentProtocolClient` (18 checks), including the normative canonicalization
test vector, wrong-hash approval refusal, and tampered-quote rejection.

## License

Apache-2.0.
