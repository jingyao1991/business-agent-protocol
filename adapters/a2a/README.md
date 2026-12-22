# A2A adapter (Merchant Agent Protocol → Agent2Agent)

A zero-dependency Node HTTP server that bridges **one Merchant Agent Protocol business** to
[A2A](https://a2a-protocol.org/) clients. It generates an A2A Agent Card
live from the business's signed Merchant Agent Protocol discovery document and typed
capabilities, and maps the Merchant Agent Protocol lifecycle onto A2A tasks:

- **quote** → task pauses in `TASK_STATE_INPUT_REQUIRED` with the signed,
  binding quote as an artifact — the approval boundary;
- **approve + execute** (follow-up message on the same task) → task
  `TASK_STATE_COMPLETED` with the signed receipt as an artifact;
- **cancel** → `TASK_STATE_CANCELED`, with the signed cancellation
  receipt as an artifact when an order had executed.

A2A is a messaging/task layer: it has agent cards, tasks, states, and
artifacts, but no commitment semantics — nothing in A2A binds a price,
binds approval to exact terms, or proves what happened. That is exactly
the layer Merchant Agent Protocol supplies underneath, so an A2A-speaking personal agent can
transact with a business first-party instead of treating it as an opaque
chat endpoint.

Node.js builtins only — no `npm install`. Requires Node >= 18 (global
`fetch`).

## Quick start

Against the independent-seller example in this repo:

```bash
# terminal 1: Merchant Agent Protocol seller on :8791
node ../../examples/independent-seller/server.mjs

# terminal 2: the adapter on :8795
MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8791 node server.mjs

# terminal 3: fetch the generated Agent Card
curl http://127.0.0.1:8795/.well-known/agent-card.json
```

Or run the end-to-end test, which starts the seller **and** the reference
business, an adapter per business, and drives both A2A dialects:

```bash
node test.mjs        # or: npm test
```

## Endpoints

| Route | What |
|---|---|
| `GET /.well-known/agent-card.json` | Agent Card generated from Merchant Agent Protocol discovery + capabilities (cached 30s). |
| `GET /.well-known/agent.json` | Legacy A2A 0.3 alias for the same card. |
| `POST /a2a` | JSON-RPC 2.0 endpoint (also `POST /`). |
| `GET /health` | Unauthenticated liveness only (no business/task details). |

JSON-RPC methods — A2A 1.0 names, with 0.3 aliases accepted:

| 1.0 | 0.3 alias | Behavior |
|---|---|---|
| `SendMessage` | `message/send` | Start a task (quote/search) or continue one (`message.taskId`: approve/execute). |
| `GetTask` | `tasks/get` | Poll a task; refreshes Merchant Agent Protocol status when a receipt exists. |
| `CancelTask` | `tasks/cancel` | Cancel; post-execution requires `metadata.user_confirmed: true`. |
| `ListTasks` | `tasks/list` | Tasks known to this adapter process, scoped by the exact-match `contextId` filter when given (`totalSize` counts only that scope); 1.0 `status`/`statusTimestampAfter` filters honored, invalid filters rejected rather than widened. Pagination is capped (`pageSize` default 50, max 100; `historyLength` max 100) and artifacts are omitted unless `includeArtifacts: true`. |

Dialect is chosen per request: `A2A-Version: 1.0` / `0.3` header if
present, else the method name (`message/send` → 0.3 shapes:
`input-required`, `kind`-tagged parts; `SendMessage` → 1.0 shapes:
`TASK_STATE_INPUT_REQUIRED`, `ROLE_USER`, `{text}`/`{data}` parts).
Only 1.0 `SendMessage` wraps the task as `{task: {...}}` (the
`SendMessageResponse` oneof); `GetTask`/`CancelTask` return the bare
Task in both dialects — verified against the official SDK client,
which parses those results directly as `Task`.

## Message convention

Structured intent travels in a **data part** under a `merchant-agent-protocol` key; text parts
are carried for humans/models but cannot by themselves create a binding
quote.

Start (quote):

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
  "params": { "message": {
    "messageId": "…", "role": "ROLE_USER",
    "parts": [
      { "text": "Order a speckled mug" },
      { "data": { "merchant-agent-protocol": {
          "action": "quote",
          "capability_id": "product.order",
          "parameters": { "items": [{ "sku": "speckled-mug", "quantity": 1 }],
                          "shipping_region": "CA" }
      } }, "mediaType": "application/json" }
    ]
  } }
}
```

→ task in `TASK_STATE_INPUT_REQUIRED`, artifacts: `quote` (the full
signed Merchant Agent Protocol quote). Status message data summarizes price, expiry,
`commitment_hash`, and exactly what approval must contain.

Approve + execute (follow-up on the same task, after the user has seen
the exact quote and confirmed):

```json
{
  "jsonrpc": "2.0", "id": 2, "method": "SendMessage",
  "params": { "message": {
    "messageId": "…", "role": "ROLE_USER", "taskId": "<task id>",
    "parts": [ { "data": { "merchant-agent-protocol": {
        "action": "approve",
        "user_confirmed": true,
        "commitment_hash": { "algorithm": "sha-256", "value": "<from quote>" },
        "approver": { "type": "user", "pseudonymous_id": "user_…",
                      "platform": "your-agent-platform" },
        "scope": { "max_amount": { "amount_minor": 5462, "currency": "USD" },
                   "data_fields_consented": ["user.pseudonymous_id"] },
        "payment_authorization": { "authorization_id": "auth_…",
          "method": "card_wallet", "token_reference": "tok_…",
          "amount_cap": { "amount_minor": 5462, "currency": "USD" },
          "commitment_hash": { "algorithm": "sha-256", "value": "<same>" },
          "status": "authorized" },
        "idempotency_key": "exec-…"
    } } } ]
  } }
}
```

→ task `TASK_STATE_COMPLETED`, artifacts: `quote`, `receipt` (the full
signed Merchant Agent Protocol receipt). `"execute": false` records approval only and leaves
the task in input-required awaiting an `execute` follow-up.

Search, where the business offers it:
`{"merchant-agent-protocol":{"action":"search","parameters":{"query":"mug","in_stock_only":true}}}`
completes immediately with a `search-results` artifact. Search results
are indicative; only a signed quote binds price/inventory.

## Lifecycle mapping

| Merchant Agent Protocol | A2A task |
|---|---|
| Quote requested | `submitted` → `working` → **`input-required`** (quote artifact) |
| Approval refused (no confirmation, wrong hash, consent/payment error) | stays `input-required`, refusal in status message — quote not burned, client may correct and retry |
| Approve + execute | `working` → **`completed`** (receipt artifact) |
| Quote/search/business failure | `failed`, Merchant Agent Protocol error object in status message data |
| Cancel before execution | `canceled` locally; quote hold expires on its own |
| Cancel after execution | `canceled` only with `metadata.user_confirmed: true`; Merchant Agent Protocol cancel + cancellation-receipt artifact |

## Approval safety — never auto-approve

Same rule as the [MCP adapter](../mcp/README.md): the approval message
must carry the quote's **exact `commitment_hash`**, explicit **approver**
(`type`, per-business `pseudonymous_id` — never raw user identity — and
`platform`), consented **scope** (max amount + exact data fields), and
**`user_confirmed: true`**, or the adapter refuses before signing or
sending anything. The adapter constructs the schema-shaped, single-use,
hash-bound Merchant Agent Protocol approval, signs it with its Ed25519 agent key, and the
business independently re-verifies hash, scope, and payment binding.

`user_confirmed` is a guardrail, not proof of consent: an agent can set
it. **The A2A client/host must gate the approval message behind a real
user approval surface** rendering the exact quote — who, what,
worst-case amount, undo terms, data shared (see
[`spec/APPROVAL-UX.md`](../../spec/APPROVAL-UX.md)). Payment
authorization is token references only, bound to the same hash and cap;
raw card/bank credentials must never appear in a message part.

## Verification

Before surfacing them, the adapter verifies the business's Ed25519
signatures on the discovery document, quote, receipt, and cancellation
receipt against the discovery signing keys (live documents require an
`active` signer; receipts are archival), and recomputes the quote
`commitment_hash` per
[`spec/CANONICALIZATION.md`](../../spec/CANONICALIZATION.md). A document
that fails verification fails the task instead of being passed through as
trustworthy. An unverifiable discovery document is refused outright
(card endpoint returns 502).

Endpoint-origin containment: `MERCHANT_AGENT_PROTOCOL_BASE_URL` must use https unless it is
a loopback development base, and discovery endpoints must be https and
same-origin with the base — cross-origin, subdomain, other-port, and
http-downgrade endpoints are refused even when validly signed. Against
a loopback base, canonical endpoint pathnames are rewritten onto the
base origin (same host/port) and the named public host is never
contacted. The Merchant Agent Protocol bearer token is sent only to the configured base
origin, and redirects are refused rather than followed.

The adapter binds `127.0.0.1` by default; set `HOST` explicitly to
expose it further. With `A2A_AUTH_TOKEN` set, the Agent Card and
JSON-RPC endpoints require that bearer token (`/health` stays
unauthenticated liveness). Binding a non-loopback `HOST` without
`A2A_AUTH_TOKEN` prints a startup warning.

## Agent Card generation

Skills are generated 1:1 from Merchant Agent Protocol capabilities (`id` = `capability_id`,
tags include `action_type` and vertical profiles, description states the
approval requirement and the data-part convention, `examples` carry the
capability's example input where published). The card declares
`supportedInterfaces` for JSONRPC 1.0 and 0.3, plus legacy `url` /
`protocolVersion` fields for older clients. Card `version` is the
adapter version; the business identity, Merchant Agent Protocol version, and conformance
level are stated in the description and provider fields.

## Honest status vs A2A 1.0

This is a bridge, not a full A2A 1.0 server. Implemented: Agent Card at
the well-known path, JSON-RPC binding, `SendMessage` / `GetTask` /
`CancelTask` / `ListTasks` (+ 0.3 aliases), task states incl.
input-required multi-turn, text/data parts, artifacts, history.

**Not implemented** (declared as such on the card where applicable):

- Streaming (`SendStreamingMessage` / `SubscribeToTask`, SSE) —
  `capabilities.streaming: false`; the method returns `-32601`.
- Push notifications — `capabilities.pushNotifications: false`; no
  push-notification-config methods. Poll `GetTask` instead.
- JWS-signed Agent Cards (`signatures`) — the card is unsigned; trust
  anchors instead in the business's signed Merchant Agent Protocol discovery document, which
  the adapter verifies. Signing the card with the business key (or a
  delegated adapter key) is future work.
- Authenticated extended card (`GetExtendedAgentCard`) —
  `capabilities.extendedAgentCard: false` (legacy
  `supportsAuthenticatedExtendedCard: false` also on the card).
- gRPC and HTTP+JSON bindings — JSON-RPC only.
- OAuth on the adapter endpoint itself — a static bearer token
  (`A2A_AUTH_TOKEN`, declared on the card when set) is supported; put
  TLS in front for anything beyond loopback. `MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN` only
  authenticates the adapter *to the business*.
- Durable tasks — in-memory per process, like the other adapters; a
  restart loses task records (the Merchant Agent Protocol receipt remains fetchable from the
  business by `receipt_id`).
- Free-text understanding — no LLM in the adapter; structured data parts
  drive the lifecycle, text is advisory.

Also note the versioning reality: A2A 1.0 (2026) renamed methods
(`message/send` → `SendMessage`), states (`input-required` →
`TASK_STATE_INPUT_REQUIRED`), roles, and part shapes vs 0.3. This
adapter speaks both dialects and picks per request.

**Official SDK interop (2026-12-20):** driven end-to-end with the
official `@a2a-js/sdk` 1.3.0 client — 1.0 transport and the SDK's
v0.3 compat transport — through quote → input-required → refused
approval → approve+execute → receipt → get/list/cancel, all passing
(`interop-sdk.mjs` in this directory reproduces it; needs the SDK
installed separately, adapter stays zero-dependency). The run
exposed and fixed three wire bugs: `GetTask`/`CancelTask` result
wrapping, ignored `ListTasks` filters/pagination, and missing 1.0
card fields. It has **not** been run against the official A2A
conformance suite — SDK client interop is not certification. See
[`docs/CONFORMANCE-BY-BINDING.md`](../../docs/CONFORMANCE-BY-BINDING.md)
§3/§7.

## Environment

| Variable | Meaning |
|---|---|
| `MERCHANT_AGENT_PROTOCOL_BASE_URL` | Required. Base URL of the Merchant Agent Protocol business, e.g. `http://127.0.0.1:8791` or `https://shop.example` (https required for non-loopback; discovery endpoints must be same-origin, loopback bases rewrite canonical endpoint pathnames onto the base origin). Discovery is read from `/.well-known/merchant-agent-protocol.json`. |
| `HOST` | Adapter listen host. Default `127.0.0.1` (loopback only); set explicitly (e.g. `0.0.0.0`) to expose beyond this machine. |
| `PORT` | Adapter listen port. Default `8795`. |
| `A2A_AUTH_TOKEN` | Optional. If set, Agent Card + JSON-RPC require `Authorization: Bearer <token>`. Warned about at startup if `HOST` is non-loopback and this is unset. Never logged. |
| `A2A_PUBLIC_URL` | Public base URL of this adapter for card interface URLs. Default `http://127.0.0.1:<PORT>`. Set this in production. |
| `MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN` | Optional bearer token sent on Merchant Agent Protocol requests (e.g. PAP/OAuth session). Never logged. |
| `MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID` | `key_id` for the approval signing key. Default `merchant-agent-protocol-a2a-adapter-1`. |
| `MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS` | Per-request Merchant Agent Protocol timeout. Default `15000`. |

The approval signing key is ephemeral per process. Production
deployments should use a persistent platform key resolvable from the
agent platform's own discovery document
([`spec/TRUST-AND-IDENTITY.md`](../../spec/TRUST-AND-IDENTITY.md),
[`docs/KEY-CUSTODY.md`](../../docs/KEY-CUSTODY.md)).
