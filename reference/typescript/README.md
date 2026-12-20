# Reference implementation (TypeScript, zero dependencies)

A runnable implementation of the [Business Agent Protocol core spec](../../spec/CORE.md):
an example appointment/reservation business ("Northwind Studio") and a
personal-agent client that transacts with it end-to-end. Node.js builtins
only — no `npm install`. Requires Node >= 22.6 (native TypeScript type
stripping; the `.ts` files use erasable types only).

## Run the demo

```bash
bash demo.sh        # or: npm run demo
```

Starts the business server, runs the agent client
(discover → quote → approve → execute → receipt, verifying every signature),
then runs the [conformance validator](../../conformance/) against it.
Expected: client lifecycle completes and the validator reports **L4**.

## Run the pieces

```bash
node src/server.ts                       # business server on :8787 (PORT env to change)
node src/client.ts http://127.0.0.1:8787 # agent client against any BAP business
curl http://127.0.0.1:8787/.well-known/business-agent.json
```

## Layout

- `src/protocol.ts` — canonical JSON, SHA-256 commitment hashes, Ed25519
  sign/verify (`node:crypto`), error taxonomy, shared types.
- `src/server.ts` — business server: signed discovery document, typed
  capabilities, binding signed quotes, approval bound to the commitment
  hash, idempotent execute, signed receipts, status/cancel/dispute,
  event replay, and PA event subscriptions with webhook delivery.
- `src/client.ts` — personal-agent client. Generates its own Ed25519 key,
  presents only a per-user pseudonym (never raw identity), signs the user's
  approval over the exact commitment hash, and verifies every business
  signature before trusting it.
- `demo.sh` — server + client + validator, green or it fails loudly.

## Protocol semantics demonstrated

| Spec section | Where |
|---|---|
| §3 Discovery (signed well-known doc) | `GET /.well-known/business-agent.json` |
| §4 Identity (domain + signing key, pseudonymous user) | discovery `signing_keys`; client pseudonym |
| §6 Typed capabilities (schemas, pricing, commitment, approval, idempotency) | `GET /bap/capabilities` |
| §7 Lifecycle (quote → approve → execute → receipt) | `/bap/actions/quote`, `/bap/actions/approve`, `/bap/actions/execute`, `/bap/actions/receipts/:id` |
| §7 Approval cannot be reused for a different payload | wrong-hash approval → `bap.consent.commitment_hash_mismatch` |
| §7/§9 Payment authorization bound to commitment hash + cap | carried in the approval; execute rejects mismatched/under-capped authorization |
| §10 Error taxonomy + dispute evidence bundle | unwrapped `{code:"bap.<category>.<code>",category,message,retryable,occurred_at}`; `POST /bap/actions/dispute` |
| Events replay (EVENTS §8) | Event replay (EVENTS §8): `GET /bap/events?subject=receipt:<id>&after_sequence=N` or `?since=<RFC3339>`, cursor pagination, 30-day retention (`policies.event_retention_days`) with explicit gap reporting and dedup guidance. Set `BAP_EVENTS_TOKEN` to require bearer + `events.read` scope; without it, subject replay uses the receipt-ID capability and cross-subject `since` fails closed. |
| §12 Conformance L1–L4 | see [`../../conformance/`](../../conformance/) |
| Events §4–§5, §8–§9 ([EVENTS-AND-LIFECYCLE](../../spec/EVENTS-AND-LIFECYCLE.md)) | `POST/GET /bap/events/subscriptions`, `POST …/:id/renew`, `DELETE …/:id` (discovery `endpoints.webhooks`); `GET /bap/events` replay; status polling |

## Event subscriptions and webhook delivery

A personal agent registers a webhook endpoint with a signed request
(agent key in the `org.businessagentprotocol.reference` extension, like
approvals): `POST /bap/events/subscriptions` with `endpoint`,
`event_types` (`*`, `<namespace>.*`, or exact types in the
quote/approval/execution/receipt/cancellation/order/business namespaces),
`scopes` (must include `events.read`; only `events.read`/`receipts.read`),
`subscriber {pseudonymous_id, platform}`, optional `subject_filter
{receipt_ids}`, `expires_at` (default 30 days, max 90), optional
`subscription_secret`, `nonce`, and `signature`. Endpoints must be HTTPS
(http only for loopback `127.0.0.1`/`localhost`/`::1`); private/reserved
IP literals and hostnames resolving to them are rejected. The server
persists a pending subscription, then synchronously POSTs a signed
`business.subscription_challenge` event; the endpoint must echo
`challenge_nonce` in a 2xx JSON body to activate (otherwise
`422 bap.policy.subscription_challenge_failed`, no delivery ever). Success
returns `201` with a one-time `management_token` (only its SHA-256 hash is
stored) used as a Bearer token to list (`GET …?subscriber_id=&platform=`),
renew (`POST …/:id/renew` — re-challenges when expired/failed), and delete
(`DELETE …/:id`) subscriptions.

Delivery is at-least-once and never blocks execute/cancel: matching
signed lifecycle events are POSTed as-is with `BAP-Event-Id`,
`BAP-Event-Type`, `BAP-Signature`, `BAP-Subscription-Id` (and
`BAP-Subscription-Secret` when set) headers, only for receipts whose
approval approver + agent key match the subscriber. Failures retry on
`BAP_EVENT_DELIVERY_RETRY_DELAYS_MS` (default
`60000,300000,1800000,7200000,21600000,86400000,86400000,86400000`),
honour `429 Retry-After`, then dead-letter. Delivery records persist in
the state log; on startup pending deliveries resume and post-activation
events missing a delivery record are enqueued (pre-activation events are
never backfilled). Timeouts: `BAP_EVENT_CHALLENGE_TIMEOUT_MS` (5000),
`BAP_EVENT_DELIVERY_TIMEOUT_MS` (10000).

## Canonicalization, hashing, signing

Normative rules: [`spec/CANONICALIZATION.md`](../../spec/CANONICALIZATION.md)
— the single definition, referenced by the trust spec. In short: the BAP
canonical form is the RFC 8785 (JCS) form restricted to the subset signed
objects use (UTF-8, keys sorted lexicographically recursively, arrays in
order, no whitespace, integers only — money is minor units), byte-identical
to RFC 8785 on that subset. A document's `signature`
(`{algorithm, key_id, value, signed_at}`, value base64url) covers the
canonical document with the `signature` field removed; signing keys are
published top-level in discovery as `signing_keys[]`
(`{key_id, algorithm, public_key, status}`, `public_key` = base64url raw
key). A quote's `commitment_hash` is
`{"algorithm":"sha-256","value":<hex>}` over the canonical quote with both
`signature` and `commitment_hash` removed; the quote signature is then
computed over the quote including `commitment_hash`. The conformance
validator re-implements these rules independently and verifies both, and
`tools/validate_live.py` validates every live response against
[`schemas/`](../../schemas/) — the normative wire shapes.

## Signing keys

Persistent via `BAP_KEY_FILE` (generated once, `0600`, outside the repo) or
`BAP_PRIVATE_KEY_PEM` (KMS/secret-manager injection); `BAP_KEY_ID` names the
first key. Neither set = ephemeral dev key with a stderr warning. Rotate /
revoke with `tools/rotate_key.mjs`, then restart — discovery publishes
retiring/revoked keys so old receipts still verify. See
[`docs/KEY-CUSTODY.md`](../../docs/KEY-CUSTODY.md).

## Deliberate simplifications

State is in-memory by default; set `BAP_STATE_FILE=/path/state.jsonl` for
append-only JSONL persistence (one fsynced transaction record per mutation,
replayed on startup; quotes/approvals/consumed approvals/receipts/
idempotency/booked slots/events/event subscriptions/delivery attempts
survive SIGKILL, torn final line truncated).
The state file also holds the signing key — created `0600`, protect it like
a secret; explicit `BAP_KEY_FILE`/`BAP_PRIVATE_KEY_PEM` custody supersedes it.
Limits: single process only (no locking/multi-writer), whole log replayed
into memory, no compaction/snapshots, no encryption at rest. Simulated
approval surface and test-card payment authorization, no OAuth account
linking (guest flow only).
