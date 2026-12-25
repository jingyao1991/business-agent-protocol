# Reference implementation (TypeScript, zero dependencies)

A runnable implementation of the [Merchant Agent Protocol core spec](../../spec/CORE.md):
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
node src/client.ts http://127.0.0.1:8787 # agent client against any Merchant Agent Protocol business
curl http://127.0.0.1:8787/.well-known/merchant-agent-protocol.json
```

## Layout

- `src/protocol.ts` — canonical JSON, SHA-256 commitment hashes, Ed25519
  sign/verify (`node:crypto`), error taxonomy, shared types.
- `src/server.ts` — business server: signed discovery document, typed
  capabilities, binding signed quotes, approval bound to the commitment
  hash, idempotent execute, signed receipts, status/cancel/dispute,
  event replay, PA event subscriptions with webhook delivery, and
  standing grants with a revocation cascade.
- `src/client.ts` — personal-agent client. Generates its own Ed25519 key,
  presents only a per-user pseudonym (never raw identity), signs the user's
  approval over the exact commitment hash, and verifies every business
  signature before trusting it.
- `demo.sh` — server + client + validator, green or it fails loudly.

## Protocol semantics demonstrated

| Spec section | Where |
|---|---|
| §3 Discovery (signed well-known doc) | `GET /.well-known/merchant-agent-protocol.json` |
| §4 Identity (domain + signing key, pseudonymous user) | discovery `signing_keys`; client pseudonym |
| §6 Typed capabilities (schemas, pricing, commitment, approval, idempotency) | `GET /merchant-agent-protocol/capabilities` |
| §7 Lifecycle (quote → approve → execute → receipt) | `/merchant-agent-protocol/actions/quote`, `/merchant-agent-protocol/actions/approve`, `/merchant-agent-protocol/actions/execute`, `/merchant-agent-protocol/actions/receipts/:id` |
| §7 Approval cannot be reused for a different payload | wrong-hash approval → `merchant-agent-protocol.consent.commitment_hash_mismatch` |
| §7/§9 Payment authorization bound to commitment hash + cap | carried in the approval; execute rejects mismatched/under-capped authorization |
| §10 Error taxonomy + dispute evidence bundle | unwrapped `{code:"merchant-agent-protocol.<category>.<code>",category,message,retryable,occurred_at}`; `POST /merchant-agent-protocol/actions/dispute` |
| Events replay (EVENTS §8) | Event replay (EVENTS §8): `GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N` or `?since=<RFC3339>`, cursor pagination, 30-day retention (`policies.event_retention_days`) with explicit gap reporting and dedup guidance. Set `MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` to require bearer + `events.read` scope; without it, subject replay uses the receipt-ID capability and cross-subject `since` fails closed. |
| §12 Conformance L1–L4 | see [`../../conformance/`](../../conformance/) |
| Events §4–§5, §8–§9 ([EVENTS-AND-LIFECYCLE](../../spec/EVENTS-AND-LIFECYCLE.md)) | `POST/GET /merchant-agent-protocol/events/subscriptions`, `POST …/:id/renew`, `DELETE …/:id` (discovery `endpoints.webhooks`); `GET /merchant-agent-protocol/events` replay; status polling |
| Grants + revocation cascade ([GRANTS-AND-REVOCATION](../../spec/GRANTS-AND-REVOCATION.md)) | `POST/GET /merchant-agent-protocol/grants`, `GET /merchant-agent-protocol/grants/:id/audit`, `POST /merchant-agent-protocol/grants/:id/revoke`, `DELETE /merchant-agent-protocol/grants/:id` (discovery `endpoints.grants`); grant-bound approvals/subscriptions; `GET /merchant-agent-protocol/events?subject=grant:<id>` |

## Event subscriptions and webhook delivery

A personal agent registers a webhook endpoint with a signed request
(agent key in the `io.github.jingyao1991.merchant-agent-protocol.reference` extension, like
approvals): `POST /merchant-agent-protocol/events/subscriptions` with `endpoint`,
`event_types` (`*`, `<namespace>.*`, or exact types in the
quote/approval/execution/receipt/cancellation/order/business namespaces),
`scopes` (must include `events.read`; only `events.read`/`receipts.read`),
`subscriber {pseudonymous_id, platform}`, optional `subject_filter
{receipt_ids}`, `expires_at` (default 30 days, max 90), optional
`subscription_secret`, `nonce`, and `signature`. Endpoints must be HTTPS
on port 443 with a public hostname; private/reserved/loopback literals,
non-public suffixes, and hostnames resolving to non-public addresses are
rejected, and the challenge/delivery socket is pinned to the validated
addresses (no DNS-rebinding TOCTOU, no redirects). Loopback http is a
dev-only opt-in (`MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1`, refused under
`NODE_ENV=production`). Challenges are rate-limited per endpoint and per
agent. Inbound requests are token-bucket rate-limited per IP by route
class (read/quote/write) and per agent for signed writes, with live-quote
and retained-state caps plus TTL eviction — all env-tunable
(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_*`, `MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES*`, `MERCHANT_AGENT_PROTOCOL_STATE_MAX_*`,
`MERCHANT_AGENT_PROTOCOL_*_RETENTION_MS`; see `docs/reviews/cycle-4-track-a.md`). The server
persists a pending subscription, then synchronously POSTs a signed
`business.subscription_challenge` event; the endpoint must echo
`challenge_nonce` in a 2xx JSON body to activate (otherwise
`422 merchant-agent-protocol.policy.subscription_challenge_failed`, no delivery ever). Success
returns `201` with a one-time `management_token` (only its SHA-256 hash is
stored) used as a Bearer token to list (`GET …?subscriber_id=&platform=`),
renew (`POST …/:id/renew` — re-challenges when expired/failed), and delete
(`DELETE …/:id`) subscriptions.

Delivery is at-least-once and never blocks execute/cancel: matching
signed lifecycle events are POSTed as-is with `Merchant-Agent-Protocol-Event-Id`,
`Merchant-Agent-Protocol-Event-Type`, `Merchant-Agent-Protocol-Signature`, `Merchant-Agent-Protocol-Subscription-Id` (and
`Merchant-Agent-Protocol-Subscription-Secret` when set) headers, only for receipts whose
approval approver + agent key match the subscriber. Failures retry on
`MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS` (default
`60000,300000,1800000,7200000,21600000,86400000,86400000,86400000`),
honour `429 Retry-After`, then dead-letter. Delivery records persist in
the state log; on startup pending deliveries resume and post-activation
events missing a delivery record are enqueued (pre-activation events are
never backfilled). Timeouts: `MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS` (5000),
`MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS` (10000).

## Standing grants and the revocation cascade

A grant is scoped, expiring, revocable standing consent from a user (via
their personal agent) to this business. It bounds the approvals, payment
authorizations, and event subscriptions that carry its `grant_id`; it never
replaces hash-bound per-transaction approval.

Issuance is a signed request like subscription registration (agent key in
the `io.github.jingyao1991.merchant-agent-protocol.reference` extension, signature over the
canonical body, signed `requested_at` within ±5 minutes (cycle 21;
`signature.signed_at` advisory only), nonce replay-rejected per
grantor + agent key): `POST /merchant-agent-protocol/grants` with `grantor
{pseudonymous_id, platform}`, `scopes` (non-empty, unique, subset of
`bookings.create`, `bookings.cancel`, `messages.send`, `events.read`,
`receipts.read`, `payments.authorize` — also discovery `scopes_supported`),
optional `capability_ids` (non-empty, unique, known; empty/omitted = every
capability the scopes cover), optional `data_fields` (unique dotted names;
empty = no personal data consented), `spending_cap` (money or `null`;
required with `payments.authorize`), `purpose` (required, human-readable),
`expires_at` (future, max 90 days, default 30), `nonce`, `signature`, and
`extensions`. Unknown fields are rejected. Success is `201 {grant,
management_token}`: the token is returned once (only its SHA-256 hash is
stored) and the grant document (`schemas/grant.schema.json`) is
business-signed afresh on every return, so `status`
(`active`/`revoked`/`expired`, expiry computed) and `usage`
(`spent_minor` executed + `reserved_minor` held by pending bound approvals,
`remaining_minor` against the cap) always attest current state.
`GET /merchant-agent-protocol/grants?grantor_id=&platform=` lists a grantor's grants under any
of their management tokens (Bearer); `GET /merchant-agent-protocol/grants/:id/audit` returns
the grant's audit log under its own token.

Binding: an approval may carry `grant_id`, and its `payment_authorization`
may carry `grant_id` — when a payment authorization is present the two must
match. A bound approval is enforced at approve time and re-checked at
execute: grant active/unexpired, grantor == approver, agent signing key ==
the grant's key, capability allowed, the capability's required scopes and
the consented data fields within the grant, `payments.authorize` present
for payment, and the quote price within the spending cap after spent +
reserved (execute excludes its own reservation). Violations are taxonomy
errors (`grant_not_found`, `grant_revoked`, `grant_expired`,
`grant_scope_exceeded`, `grant_spending_cap_exceeded`, …). An event
subscription may likewise carry `grant_id` (subscriber == grantor, agent
key matches, subscription scopes within the grant); it is stored on the
subscription, shown as `grant_id` in subscription views, re-checked on
renew, and delivery requires the bound grant to stay active/unexpired.

Revocation — `POST /merchant-agent-protocol/grants/:id/revoke` or `DELETE /merchant-agent-protocol/grants/:id`
(Bearer management token, optional `{reason}`) — runs one atomic cascade,
persisted as a single state record: bound subscriptions stop (`deleted`
tombstones, still listed with delivery counts, `grant_revoked_at` set,
timers cancelled), their pending deliveries are
`cancelled` (`last_error: "grant_revoked"`), pending bound approvals are
invalidated (executing one is `403 merchant-agent-protocol.consent.approval_invalidated`; a
fresh approval may supersede it for the same quote), and their uncaptured
payment authorizations are voided (reuse is
`402 merchant-agent-protocol.payment.payment_authorization_voided`). Signed
`business.grant_issued`, `business.grant_revoked`, and
`business.grant_cascade_completed` events (subject `{business, grant_id}`,
hash-chained per grant, global sequence) plus audit entries for issuance,
revocation, every cascade effect, and completion record what happened.
Revoke is idempotent: a repeat returns the recorded cascade summary
`{subscriptions_stopped, pending_deliveries_cancelled,
approvals_invalidated, payment_authorizations_voided, events}` with the
grant and audit log. Grant events replay via
`GET /merchant-agent-protocol/events?subject=grant:<id>` (grant management token, or the
configured events-token auth) and are included in cross-subject `since`
replay; they are not pushed to webhook subscriptions.

## Canonicalization, hashing, signing

Normative rules: [`spec/CANONICALIZATION.md`](../../spec/CANONICALIZATION.md)
— the single definition, referenced by the trust spec. In short: the Merchant Agent Protocol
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

Persistent via `MERCHANT_AGENT_PROTOCOL_KEY_FILE` (generated once, `0600`, outside the repo) or
`MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` (KMS/secret-manager injection); `MERCHANT_AGENT_PROTOCOL_KEY_ID` names the
first key. Neither set = ephemeral dev key with a stderr warning. Rotate /
revoke with `tools/rotate_key.mjs`, then restart — discovery publishes
retiring/revoked keys so old receipts still verify. See
[`docs/KEY-CUSTODY.md`](../../docs/KEY-CUSTODY.md).

## Deliberate simplifications

State is in-memory by default; set `MERCHANT_AGENT_PROTOCOL_STATE_FILE=/path/state.jsonl` for
append-only JSONL persistence (one fsynced transaction record per mutation,
replayed on startup; quotes/approvals/consumed approvals/receipts/
idempotency/booked slots/events/event subscriptions/delivery attempts/
grants with audit logs and grant events/invalidated approvals/voided
payment authorizations survive SIGKILL, torn final line truncated).
The state file also holds the signing key — created `0600`, protect it like
a secret; explicit `MERCHANT_AGENT_PROTOCOL_KEY_FILE`/`MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` custody supersedes it.
Compaction: at `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES` (default 16 MiB) or
`MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS` tail records (default 10000; `0` disables a
trigger), checked before an append and on startup, the log is atomically
rewritten (0600 tmp + fsync + rename + directory fsync) as meta + one
checksummed snapshot of the full durable state; later records append as
the tail, and snapshot+tail replay equals full-log replay. A crash before
the rename leaves the old log intact; a torn/corrupt snapshot fails
startup loudly. The snapshot contains the signing key and subscription
secrets — the file stays `0600`. Limits: single process only (no
locking/multi-writer; the state file must be a regular file, not a
symlink), whole state held and replayed in memory (the snapshot is one
large JSON line), no encryption at rest, and older binaries cannot read
a compacted log. Simulated
approval surface and test-card payment authorization, no OAuth account
linking (guest flow only).

## Secure defaults (cycle-17)

Environment is posture, not just a discovery declaration
(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=test|production`; `NODE_ENV=production`
defaults to production). Test accepts only sandbox payment tokens
(`tok_test_*`/`tok_sandbox_*`); production refuses them. Production
implies authenticated receipt/status reads and platform-bound signer
authority (setting either `MERCHANT_AGENT_PROTOCOL_REQUIRE_*` flag to `0`
refuses startup), and requires `MERCHANT_AGENT_PROTOCOL_STATE_FILE`
(persistent state; its meta record persists the signing key unless
explicit key custody supersedes it),
`MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE`, and
`MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` — startup fails naming whatever is
missing. The server binds `127.0.0.1` unless `HOST` is explicitly set
(`HOST=0.0.0.0` opts into network exposure; production still belongs
behind a TLS reverse proxy). Signed writes must pass per-(IP+agent-key),
per-agent, and per-IP-across-all-keys token buckets, so rotating free
keypairs from one address cannot multiply the allowance
(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_AGENT_IP_*` / `_SIGNED_IP_*`).
Proven by `conformance/cycle17-secure-defaults.mjs`.
