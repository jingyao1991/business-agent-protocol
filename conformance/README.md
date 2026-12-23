# Conformance validator

Checks whether a business endpoint actually does what the
[Merchant Agent Protocol core spec](../spec/CORE.md) claims — the
"does it do what it claims" harness. Zero dependencies, Node >= 18.
The validator shares no code with the reference server: it re-implements
canonical-JSON hashing and Ed25519/ES256/RS256 verification independently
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
                  [--allow-production-probes=<host>]
                  [--allow-private-addresses]

# against the reference implementation:
node ../reference/typescript/src/server.ts &   # :8787
node validate.mjs http://127.0.0.1:8787
```

Exit code is `0` when the achieved level meets `--require` (default `L4`),
`1` otherwise — suitable for CI. `--json` emits a machine-readable report
for registries/badges.

**Test-mode gate (KNOWN-ISSUES #7, R4).** The quote/approve/execute/
cancel/dispute probes are mutating — a quote may hold
capacity/inventory until expiry, the rest create and cancel a real
transaction — so they run only against a loopback endpoint, an
endpoint whose *signed* discovery document declares
`environment: "test"` over HTTPS, or an exact host named with
`--allow-production-probes=<host>` (loudly logged on stderr and recorded
in the report). `environment: "production"`, an absent/invalid
declaration, or an unsigned `"test"` claim means mutating probes are
refused: only read-only checks (discovery, capabilities) still run, no
quote request is sent, refused checks are reported
`SKIP`/`skipped: true` (19 lifecycle checks, plus the 2 abuse-tier
probes when tiers are declared), and the achieved level is capped
honestly (a production endpoint earns at most L1 here). The JSON
report records `environment`, `mutating_probes` and `quote_probes`
(`"ran"`/`"refused"`), `mutating_probes_reason`,
`production_probe_override`, and `ssrf_guard`.

**SSRF guard (R2).** Every validator call resolves DNS itself, refuses
if any A/AAAA answer is non-public (private/loopback/link-local/
metadata/mixed-rebinding answers never reach a socket), and pins the
connection to the validated addresses with SNI/certificate
verification against the hostname, re-validating per call; redirects
are never followed and bodies are byte-capped. Non-loopback bases
must be https on port 443; loopback bases must resolve only to
loopback. `--allow-private-addresses` is the explicit operator opt-in
for a staging/LAN target the operator themselves named (loudly
logged, `ssrf_guard: "private-operator"` in the report) — registries
must never pass it for submitter-chosen domains. This is an
independent copy of the `identity/guarded-fetch.mjs` policy, keeping
the validator one self-contained file. Gate + guard tests (incl. mock
DNS private/mixed/rebinding): `node validate.test.mjs`.

Offline vector artifacts (no server needed):

```bash
node canonical-vectors.mjs   # vectors/canonical.json: 73 cases, TS SDK + reference + Python SDK + validator
node signature-vectors.mjs   # vectors/signatures.json: 17 Ed25519/ES256/RS256 cases, TS + Python SDKs
```

## What it checks (34 checks)

- **L1 Discoverable** — discovery document at
  `/.well-known/merchant-agent-protocol.json`; protocol versions; business identity
  with signing key; endpoints; policies/human fallback/support; discovery
  signature verifies against the published key.
- **L2 Quotable** — capabilities listed and typed (`capability_id`,
  input/output JSON Schemas, pricing, commitment, approval requirement,
  idempotency); binding quote with `parameters`, exact `price`,
  `line_items`, terms, and future expiry; `commitment_hash` equals
  `{sha-256, SHA-256 of the canonical quote minus
  signature/commitment_hash}`; quote signature verifies; an approval
  signed over the **wrong** commitment hash is rejected with a
  `merchant-agent-protocol.consent.*` error, and a correct schema-shaped agent-signed approval
  is accepted with its signature intact.
- **L3 Transactable** — execute with approval + payment authorization;
  receipt signature verifies; receipt amount/hash match the quote;
  idempotent replay returns the same receipt; receipt retrievable by id;
  errors use the standard taxonomy (unwrapped
  `{code:"merchant-agent-protocol.<category>.<code>", category, message, retryable,
  occurred_at}`; categories `validation`, `consent`, `payment`,
  `capacity`, `policy`, `transient`, `business_fault`, `agent_fault`);
  execute without an idempotency key is rejected.
- **L4 Full lifecycle** — status follow-up by receipt id with signed
  lifecycle events; event replay from a cursor; dispute returns a
  schema-shaped evidence bundle
  (discovery hash + signed quote/approval/receipt); cancel issues a
  signed cancellation receipt and is idempotent; status reflects the
  cancellation. L4 additionally requires the cycle-18 abuse tiers
  (TRUST-AND-IDENTITY §6.5): a valid declared `abuse_policy`
  (discovery `policies.abuse_policy`, or a capability override) with
  signed/unsigned hold caps and TTLs; the main quote is signed when a
  signed tier is declared and must be honoured within the signed TTL;
  a forged claimed-signed quote request must reject
  (`validation.invalid_quote_request_signature`), never downgrade; and
  the unsigned tier must be honoured within its declared TTL (or
  rejected when `signed_quote_requests: "required"`). Absent, invalid,
  or `unsupported` abuse policy caps the level at **L3** (abuse
  ladders are extension-tier for the Core Profile, so L3 is
  unchanged). Tier probes are quote probes under the same test-mode
  gate, add at most one extra live hold, and never flood to a declared
  cap (cap enforcement is `cycle18-abuse.mjs`). The JSON report
  records `abuse_policy` (declaration, source, caps/TTLs, probe
  outcome), `discovery_hash` (semantic hash: canonical discovery minus
  `signature`/`updated_at`), `merchant_agent_protocol_version`, and
  `protocol_versions` for badge binding.

For full JSON-Schema validation of every live response (not just the
conformance checks), run `python3 tools/validate_live.py <base-url>`.

## Adversarial robustness harness

`adversarial.mjs` is the hostile counterpart to the validator: it attacks
a business endpoint and requires every attack to be rejected safely with a
taxonomy error (HTTP 4xx, never 5xx) and without state corruption — no
extra orders/receipts, inventory and booked slots exactly as the
legitimate flow left them, server healthy afterwards.

```bash
node adversarial.mjs --self-test          # spawn reference + seller + gateway tenant, attack all (CI)
node adversarial.mjs --target reference   # or: --target seller | --target gateway
node adversarial.mjs <base-url> [--json]  # attack an external endpoint
```

Attacks include: approval replay (exact resubmit, nonce reuse, approval_id
reuse), approval reuse after execution and after cancellation, quote
tampering (price / commitment_hash / signature, client-side verification
plus server rejection), expired quote (self-test spawns a short-TTL
instance via the servers' `MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS` test hook) and expired /
future-dated / outliving approvals, wrong approver (second approval for a
quote, approval for quote A executing quote B), double execution with
different idempotency keys (sequential and concurrent), idempotency-key
reuse with a different payload, cancel-after-cancel (no double
refund/restock, no freeing a rebooked slot), oversized (>256 KiB, expects
413) / malformed / non-object JSON, missing fields, unknown capability,
capability-parameter abuse (out-of-range, wrong types, merged-quantity
overflow, unknown fields), data over-collection (consented fields beyond
`data_required`, raw identity in `approver`, raw card number as
`token_reference`), forged lifecycle events and receipts (client-side
signature/hash-chain verification), and prototype-pollution attempts.

Against an external base URL the expired-quote attacks are skipped (quote
TTL is server-chosen); everything else runs. Like the validator, it
creates and cancels real example orders — sandbox only.

The validator books and then cancels a real (example) appointment using the
capability's reference-extension `example_input`, with a randomized future
slot — but only where the test-mode gate above allows mutating probes
(loopback, signed `environment: "test"`, or an explicit
`--allow-production-probes=<host>` override).

## Fault-injection harness

`faults.mjs` is the failure-mode counterpart: not an attacker, but a
misbehaving network and clocks (see `spec/MULTIPARTY-AND-FAILURE.md`
Part B and the chaos matrix in `docs/HARDENING-PLAN.md`). It spawns the
independent-seller example and hosted gateway on ephemeral ports and
injects faults through a real proxy that forwards a request, reads the
committed upstream response, then destroys the client socket — the
unknown-outcome case.

```bash
node faults.mjs          # 81 checks, exit 0/1 (CI)
node faults.mjs --json
```

Covered: dropped response after execute/approve/cancel (retry with the
same idempotency key / approval converges on the one original outcome,
never a second charge/order/restock), duplicate delivery of
approve/execute/cancel (concurrent), concurrent execute race with
different keys (exactly one winner), inventory race for the last unit
(exactly one quote hold; multi-item quotes fail atomically with no
partial hold leak), clock skew (approval `approved_at` inside/outside
the symmetric ±5-minute tolerance, backdated approvals, expired
approval, approval outliving the quote, execute after approval expiry
then re-approval of the still-valid quote, quote expiry releasing its
inventory hold), gateway webhook forgery/replay against a reference
receiver (signature + brand + freshness + `event_id` dedup; duplicate
execute emits no second webhook; dead endpoint schedules a retry, not a
failed order), and server restart mid-flow. Webhook delivery lifecycle
has its own harness: `node webhook-retry.mjs` — flaky endpoint delivered
after backoff retries (byte-identical payload, §5 headers), 429 +
Retry-After honoured, dead endpoint dead-lettered after max attempts and
redriven to delivery, pending retry redelivered after SIGKILL restart
from `MERCHANT_AGENT_PROTOCOL_STATE_FILE` while dead-lettered entries stay parked
(18 checks, CI). Event replay (§8) has its own harness:
`node event-replay.mjs` — subject + `since` queries on reference/seller/
gateway, bearer + `events.read` scope fail-closed, cursor pagination,
retention-gap reporting, tenant isolation, byte-identical envelopes
across SIGKILL restart (78 checks, CI).

Restart asserts both modes: without persistence, seller state is
in-memory and a restart loses quotes/approvals/receipts/orders — the
harness asserts the integrity boundary (taxonomy errors, no phantom or
double order in the new process) and that signing keys survive when
`MERCHANT_AGENT_PROTOCOL_KEY_FILE` is set. With `MERCHANT_AGENT_PROTOCOL_STATE_FILE` + `MERCHANT_AGENT_PROTOCOL_KEY_FILE`, restart
mid-flow and after a committed order must survive: same key,
pre-restart quote/approval executable, receipt retrievable, idempotent
retry returns the original. Crash-recovery persistence for all three servers (reference, seller,
gateway tenant) has its own harness: `node persistence-test.mjs` —
execute, SIGKILL, torn-append, restart, then idempotent replay returns
the same receipt, approval replay/consumed-approval still rejected,
inventory/slot exact, signing key unchanged, fresh transaction and
cancel+restart all verified (63 checks, CI).

## Load / soak harness

`load.mjs` drives concurrent quote → approve → execute purchases
against the seller example and a gateway tenant, plus a last-unit
contention race, and asserts integrity under load: exactly one
contention winner (losers get taxonomy capacity rejections, no 5xx),
unique receipt_ids, sum charged == sum quoted, inventory decrement ==
successful orders (no oversell, never negative), idempotent execute
replays return the same receipt (no double charge), healthy after.

```bash
node load.mjs                              # CI smoke: 16 flows @ concurrency 8, 25 checks
node load.mjs --concurrency 32 --flows 500 # soak (seller capped by example inventory)
node load.mjs --json
```

It reports per-op p50/p95/p99/max latency, flows/sec, and error
counts. Numbers are localhost, single-process, in-memory — a
regression smoke signal, not a production capacity claim.

## Level semantics

A level is achieved only if **every** check at that level and below passes.
Badges/registry listings should be tied to a fresh validator run and
expire — claims decay unless re-proven. Namespace rule (cycle 4):
`L1`–`L4` are conformance levels only; attestation tiers are `T0`–`T4`
(TRUST-AND-IDENTITY.md §2), assessed by the PA/registry and never
self-declared in discovery.

## Cycle-4 consistency harness

`cycle4-consistency.mjs` proves the cross-surface consistency rules:
canonical L/T ladders in schemas and specs (no namespace collisions, no
shifted tier ladder), the event envelope spec == schema == emitted
events on reference/seller/gateway (every emitted event validates
`lifecycle-event.schema.json`, signature required and verifiable,
`event_hash` recomputes, hash chain links, global sequence), discovery
tier/level values canonical, and the single revocation timeline table
(GRANTS-AND-REVOCATION.md §5.1) referenced everywhere.

```bash
node cycle4-consistency.mjs   # exit 0 = green (CI)
```

## Event-subscription harness

`event-subscriptions.mjs` proves EVENTS §4 against reference + seller +
gateway tenant: signed registration bound to approval identity/key,
wrong-scope/forged/other-subject rejection, signed challenge with exact
nonce echo (wrong echo never activates), signed delivery with
retry/dead-letter, expiry/renewal re-challenge, unsubscribe, and
SIGKILL-restart persistence.

```bash
node event-subscriptions.mjs   # exit 0 = green (CI)
```

## Grants + revocation-cascade harness

`grants.mjs` proves GRANTS-AND-REVOCATION.md against reference + seller +
gateway tenant: signed issuance (unsupported scope, missing spending cap,
forged signature, nonce replay), list/audit token auth, binding enforcement
on approval/payment/subscription (scope, data-field, and spending-cap
exceed including reservations; expired/revoked/unknown grant; wrong
grantor/key), usage accounting, and the atomic cascade — bound
subscriptions stopped, pending deliveries cancelled, pending approvals
invalidated without burning the quote, uncaptured payment authorizations
voided and permanently refused, signed grant events replayable, audit log
complete, idempotent re-revoke, SIGKILL-restart persistence.

```bash
node grants.mjs   # exit 0 = green (CI)
```

## Cycle-5 OpenAPI-serving harness

`cycle5-openapi.mjs` proves all three servers (reference, seller, gateway
tenant) serve `GET /merchant-agent-protocol/openapi.json` live from their actual capabilities
(gateway: `/brands/:domain/merchant-agent-protocol/openapi.json`, tenant-scoped) and advertise
`endpoints.openapi` inside signed discovery: OpenAPI 3.1, base URL =
public/brand origin, core lifecycle + exactly one operation per discovery
capability, every `x-merchant-agent-protocol` `capability_hash` equal to the signed-discovery
hash, approval semantics preserved, read rate-limit bucket, gateway tenant
isolation (no cross-tenant name/domain/hash leakage), unknown tenant 404,
suspended tenant 410 (39 checks).

```bash
node cycle5-openapi.mjs   # exit 0 = green (CI)
```

## Cycle-5 reserved-event-types harness

`cycle5-events.mjs` proves the EVENTS §3 emitted/reserved table against
reference + seller + gateway tenant: `payment.captured` on execute
(amount charged + `payment_ref`, ordered in status), `quote.expired`
exactly once on lapse (sweep emission, approver-scoped delivery, quote-
subject replay, no re-emit on execute-touch or across restarts,
including lapsing while down), `subscription.cancelled` on delete and
on grant-revocation cascade (delivered to the owner's other live
subscriptions, never the ended one; replayable with its management
token), `business.key_rotated` on the gateway's key rotation (honestly
absent on reference/seller), no `receipt.status_changed` double-emit
with cancellation, no fake emission of the still-reserved types, and
`payment.*`/`subscription.*`/`refund.*` subscribable namespaces.

```bash
node cycle5-events.mjs   # exit 0 = green (CI)
```

## Cycle-5 JSONL compaction harness

`cycle5-compaction.mjs` proves snapshot compaction of the
`MERCHANT_AGENT_PROTOCOL_STATE_FILE` JSONL log on all three servers (reference, seller,
gateway tenant): state built with compaction disabled (grant + bound
subscription, execute x2, cancel + delivery, redundant subscription
renewals), SIGKILL, restart with `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES=1` — startup
compaction shrinks the log to meta + one checksummed snapshot (gateway:
snapshot only), `0600`, stale compaction tmp cleaned, signing key
unchanged; receipt/idempotent replay, approval replay and
consumed-approval rejection, grant nonce replay, grant/audit/
subscription/inventory survival; pre-append compaction keeps the tail
bounded; event sequences continue past the pre-compaction maximum;
grant-revoke cascade, then a second compaction is idempotent (one
snapshot, no growth, cascade persists); a corrupt snapshot (checksum
mismatch) and a torn snapshot both fail startup loudly instead of
being truncated away; a pre-compaction old-format log still loads and
replays; and the byte cap still refuses new commitments (429) while a
safety record (cancel) still appends over the cap (110 checks).

```bash
node cycle5-compaction.mjs   # exit 0 = green (CI)
```
