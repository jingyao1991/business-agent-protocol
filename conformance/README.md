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
instance via the servers' `BAP_QUOTE_TTL_MS` test hook) and expired /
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
capability's reference-extension `example_input`, with a randomized future slot — run it
against production endpoints only if that side effect is acceptable, or
point it at a sandbox.

## Fault-injection harness

`faults.mjs` is the failure-mode counterpart: not an attacker, but a
misbehaving network and clocks (see `spec/MULTIPARTY-AND-FAILURE.md`
Part B and the chaos matrix in `docs/HARDENING-PLAN.md`). It spawns the
independent-seller example and hosted gateway on ephemeral ports and
injects faults through a real proxy that forwards a request, reads the
committed upstream response, then destroys the client socket — the
unknown-outcome case.

```bash
node faults.mjs          # 75 checks, exit 0/1 (CI)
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
from `BAP_STATE_FILE` while dead-lettered entries stay parked
(18 checks, CI). Event replay (§8) has its own harness:
`node event-replay.mjs` — subject + `since` queries on reference/seller/
gateway, bearer + `events.read` scope fail-closed, cursor pagination,
retention-gap reporting, tenant isolation, byte-identical envelopes
across SIGKILL restart (78 checks, CI).

Restart asserts both modes: without persistence, seller state is
in-memory and a restart loses quotes/approvals/receipts/orders — the
harness asserts the integrity boundary (taxonomy errors, no phantom or
double order in the new process) and that signing keys survive when
`BAP_KEY_FILE` is set. With `BAP_STATE_FILE` + `BAP_KEY_FILE`, restart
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
expire — claims decay unless re-proven.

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
