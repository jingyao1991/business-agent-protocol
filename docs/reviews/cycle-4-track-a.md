> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial cycle 4 — track A: inbound abuse (rate limiting, state eviction, challenge SSRF)

Scope: the reference server (`reference/typescript/src/server.ts`), the
independent-seller example (`examples/independent-seller/server.mjs`), and
the hosted gateway (`gateway/server.mjs` + `gateway/outbound.mjs`).
Cycles 1–3 fixed consent, money, and authority; cycle 3 explicitly left
inbound rate limiting and state eviction for later. The spec already
required most of this (`spec/TRUST-AND-IDENTITY.md` §6.3 rate limits;
`spec/EVENTS-AND-LIFECYCLE.md` §4.1 endpoint policy) — the servers
declared limits they did not enforce and validated endpoints they then
fetched unsafely.

## Findings (pre-fix)

1. **Declared but unenforced rate limits.** Discovery advertised
   `rate_limits: {requests_per_minute: 60, burst: 10}` (gateway 120/20);
   nothing enforced any inbound limit on any server.
2. **Quote-hold farming.** Seller/gateway quotes hold inventory until
   expiry and were free and unlimited: one IP could hold the whole
   catalog. Reference quotes created unbounded signed state.
3. **Unbounded in-memory maps.** Quotes, approvals (+ nonces, quote
   bindings), subscriptions, deliveries, grants, receipts, read nonces,
   gateway tenants/domain challenges/webhook log — none capped, none
   evicted. Event retention filtered reads but never freed memory.
4. **JSONL disk-fill.** The append-only state log had no byte cap; every
   farmed quote/approval/subscription grew it forever.
5. **Subscription-challenge SSRF.** The synchronous challenge POST went
   to an attacker-chosen URL:
   - loopback http endpoints were allowed unconditionally on all three
     servers — a POST primitive against local services (cloud metadata
     via hostname, internal admin APIs, etc.);
   - reference/seller validated DNS, then called `fetch()`, which
     re-resolves — a textbook DNS-rebinding TOCTOU between check and
     connect;
   - reference/seller allowed non-443 https ports and non-public
     suffixes/single-label hostnames;
   - no challenge rate limit per endpoint or per agent, so one agent
     could make the server POST challenges at a victim at line rate.
   Gateway delivery was already DNS-pinned; its loopback/port policy
   was the gap.
6. **Limiter bucket maps unbounded** (`gateway/outbound.mjs`): cleanup
   only removed buckets idle past the window once size passed 4096, so
   rotating attacker keys grew the map within a window.
7. Incidental: `hold_duration_seconds: QUOTE_TTL_MS / 1000` put a
   fractional number into the signed capability document whenever the
   TTL was not a whole number of seconds, breaking canonical signing
   (discovery/quote 500). Now rounded to an integer on all three.

## Fixes

### Inbound token buckets (all three servers)

Per-IP buckets by route class, checked in the router before any handler
(`GET /health` exempt); gateway admin writes get their own class,
checked before admin auth:

| class | default | env |
| --- | --- | --- |
| read (GET/HEAD) | 600/min, burst 120 | `BAP_RATE_LIMIT_READ_PER_MINUTE` / `_BURST` |
| quote (`POST …/bap/actions/quote`) | 120/min, burst 30 | `BAP_RATE_LIMIT_QUOTE_*` |
| write (other methods) | 600/min, burst 120 | `BAP_RATE_LIMIT_WRITE_*` |
| admin writes (gateway `/admin/*`) | 120/min, burst 30 | `BAP_RATE_LIMIT_ADMIN_*` |
| signed writes per agent | 120/min, burst 30 | `BAP_RATE_LIMIT_AGENT_*` |
| subscription challenge per endpoint + per agent | 30/min, burst 10 | `BAP_RATE_LIMIT_CHALLENGE_*` |

- Discovery/capability `rate_limits` now advertise the enforced quote
  bucket, so the declared contract is the real one.
- The per-agent bucket is spent **after signature verification**, so
  unsigned impersonation spam cannot burn a victim agent's budget
  (unsigned spam is still bounded per IP). Agent/endpoint bucket keys
  are SHA-256 hashes.
- Challenge buckets are spent before persisting a pending subscription
  and before the challenge POST (creation and renewal re-challenge).
- `X-Forwarded-For` is honoured only with
  `BAP_RATE_LIMIT_TRUST_PROXY=1`; otherwise the socket IP is the key
  (forwarding headers are spoofable).
- Bucket maps are themselves bounded (`BAP_RATE_LIMIT_MAX_BUCKETS`,
  default 10000): full/idle buckets evict freely (recreating one starts
  from the same state); if every bucket is actively limiting, a new key
  fails closed with `reason: "capacity"` instead of allocating.
  Gateway reuses `createEndpointRateLimiter` from
  `gateway/outbound.mjs` (extended with the bound); reference/seller
  carry equivalent code because they are standalone files.
- Refusals are taxonomy 429s: `bap.policy.rate_limited`, category
  `policy`, `retryable: true`, integer `retry_after_seconds` mirrored
  in the `Retry-After` header, and
  `details: {limit_scope, limit_per_minute, burst, reason}` naming the
  limit hit (`quote_per_ip`, `signed_write_per_agent`,
  `challenge_per_endpoint`, …), per TRUST §6.3.

### Caps (refuse new state, never evict live state to make room)

- Live quotes (unexpired, unexecuted — the inventory hold):
  `BAP_MAX_LIVE_QUOTES` (10000; per tenant on gateway) and
  `BAP_MAX_LIVE_QUOTES_PER_IP` (64). Executing a quote frees its slot.
  Quote-owner IP is tracked in memory only; replayed quotes count
  toward the global/tenant cap.
- Retained state: `BAP_STATE_MAX_QUOTES` (50000),
  `BAP_STATE_MAX_APPROVALS` (50000), `BAP_STATE_MAX_RECEIPTS` (100000),
  `BAP_STATE_MAX_SUBSCRIPTIONS` (10000), `BAP_STATE_MAX_DELIVERIES`
  (100000), `BAP_STATE_MAX_GRANTS` (10000); gateway also
  `BAP_MAX_TENANTS` (10000) and `BAP_MAX_DOMAIN_CHALLENGES` (10000).
- Cap refusals: 429 `bap.capacity.state_capacity_exceeded`,
  `retry_after_seconds: 60`, `details: {resource, limit}`. Checks run
  before recording; the receipts cap is checked after idempotent-replay
  handling and approval validation, before commit — prior receipts stay
  readable, replays still return the original receipt, and a refused
  approval is not consumed. Delivery creation at cap is skipped/logged
  (event remains available via replay) rather than evicting pending
  deliveries.
- JSONL byte cap: `BAP_STATE_MAX_BYTES` (256 MiB; `0` = explicit
  operator opt-out). Appends that would exceed it are refused before
  writing with the same 429 capacity error
  (`resource: "state_file_bytes"`). Safety records tied to existing
  commitments still append past the cap — cancellations, grant
  revocations, subscription deletes, delivery outcomes, tenant
  status/key changes, domain-challenge verify/consume — because
  blocking them could strand users; each is finite per existing
  entity, and new commitments stop at the cap. Reads keep working.

### TTL eviction (sweep; never evicts live commitments)

Periodic sweep (`BAP_STATE_SWEEP_INTERVAL_MS`, default 60s; opportunistic
sweeps from creation paths throttled to 250ms; forced sweep after
startup replay). Retentions: `BAP_QUOTE_RETENTION_MS` (1h past expiry),
`BAP_APPROVAL_RETENTION_MS` (1h past expiry),
`BAP_RECEIPT_RETENTION_MS` (400d), `BAP_SUBSCRIPTION_RETENTION_MS`
(30d), `BAP_GRANT_RETENTION_MS` (400d), existing
`BAP_EVENT_RETENTION_MS`/`_DAYS` for terminal deliveries and the
gateway webhook log.

Invariants: unexpired quotes, unconsumed unexpired approvals,
active/pending-unexpired subscriptions, pending deliveries/webhook
entries, active grants, and tenants are never evicted. Receipts,
cancellations, orders, receipt events, and idempotency entries are
retained together for receipt retention, then removed together;
consumed approvals (with nonce/binding/consumed/invalidation/voided
markers) live as long as their receipt; expired quotes go only when no
retained approval references them; subscription tombstones go with
their terminal deliveries; revoked/expired grants go with their grant
events; read nonces after 10 minutes. Lifecycle events are not aged
out independently (finite per receipt/grant, which are capped), which
keeps replay gap-detection exact.

Eviction is in-memory only: JSONL records stay on disk and a restart
replays then re-sweeps. **Log compaction is not implemented** — naive
record dropping would break event-sequence validation and
transactional record relationships. A server at the byte cap needs
operator action (raise the cap, archive, or future compaction); the
cap converts silent disk-fill into a loud, bounded refusal.

### Subscription-challenge SSRF

- Reference/seller now POST challenge and delivery through a pinned
  outbound implementation (gateway policy): resolve all A/AAAA
  answers, refuse if any is non-public (one bad answer poisons the
  set), cap answers at 32, pin the socket to the validated addresses
  via custom `lookup` with `agent: false`, keep TLS SNI/certificate
  verification against the original hostname, never follow redirects,
  overall deadline, response-body caps (challenge 16 KiB, delivery
  drain 64 KiB). Public-IP policy matches `gateway/outbound.mjs`
  (private/loopback/CGNAT/link-local incl. cloud metadata,
  documentation, benchmarking, multicast/reserved refused; IPv6 only
  global unicast `2000::/3` minus documentation/Teredo/ORCHID/6to4/SRv6).
- Endpoint shape: https on port 443 only for non-loopback, no embedded
  credentials or fragments, no single-label hostnames, non-public
  suffixes (`.localhost`, `.local`, `.home.arpa`, `.internal`,
  `.intranet`, `.corp`, `.lan`) refused, port 0 refused. Obfuscated
  IPv4 forms (e.g. `2130706433`) are normalized by the URL parser
  before classification and refused as loopback.
- **Loopback callbacks are refused by default** on all three servers.
  Dev opt-in: `BAP_ALLOW_LOOPBACK_CALLBACKS=1` (reference/seller;
  gateway also honours `GATEWAY_DEV_MODE=1`), refused under
  `NODE_ENV=production`. This is a deliberate breaking change:
  persisted loopback or non-443 subscriptions will fail
  challenge/delivery until the operator opts in or the subscriber
  re-registers a public endpoint.
- Test-only DNS mock for reference/seller
  (`BAP_OUTBOUND_DNS_MOCK=1` + `BAP_OUTBOUND_DNS_MOCK_FILE`, refused in
  production, re-read per resolution), mirroring the gateway's
  `GATEWAY_OUTBOUND_DNS_MOCK*`.

## Verification

New harness `conformance/cycle4-inbound.mjs` (wired into CI and
`conformance/package.json`), 56 checks: limiter bucket-bound unit
checks; per server — discovery declares the enforced quote limit,
quote farming capped at burst with taxonomy 429 + retry hints, read
bucket unaffected, agent bucket caps signed writes while unsigned
impersonation spam does not burn it, live-quote hold cap per IP and
execute-frees-slot, expired-quote eviction (`unknown_quote`),
tombstone eviction with active subscription retained, receipts cap
with prior receipt/idempotent replay served and refused approval
unconsumed, 12 SSRF endpoint shapes refused `invalid_endpoint` with
the victim receiver never contacted (gateway exercised in production
mode with a domain-verified tenant), challenge caps per endpoint and
per agent with exact victim hit counts, JSONL byte cap with reads
still served.

Affected suites re-run green (counts in the track report):
event-subscriptions, grants, cycle2, cycle3, adversarial, faults,
load, persistence, event-replay, webhook-retry, fundamentals,
payment-hardening, key-lifecycle, gateway test/domain-control/
outbound, seller test, reference demo. Existing loopback-receiver
fixtures (`conformance/event-subscriptions.mjs`,
`conformance/grants.mjs`) now set the explicit dev opt-in.

## Remaining risks / follow-ups

- JSONL compaction (above) — the byte cap is a backstop, not a
  lifecycle.
- Per-IP limits are only as good as IP identity: behind a proxy
  without `BAP_RATE_LIMIT_TRUST_PROXY=1` all clients share one bucket;
  with it, the proxy must strip client-supplied forwarding headers.
  Distributed (multi-IP) farming is bounded by the global live-quote
  and retained-state caps, not eliminated.
- Defaults are starting points for a prototype; operators should tune
  per deployment. There is intentionally no zero-disable switch for
  rate limits (the JSONL byte cap alone has an explicit `0` opt-out).
