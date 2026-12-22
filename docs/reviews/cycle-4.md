> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 4 of 5

Date: 2026-12-20. Scope: remaining cycle-1/3 P1s — inbound abuse,
subscription-challenge SSRF, tier/event/revocation consistency, wire API
definitions, versioning holes, served llms.txt links. Three parallel
tracks; detail in `cycle-4-track-a.md`, `cycle-4-track-b.md`,
`cycle-4-track-c.md`. No push.

## Fixed this cycle

### A. Inbound rate limiting / state eviction / challenge SSRF
- Discovery advertised rate limits no server enforced; quote-hold
  farming (free unlimited inventory holds), unbounded in-memory maps,
  JSONL disk-fill, and a synchronous subscription-challenge POST to
  attacker URLs (loopback allowed, DNS-rebinding TOCTOU in
  reference/seller, no challenge rate limit) were all live.
- Token buckets on all three servers (per-IP read/quote/write, gateway
  admin, per-agent signed-write spent after signature verification,
  challenge per-endpoint+per-agent), bounded bucket maps, 429
  `bap.policy.rate_limited` with `Retry-After`. Discovery advertises the
  enforced quote bucket.
- State caps refuse new work, never evict live commitments
  (`bap.capacity.state_capacity_exceeded`); JSONL byte cap
  (256MiB default) stops new commitments while safety records still
  append; TTL sweep evicts only expired/terminal state, receipt +
  idempotency + events together.
- Challenge/delivery outbound POSTs pinned to validated public
  addresses (one non-public DNS answer poisons the set), https:443
  only, loopback refused by default (dev opt-in, refused in
  production), no redirects.
- Harness `conformance/cycle4-inbound.mjs`: **56/56**.
- Operator-visible: persisted loopback/non-443 subscriptions fail until
  dev opt-in or re-registration; no JSONL compaction yet (restart
  replays + re-sweeps).

### B. Tier/level, event envelope, revocation timelines
- Three ladders collided: trust layers numbered L0–L4 vs conformance
  L1–L4; two shifted T-ladders (healthcare T3 in one spec, T2 in
  another); claim names schema-impossible. Canonical: **L1–L4 =
  conformance only**, trust layers named, **T0–T4 = attestation only**
  (reputation orthogonal), tier never self-declared. Shared schema defs
  `conformance_level` / `attestation_tier` / `verification_claim`.
- Event envelope spec described a shape no server emitted; schema left
  `signature` optional and SDKs passed unsigned events. Canonical:
  schema/server envelope, global per-business sequence from 0,
  hash chain, **signature required** in schema and both SDKs.
- Revocation timelines conflicted (immediate vs 5min vs 24h). One
  normative table (GRANTS §5.1): grant effects immediate at commit,
  delivery 5-min outer bound, mandate immediate at PA + 24h
  business-side outer bound (only grace), key publish immediate +
  1-hour stale-cache bound, executed receipts never revoked.
- Harness `conformance/cycle4-consistency.mjs`: **79/79**.

### C. Wire API, versioning, llms.txt
- `poppy.json` advertised an OpenAPI document nothing generated.
  Compiler now emits a 6th binding `openapi.json` (OpenAPI 3.1): core
  lifecycle paths as servers route them, one operation per capability,
  signed Quote "NOT an execution", approval semantics in `x-bap-*`
  metadata never dropped, error taxonomy. Honest limit: servers don't
  serve `openapi.json` yet and don't advertise it.
- Instances were unversioned: `protocol_version` now inside signed
  quote/receipt/grant/event bodies, enforced on requests
  (`unsupported_version`, quote unburned); missing tolerated in 0.1,
  required at next minor.
- Capability semantics unsigned/unbound: `capability_hash` (SHA-256 of
  canonical semantic projection) bound in signed discovery, served
  capabilities, A2A/MCP/OpenAPI metadata, and inside signed quote
  (covered by `commitment_hash`); SDKs verify and refuse mismatch.
- Three breaking-change regimes unified in
  MUST-IGNORE-AND-VERSIONING §4; GOVERNANCE/PROFILES defer to it.
- Served `llms.txt` relative links 404'd in site dist: build rewrites
  links, fails on dead source links, verifies served links/anchors
  (891 checked). Site tests 6/6, in CI.
- Harness `conformance/cycle4-wire-versioning.mjs`: **40/40**;
  compiler tests 24/24.

## Verification
Full sweep on settled tree: **32/32 CI steps green** locally (Node 24
vs CI 22, python shimmed) — schemas 22/22, profiles 26/26, compiler
24/24, demo L4, MCP 35, A2A 58, TS SDK 70, Python SDK 74, registry
50, seller 36, gateway 43, domain-control 44, outbound 84,
adversarial 300/300, faults 81, interop 7/7, key-lifecycle 27,
persistence 63, fundamentals 22, webhook-retry 18, event-replay 78,
load 25, payment 25, subscriptions 93, grants 126, cycle2 46,
cycle3 61, cycle4-inbound 56, cycle4-consistency 79,
cycle4-wire-versioning 40, site build + 6/6.

## Remaining for cycle 5 (ranked)
1. Serve `openapi.json` from the three servers; validator-side
   capability-hash checks against live businesses.
2. Live CIMD/Web Bot Auth key resolution; adapter/SDK platform
   authority (cycle 3 carryover).
3. JSONL compaction; per-IP identity limits behind proxies.
4. Reserved event types unemitted; T2/T3 evidence workflows.
5. `protocol_version` required + `signed_at` in signed body at 0.2.
6. Multi-party shares/sub-receipts; naming/framing + public-tree
   hygiene (Jing decisions); zero independent implementations/adopters.
