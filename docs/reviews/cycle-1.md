> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 1 of 5

Date: 2026-12-20. Goal checked against: fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`) — profile/extension +
hosted layer over Poppy/A2A/MCP/UCP, small-business wedge, robustness
before announce. Three attack tracks: security exploitation (code-level,
no runtime PoC claimed), spec/schema contradictions, adoption/overclaims
(commands actually run). P0/P1 fixed same cycle where feasible; the rest
are ranked remaining work for cycles 2–5. No push from this cycle.

## Fixed this cycle (P0/P1)

### Security
1. **A2A adapter was an unauthenticated confused deputy on all
   interfaces** (`adapters/a2a/server.mjs`: listen all-interfaces, no
   auth, ListTasks enumerated all receipts, `user_confirmed:true` from
   any caller signed with adapter key). Fixed: loopback bind default,
   `HOST` opt-in + warning, optional `A2A_AUTH_TOKEN` bearer
   (constant-time), ListTasks scoped/capped (max 100, artifacts opt-in),
   health no longer leaks base URL. Tests 37→58.
2. **Discovery endpoints could redirect clients cross-origin and leak
   bearer tokens / signed approvals / payment token refs** (A2A, MCP,
   TS+Python SDKs; MCP didn't verify discovery signature at all).
   Fixed uniformly: https non-loopback, same-origin endpoints only,
   auth never cross-origin, redirects refused, MCP verifies discovery
   signature. Tests: MCP 27→35, TS SDK 34→56, Python SDK 40→60.
3. **Registry SSRF/DoS**: redirect-following fetch to internal
   addresses, unbounded bodies, unauthenticated unthrottled reverify
   spawning validator subprocess. Fixed: manual redirects (also in
   `conformance/validate.mjs`), byte caps everywhere, shared
   submit/reverify rate bucket, concurrency caps, rate-state expiry,
   bounded listing fields. Registry tests 50/50.
4. **Reference double-booking** via equivalent timestamp spellings;
   cancel-of-cancellation chains; prototype-key lookups
   (`constructor`/`__proto__`) → 500s. Fixed: canonical instant slot
   keys, `cancellation_not_cancellable`, `Object.hasOwn` lookups.
   Adversarial harness 279/279.

### Spec
5. **`signed_at` unauthenticated** (inside removed signature object)
   yet governed revocation/freshness — backdating into valid window.
   Mitigated: spec now states signed body timestamp governs,
   `signed_at` advisory only (CANONICALIZATION, TRUST-AND-IDENTITY).
   Moving it into signed body = 0.2 breaking change, still open.
6. **`bap_versions` phantom field** in llms.txt/GOVERNANCE/PAP adapter/
   DISCOVERY spec → `protocol_versions` everywhere.

### Adoption / overclaims
7. **No quickstart** despite 1-second demo; Node ≥22.6 unstated.
   Fixed: README + site landing quickstart with copy-paste demo,
   small-business manifest/gateway path surfaced, OAuth burden named
   (anonymous mode first-class), binding-quote legal caveat.
8. **Stale numbers on every non-README surface** (17/17, 27/27, 18/18,
   24/24). Fixed to verified 22/22, 31/31, 34/34, 40/40 across
   ANNOUNCE/announce/kit/site/llms; kit command sequence copy-paste
   fixed; PAP adapter labeled spec-only, present-tense claims cut.

## Remaining findings (ranked, for cycles 2–5)

### P0 — consent/money binding
- Approval signatures unverifiable as specified: no platform key
  binding/schema; self-asserted agent key + platform string; no
  business/payee field on approval. (Security #4, Spec #2)
- Three amount caps (quote/approval/payment-auth), no equality or
  currency rule, negative money schema-valid, grant reserves at price
  not cap → concurrent captures can exceed grant cap. (Spec #3)
- Payment authorization contradicts spec: embedded unsigned sub-object,
  no expiry/payer/payee, status self-asserted, receipt doesn't
  reference it, evidence substitution schema-valid. (Spec #4)
- Must-ignore vs closed schemas annihilate each other; extensions/open
  bags in signed objects unsafe in opposite direction; manifest
  silently drops unknown consent conditions. (Spec #5)
- Schema-valid objects uncanonicalizable (float quantity, open bags,
  unbounded minor units). (Spec #6)
- `approval_requirement:"none"` + binding quote + payment = silent
  commitment; receipt still requires approval_id; `strong_approval`
  undefined. (Spec #7)
- Mandates/delegation/multi-party normative but unrepresentable; grant
  issuance needs no user-consent proof. (Spec #8)
- Receipt ID is bearer capability for read/cancel/dispute/evidence;
  no ownership check; CSRF shape (no Content-Type/Origin check).
  (Security #5)

### P1 — trust/interop/adoption
- No inbound rate limiting / state eviction; quote-hold farming,
  JSONL disk-fill. (Security #6)
- Subscription challenge loopback POST primitive, no challenge rate
  limit; reference/seller DNS-rebinding TOCTOU. (Security #8/#9)
- Adapters/SDKs unbounded responses; SDK expiry/receipt-binding/
  revocation-freshness gaps. (Security #10/#13)
- Payments mock idempotency not payload-bound; evidence bundle doesn't
  verify signatures. (Security #11)
- Tier/level namespace collisions (L-ladders, T-ladders disagree).
  (Spec #9)
- Verification claims/delegations/abuse policy schema-impossible;
  algorithm encoding undefined. (Spec #10)
- Event envelope spec≠schema; signature optional; sequence semantics
  conflict. (Spec #11)
- No wire API definitions for core lifecycle; binding conformance
  rests on metadata hints peers may ignore. (Spec #12)
- Versioning holes: instances unversioned, capability semantics
  unsigned/unbound, three breaking-change regimes. (Spec #13)
- Manifest loses scopes/gaps/disclosure in compilation. (Spec #14)
- Revocation timelines conflict (immediate vs 5min vs 24h). (Spec #15)
- Error taxonomy four code formats. (Spec #16)
- Naming/framing: "protocol" vs brief's "profile/kit" — Jing decision,
  copy pays comparison tax meanwhile. (Adoption #3)
- Served `llms.txt` relative links 404 in site dist; build doesn't
  check it. (Adoption #5)
- Internal launch machinery + private outreach list in public tree.
  (Adoption #9) — needs Jing decision before any announce.

### P2
- Evidence bundle can't prove liability needs (no discovery doc/key
  history, rendering record undefined). (Spec #17)
- Quote terms too thin for rendering/payment duties. (Spec #18)
- Conformance level self-declared in signed discovery. (Spec #19)
- ID/money/example divergence; normative-status ambiguity. (Spec #20)
- Governance institution overstatement; CC-BY intended not applied;
  proposals/ dir missing. (Adoption #8)
- Site omits gateway/manifest/A2A/SDKs pages. (Adoption #10)
- Key-file symlink/tmp, revoked keys recoverable from state history,
  admin token compare, races outside execute path, info disclosure.
  (Security #14–16)

## Verdict
Core hash-bound lifecycle is coherent and now better defended at the
edges (adapter/registry/client containment). The normative surface
around it is not yet one protocol: approval identity, caps, payment
authorization, and must-ignore need single global decisions (cycle 2
candidates) before announce. Adoption surface now has a real
quickstart; naming and public-tree hygiene remain Jing decisions.
