> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 5 of 5 (FINAL)

Date: 2026-12-20. Scope: whole system fresh vs the fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`) and the goal — profile/
extension + hosted layer over Poppy/A2A/MCP/UCP-AP2, small-business
wedge (appointments first), robustness before announce. Inputs:
`cycle-1.md` … `cycle-4.md` (+ tracks), `docs/BRIEF-COMPLIANCE.md`,
`docs/CONFORMANCE-BY-BINDING.md`, `spec/ROBUSTNESS.md` §4 gates.
Four tracks; no push from this cycle.

## Fixed this cycle

### A. Servers now serve `openapi.json`
- Cycle 4 generated the OpenAPI 3.1 binding but no server served or
  advertised it — the exact "advertised endpoint nothing serves" defect
  class this protocol exists to prevent.
- All three servers serve `GET /bap/openapi.json` live from their actual
  capabilities via the shared compiler builder (`buildOpenApi`), so the
  served document cannot drift from the manifest binding or drop
  approval semantics; `x-bap` capability hashes equal signed-discovery
  hashes by construction. `endpoints.openapi` is advertised inside
  signed discovery. Gateway is tenant-scoped
  (`/brands/:domain/bap/openapi.json`, structural isolation, unknown
  404 / suspended 410); no Host-based canonical-brand route exists in
  the prototype, so the brand-origin URL resolves via the prefix until
  CNAME/proxy mapping — documented, not hidden.
- Harness `conformance/cycle5-openapi.mjs`: **39/39** (advertisement +
  signature, 17 core paths, one op per capability, hash equality,
  tenant isolation, read-bucket 429 proof).
- Honest limit: per-capability operations are a binding definition,
  not a claim servers route `POST /bap/capabilities/:id`; no upstream
  OpenAPI validator has been run.

### B. JSONL compaction / snapshot
- The append-only state log grew forever; the byte cap was a backstop
  that eventually stops new commitments. Now: checksummed snapshot
  record (full durable state incl. keys, receipts, idempotency,
  consumed approvals/nonces, subscriptions/deliveries, grants/cascade,
  events + sequence, inventory/slots/orders, gateway tenants/proofs/
  webhooks) + atomic rewrite (0600 tmp → fsync → rename → dir fsync),
  triggered pre-append or on startup by
  `BAP_STATE_COMPACT_BYTES`/`_RECORDS` (0 disables), only when strictly
  smaller. Crash before rename leaves the old log intact; stale tmp
  cleaned, never read; torn/corrupt snapshot fails startup loudly
  (never truncated like a torn append); old-format logs replay
  unchanged; snapshot+tail ≡ full replay; byte-cap safety rules
  unchanged (compaction can bring a log back under cap).
- Harness `conformance/cycle5-compaction.mjs`: **110/110** (shrink,
  SIGKILL restart, idempotent/approval replay, sequence continuity,
  second compaction idempotent, corrupt/torn snapshot refusal,
  old-log load, byte-cap 429 + safety cancel over cap).
- Limits: single-process, regular file only (symlinks never compacted),
  whole state in memory, ~2× disk transiently, snapshot contains
  secrets at 0600 with no encryption at rest, checksum is corruption
  detection not a MAC, older binaries cannot read a compacted log.

### C. Reserved event types — emit what's real, never fake the rest
- Now emitted (signed, sequenced, hash-chained, persisted atomically,
  delivered, replayable) on all three servers: `payment.captured`
  (amount actually charged, not cap), `quote.expired` (exactly once,
  incl. lapse-while-down via startup sweep, restart-safe),
  `subscription.cancelled` (delete + grant cascade, never delivered to
  the ended subscription), and gateway-only `business.key_rotated`
  (real runtime rotation; reference/seller rotate offline and emit
  nothing). `receipt.status_changed` deliberately not emitted on
  cancellation — `cancellation.completed` is the more specific event;
  double-reporting is now spec-prohibited. Reference cancellation now
  also emits `refund.issued`, matching seller/gateway and spec §3.
- Still reserved, each with a stated reason in spec §3:
  `quote.expiring` (no lead time / no bound subscriber),
  `receipt.delayed/shipped/delivered` (no such transition),
  `receipt.price_changed/modified` (no repricing/modify action),
  `payment.failed` (no recurring charge that can fail),
  `subscription.renewing` (no paid renewal), `business.policy_changed`
  (no policy-mutation operation).
- Side fix: `refund.*` subscriptions were refused although
  `refund.issued` was already emitted; namespaces now include
  `payment`, `subscription`, `refund`. Replay subjects extended to
  `quote:`, `subscription:`, `business`.
- Harness `conformance/cycle5-events.mjs`: **73/73**.

### D. Claims audit + public-tree hygiene
- Stale counts fixed everywhere (TS SDK 70/70, Python 74/74, registry
  50/50, MCP 35/35, A2A 58/58, compiler 24/24, validator 31/31,
  schemas 22/22 — all re-run to verify). "Independent validator"
  overclaim → in-repo, self-tested, zero independent implementations.
  PAP present-tense claims → specified/mapping-only, no live session.
  Dated honest-claim block (Poppy offline validator pass 2026-12-20
  document-shape only; A2A SDK client interop, conformance suite not
  run; UCP stub; simulated payments; never certified) now on README,
  llms.txt, ANNOUNCE, all announce drafts, site landing. CC-BY
  contradiction resolved (Apache-2.0 published; CC-BY intended only).
- `docs/PUBLIC-TREE-HYGIENE.md`: P0 private material in tree
  (`docs/design-partners/OUTREACH-LIST.md`, `research/beauty-outreach.md`,
  `docs/announce/` drafts, brief PDF redistribution, unsubmitted
  upstream proposals + unverified domain), P1 transparency choices
  (reviews/research), P2 unprotected paths. Root `.gitignore` now
  covers design-partners/announce/beauty-outreach/`__pycache__`/
  `node_modules`/`dist` — a seatbelt only: **gitignore does not
  unpublish anything already committed.** Secret scan clean (test
  fixtures only; run gitleaks/trufflehog over full history pre-announce).

## Verification
Full sweep on settled tree: **35/35 CI steps green** locally (Node 24
vs CI 22, `python` shimmed to `python3`, jsonschema preinstalled) —
schemas 22/22, profiles 26/26, compiler 24/24, demo L4 31/31, MCP 35,
A2A 58, TS SDK 70, Python SDK 74, registry 50, seller 36, gateway 43,
domain-control 44, outbound 84, adversarial 300/300, faults 81,
interop 7/7, key-lifecycle 27, persistence 63, fundamentals 22,
webhook-retry 18, event-replay 78, load 25, payment 25,
subscriptions 93, grants 126, cycle2 46, cycle3 61, cycle4-inbound
56, cycle4-consistency 79, cycle4-wire-versioning 40,
cycle5-openapi 39, cycle5-events 73, cycle5-compaction 110,
site build (892 links) + 6/6. One sweep failure found and fixed
en route: MCP test asserted 4 lifecycle events; execute now emits 5
(`payment.captured`) — assertion updated, MCP 35/35.

## Gates status (spec/ROBUSTNESS.md §4 — cumulative, evidence-based)

- **Gate A (broad announcement): NOT passed.** Claims audit done this
  cycle and CI green; canonicalization fuzz exists (interop 7/7) but
  no ≥50-vector cross-language suite as a named artifact; ES256/RS256
  remain in schema/spec without implementation or vectors (remove or
  implement); known-issue list not published as such; validator
  version not pinned in badges; public-tree hygiene P0 undecided
  (below). Announcement copy is now honest; the gate is not.
- **Gate B (design partners, sandbox): NOT passed.** Most technical
  items now exist (persistent state/keys + rotation drill, signer
  authority binding, fault injection, webhook lifecycle, version
  rules, rate limits, compaction). Blockers: Gate A; no independent
  implementation or deep external review (zero adopters, all
  same-author); live CIMD/Web Bot Auth resolution unimplemented
  (pinned snapshot only); adapter/SDK platform-authority configuration
  missing; error-code registry file and validator test-mode mandate
  not evidenced. Sandbox design-partner *conversations* are a Jing
  call; claiming Gate B is not available.
- **Gate C (live money / real users): NOT passed, not close.** No real
  payment rail (simulated only, per brief "reuse/wait"), no legal
  review, no reference approval surface usability/accessibility
  review (Figma screens exist, unreviewed by qualified reviewers),
  registry still prototype-grade, no incident/key-compromise drill
  with a partner, privacy suite partial.
- **Gate D (1.0): NOT passed.** Needs Gate C, ≥2 independent
  implementations, ≥3 production design partners ≥90 days,
  multi-party hardened or explicitly deferred, multi-maintainer
  governance + patent policy, deprecation exercised once.

## Remaining risks (ranked)
1. **Zero independent implementations/adopters** — every proof is
   same-author. This is now the binding constraint on every gate.
2. **Public-tree exposure** — if the tree is already public, private
   outreach/announce material may already be published; deletion does
   not unpublish. Decision needed before announce (below).
3. **Identity authority is specified, not live** — self-asserted keys
   remain the default profile; CIMD/Web Bot Auth fetching, caching,
   continuity pinning unbuilt; adapters sign self-asserted.
4. **Payments are simulated** and BAP's commitment primitives are a
   deliberate deviation from the brief's "nothing, wait" — formats
   must align when Poppy signed-approvals/payments and AP2 mandates
   land (watchlist), or BAP becomes the competing wire protocol the
   brief warned against.
5. **0.2 breaking items queued**: `protocol_version` required,
   `signed_at` inside signed body, ES256/RS256 implement-or-remove.
6. Multi-party shares/sub-receipts unimplemented; per-IP limits
   behind proxies; T2/T3 attestation evidence workflows; validator-side
   capability-hash checks against live businesses; UCP stub must never
   be published as live checkout.
7. Naming/framing: "protocol" invites Poppy/A2A comparison the brief
   says to avoid ("profile/kit" lowers adoption friction) — copy
   still pays that tax.

## Decisions for Jing
1. **Public tree**: accept publication / history-rewrite / fresh repo
   — and whether `docs/PUBLIC-TREE-HYGIENE.md` + cycle reviews stay
   public as deliberate transparency or move private. Before announce.
2. **Name/framing**: keep "Business Agent Protocol" or reframe as
   profile/kit per brief §6.
3. **First vertical**: confirm appointments; fund an appointments
   reference server (profile is spec-only today) or wait for a partner.
4. **Upstream**: submit Poppy/A2A extension drafts (needs domain
   control evidence for `businessagentprotocol.org` + live-surface
   work), or hold until Gate B evidence exists.
5. **Announce timing vs Gate A**: close the remaining Gate A items
   (ES256/RS256, vector suite artifact, known-issues, badge pinning,
   hygiene) first — recommended — or announce as explicitly
   pre-Gate-A draft seeking reviewers.
6. **Design partners**: approve outreach batches only after hygiene
   decision; nobody has been contacted.

## Final verdict
Five cycles moved this from a coherent lifecycle with soft edges to a
hardened Draft 0.1: consent/money binding has single global rules,
signer authority/mandates/grant consent are representable and enforced,
inbound abuse and SSRF are bounded, state survives crashes and now
compacts, events cover the real transitions, every binding is served
or honestly labeled stub/spec-only, and public copy no longer claims
more than the tests prove. Against the brief, the shape is right —
one manifest, many bindings, contract layer + vertical schemas +
hosted gateway as the small-business wedge — with two deliberate,
documented deviations (commitment primitives, simulated payments)
that must converge upstream or become liabilities.

It is **not** announce-ready by its own gates, not design-partner-
ready by evidence, and nowhere near live money or 1.0. The next unit
of progress is not another same-author hardening cycle; it is one
independent implementation or deep external review, plus Jing's
hygiene/naming/upstream decisions. Robustness work should now serve
that proof, not substitute for it.
