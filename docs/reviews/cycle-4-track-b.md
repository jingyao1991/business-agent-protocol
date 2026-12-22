> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial cycle 4 — track B: consistency (tier/level namespaces, event envelope, revocation timelines)

Scope: cycle-1 Spec #9/#11/#15, left ranked through cycles 2–3. No push.

## Findings and canonical decisions

### 1. Tier/level namespace collisions

Three ladders reused two namespaces with different meanings:

- TRUST-AND-IDENTITY intro numbered trust layers `L0`–`L4`
  (transport/domain/continuity/attestation/behaviour) while `L1`–`L4`
  everywhere else (CORE §12, DISCOVERY §6, discovery/manifest schema
  enum, validator `--require`, registry) means conformance
  (discoverable/quotable/transactable/full-lifecycle). "Transact at L1"
  and "downgrade to L1" were trust statements wearing conformance codes.
- Two shifted T-ladders: TRUST §2 `T0` self-asserted, `T1` continuity,
  `T2` legal, `T3` licensed, `T4` conformance-verified vs DISCOVERY §5
  `T0` domain+continuity, `T1` legal, `T2` licensed, `T3` reputation.
  T1/T2/T3 meant different things per document; healthcare was T3 in one
  and T2 in the other. WORKPLAN/PAP mapping followed the shifted ladder;
  APPROVAL-UX/ROBUSTNESS/registry followed TRUST.
- Claim names disagreed with the schema enum (`legal-entity`/`licence`/
  `professional-credential` in TRUST vs `legal_identity`/`licensing` in
  schemas; `conformance`/`tax_registration`/etc. claims were
  schema-impossible, as were `subject`/`issued_at`/`details`/
  `issuer_signature` fields).

Canonical: **`L1`–`L4` = conformance only** (entrenched wire enum);
trust layers are named, never numbered. **`T0`–`T4` = attestation only**,
TRUST §2 ladder; DISCOVERY §5 restates it; reputation is an orthogonal
signal, not a tier. Tier is assessed by PA/registry and never
self-declared — discovery deliberately has no tier field. Claim wire
names are the snake_case schema spellings.

Fixes: TRUST (layers, tier table, claim names, expired-claim tier
recompute), DISCOVERY §5 rewrite + §6 heading, CORE §12 namespace rule,
WORKPLAN, PAP mapping/README, registry README, ROBUSTNESS, APPROVAL-UX
(`min_attestation_tier`), kit, llms.txt, schemas/README. Schema:
`common.schema.json` gains `$defs/conformance_level`,
`$defs/attestation_tier`, `$defs/verification_claim` (canonical claim
enum incl. `conformance`, optional subject/issued_at/details/
issuer_signature); discovery + manifest `conformance_level` and
`verification_claims` now `$ref` those defs instead of inline ladders;
manifest compiler preserves the new claim fields. TS SDK exports
`AttestationTier`.

### 2. Event envelope spec ≠ schema ≠ SDK

EVENTS §2 described an envelope no server emitted: `type`, `data`,
`previous_sequence`, `business` at top level, per-subject sequence from
1, `signature` as a bare string + `kid`. Schema/servers emit
`event_type`, `payload`, `actor`, `subject{business,…}`,
`previous_event_hash`/`event_hash`, global per-business sequence from
0, signature object — but schema left `signature` **optional**, and both
SDKs explicitly passed unsigned events through unverified. Type names
also split (`receipt.created`/`receipt.cancelled`/`payment.refunded` in
spec vs emitted `receipt.issued`/`cancellation.completed`/
`refund.issued`); reference `cancellation.completed` lacked the
required `refund` payload.

Canonical: schema/server envelope is normative. Fixes: EVENTS §2/§3
(envelope, emitted vs reserved type registry, withdrawn synonyms), §5
headers, §6.1 (unsigned = verification failure), §7 receiver rules
(dedup `event_id`, gap = hash-chain mismatch, sequence gaps per subject
are normal), §8 global cursor, §9 `last_sequence`, §12; MULTIPARTY
event names. Schema: `signature` + `previous_event_hash` required
(nullable), payload values canonical-safe, sequence/subject/hash
descriptions normative. SDKs: TS `LifecycleEvent.signature` required +
challenge type; TS/Python clients reject unsigned events. Reference
cancel event now carries `refund`.

### 3. Revocation timelines conflict

Grant revocation stopping webhook delivery was "within 24h" (TRUST
§4.2), "within 5 minutes" (EVENTS §4.1), and "immediately, EVENTS
allows 5 minutes" (GRANTS §5) simultaneously; mandate revocation was
immediate (APPROVAL-UX) vs 24h for unexecuted (PAYMENTS) with no
party distinction; key/delegation/claim revocation had no propagation
bound despite discovery caching.

Canonical: **one normative table, GRANTS-AND-REVOCATION.md §5.1**
(commit vs outer bound per revoked thing): grant effects immediate at
commit, delivery stop same-commit/5-minute outer bound, mandate
immediate at PA + 24h outer bound business-side (the only 24h grace),
key publish immediately + 1-hour stale-discovery-cache bound,
delegation/claim/badge rows, executed receipts never revoked. TRUST,
EVENTS, PAYMENTS, APPROVAL-UX, DISCOVERY (cache rule + badge),
KEY-CUSTODY, GATEWAY now point at §5.1; the 24h webhook/data-release
grace is deleted.

## Verification

New harness `conformance/cycle4-consistency.mjs` (CI + package scripts):
**79/79** — static schema/spec/SDK cross-surface checks (canonical
enums, $ref alignment, no self-declared tier, signature required,
unsigned/float-payload events invalid, single T-ladder, §5.1 pointers)
plus live reference/seller/gateway: discovery level canonical + no tier
field + claims canonical + discovery schema-valid; execute and
post-cancel emitted events all validate `lifecycle-event.schema.json`,
signatures verify, `event_hash` recomputes, hash chain links, global
sequences strictly increasing, canonical type names,
`cancellation.completed` refund payload, `last_sequence` semantics.

Full CI sweep green locally: **28/28 steps** (schemas 22/22, profiles
26/26, manifest 24/24, validator demo L4, MCP 35, A2A 58, TS SDK 70,
Python SDK 74/74, registry 50/50, seller 36, gateway 43+44+84,
adversarial 300/300, faults 81/81, interop 7/7, key-lifecycle 27,
persistence 63/63, fundamentals 22/22, webhook-retry 18, event-replay
78, load 25/25, payment 25/25, subscriptions 93, grants 126/126,
cycle-2 46/46, cycle-3 61/61, cycle-4 consistency 79/79). Note: tracks
A/C edited the same tree concurrently; a mid-flight sweep showed their
in-progress failures, the final sweep above is on the settled tree.
Local Node v24 vs CI Node 22; `python` shimmed to `python3`.

## Remaining

- Reserved event types (§3) still unemitted by Draft 0.1 servers;
  emitting them is feature work, names are now fixed.
- Attestation tiers T2/T3 evidence workflows remain unimplemented
  (registry issues conformance claims = T4 evidence only).
- `signed_at` still advisory (0.2 breaking change, from cycle 1).
