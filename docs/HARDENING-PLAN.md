# Merchant Agent Protocol — Hardening Plan

Status: execution plan, 2026-12-20. Companion to
[../spec/ROBUSTNESS.md](../spec/ROBUSTNESS.md), which inventories
premature areas, maturity levels, and gates A–D. This document turns
that inventory into sequenced work: what to build, in what order,
with what acceptance evidence. Priorities: **P0** money/consent/
trust, **P1** interoperability/scale, **P2** follow-on.

Working rules:

1. **Evidence over prose.** A hardening item closes when a test,
   drill, or independent review demonstrates it — not when a document
   describes it.
2. **Gates before growth.** No broad announcement before Gate A, no
   design partners before Gate B, no live money before Gate C, no
   1.0 before Gate D (ROBUSTNESS.md §4).
3. **Small, frequent commits**, one logical change each, message
   format `area: what changed and why`. Every new test lands in CI
   in the same commit as the behavior it proves.
4. **Break the draft now.** 0.1 has no adopters; breaking changes
   are free today and expensive later. Prefer correct over compatible
   until Gate B.

## 1. Phase H0 — Stop the bleeding (P0, before anything else)

Goal: remove traps that would harm the first external implementer.

| # | Work | Acceptance evidence |
|---|---|---|
| H0.1 | Decide ES256/RS256: implement + test vectors, or remove from schema for 0.1 | Schema and implementations agree; validator rejects unimplemented algorithms explicitly |
| H0.2 | Agent-key field in approval schema; business verifies platform identity, not just any key | Schema change + reference/seller/SDK updates + wrong-platform approval rejected in tests |
| H0.3 | Kit + READMEs: key-custody guidance — generate keys outside repo, `.gitignore` patterns, env/KMS patterns, never commit | kit/SKILL.md updated; grep shows no example private keys in repo |
| H0.4 | Claims audit: README, ANNOUNCE drafts, registry badge copy, docs site — every claim traced to test or labeled aspiration | Audit checklist committed; overclaims removed |
| H0.5 | Explicitly defer multi-party + mandates: mark experimental/deferred in CORE and respective specs | Spec text updated; conformance claims cannot include them |
| H0.6 | Unknown-field rule for signed objects: decide reject-vs-ignore (recommendation: reject unknown fields in quote/approval/receipt outside `extensions`; never render-approve what you didn't parse) | Decision in CANONICALIZATION/CORE + validator + SDK tests |

## 2. Phase H1 — Canonicalization and crypto hardening (P0)

| # | Work | Acceptance evidence |
|---|---|---|
| H1.1 | Vector suite `conformance/vectors/canonicalization.json`: ≥50 cases — empty/nested structures, astral-plane keys (UTF-16 vs code-point order), control-char escaping, `-0`, max safe integer, duplicate-key input, float input (must reject), lone surrogate (must reject), extension float (must reject) | Vectors pass identically in TS SDK, Python SDK, validator, reference; CI step added |
| H1.2 | Property-based fuzzing: random JSON subset objects → canonicalize in TS and Python → byte-identical; random mutations → signature/hash verification fails | Fuzz harness in CI (bounded iterations), seed corpus committed |
| H1.3 | Integer bounds: define max `amount_minor`/quantity magnitude (≤2^53-1) in schema (`maximum`) + prose | Schema updated; boundary vectors pass; overflow rejected |
| H1.4 | Base64url strictness: no padding, alphabet, per-algorithm length; reject non-canonical encodings | Negative tests in SDKs + validator |
| H1.5 | Duplicate-key and trailing-data JSON parsing rules for all receivers | Parser tests; reference server rejects duplicates |
| H1.6 | Signature `signed_at` sanity: skew window, expiry interplay (quote signed after expiry, approval signed before quote) | Policy in spec + negative tests |

Exit: Gate A crypto items pass. Canonicalization maturity M2 → M3.

## 3. Phase H2 — State, keys, and failure (P0)

| # | Work | Acceptance evidence |
|---|---|---|
| H2.1 | Persistent store for reference implementation (SQLite/file): quotes, approvals, idempotency keys, receipts, events survive restart | Restart test: execute → restart → replay same key → same receipt, no double effect |
| H2.2 | Persistent signing key loading (env/file/KMS stub); key IDs stable across restarts | Restart test: discovery key unchanged; old quotes still verify |
| H2.3 | Rotation drill: publish new key, overlap window, retire old; agents pinning old key succeed during overlap, fail after | Scripted drill in CI or documented manual drill with transcript |
| H2.4 | Revocation drill: revoke compromised key; in-flight quote handling; registry suspension propagation timing measured | Drill transcript; timing numbers recorded in spec |
| H2.5 | Fault-injection harness (see §6): crash points in execute path, response drop, delay > timeout, duplicate request delivery | Unknown-outcome procedure resolves every injected fault to exactly-once effect |
| H2.6 | Async execution: 202 + status polling implemented in reference + SDKs; long-running fulfillment states | Tests: async order completes, fails, and times out with evidence |
| H2.7 | Clock policy: single skew/expiry policy section; boundary tests at expiry ± skew | Spec + tests |

Exit: idempotency and unknown-outcome move M1/M2 → M3. Gate B core.

State-log compaction (cycle 5, all three servers): the append-only
`MERCHANT_AGENT_PROTOCOL_STATE_FILE` JSONL log is atomically rewritten (0600 tmp file in the
same directory + fsync + rename + directory fsync) as meta + one
checksummed snapshot record (gateway: snapshot only) capturing the full
durable state — signing/delegated keys, receipts, idempotency, consumed
approvals/nonces, subscriptions/deliveries, grants/cascade/audit,
events with sequence continuity, inventory/slots/orders, gateway
tenants/challenges/webhooks and domain-control proof — when it reaches
`MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES` (default 16 MiB) or `MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS`
tail records (default 10000), checked before an append and on startup.
Snapshot+tail replay equals full-log replay; pre-compaction logs still
load; a crash before the rename leaves the old log intact (stale tmp
files are cleaned on startup); a torn/corrupt snapshot fails startup
loudly and is never truncated away; the byte-cap safety-record rules
are unchanged. Evidence: `conformance/cycle5-compaction.mjs` (110
checks, CI). Honest limits: single-process only (no locking; the state
file must be a regular file, not a symlink), the whole state is held in
memory and the snapshot is one large JSON line (compaction transiently
needs ~2x the log size on disk), the snapshot contains secrets (signing
keys, subscription secrets) so the file stays `0600` with no encryption
at rest, the checksum detects corruption but is not a MAC (anyone who
can write the file can forge state, as with the log itself), directory
fsync is best-effort where the filesystem refuses it, and older
binaries cannot read a compacted log (back up before downgrading). A
real database remains the production answer.

## 4. Test coverage map

### 4.1 Existing suites (CI, all green at time of writing)

| Suite | Checks | Covers well | Blind spots |
|---|---|---|---|
| `tools/validate_schemas.py` | 17 | Schema validity, example conformance | Format assertions config, string limits, negative examples |
| `tools/validate_profiles.py` | 13 | Appointments examples, hash recompute | Other profiles (none), profile negative cases |
| Reference demo + `conformance/validate.mjs` | 27 | L1–L4 happy path, wrong-hash rejection, idempotent replay, signed cancel, dispute bundle | Faults, rotation, webhooks, abuse, version skew; validator books real transaction (no test mode) |
| `tools/validate_live.py` | 38 | Live responses vs schemas, signatures, hash | Same happy-path bias |
| MCP adapter test | 27 | Tool bridge, never-auto-approve guardrails | Host approval-surface reality; signature pass-through unverified by adapter |
| TS SDK test | 18 | Lifecycle, tamper rejection, test vector | Fuzz, edge canonicalization, network faults |
| Python SDK test | 24 | Lifecycle, RFC 8032 vector, tamper rejection | Same; pure-Python Ed25519 not constant-time (documented) |
| Registry test | 32 | Verified-only listing, badge verify/tamper, expiry, suspension, unverifiable rejection | Auth, persistence, Sybil, SSRF depth, federation |
| Independent seller test | 36 | Storefront+agent, quote math, holds, sold-out, cancel/restock, deposit | Real payments/tax/shipping, flooding, persistence |

Total ≈ 190 checks. Distribution is the problem, not count: roughly
85% happy-path/shape, 15% negative, 0% fault-injection/fuzz/load/
interop.

### 4.2 Coverage to add (mapped to phases)

| Gap | Phase | Target |
|---|---|---|
| Canonicalization vectors + fuzz | H1 | ≥50 vectors, cross-language property tests in CI |
| Key rotation/revocation/persistence | H2 | Drill tests in CI |
| Crash/timeout/duplicate fault injection | H2/§6 | Every execute-path fault resolves exactly-once |
| Webhook delivery lifecycle | H3 | Subscribe→challenge→deliver→retry→dedup→replay tests |
| Version skew (0.1↔0.2 draft) | H3 | Negotiation drill both directions |
| Error registry + unknown-code handling | H3 | Machine-readable registry; client behavior tests |
| Abuse: hold flooding, quote spam, Sybil, scraping | H4 | Load/abuse suite with rate-limit assertions |
| Privacy: identity leakage, existence oracles, retention | H4 | Assertion suite over reference + seller |
| Payment rail sandbox (hold/capture/refund/chargeback) | H5 | Provider sandbox E2E; cap enforcement proof |
| Approval surface usability/accessibility | H5 | Reference surface + qualified review reports |
| Independent implementation interop | H6 | External implementer passes conformance unassisted |
| Registry auth/persistence/Sybil | H4 | Auth tests, restart persistence, Sybil scenario |

## 5. Phases H3–H6

### H3 — Interoperability surface (P1, Gate B completion)

- **Transport binding document**: methods, status codes, content
  types, size limits, timeouts, TLS, redirects, compression.
  Reference + seller + SDKs conform; validator checks binding.
- **Webhook delivery implementation** in reference + SDK receiver
  helper: subscription challenge, signed delivery, retry/backoff,
  dedup by `event_id`, sequence-gap detection, replay endpoint,
  SSRF guards (no private IPs, redirect limits, timeout/size caps).
- **Version negotiation drill**: draft 0.2 with one additive and one
  breaking change; 0.1 client vs 0.2 server and reverse; document
  observed behavior; fix negotiation rules from evidence.
- **Error registry**: `spec/errors.json` (code, category, retryable,
  http_status, since-version); specs reference it; validator checks
  codes against it; clients treat unknown codes per written rule.
- **Schema tightening**: string max lengths, format assertions on,
  enum extensibility rule, `additionalProperties` audit.
- **Test mode**: discovery-declared sandbox/test capability;
  validator and registry MUST use it when present; businesses
  SHOULD offer it before L3 claim.

### H4 — Abuse, privacy, registry trust (P0/P1, Gate C preparation)

- Rate-limit contract enforced in reference (429 + reason +
  retry-after; no shadow bans); per-agent and per-user quotas.
- Hold/quote flooding test: inventory holds bounded per agent/user;
  proof-of-intent escalation demonstrated.
- Privacy assertion suite (§4.2); pseudonymous ID construction
  implemented as specified in SDKs; correlation analysis note.
- Registry hardening: persistent store, stable key custody,
  authenticated submit/reverify, suspension due-process flow,
  Sybil scenario test, badge-copy audit, snapshot signing design.
- Observability guidance: structured logs (no raw data fields),
  correlation IDs end-to-end, incident report template.

### H5 — Money and humans (P0, Gate C)

- One payment rail end-to-end in provider sandbox: authorize with
  cap → hold → capture (full/partial) → refund → dispute evidence
  → chargeback simulation. Cap enforcement proven at provider.
- Deposit/balance and scarce-inventory hold on the same rail.
- Reference approval surface (web component): mandatory rendering
  set, worst-case amount prominence, accessibility (WCAG 2.2 AA),
  rendering-record generation. Usability test with ≥5 humans;
  findings folded into APPROVAL-UX.md.
- Legal review sprint: liability matrix, gateway money-transmission,
  privacy roles, mandate/delegation deferral confirmation, tax.
- Design-partner pilot in sandbox with one beauty/appointments
  partner; incident + key-compromise drill together.

### H6 — Prove the standard (Gate D path)

- Independent implementation: recruit/commission one; they build
  from spec+kit only; every ambiguity they hit becomes a spec fix.
- Adversarial conformance battery at L3/L4: replay, approval reuse,
  quote tamper, event forgery/reorder, consent expansion via
  conversation, data over-collection, spam — validator-enforced.
- Production pilot ≥90 days, ≥3 partners; publish incident/
  learnings log; 1.0 scope freeze (multi-party/mandates in or out
  explicitly).
- Governance hardening: second maintainer, patent policy,
  deprecation exercised, foundation decision.

## 6. Chaos / fault-injection plan

Principle: every mutating operation must be safe under crash,
timeout, duplication, reordering, and partial dependency failure —
proven by injection, not argument.

### 6.1 Fault matrix (execute path first, then quote/cancel/refund)

| Fault | Injection point | Required outcome |
|---|---|---|
| Server crash after commit, before response | Kill process post-write | Same-key retry returns original receipt; exactly one charge/order |
| Server crash before commit | Kill pre-write | Retry executes once; no orphan hold/charge |
| Response dropped/delayed > client timeout | Proxy delay/drop | Client follows unknown-outcome procedure; never fresh-key retry |
| Duplicate request delivery | Replay identical execute | Identical receipt; no double inventory decrement |
| Same idempotency key, different payload | Mutated replay | 409 taxonomy error; original effect unchanged |
| Payment provider timeout on capture | Mock rail delay | State = unknown → reconciled via provider query; no double capture |
| Payment succeeds, business DB write fails | Fault hook | Compensation/refund path or recoverable pending state with evidence |
| Quote expires mid-approval | Clock control | Approval rejected cleanly; no charge; re-quote path offered |
| Key rotated mid-flight | Rotate between quote and execute | Overlap rules decide; outcome deterministic and documented |
| Webhook endpoint down / slow / 500s | Receiver fault | Retry schedule, dead-letter, polling floor still correct |
| Webhook duplicate / out-of-order / forged | Receiver injection | Dedup, sequence handling, signature rejection |
| Registry down / stale badge | Kill registry | Direct discovery still works; stale badge not trusted past expiry |
| Clock skew ±10 min both sides | Clock control | Expiry/skew policy holds; no acceptance of expired quote |
| Inventory race: last unit, two approvals | Concurrent execute | Exactly one succeeds; loser gets capacity error + no charge |

### 6.2 Harness design

- Fault hooks in reference implementation behind env flag
  (`MERCHANT_AGENT_PROTOCOL_FAULT=crash_after_commit` etc.), never in production builds.
- Proxy-based network faults (delay/drop/duplicate) so SDK client
  behavior is tested, not just server behavior.
- Mock payment rail with programmable failure modes before real
  rail integration (H5), so protocol state machine is proven
  independently of provider quirks.
- Each fault = one CI test asserting final state (money, inventory,
  receipt, events) — not just HTTP status.
- Game-day drill per gate: scripted incident (key compromise +
  registry suspension + partner comms) with timing recorded.

### 6.3 Abuse/chaos-adjacent load tests

- Quote flooding: 1k quotes/min from one agent — holds bounded,
  legitimate agents unaffected, 429 contract honored.
- Search scraping: catalog enumeration rate vs declared policy.
- Approval fatigue: mandate/approval request rate limiting.
- Registry submission spam + Sybil domains.
- Oversized payloads, slow-loris, deeply nested JSON — parser limits.

## 7. Sequencing and ownership

Order: H0 → H1 → H2 → H3 → H4 → H5 → H6. H0–H2 are the
"robustness first" core and should complete before further feature
surface (new profiles, gateway build-out, outreach) consumes
attention. Gateway/registry product work may proceed only where it
doesn't create live-money or public-claim exposure ahead of gates.

Suggested commit sequence (small, clear):

1. `spec: robustness assessment and hardening gates`
2. `docs: hardening plan with test coverage map and chaos plan`
3. `schemas: agent key in approval, integer bounds, algorithm decision`
4. `conformance: canonicalization vector suite across implementations`
5. `reference: persistent state and signing key`
6. `reference: fault hooks and unknown-outcome tests`
7. `spec: transport binding and error registry`
8. `reference: webhook delivery with retry and replay`
9. `validator: adversarial battery and test-mode probing`
10. `registry: persistence, auth, stable badge key`

## 8. Metrics that prove hardening (review weekly)

- Independent implementations passing conformance: 0 → 1 (Gate B) → 2 (Gate D)
- Fault-matrix rows passing in CI: 0/14 → 14/14 (Gate B/C)
- Canonicalization vectors: 1 → ≥50 cross-language (Gate A)
- Negative/adversarial share of test suite: ~15% → ≥40%
- Open P0 ambiguities from external implementers: tracked to zero before Gate B
- Time-to-suspend compromised key in drill: measured, target <1h end-to-end
- Claims in public copy without test evidence: → 0 (Gate A)

## 9. Stop rules

- If independent implementer cannot build from spec+kit without
  author help, stop feature work; fix spec/kit first.
- If payment cap cannot be enforced at provider level on chosen
  rail, do not launch live money on that rail; redesign binding.
- If approval usability testing shows users miss worst-case amount,
  redesign rendering before any live pilot — consent quality is the
  product.
- If a design partner requires weakening core invariants
  (PROFILES-AND-EXTENSIONS.md), decline or defer the partner;
  the standard is the asset.
