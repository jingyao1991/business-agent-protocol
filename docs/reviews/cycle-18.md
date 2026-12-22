# Cycle 18 review — abuse suite, registry residuals, version skew, privacy oracles

Date: 2026-12-22. Scope: KNOWN-ISSUES #14 (abuse), cycle-17 registry
residuals, #11 (version-negotiation skew), #13 (privacy existence-oracle /
log-leakage). Same-author evidence only. **Draft 0.1, below proof tier:
zero adopters, zero unaffiliated implementations, payments simulated,
SDKs unpublished, nobody contacted, Gates A–D NOT passed.** Nothing was
pushed, published, posted, or contacted from this work; `.github/workflows/ci.yml`
was not edited (exact steps to add are listed at the end).

## Findings ranked, and what was fixed

### P0 — consent/money-bearing ignore-and-approve (version probe)

1. **Kit approved unrendered nested terms.** `kit/core.mjs`
   `verifyApproval` closed only the top level and `approver`; unknown
   fields inside `scope` (e.g. 0.2 `scope.consent_record`), `business`,
   `payment_authorization`, `payer`, `signer`, money, and the reference
   extension were ignored-and-approved. Fixed: full closed-keys matrix
   mirroring reference/seller/gateway, closed money in `moneyEq`,
   payment authorization closed-validated even when payment is not
   required, non-object `extensions` refused.
2. **`signature.*` extras were unsigned and mutable everywhere.**
   Signing strips `signature`, so anyone could append
   `signature.fee_terms` to a recorded approval/grant/subscription
   post-signing and verification still passed. Fixed: `signature`
   closed to `{algorithm,key_id,value,signed_at}` on approval, grant,
   and subscription paths in reference/seller/gateway/appointments/kit
   (cancel/dispute already did this).
3. **Execute envelope silently dropped price-bearing unknowns.**
   `{tip_minor, partial_capture_minor, protocol_version:"0.2"}` executed
   in full on reference/seller/gateway. Fixed: execute is
   commitment-class — version first, closed envelope
   `{quote_id, approval_id, idempotency_key, protocol_version}`, unknown
   fields refused `unknown_critical_field`, and a refused execute
   consumes neither approval nor idempotency key (all four servers).

### P1 — abuse / interoperability / privacy

4. **Unsigned quote flooding (KNOWN-ISSUES #14).** Quote requests were
   unsigned; per-IP caps only, so distributed sources could exhaust the
   global hold budget / slot calendar; appointments had no global live
   cap and retained state was effectively unbounded. Fixed on
   reference/seller/gateway/appointments:
   - Optional **signed quote requests** (proof of agent-key possession):
     `agent_signing_key` + `quote_request{nonce,requested_at,audience,
     signature}` over canonical `{capability_id,parameters,nonce,
     requested_at,audience}`; audience-bound, ±5 min freshness,
     single-use bounded nonce state, closed field sets. A claimed signed
     tier that is partial/forged/stale/wrong-audience is rejected
     `403 validation.invalid_quote_request_signature` (new 199th error
     code), never downgraded. Nonce replay is `409 consent.nonce_replay`.
   - **Hold tiers:** unsigned per-IP live cap (default 8) + shorter TTL
     (default 5 min) + global unsigned sub-budget (default 80% of the
     global cap, reserving signed headroom); signed per-agent live cap
     (default 16) + full TTL; existing per-IP-across-keys and global
     caps still bind everyone. Denials name `resource`/`limit`/`tier`
     (unsigned resource names are now `live_unsigned_quotes_per_ip` /
     `live_unsigned_quotes`; cycle-4 test updated).
   - **Contention adaptation:** when live holds and distinct source IPs
     both cross thresholds, unsigned per-IP cap and TTL halve; signed
     terms unchanged.
   - Discovery declares `policies.abuse_policy` on all four servers
     (schema-closed in discovery + capability; manifest compiler passes
     it through and refuses unknown fields; excluded from capability
     hash as volatile/descriptive). TS + Python SDKs sign quote requests
     by default when discovery names the business domain.
   - Appointments: global live cap, retained-quote cap + retention
     eviction, and `issueQuote` now uses `clientIp(req)` (trusted-proxy
     aware) instead of the raw socket IP.
   - Kit: rate limiter no longer clears its whole map at capacity
     (distinct-key flooding reset everyone's buckets; now expired
     windows evict and new keys fail closed); new `createApprovalGate`
     (per-business/global prompt budgets, identical-commitment dedupe,
     decline cooldown; never approves — over-budget prompts batch/defer).
5. **Registry residuals.** Single-process state race: exclusive
   single-writer lock file (`<state>.lock`, `O_EXCL`, `0600`) acquired
   before serving; second writer fails closed naming state/lock/owner;
   dead-owner and stale-unreadable locks reclaimed, live-owner locks
   never stolen (PID reuse fails closed); released on close/exit only
   by token owner; every persist re-checks lock ownership. Trusted
   proxy: `REGISTRY_TRUSTED_PROXIES` exact IPs/CIDRs (v4+v6, malformed
   fails startup); `X-Forwarded-For` honored only from a configured
   proxy and only its last entry; default unchanged (XFF ignored).
   `registry.json` declares `trusted_proxy_count` and `state_lock`.
6. **Version skew (#11).** Request version header was never read
   (silent downgrade); execute/search/support ignored body version on
   3 of 4 servers; unknown-field checks masked `unsupported_version`;
   `commitment_hash.*`/`terms_hash.*` extras accepted (grant re-signed
   them); grant/subscription extensions unvalidated; deposit/fee
   semantics lived only in undeclared quote extensions that execute
   charged from; extension `;v=` params unchecked. Fixed: header read
   and refused before routing; version-first on quote/approve/execute/
   grant/subscription/search/support; closed hash/money objects
   (`hashesEqual` closed in reference protocol, both SDKs, seller,
   gateway, appointments); grant/subscription `extensionsIssue` +
   closed signature + `unknown_critical_field` taxonomy; core
   `payment.amount_due_on_execute` / `balance_due_on_fulfillment`
   (schema + seller/gateway/appointments emit; execute charges from
   core, extension copy descriptive, legacy persisted quotes fall back);
   extension version params checked; appointments/kit grant/mandate
   approvals refused as `delegated_approval_not_supported`, not
   unknown-field. Spec: MUST-IGNORE-AND-VERSIONING §2.1/§3/§4.1.
7. **Privacy oracles (#13).** Seller/gateway unauthenticated support
   disclosed existent order status/ship date — now a generic reply that
   neither confirms existence nor discloses status. Authenticated
   receipt/status reads checked existence before proof — now proof
   first, existent vs nonexistent indistinguishable (401/403) in
   authenticated mode. Reference/seller grant/subscription item
   endpoints distinguished 404 unknown ID from 403 wrong token — now
   masked with dummy-hash comparison (gateway already masked).
   Appointments handoff/status existence masking. Gateway `/discover`
   no longer exposes `domain_control.challenge_id`/evidence. All four
   servers default `cache-control: no-store` +
   `referrer-policy: no-referrer`; 500s no longer echo internal
   `err.message` (generic message + correlation ID; detail logged
   operator-side). Spec: TRUST-AND-IDENTITY §4.5/§6.1/§6.5,
   CORE-PROFILE §5.5, APPROVAL-UX fatigue gate.

### P2 — hygiene

8. Error registry 198 → 199 codes; ROBUSTNESS counts updated;
   manifest compiler 31 → 34 checks (abuse_policy pass-through/refusal);
   schemas validate 22/22 with `abuse_policy` + payment charge-split.

## Attacked and held (evidence)

- `conformance/cycle18-abuse.mjs` — **84/84**: per-server unsigned cap,
  signed tier bypass bound per-agent, Sybil key within per-IP ceiling,
  forged/wrong-audience/stale/partial signed requests rejected without
  downgrade, nonce replay 409, distributed unsigned flood capped at
  the 80% sub-budget with signed agent admitted into reserve then
  global cap binding, contention halving unsigned TTL/cap with signed
  TTL unchanged; privacy masking + support canary absent from logs;
  registry lock lifecycle + trusted-proxy bucket keying (spoofed XFF
  prefix ignored, unconfigured XFF ignored, malformed proxy fails
  startup); kit rate-limiter flood + approval-gate budgets/cooldown.
- `conformance/cycle18-version.mjs` — **105/105**: simulated 0.2 peer
  against all four servers + kit: header 0.2 refused / 0.1 accepted,
  extension `v=99` required refused / optional ignored-not-accepted /
  `v=1` accepted, body 0.2 refused on quote/approve/execute/support/
  search with the negotiation signal winning over new-field errors,
  unknown nested approval terms refused `unknown_critical_field`
  (scope/business/hash/money/payment/top-level), post-signing
  `signature.fee_terms` refused with quote unburned, execute tip/0.2
  refused consuming neither approval nor idempotency key then valid
  execute succeeds, core charge-split fields present, grant/subscription
  extension + signature extras refused, appointments delegated verdict,
  kit nested matrix + clean approval still verifies.

## Residuals honestly ranked

- **P0/P1 unchanged:** no independent implementation or external
  review (#1); payments simulated (#2); no real user approval (#3);
  identity authority not live (#4); `signed_at` unauthenticated (#5,
  0.2); public-tree hygiene undecided (#6); registry prototype-grade,
  honesty-based `environment`, no live deployment (#7).
- **Abuse:** signed tier is a brake, not proof — a distributed attacker
  can still consume the unsigned sub-budget and mint Sybil keys into
  signed headroom (per-IP-across-keys and global caps bound the total).
  Deposit/payment-hold economics, proof-of-intent beyond key
  possession, and live-traffic evidence do not exist. Approval gate is
  kit-local; no real approval surface enforces it.
- **Registry:** lock is single-host filesystem semantics (NFS/weak-FS
  caveats, PID-reuse fails closed requiring operator lock removal);
  multi-process scale-out still needs a database. Public listings still
  expose suspension/history/failing checks — treated as intended
  incident transparency, not yet an explicit documented decision.
- **Version:** drill is same-author simulation; no real 0.2 exists.
  Missing `protocol_version` still tolerated as 0.1 until next minor.
  Descriptive closed schemas vs must-ignore precedence is documented,
  not schema-enforced; `protocol_versions` ⊇ preferred is
  validator/compiler-enforced only. Open pockets remain by design:
  quote `parameters`, lifecycle `payload`, receipt `outcome.details`,
  error `details`; namespaced extension content is recorded verbatim
  (producer must not hide price/consent there; receivers never act).
- **Privacy:** bearer-UUID receipt/status reads when authenticated
  reads are off; appointments receipt/status/event + cancel/reschedule
  quote disclosure treat receipt UUID as capability (execution still
  needs owner approval; fixing needs a profile input change);
  approve/execute/cancel/dispute state oracles for callers already
  holding unguessable IDs; idempotency replay without ownership proof
  (keys can be low-entropy); gateway tenant existence/status on direct
  brand routes; error messages echo submitted values; server logs may
  contain IDs/paths/hostnames/internal errors; IDs in URL path/query;
  exact inventory/slot occupancy scraping; timing beyond dummy-hash.
  No GDPR/CCPA claim.
- **Ops:** GitHub CI #199 (main chat, concurrent) failed at MCP adapter
  `serverInfo` assertion; the same test passes locally in this tree —
  likely a stale uploaded file on GitHub, for main chat to reconcile.
  Local tree is not a git checkout; nothing here is pushed.

## Test counts

- New: cycle18-abuse 84/84, cycle18-version 105/105.
- Targeted: registry 113/113, kit 106/106, TS SDK 100/100 (dist
  rebuilt), Python SDK 178/178, manifest compiler 34/34, schemas 22/22,
  error registry 199 registered / 199 observed / 0 warnings / 0 errors.
- Full local CI-step sweep mirroring `.github/workflows/ci.yml`
  (ci.yml untouched): **55/55 steps passed, 0 failed, 0 skipped** —
  every ci.yml test step plus the two new cycle-18 suites. First sweep
  run found 6 failures, all fixed and re-verified before the clean run:
  SDK closed payment-field sets rejected the new core charge-split
  fields (both SDKs now validate/render them), error-registry shorthand
  scanner false-positive on spec field names, faults harness assumed a
  15-minute quote TTL (unsigned TTL is now 5 minutes; skew computed
  from `issued_at`), grants/cycle-4 harnesses held >8 unsigned live
  quotes from one IP (harness env raises the unsigned cap; the tier
  itself is exercised in cycle18-abuse), and one sandbox flake that
  passed standalone and in the clean sweep.

## Exact ci.yml steps to add (NOT applied)

Insert after the Cycle-17 secure-defaults step:

```yaml
      - name: Cycle-18 abuse suite (signed quote tiers, distributed flood, registry lock/proxy, privacy oracles)
        run: node conformance/cycle18-abuse.mjs

      - name: Cycle-18 version skew drill (0.2 peer, closed signed objects, execute envelope)
        run: node conformance/cycle18-version.mjs
```

## Gates

A–D unchanged, none passed. The single next decision for Jing remains
distribution (announce as draft seeking reviewers / design partners)
versus more readiness work; cycle 18 narrows #11/#13/#14 but does not
move any gate without external evidence.
