> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Security Review — 2026-12-20 (validator test-mode + threat-model-vs-code pass)

Status: Draft 0.1, **zero adopters, zero unaffiliated independent
implementations, payments simulated**. This is a same-author review pass
over the [SECURITY.md](../SECURITY.md) threat model vs the code in this
tree, plus the validator/registry test-mode implementation
(KNOWN-ISSUES #7). It is **not** an external security review, it does not
pass any hardening gate (ROBUSTNESS §4: Gates A–D remain not passed),
and it must not be cited as one. Findings fixed in this track are in §3;
everything else is listed residual in §4 for the maintainer, ranked,
with the gate it blocks. An issue leaves §4 only with dated evidence,
per KNOWN-ISSUES rules.

Method: read SECURITY.md + spec/ROBUSTNESS.md threat claims; grepped and
read the auth, SSRF/outbound, approval, payment, secret-handling, and
rate-limit paths across `reference/`, `examples/`, `gateway/`,
`registry/`, `conformance/`, `identity/`, `adapters/`, `payments/`,
`sdk/`; ran the suites in §5. Fixes were restricted to the
validator/registry area this track touched; server-side findings are
reported, not patched here.

## 1. Validator test-mode (KNOWN-ISSUES #7) — what changed

Before: `conformance/validate.mjs` approved, executed, cancelled, and
disputed against **whatever base URL it was given**, and registry
submit/re-verify therefore booked and cancelled real transactions on
production endpoints. The validator's payment token
(`tok_validator_test_only`) also matched neither sandbox-token rule.

Now (additive, 0.1-compatible; `environment` becomes required in 0.2 per
docs/0.2-PROPOSAL.md):

- **Discovery schema** (`schemas/discovery.schema.json`): optional
  `environment: "test" | "production"`, inside the signed document.
  Absent/invalid means **not test** (fail-safe for pre-field 0.1
  endpoints). Manifest schema + compiler pass it through verbatim and
  reject invalid values instead of dropping them; TS SDK `Discovery`
  type carries it. Example discovery declares `"test"`.
- **Servers** (reference, gateway, independent-seller, appointments)
  declare `environment` from `BAP_ENVIRONMENT`. Default reasoning:
  these are simulated-payment prototypes, so the default is `"test"` —
  **but** `NODE_ENV=production` without an explicit `BAP_ENVIRONMENT`
  defaults to `"production"`, so a real deployment must opt into test
  probes explicitly and never inherits them by forgetting to configure.
  An invalid value fails startup. Residual: gateway environment is
  gateway-wide, not per-tenant (§4, R9).
- **Validator gate**: approve/execute/cancel/dispute probes (and checks
  depending on their transaction) run only when (a) the host is
  loopback (`localhost`/`*.localhost`, 127.0.0.0/8, `::1`; obfuscated
  IPv4 forms are normalized by the URL parser), (b) the **signed**
  discovery declares `environment:"test"` **over HTTPS** with a valid
  signature, or (c) the operator passes
  `--allow-production-probes=<host>` naming that exact bare host
  (scheme/port/path/wildcard are usage errors; no subdomain coverage).
  HTTPS is required for (b) because the signing key travels inside the
  document: over plain HTTP a network attacker could substitute a
  self-signed discovery declaring `test` (endpoints still pointing at
  the production actions) and unlock mutating probes. Refusal and
  override are both loudly logged on stderr and recorded in the report
  (`environment`, `mutating_probes`, `mutating_probes_reason`,
  `production_probe_override`, `skipped`, `business_domain`,
  `domain_matches_host`). Read-only checks (discovery, capabilities,
  quote, quote error-taxonomy) still run; refused checks are `SKIP`
  with `skipped:true` and cap the achieved level — a production
  endpoint earns at most L1, never transactable-by-omission. The
  validator's payment token is now `tok_test_validator_only`, matching
  the CORE-PROFILE sandbox-token rule (test must accept, production
  must refuse).
- **Registry**: submit and re-verify inherit the gate by running the
  same validator. Listings and signed badges record `environment` and
  `mutating_probes`, so a badge states what was actually exercised.
  The only override path is operator configuration
  (`REGISTRY_ALLOW_PRODUCTION_PROBES=<exact-host>[,...]` /
  `allowProductionProbeHosts`), validated fail-closed at startup,
  loudly logged per use, and **never** accepted from a submitter
  (tested: an `allow_production_probes` field in the submit body is
  ignored). A business that declares `test` while booking for real is
  still only detectable by partner evidence — stated, not solved.

## 2. Threat model vs code

| SECURITY.md threat | Evidence in tree | Verdict |
|---|---|---|
| Business impersonation | Discovery signed; registry pins `https://<domain>`, checks `business.domain` == submitted domain and signature vs published active key before listing (`registry/server.mjs` verifyBusiness); key lifecycle (pending/active/retiring/retired/revoked) enforced by validator + `identity/verify.mjs` | Holds for registry path. Standalone validator did not compare `business.domain` to host — now warns + records (§3 F6); hard-fail would break legitimate gateway-brand discovery |
| Agent impersonation / stolen sessions | Approvals agent-signed, nonce + single-use + expiry enforced; grants scoped/expiring/revocable with hashed management tokens; signer authority (CIMD/Web Bot Auth) exists but **off by default** (`BAP_REQUIRE_SIGNER_AUTHORITY`, reference server.ts:1846), self-asserted keys accepted | Partial — KNOWN-ISSUES #4 stands. Default profile proves key possession, not platform identity |
| Approval reuse / bait-and-switch | Commitment-hash binding, wrong-hash rejection, approval_id/nonce replay refusal, cap equality, unknown-critical-field refusal; adversarial suite 300/300 (§5) | Holds in prototypes |
| Quote tampering / repudiation | Signed quote/receipt, dispute evidence bundle with discovery hash; canonicalization vectored 73/73 across 4 implementations | Holds, except `signed_at` is unauthenticated (KNOWN-ISSUES #5) and duplicate JSON keys are last-wins in reference parsers (#9) — both documented, 0.2-queued |
| Double execution / retries | Idempotency keys required on execute/cancel; replay returns original receipt; fault-injection suite exists | Holds in prototypes |
| Consent expansion via conversation | Conversation channel cannot approve; every commitment goes Quote → Approve → Execute | Holds by construction; consent *quality* unreviewed (KNOWN-ISSUES #3) |
| Data over-collection | Declared `data_required`, consented-fields check, raw-card token refusal, pseudonymous IDs; authenticated reads exist but **off by default** (`BAP_REQUIRE_AUTHENTICATED_READS`, server.ts:1847) so `receipt_id` alone is a bearer capability in default mode | Partial — defaults favour demo-ability over privacy; see R6 |
| Inventory abuse / agent spam | Token-bucket rate limits (read/quote/write/per-agent-by-verified-key-hash/challenge), bounded bucket maps failing closed, state caps, X-Forwarded-For honoured only behind explicit trust-proxy flag | Holds against single-IP/single-key abuse; Sybil keys are free (R7), quote-hold flooding unproven (KNOWN-ISSUES #14) |
| Unknown-outcome execution | Idempotent execute + status-by-receipt; faults harness | Holds in prototypes |
| SSRF via callback URLs | Gateway outbound + identity resolver: HTTPS-only, public-address guard, DNS re-checked per delivery, validated-IP pinning with hostname cert verification, redirects never followed, per-endpoint rate limits. Adapters origin-pin requests and refuse redirects. Validator/registry refuse redirects and cap bodies/timeouts | Holds for callbacks/identity. **Gap:** registry/validator fetches of submitted domains have no DNS private-address guard or IP pinning (R2) |
| Key compromise | Rotation/revocation specified + drilled; key files and state files `0600`, group/world-readable key file warned; env/KMS injection supported | Holds, except ephemeral-key and in-memory defaults (R8) and one non-constant-time admin-token compare (R5) |

## 3. Findings fixed in this track (validator/registry area)

- **F1 (P0, KNOWN-ISSUES #7).** Validator + registry re-verification
  booked/cancelled real transactions on any endpoint. Fixed by the
  test-mode gate in §1, including signed+HTTPS trust conditions and
  exact-host operator override.
- **F2 (P1).** Validator payment token matched no sandbox rule, so a
  production business implementing CORE-PROFILE correctly had no
  specified reason to refuse it. Now `tok_test_validator_only`.
- **F3 (P1).** `validate.mjs --require L9` (any invalid level) exited
  **0**: the unknown level ranked -1, so any achieved level "met" it —
  a CI typo silently passed. Also `--require L3 <url>` took `L3` as
  the base URL. Argument parsing is now strict: invalid level, unknown
  flag, malformed override, or extra argument is a usage error (exit 2).
- **F4 (P1).** Registry spawned the validator inheriting the registry's
  full environment — including `REGISTRY_PRIVATE_KEY_PEM` and any
  `NODE_OPTIONS` code-injection surface. The child now gets an empty
  environment (tested with a recording fake validator).
- **F5 (P2).** Validator report details echoed server-controlled strings
  raw: terminal-escape / fake-PASS-line injection in text mode, and
  unbounded strings in the JSON a registry hashes/stores. Details are
  now control-stripped and clipped to 512 chars.
- **F6 (P2).** Standalone validator never compared `business.domain`
  to the validated host, so a report could be misread as evidence about
  a domain that was never contacted. Now a loud stderr warning plus
  `business_domain`/`domain_matches_host` report fields (not a failed
  check: gateway-hosted brand discovery legitimately differs).
- **F7 (P2).** Registry path parameters with malformed percent-encoding
  (`/listings/%E0%A4%A`) threw into a 500. Now `400 invalid_path`.

## 4. Residual findings for the maintainer (not fixed here)

- **R1 (P1, Gate B). Adversarial harness still mutates arbitrary URLs.**
  `conformance/adversarial.mjs <base-url>` creates/cancels real orders
  with only a comment warning — the same defect class as F1, one file
  over. Apply the same gate (reuse `validatorProbeGate`) before it is
  pointed at any partner endpoint. `load.mjs` external mode deserves
  the same check.
- **R2 (P1, Gate C). Registry/validator SSRF: no DNS guard or pinning.**
  Submit is unauthenticated: anyone can make the registry fetch
  `https://<domain>/.well-known/...` and run validator probes (incl.
  quote POSTs) against it. Mitigations present: hostname pinned to the
  submitted domain, HTTPS only, redirects refused, byte/time caps,
  per-IP+domain rate limit, concurrency cap, and the target must
  present a valid certificate for the domain (a strong practical
  barrier to hitting internal services). Missing: private/loopback/
  link-local DNS answers are not refused and the connection is not
  pinned to validated addresses, so a domain with a legitimately
  obtained cert whose A record points inward is a connection/timing
  oracle into the registry's network. Fix by reusing the
  `gateway/outbound.mjs` / `identity/resolver.mjs` pinned-fetch pattern
  in `registry/server.mjs` fetchJson and the validator's `call()`;
  a resolve-then-fetch check without pinning would be false assurance
  (TOCTOU) and was deliberately not half-done here.
- **R3 (P1, Gate C). Sandbox-token rules are specified, not enforced
  server-side.** CORE-PROFILE: sandbox tokens MUST be refused in
  production, arbitrary tokens refused. Reference/gateway/seller/
  appointments only refuse PAN-shaped tokens and accept any opaque
  string (several conformance suites use non-sandbox tokens like
  `tok_cycle4_only`, so enforcing this is a suite-wide change). Now
  that servers know their `environment`, enforce: production refuses
  `^tok_(test|sandbox)_`, test refuses non-sandbox tokens. Until then
  `environment` is a declaration the payment path does not honour.
- **R4 (P1, Gate B/C). Quote probes still mutate.** The gate refuses
  approve/execute/cancel/dispute, but the validator (and registry)
  still POSTs quotes to production endpoints; a quote may hold
  capacity/inventory and is a flooding vector (KNOWN-ISSUES #14).
  Decide explicitly: accept quote-as-read-only in the spec (with
  no-hold-before-approval as a conformance requirement), or gate
  quotes too and cap production listings below L2 evidence.
- **R5 (P2). Gateway admin token compared with `===`**
  (`gateway/server.mjs:5038`), unlike every other token check in the
  tree which hash-then-`timingSafeEqual`s. One-line fix; do it for
  consistency even though network jitter makes it hard to exploit.
- **R6 (P1, Gate C). Secure defaults are opt-in.** Authenticated reads
  and signer authority default off; receipt_id is a bearer capability
  and agent identity is self-asserted in the default profile. Fine for
  a sandbox demo, wrong default for anything calling itself
  production. Consider: `BAP_ENVIRONMENT=production` should imply both
  (or refuse to start without them), tying the new declaration to
  actual posture.
- **R7 (P2, Gate C). Per-agent rate limiting is Sybil-cheap.** Buckets
  key on the verified agent public key — correct against key spoofing,
  but keypairs are free, so the binding constraint is the per-IP
  bucket. Behind NAT/proxies that bucket is shared by many users.
  Abuse economics remain asserted, not flooded (KNOWN-ISSUES #14).
- **R8 (P2, Gate B). Ephemeral defaults.** Without `BAP_KEY_FILE` /
  state file, servers generate ephemeral signing keys and keep state
  in memory (warned on stderr). A production deployment that forgets
  loses identity continuity and receipts on restart. Same remedy as
  R6: production environment should require persistent key/state.
- **R9 (P2). Gateway environment is gateway-wide.** One
  `BAP_ENVIRONMENT` declares for every tenant brand; a gateway hosting
  both sandbox and real tenants cannot declare honestly per brand.
  Per-tenant environment (set at onboarding, bound into the tenant
  record) is the fix before a real gateway lists real tenants.
- **R10 (P2). Servers listen on all interfaces** (`server.listen(PORT)`
  in reference/gateway/seller/appointments/registry) while logs and
  docs speak of `127.0.0.1`. A prototype started on a shared host is
  network-exposed by default. Bind loopback unless `HOST` is set, or
  correct the docs/logs.
- **R11 (known, restated).** KNOWN-ISSUES #4 (identity authority not
  live), #5 (`signed_at` unauthenticated), #9 (duplicate JSON keys
  last-wins; note the MCP adapter already rejects duplicates — the
  reference parsers are the gap), #13 (privacy unverified), #14 (abuse
  economics) are unchanged by this track and remain the binding
  constraints behind §2's "partial" verdicts.

Negative results (checked, no finding): no committed secrets or private
keys in the tree (grep for PEM headers / cloud key shapes: only test
fixtures asserting their absence); no `Math.random` in any
security-bearing path (jitter/slot/port selection only); no CORS
wildcard (cross-origin mutating requests refused by Origin/Host check);
request/response body caps and timeouts on registry, validator, and
server paths; badge SVG output escaped; seed-file loader fails closed
against fake-verified entries; error responses use the taxonomy without
stack traces.

## 5. Test evidence (2026-12-20, this track)

- `conformance/validate.test.mjs` (new): **24/24** — gate unit matrix
  (loopback forms, production/undeclared/invalid/unsigned-test/http-test
  refused, exact-host override, subdomain non-coverage), argument
  parsing, loopback e2e, CLI usage errors. Remote-host e2e cases are
  in the file but self-skip where no non-loopback host is reachable
  (this sandbox intercepts own-IP/hostname traffic); they were
  additionally exercised here via a fetch-rewriting harness against a
  fake business at `https://shop.example.com`: production and
  undeclared declarations produced **zero** approve/execute/cancel/
  dispute requests, 17/31 passed, 14 skipped, achieved L1; signed
  `test` and exact-host override ran the probes with the loud warning.
- `registry/test.mjs`: **94/94** (includes 8 new test-mode checks:
  submitter override ignored, operator override plumbed exact-host
  only, environment/badge recording, validator env secret isolation,
  malformed-path 400, wildcard override fails startup).
- Reference server + validator regression: **31/31, L4**;
  `environment:"test"` by default, `"production"` under
  `NODE_ENV=production`, invalid `BAP_ENVIRONMENT` fails startup.
  Appointments/seller discovery environment spot-checked the same way.
- `examples/independent-seller/test.mjs` 39/39,
  `examples/appointments/test.mjs` 55/55, `gateway/test.mjs` 46/46
  (each +1 environment assertion), `tools/compile_manifest.test.mjs`
  31/31 (+4 environment checks), `tools/validate_schemas.py` 22/22,
  `conformance/canonical-vectors.mjs` 73/73,
  `conformance/adversarial.mjs --self-test` 300/300, TS SDK `tsc
  --noEmit` clean.

Honest limits: same-author review; no external reviewer, no real
deployment, no real payment rail, no adopter endpoint was probed.
Nothing here changes Gates A–D or any KNOWN-ISSUES status by itself —
#7's validator/registry mechanism is implemented, but the issue should
only be retired by the maintainer with this evidence plus the R1/R3/R4
decisions above.

## 6. Cycle-16 integration addendum (same day, parallel tracks)

- Duplicate JSON keys (#9/R11): **fixed** — strict parsers reject
  duplicates at any depth before canonicalization on all wire paths
  (`bap.validation.duplicate_keys`); canonical vectors 55 valid/18 reject.
- R1 adversarial harness: **fixed for external targets** — non-loopback
  base URLs require `--allow-production-probes=<exact-host>`, else exit 2
  before any probe.
- R5 gateway admin token: **fixed** — SHA-256 digests compared with
  `timingSafeEqual`.
- ES256/RS256 parity (#8): **fixed** for business + agent/principal
  verification across reference/seller/appointments/gateway/PAP/kit
  (61/61); signing remains Ed25519.
Residuals R2–R4, R6–R10 and KNOWN-ISSUES #4/#5 stand. Gates unchanged.

## 7. Cycle-17 track-A addendum (DRAFT notes, 2026-12-22 — R2/R4)

Draft maintainer notes, not a re-review: R2 and R4 were implemented
in-repo; nothing was contacted/published, no real endpoint was probed,
and Gates A–D are unchanged. Evidence is same-author tests only.

- **R2 registry/validator SSRF: addressed in-repo.** New shared
  `identity/guarded-fetch.mjs` (reusing the resolver's `isPublicIp`
  classification and the gateway/outbound pinning pattern): registry
  discovery/capabilities fetches resolve DNS themselves, refuse if any
  answer is non-public, and pin the connection to the validated
  addresses (SNI/cert vs submitted domain, no pooling, redirects
  refused, caps), re-validating per fetch. The validator carries an
  independent copy (single self-contained file): non-loopback bases
  must be https:443 with all-public DNS answers; loopback bases must
  resolve only to loopback; `--allow-private-addresses` is the explicit
  operator opt-in for staging/LAN targets they named (loud, recorded
  as `ssrf_guard: "private-operator"`; registries never pass it).
  Registry `base_url` is now a bare `https://<domain>` origin on port
  443 (non-443 port/path/query refused before any fetch). Tests:
  `identity/guarded-fetch.test.mjs` 35/35 (mock-DNS private/mixed/
  metadata/mapped/CGNAT, rebinding across calls, real pinned transport
  to an unresolvable name), `conformance/validate.test.mjs` 42/42
  (mock-DNS guard matrix + CLI private-literal/http/port refusals),
  `registry/test.mjs` 100/100 (mock-DNS submit refusals with transport
  never called, pinned public fetch, rebinding on capabilities fetch).
  Residuals: no live deployment or real-domain evidence; DNS itself
  (resolver spoofing upstream of the registry) is out of scope — TLS
  cert verification against the domain remains the identity check;
  injected transports must honour the connect-only-to-validated-
  addresses contract; CI wiring for the new guarded-fetch test file
  still needs adding by the maintainer/integrator.
- **R4 quote probes: decision taken — gate quotes.** Spec'ing
  no-hold-before-approval was rejected: holds at quote time are
  declared commitment semantics (TRUST-AND-IDENTITY §6.4) and
  reference implementations hold at quote, so the validator now treats
  quote probes (incl. the error-taxonomy quote) as mutating under the
  same test-mode gate as approve/execute/cancel/dispute. Production/
  undeclared endpoints get discovery/capabilities only, 19/31 checks
  SKIPPED, level capped at L1, zero quote requests sent; reports and
  signed badges record `quote_probes`. Normative text:
  DISCOVERY-AND-VERIFICATION §7. Residual: quote flooding against a
  business by arbitrary agents (not the validator) remains
  KNOWN-ISSUES #14 abuse-economics, unproven.
- KNOWN-ISSUES #7 mechanism is now complete in-repo (test-mode gate
  incl. quotes + SSRF guard); the issue stays open on honesty-based
  `environment` declaration and unimplemented attestation tiers.

## 8. Cycle-17 integration addendum (2026-12-22)

Same-author integration review of tracks A–C (`docs/reviews/cycle-17.md`);
nothing contacted/published/probed externally; Gates A–D unchanged.
Findings fixed with tests: local-use NAT64 `64:ff9b:1::/48` embedding
bypass in the resolver/validator `isPublicIp` (tail-judging waved
through metadata/loopback embeddings; now refused outright);
`NODE_ENV=prod`/case/whitespace variants failing open into test
posture (normalized in all servers + registry); spoofed
X-Forwarded-For prefixes minting fresh rate buckets under
`TRUST_PROXY` (last, proxy-observed entry now trusted); registry
badging a validator report whose business_domain/environment/
ssrf_guard disagreed with the registry's own discovery fetch
(content-flip between fetches; now `validator_report_mismatch`);
corrupt registry state listings (missing level/expiry/badge) loading
as verified-forever via NaN expiry (fail-closed at load, NaN-safe
status); guarded-fetch/validator deadline now genuinely shared
across DNS + transport. Evidence: guarded-fetch 38/38,
validate.test 43/43, registry 113/113, cycle17-secure-defaults 56/56,
plus resolver/gateway/seller/appointments/adversarial regressions.
Residuals stand: no live deployment or external review, honesty-based
`environment`, quote flooding (#14), single-process registry state.
