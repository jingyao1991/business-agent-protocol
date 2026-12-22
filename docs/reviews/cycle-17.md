# Adversarial review — cycle 17 (integration, final)

Date: 2026-12-22. No contact/publish/post/tag. Scope: track A
(`cycle-17-track-a.md`, R2 guarded-fetch + R4 quote gate), track B
secure defaults (R3/R6/R7/R8/R10, `conformance/cycle17-secure-defaults.mjs`),
track C promotion claims, registry state, security-review addendum
§7, KNOWN-ISSUES. Same-author evidence only; **Gates A–D unchanged,
zero adopters, zero unaffiliated implementations, payments simulated,
below proof tier.** CI already wires `identity/guarded-fetch.test.mjs`
and `cycle17-secure-defaults.mjs` (track-A residual closed by integrator).

## Verified as claimed (attacked, held)

- **Quote gate (R4):** every quote POST — main quote and the
  error-taxonomy quote — sits inside `gate.allowed`; production/
  undeclared endpoints get discovery+capabilities GETs only, 19/31
  SKIPPED, capped L1, `quote_probes` in report + signed badge.
  Sandbox token in validator approvals means a production-override
  run against a true production server fails approval checks rather
  than transacting (fail-safe).
- **Guarded fetch:** obfuscated IPv4 literals (0x…, decimal, octal,
  127.1) URL-normalize into the non-public check; mixed DNS answers
  poison the set; per-call re-resolution defeats rebinding between
  calls; redirects returned, never followed; decompressed caps.
- **Sandbox tokens (R3):** `^tok_(test|sandbox)_[A-Za-z0-9_-]+$`
  enforced in reference/seller/gateway/appointments/kit/core-independent
  (+Python); production refuses them, test refuses arbitrary tokens.
- **Sybil (R7):** pair/agent/per-IP-across-keys signed-write buckets,
  consumed only after signature verification; registry pair/IP/domain
  verification buckets + concurrency cap, submitter override fields
  ignored, validator child env scrubbed of registry secrets.
- **Promotion claims:** soft-post/outreach drafts carry the honest
  spine (Draft 0.1, zero adopters, simulated payments, Gates A–D
  none passed, unpublished SDKs, interim namespace). 31/31 L4 is
  scoped to the reference server. Fixed stale counts (README/llms
  registry 85/85 → 113/113) and added the production-endpoint
  read-only/L1-cap caveat to README + both promotion drafts, where
  "live conformance probing" could be read as transactable evidence.

## P1 findings — fixed with tests

1. **Local-use NAT64 SSRF bypass.** `isPublicIp` (resolver + validator
   copy) judged `64:ff9b:1::/48` by its last 32 bits, but RFC 8215
   embeds the IPv4 at bits 48+: `64:ff9b:1:a9fe:a9fe::808:808`
   (→169.254.169.254) and `…:7f00:1::808:808` (→127.0.0.1) classified
   **public** as literals and DNS answers. Now refused outright
   (not globally routable). Gateway/reference/seller copies already
   refused all NAT64 via 2000::/3. Tests: guarded-fetch literal +
   DNS answer + classification; validate classification + DNS answer.
2. **`NODE_ENV` fail-open.** Only exact `"production"` defaulted to
   production posture; `NODE_ENV=prod`, `Production`, or padded
   values silently inherited test posture (sandbox tokens accepted,
   mutating probes invited, no production refusals). Normalized
   (trim/lowercase, `prod` alias) in reference/seller/appointments/
   gateway/registry, including dev-mode/mock guards. Tests:
   secure-defaults startup refusals for `prod` and `" Production "`.
3. **X-Forwarded-For spoofing under TRUST_PROXY.** `clientIp` trusted
   the *first* XFF entry — client-controlled when the proxy appends —
   so rotating spoofed prefixes minted fresh per-IP quote/write/Sybil
   buckets. Now trusts the *last* (proxy-observed) entry; documented
   single-proxy precondition. Appointments' loose XFF shape check
   tightened to `isIP`. Test: rotating prefixes, fixed last entry →
   third quote 429.
4. **Registry badge/report mismatch (content flip).** The registry
   never cross-checked the validator report against its own discovery
   fetch: a domain flipping content between fetches could earn a
   badge whose environment/probes/level described a different
   document or business. Registry now refuses
   (`validator_report_mismatch`, 422, not listed) when report
   `business_domain`/`environment`/`ssrf_guard` disagree with the
   registry's discovery/domain/expected guard mode. Test: flip
   validator fixture.
5. **Corrupt registry state verified forever.** State load checked
   only domain/history; a listing missing `expires_at` loaded as
   verified (`now() > Date.parse(undefined)` is `now() > NaN` =
   false). Load now requires level ∈ L1–L4, parseable
   verified/expires timestamps, and a badge matching domain+level;
   `statusOf` is NaN-safe (lapsed). Test: ghost listing state file
   fails closed at startup.
6. **Deadline double-budget (P2, fixed).** "One overall deadline"
   gave DNS and transport `timeoutMs` each (up to 2×). Guarded-fetch
   and validator now pass only the remaining budget to transport
   (validator transport previously ignored the passed budget entirely).
   Test: 120ms DNS of 200ms budget → transport budget ≤100ms.

## Test evidence (local, same-author)

- `identity/guarded-fetch.test.mjs` **38/38** (was 35)
- `conformance/validate.test.mjs` **43/43** (was 42)
- `registry/test.mjs` **113/113** (was 111 at integration start;
  track-A/B docs quoting 100/100 and 85/85 corrected)
- `conformance/cycle17-secure-defaults.mjs` **56/56** (was 53)
- Regressions: resolver 35/35, gateway outbound 84/84, gateway 46/46,
  seller 39/39, appointments 55/55, kit/core 106/106,
  adversarial self-test 300/300, site build links resolve.
- Non-loopback validator e2e gate cases remain SKIPPED in this
  sandbox (no LAN host) — CI/LAN run still needed (track-A residual).

## Residuals (not fixed; ranked)

- **P0/P1 standing:** KNOWN-ISSUES #1–#7 unchanged — no independent
  implementation/external review, simulated payments, honesty-based
  `environment` declaration (a production business declaring "test"
  invites mutating probes; mitigated only by operator override
  discipline), attestation tiers unimplemented.
- **Quote flooding (#14):** quote is unsigned; per-IP quote bucket
  (120/min) is the only brake on hold creation. Distributed flooding
  and approval-fatigue remain unproven; no abuse suite.
- **Registry behind a proxy:** socket-IP buckets aggregate all
  submitters behind one proxy (30/hr/IP) — fail-safe but a
  deployment DoS; no trusted-proxy mode in the registry yet.
- **Registry state is single-process:** two registry processes on one
  state file race (last writer wins, listings lost). Documented
  posture is one process; no file lock.
- **Capabilities-path GET:** registry/validator GET the
  discovery-declared capabilities path on the submitted origin;
  a domain owner can point it at their own side-effecting GET
  (self-harm only — submitter cannot alter a victim's discovery).
- **Upstream DNS spoofing** out of scope; TLS cert vs domain is the
  identity check. Injected transports must honour the
  connect-only-to-validated-addresses contract.
- Explicit `ENVIRONMENT=test` + `NODE_ENV=production` remains an
  operator opt-in to test posture on a production deployment
  (documented); dev-mode/mock/loopback-callback guards still refuse.
