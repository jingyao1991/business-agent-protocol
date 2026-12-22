# Adversarial review — cycle 17, track A (R2 SSRF guard + R4 quote probes) — DRAFT

Date: 2026-12-22. No contact/publish/post/tag. Scope: registry/,
conformance/validate*, identity/ shared fetch, spec/docs. Same-author
evidence only; Gates A–D unchanged, zero adopters, below proof tier.

## R4 decision: gate quotes (not no-hold spec)

A quote may hold capacity/inventory (TRUST-AND-IDENTITY §6.4 declared
commitment semantics; seller/gateway/appointments hold at quote time),
so spec'ing no-hold-before-approval would contradict existing
semantics and implementations outside this track's scope. Instead the
validator treats quote probes — including the error-taxonomy quote —
as mutating under the existing test-mode gate (loopback / signed
`environment:"test"` over HTTPS / exact-host operator override).
Production/undeclared endpoints: discovery/capabilities only, zero
quote requests, 19/31 checks SKIPPED, level capped at L1 (below L2
quotable evidence, honestly). Reports and signed registry badges
record `quote_probes: "ran"|"refused"` beside `mutating_probes`.
Normative: DISCOVERY-AND-VERIFICATION §7; TRUST-AND-IDENTITY §6.4
clarified that quote issuance is potentially mutating for consumers.

## R2 implementation: DNS guard + validated-IP pinning

- New `identity/guarded-fetch.mjs`: shared guarded fetch reusing
  `identity/resolver.mjs` `isPublicIp` classification and the
  `gateway/outbound.mjs` pinning pattern. Resolve DNS ourselves; any
  non-public answer poisons the set; pin socket to validated
  addresses (custom `lookup`, `agent:false`, SNI/cert vs hostname);
  re-resolve/re-validate per call (rebinding between calls refused);
  redirects returned never followed; byte caps incl. decompressed;
  one deadline covering DNS+connect+body. Modes: `public`
  (https:443, FQDN/public literal), `loopback` (host + every answer
  loopback), `private-operator` (explicit opt-in, never for
  submitter-chosen URLs).
- Registry: discovery/capabilities fetches via guarded-fetch
  (`loopback` mode only under `REGISTRY_ALLOW_LOCAL`); `base_url`
  must be a bare `https://<domain>` origin on port 443 (previously a
  non-443 port was accepted — port-scan primitive, now refused 400).
  Programmatic `outboundDnsLookup`/`outboundTransport` injection for
  tests only (not env/API/submitter reachable).
- Validator: independent copy of the policy (keeps the single
  self-contained file sharing no code with checked servers).
  Non-loopback base = https:443 + all-public answers; loopback base
  must resolve only to loopback; `--allow-private-addresses` is the
  loud operator opt-in for staging/LAN targets they named, recorded
  as `ssrf_guard` in the report. Base URLs with
  credentials/query/fragment or non-http(s) scheme are usage errors.

## Verification (this track, local)

- `identity/guarded-fetch.test.mjs` 35/35 — mock-DNS
  private/loopback/metadata/mixed/mapped/CGNAT refused before
  transport, rebinding across calls, redirect/cap/gzip-bomb, real
  default transport pinned to a mock-validated address for an
  unresolvable hostname (Host preserved), loopback-outward refused.
- `conformance/validate.test.mjs` 42/42 — mock-DNS guard matrix,
  CLI private/metadata/http/non-443 base refusals (19 skipped,
  `quote_probes:"refused"`), loopback quote+mutating probes still
  run. Note: the non-loopback e2e gate cases were SKIPPED in this
  sandbox (no reachable LAN host); they now pass
  `--allow-private-addresses` and assert `hits.quote === 0` when
  refused — needs a CI/LAN run to exercise.
- `registry/test.mjs` 100/100 — mock-DNS private/mixed/metadata
  submits 422 `non_public_address` with transport never called and
  no listing; public pinned fetch lists; rebinding on the
  capabilities fetch drops the index without connecting inward;
  port/path `base_url` refused; badge/listing `quote_probes`.

## Residuals / for integrator

- CI: add `node identity/guarded-fetch.test.mjs` to the workflow
  (outside this track's file scope).
- No live deployment, real domain, or external review evidence;
  upstream DNS spoofing is out of scope (TLS cert vs domain is the
  identity check). Injected transports must honour the
  connect-only-to-validated-addresses contract.
- Behaviour tightening: validator now refuses http/non-443/private
  remote bases by default (operator flag exists); production
  endpoints earn at most L1 and 12/31 checks pass (was 17/31 with
  quote probes). Promotion/announce copy quoting old counts or
  "read-only quote" must be re-checked in the claims audit.
- Quote flooding by arbitrary agents remains KNOWN-ISSUES #14.
