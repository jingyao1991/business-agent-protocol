# Cycle 20 track C review — validator abuse tiers + registry reverify/badge

Date: 2026-12-22. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted. Scope: `conformance/validate.mjs`
+ `registry/server.mjs` only (privacy and abuse-reserve tracks
untouched; their concurrent `hold_weighting` declaration is
must-ignored by the validator's tier assessment).

## Residuals fixed (from cycle-19 audit)

1. **Validator checked none of cycle 18 (L4 without abuse tiers).**
   Three new L4 checks (34 total): valid declared `abuse_policy`
   (discovery `policies.abuse_policy` or capability override; signed/
   unsigned caps + TTLs, unsigned sub-budget, unsigned TTL ≤ signed
   TTL, unknown fields must-ignored); signed quote honoured within
   the declared signed TTL with a forged claimed-signed request
   rejected (`validation.invalid_quote_request_signature`), never
   downgraded; unsigned tier honoured within its declared TTL, or
   rejected when `signed_quote_requests: "required"`. The main quote
   is now signed when a signed tier is declared, so `required`
   businesses are quotable. Absent/invalid/`unsupported` caps the
   level at **L3** — abuse ladders are extension-tier for the Core
   Profile, so core L3 (core-independent examples) is unchanged and
   L4 is the tier claim. Tier probes are quote probes under the
   existing test-mode gate (loopback / signed `environment:"test"` /
   exact-host operator override), add at most one extra live hold,
   and never flood to a declared cap (enforcement stays in
   `cycle18-abuse.mjs`). Report gains `abuse_policy` summary + probe
   outcome.
2. **Unauthenticated reverify suspended on transient failure.**
   `discovery_unreachable` / `validator_error` / `conformance_failed`
   now mark the listing degraded (`reverification` streak, grace
   deadline, exponential backoff; default 24h grace, 15m→6h backoff,
   `REGISTRY_REVERIFY_TRANSIENT_GRACE_MS` /
   `REGISTRY_REVERIFY_BACKOFF_BASE_MS`) instead of suspending. Badge
   stands until its own expiry (never extended by a failure), SVG
   shows `reverify degraded`, reverify inside backoff is
   `429 reverify_backoff` with no validator spend and no counting
   toward suspension, and only a failure persisting past grace
   suspends. Material signed-document failures (domain mismatch,
   broken signature, oversized identity fields, validator/discovery
   mismatch) still suspend immediately. Anyone may trigger re-proof;
   timing it into a brief outage cannot suspend a listing.
3. **Badge hid `environment:test`, didn't bind discovery hash/version.**
   Signed badge now binds semantic `discovery_hash` (canonical
   discovery minus `signature`/`updated_at`, which servers regenerate
   per fetch — an exact hash mismatches between registry and
   validator fetches), `merchant_agent_protocol_version`,
   `protocol_versions`, and the sanitized `abuse_policy` summary,
   alongside the existing `environment`/probe fields. The registry
   cross-checks the validator report's discovery hash/version against
   the discovery it fetched and refuses on mismatch. The SVG surfaces
   the environment in the image (`L4 verified (test)`), plus degraded
   state, and its title carries protocol + discovery hash prefix.

## Evidence

- `conformance/cycle20-validator-registry.mjs` **28/28**: assessment
  unit matrix (absent/override/future-field/TTL-inversion/sub-budget/
  required/unsupported), reference earns L4 34/34 with tier probes
  ran, core-independent capped at L3 with declaration surfaced,
  forged-downgrade and required-mode fakes fail their tier checks,
  registry grace/backoff/degraded/recovery/past-grace-suspension/
  material-suspension sequence, badge binding + tamper, SVG
  environment/hash.
- `registry/test.mjs` **114/114** (suspension section updated to
  grace semantics with injected clock), `conformance/validate.test.mjs`
  **43/43** (test-mode gate/SSRF unchanged; refused production runs
  still skip the 19 lifecycle probes, abuse tier probes skip only
  when tiers are declared).
- Wired into `.github/workflows/ci.yml` (workflow push still needs
  the browser; the GitHub App lacks workflows permission).

## Residuals

- Cap enforcement (per-IP/per-agent/sub-budget flooding) is still
  only same-author suite evidence, not validator evidence — by
  design, the validator must not flood a business to prove a cap.
- A business that breaks conformance stays verified (degraded,
  surfaced) for up to the grace window; that is the deliberate price
  of unauthenticated reverify not being a suspension attack. Badge
  expiry is not extended.
- `environment` remains honesty-based; no live deployment evidence.
  Gates unchanged.
