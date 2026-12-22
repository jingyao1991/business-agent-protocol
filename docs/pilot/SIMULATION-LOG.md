# Design-partner pilot simulation log (Loop 14)

Local simulation only: fictional partner, simulated payments, nothing
published, nobody contacted. Draft 0.1, zero adopters — this log is the
record of what a first partner would have hit, in the order it was hit,
with timings, and what was fixed in-repo versus left open.

- **Partner (fictional):** BrightNest Home Cleaning LLC,
  `brightnest-cleaning.example.com`, one capability
  `cleaning.book_visit` (reserve; standard/deep/move-out priced by
  bedrooms + add-ons; crew-slot hold, 2 crews per start; free cancel
  until 24h before; **required `service.address`** in `data_required`).
- **Path:** manifest authoring → `tools/compile_manifest.mjs` → serve
  Core lifecycle (`examples/pilot-partner/server.mjs`, manifest-driven)
  → inspector dry-run (`tools/merchant-agent-protocol.mjs`) → SDK lifecycle →
  `conformance/validate.mjs --require L3`.
- **Result after fixes:** `node examples/pilot-partner/simulate.mjs`
  completes in **1.04s** (keygen 0.16s, compile 0.12s, serve 0.14s,
  inspector dry-run 0.30s, SDK lifecycle 0.04s, validator 0.27s);
  validator **25/31, level L3** (6 failures are the L4 extension tier,
  declared in `graceful_gaps`). Wired into CI as
  `examples/pilot-partner/test.mjs` (13 checks).
- **What this is not:** same-author proof. The partner, server
  (adapted from `core-independent`), manifest, validator, and fixes
  share one author who knew the validator's internals; the ~1s total
  is scripted machine time for a happy path, excluding manifest/
  server authoring and all reading. It is **not** time-to-L3, not
  partner-onboarding evidence, and must never be quoted as either
  (METRICS-AND-FEEDBACK defines time-to-L3 as partner-reported hours).
- **Timing method:** step times are measured by `simulate.mjs`;
  "time to unblock" is the observed agent time to diagnose + fix each
  friction during this session (2026-12-20, ~23:46–23:50 UTC for the
  reproduce-and-fix loop). A human partner without repo context would
  be slower, especially where the tooling crashed or silently dropped
  fields instead of erroring.

## Friction, ranked

### 1. Compiled discovery could never pass validator L1 — fields silently dropped (FIXED)

Authored `graceful_gaps`, `scopes_supported`, and `conversation_policy`
in the manifest (the validator requires all three at L1); the compiler
treated them as unknown top-level fields and must-ignored them.
Compiled `merchant-agent-protocol.json` simply lacked them — no error, no
warning. A partner serving the compiled document verbatim fails 3 L1
checks for reasons invisible in their own manifest.

- **Repro time:** manifest compiled in 0.17s; missing fields confirmed
  by inspecting output keys (~1 min including reading compiler source).
- **Fix:** manifest schema + compiler now accept and pass through
  `graceful_gaps`, `scopes_supported`, `conversation_policy`,
  `extensions_supported` (shape-validated, never fabricated;
  `scopes_supported` derives from capability `scopes` when omitted).
  Regression tests in `tools/compile_manifest.test.mjs` (26 checks).

### 2. Validator crashed instead of reporting failure; own-namespace `example_input` rejected (FIXED)

The capability publishes `example_input` under the partner's own
reverse-domain extension (`com.example.brightnest-cleaning`). The
inspector accepts any extension and dry-ran fine (0.27s, USD 154.00
preview). The validator only looked in
`io.github.jingyao1991.merchant-agent-protocol.reference`, fell back to haircut parameters
(`{service_id:"haircut",party_size:1}`), got a quote error, then
**crashed**: `validator error: Cannot read properties of undefined
(reading 'amount_cap')` (0.19s) — masking the root cause entirely. A
partner would reasonably conclude their server was broken.

- **Fix:** validator reads `example_input` from any extension (same
  rule as the inspector), and a failed quote now reports failed L2/L3
  checks instead of crashing. Kit docs updated (own namespace is fine).

### 3. Required data beyond `user.pseudonymous_id` was unapprovable by validator + both SDKs (FIXED)

Home cleaning inherently requires the service address. With
`service.address` required in `data_required` and enforced by the
business, three separate clients hardcoded consent to
`["user.pseudonymous_id"]`:

- validator approval → would be refused
  `merchant-agent-protocol.consent.required_data_not_consented`;
- TypeScript SDK `approve()` default → reproduced:
  `APPROVE FAILED: Required field service.address not consented`
  (0.33s);
- Python SDK `approve()` default → same hardcoded list.

Every vertical needing an address, email, or phone (cleaning, retail
shipping, home services) hit this; the only workaround was discovering
an undocumented-feeling override parameter. Note the seller example
already consents to `shipping.address` by hand — the pattern existed,
the defaults just never learned it.

- **Fix:** all three now default consent to exactly the fields the
  quote declares required (fallback `user.pseudonymous_id`). Explicit
  overrides still win; businesses still refuse under-consent (pilot
  test asserts both directions). SDK tests assert the new default
  (TS 94 checks, Python 171 checks).

### 4. No way to create the first signing key (FIXED)

The manifest needs a real Ed25519 `public_key` before compiled
discovery can be signed; the compiler never holds private keys;
`tools/rotate_key.mjs` only operates on an existing key file. A new
partner's first step had no supported tool — hand-rolled `node -e`
crypto and manual public-key transcription into the manifest.

- **Fix:** `tools/keygen.mjs --key-id … --out keys.json [--manifest
  manifest.json]` — writes the 0600 key file (refuses overwrite),
  inserts the public half into the manifest, never puts private
  material in it. Tests: `tools/keygen.test.mjs` (3 checks, CI).
  Simulation step 1 uses it (0.16s).

### 5. `pricing.fixed_amount` rejected by the compiler, allowed by the capability schema (FIXED)

First pricing attempt was a fixed base price. Compiler:
`unknown pricing field fixed_amount is price-bearing` (exit 1) — even
though `schemas/capability.schema.json` defines `fixed_amount`. The
manifest schema omitted it too. A fixed-price partner could only state
its price in `pricing.notes` prose. (BrightNest ultimately prices by
formula, so `model:"quoted"` is correct here; the rejection was still
a schema/compiler contradiction.)

- **Fix:** compiler + manifest schema accept `fixed_amount` with
  `model:"fixed"`, money-shape and currency-match validation; it is
  inside the capability semantics hash, so a price change changes
  `capability_hash`. Regression tests in the compiler suite.

### 6. No shared Core server library — every partner re-implements approve/execute (OPEN, biggest remaining)

The pilot server is ~450 lines, most of it approval/payment/idempotency
verification adapted from `examples/core-independent/server.mjs`.
Manifest-driven discovery/capability/OpenAPI came free from the
compiler, but the consent-bearing checks are copy-paste territory —
exactly where a partner must not improvise. L4 (cancel/dispute/status/
events) means copying from the 5.5k-line seller or 2.7k-line
appointments server. A small importable Core server kit (handlers +
verification, partner supplies quote/pricing logic) is the highest-
leverage next build; not attempted in this loop to avoid a rushed
abstraction over three divergent servers.

### 7. No starter-manifest generator (PARTIALLY FIXED)

The manifest was hand-authored (~6 KB JSON) by copying the Northwind/
Maren examples and reading `docs/MANIFEST.md` + schemas. Easy to miss
required-but-unobvious fields (`updated_at` for determinism, key
validity windows, `error_codes` you can actually emit). The pilot
manifest + README now serve as a copyable template and keygen removes
the key step, but `init`-style scaffolding (domain/legal-name/
capability prompts → valid manifest) does not exist yet.

### 8. Static-hosting partner still signs discovery by hand (OPEN)

Compiled discovery carries an `UNSIGNED-…` placeholder; the pilot
server signs at boot. A partner publishing static bindings plus a
separate actions API has no `sign-discovery` CLI and must implement
canonical-JSON signing themselves to replace the placeholder.

### 9. Smaller sharp edges (OPEN, noted)

- **Consent timing semantics:** the service address travels in quote
  `parameters` before approval records consent to `service.address`.
  The approval preview discloses it, but "data shared" is arguably
  already shared at quote time. Spec should state whether quote-stage
  parameters are consented by submission or need a pre-quote consent
  step for raw personal data.
- **Price formula is prose:** `pricing.notes` carries the rate card;
  only the signed quote is machine-readable. Fine for `quoted`, but a
  machine-readable rate table would let agents estimate before quoting.
- **Validator/inspector capability choice:** validator quotes the
  first `reserve` capability, inspector the first with `example_input`.
  Multi-capability partners cannot steer either tool (no
  `--capability` on the validator).
- **`starts_at` special-casing:** both tools randomize a future
  `starts_at` in `example_input`; other time/capacity-sensitive fields
  will collide on repeated runs.
- **SDKs not on npm/PyPI** (known adoption blocker #1): simulation
  imports the SDK by relative path, like the quickstart.
- **Localhost vs canonical https:** discovery endpoints are https URLs
  on the partner domain; validator/inspector map pathnames onto the
  local base. Works, but is implicit — a partner debugging endpoint
  mismatches gets no hint.

## What worked well

- Inspector dry-run on first try, exact approval preview including
  data-shared line (0.27s).
- Manifest → six bindings deterministic and fast (0.12s); served
  `capability_hash` equals the compiled hash, so manifest/bindings/
  discovery/quote cannot drift (asserted in simulation).
- Error taxonomy made the capacity refusal (`merchant-agent-protocol.capacity.
  slot_unavailable`) and consent refusal self-explanatory.
- Validator L3 boundary is honest: 25/31 with L4 gaps declared, not
  faked.

## Fixes landed this loop

| Fix | Files | Tests |
|---|---|---|
| Discovery fields pass through compiler + manifest schema; scopes derivation | `tools/compile_manifest.mjs`, `schemas/manifest.schema.json` | compiler 26 |
| `pricing.fixed_amount` authorable, validated, hash-bound | same | compiler 26 |
| Validator: any-extension `example_input`, required-field consent, no crash on failed quote | `conformance/validate.mjs`, `kit/SKILL.md`, `kit/checklist.md` | pilot 13, core-independent L3 25/31 |
| SDK consent defaults = quote required fields | `sdk/typescript/src/client.ts`, `sdk/python/.../client.py` | TS 94, Python 171, pilot 13 |
| First-key helper | `tools/keygen.mjs` (+ test), `docs/MANIFEST.md` | keygen 3 |
| Pilot partner + simulation, CI-wired | `examples/pilot-partner/`, `.github/workflows/ci.yml` | pilot 13 |

No push, no outreach, no real partner: this was a local simulation
against a fictional business, per Draft 0.1 / zero-adopter status.
