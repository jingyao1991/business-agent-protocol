# Implementation log — independent Core Profile build

Isolation: read only `spec/CORE-PROFILE.md`, `schemas/{discovery,capability,quote,approval,receipt,error,common}.schema.json`,
`schemas/README.md`, `conformance/vectors/canonical.json` (spot-checked),
`conformance/README.md`. Ran `conformance/validate.mjs` without reading it.
No reference/examples/sdk/adapters/gateway/registry/tools/other-spec/docs content read.
**Isolation blemish:** my first `ls examples/` printed filenames (no contents) before I
caught myself. Nothing was opened; filenames alone informed nothing below.

## Timeline (UTC, `date -Iseconds` at each step)

| Phase | Wall clock |
|---|---|
| Start / reading spec+schemas+READMEs | 23:01:15 → ~23:01:45 |
| Writing server.mjs (one pass, no iteration) | → ~23:02:10 |
| test.mjs: 1 failure (my test harness, see below), fix, 15/15 pass | 23:02:19 |
| Validator `--require L3`: **pass first attempt**, exit 0 | 23:02:24 |
| Validator re-run `--json` (repeatability), schema-validity spot check | 23:02:27–23:02:35 |
| README/package/log writing | → end (below) |

Total elapsed ≈ 2 minutes of wall clock for an LLM implementer with the schemas
summarized programmatically; not comparable to the §12 human weekend estimate,
but the *shape* matched §12: canonicalization + approval verification were the
bulk of the code (~450 lines server), happy path was trivial, validator needed
zero fix iterations.

## Result

- `node test.mjs`: **15 passed, 0 failed**, incl. canonical vectors **73/73**.
- `node conformance/validate.mjs http://127.0.0.1:8791 --require L3`:
  **25/31 checks passed — level achieved: L3 (required: L3)**, exit 0.
  All L1 (9), L2 (9), L3 (7) checks PASS. The 6 FAILs are exactly the L4
  extension-tier surface Core Profile §9 defers: status+events, event replay,
  dispute bundle, cancel, cancel idempotency, status-after-cancel.
- Live discovery/capability/quote/error payloads validate against the JSON
  Schemas (python jsonschema, local `$ref` store). Approval/receipt not
  schema-checked this way (only via validator + self-test) — tooling in
  `tools/` was out of isolation scope.

## Ranked gaps / ambiguities / guesses (severity = would it block or silently diverge)

1. **`agent_signing_key` extension shape is undefined in the allowed docs.**
   CORE-PROFILE §5.2 names `extensions["io.github.jingyao1991.merchant-agent-protocol.reference"].agent_signing_key`
   and says "validated closed", but no field list exists in CORE-PROFILE or the
   schemas (extensions are opaque `canonical_value`). Guessed
   `{key_id, algorithm, public_key}` by analogy with `signer_authority` /
   `principal_signing_key` in common.schema.json, and deliberately did *not*
   enforce closedness on extra fields inside it (spec says closed; being strict
   on a guessed shape risks rejecting every real agent). Validator accepted —
   either the guess is right or the validator's shape is a superset I tolerated.
   This is the single biggest spec-alone hole: the approval-verification path
   depends on an undocumented-in-profile structure.
2. **HTTPS endpoints + domain match vs localhost sandbox.** Schema forces
   `endpoints.*` to `^https://` and §3 requires `business.domain` = serving
   domain, yet the validator is run against `http://127.0.0.1:8791`. Guessed:
   advertise `https://core-independent.example.com/merchant-agent-protocol/...` and hope the
   validator rewrites origin→base-url preserving path. It worked, but neither
   CORE-PROFILE nor conformance/README states this rewriting rule, nor what
   domain a sandbox should declare. A human implementer could burn an hour here.
3. **The §6 "prove this first" test vector is unusable from the profile alone:**
   the expected hash `0e1e89…` is given but the input fragment lives in
   CANONICALIZATION.md. §6 also says "do not hand-roll… use the repo
   SDKs/reference" — i.e. CORE-PROFILE explicitly is *not* self-contained for
   its most failure-prone piece. The vectors file (73 cases) rescued this;
   hand-rolled canonicalizer passed 73/73. Note vectors `reject-nan` /
   `reject-infinity` have `input_json` that `JSON.parse` itself rejects, so a
   runner must special-case parse failure as canonicalization rejection
   (my test harness initially crashed on this — test bug, not spec bug).
4. **Capability-hash projection with absent fields.** §4 lists 16 projection
   fields incl. optional `deprecated`, `deprecation_date`, `vertical_profiles`,
   `scopes`, `error_codes`; whether absent optionals are omitted, nulled, or
   defaulted is unstated. Dodged by emitting every projection field explicitly
   (except `deprecation_date`). Two honest implementers can produce different
   hashes for the same capability.
5. **Error-code names missing for ~10 situations I had to handle:** grant/
   mandate/delegate refusal, invalid approval signature, malformed/non-object
   JSON, oversized body, wrong content-type, cross-origin Origin, unknown
   route, malformed approver/approval. §7's table covers the lifecycle core;
   I invented in-category names (`merchant-agent-protocol.consent.delegated_approval_not_supported`,
   `merchant-agent-protocol.consent.invalid_signature`, `merchant-agent-protocol.validation.malformed_json`, …).
   Interop on these is guesswork; agents can't branch on them reliably.
6. **Success HTTP statuses unspecified** (quote/approve/execute 200 vs 201).
   Chose 200 everywhere; validator accepted. Also unspecified: approve returns
   the approval object bare (inferred from "return it").
7. **One-approval-per-quote rule absent from §5.2.** Nothing in CORE-PROFILE
   says a second distinct approval for the same quote must be refused, nor that
   re-approval after approval-expiry is allowed. I inferred both from
   conformance/README's adversarial/faults descriptions (which a Core-only
   implementer might not read) and implemented: live approval blocks, expired
   approval permits re-approval.
8. **Request-envelope closedness unspecified** for quote/execute bodies
   (`{capability_id, parameters}` / `{quote_id, approval_id, idempotency_key}`).
   §8 closes commitment *objects*; envelopes aren't mentioned. Chose lenient
   (ignore extra envelope fields, closed `parameters`, closed approval) —
   strictness here could break agents sending e.g. `protocol_version`.
9. **`pricing.fixed_amount` semantics** (per-unit vs whole-capability) unstated;
   assumed per-unit with `example_input.quantity=1` so both readings agree.
10. **`conformance_level` chicken-and-egg:** schema requires an L-value before
    any validator pass; §10.3 calls it a sandbox/target declaration. Set `L3`
    pre-pass, passed, kept. Fine, but the doc could say plainly "declare your
    target".
11. **conformance/README drift:** says "27 checks", validator runs 31; L4 list
    omits the event-replay check that actually runs. Also its usage example
    points at the reference server, useless under isolation / for adopters
    without the repo.
12. **`Merchant-Agent-Protocol-Extensions` header grammar** beyond "`;required`" undefined
    (separators, version syntax). Implemented a regex for `;required` → refuse.
13. **Sandbox payment acceptance criteria** undefined: §5.4 requires a test
    instrument to succeed but not what token/method/provider values count as
    test. Accepted any opaque non-PAN token — in production that would be a
    hole; the profile should warn that sandbox acceptance must be gated.
14. **Transport-floor numbers missing:** body-size limit (took 256 KiB from
    conformance/README adversarial section, not CORE-PROFILE), rate-limit
    granularity/keying, Origin-rejection code. Declared 600/min and enforced
    per-IP fixed window.
15. **Minor:** `data_required: [user.pseudonymous_id]` consent flow worked
    (validator consents declared required fields — assumed, not documented);
    approval `expires_at == quote.expires_at` and payment `valid_until ==
    expiry` accepted per "≤" wording; ephemeral signing key per boot (key
    persistence/rotation for sandbox unaddressed); discovery `updated_at`
    static per boot; receipt `outcome.details`/`references` shapes taken from
    schema only.

## What was *not* ambiguous

Schemas are excellent: required sets, enums, patterns, and descriptions
(cap-equality, single-use, token-only, hash binding) carried most of the
semantics. §5.2's verification checklist is complete enough to implement
directly. Canonicalization rules in §6 + vectors were sufficient. The
validator's L1–L3 checks matched CORE-PROFILE's claims exactly, and its
wrong-hash / missing-idempotency-key probes behaved as documented.

## Caveat on "pass"

L3 validator pass ≠ full Core checklist: it does not probe cap-equality,
data over-collection, replay variants, unknown-critical-field, rate limits,
or Origin rejection (those live in the adversarial harness, which I did not
run — it attacks with cancel expectations beyond Core scope, and running it
was not in the task). My self-test covers some; the rest is implemented but
only self-attested.
