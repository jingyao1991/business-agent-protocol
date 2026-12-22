> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Cycle 9 review — independent-implementation test (2026-12-20)

## Question

Loop 7 named a minimal Core Profile and estimated 19–37h to implement,
explicitly unvalidated. Loop 9 tests the only claim that matters for
adoption: can a fresh implementer, given **only**
`spec/CORE-PROFILE.md` + `schemas/` + conformance vectors/README,
build a conforming Core business without reading any existing
implementation?

## Method

A fresh subagent under strict isolation: allowed CORE-PROFILE, schemas,
`conformance/vectors/*.json`, `conformance/README.md`; forbidden all
implementation code (reference/examples/sdk/adapters/gateway/registry/
tools), other spec docs, docs/, git history, and the validator's source
(running it was allowed). One blemish, logged by the implementer: an
initial `ls examples/` printed filenames before isolation was caught;
no contents were read. Contemporaneous log:
`examples/core-independent/IMPLEMENTATION-LOG.md`.

## Result: pass, first attempt

- `examples/core-independent/` — zero-dep Node server, one fixed-price
  capability (`shop.order_widget`), signed discovery, capability-hash
  binding, full §5.2 approval verification, payment-binding floor,
  idempotency, must-ignore, taxonomy errors, transport floor.
- Validator `--require L3`: **25/31, level L3, exit 0, first attempt,
  zero fix iterations** (re-verified by the cycle author). All L1/L2/L3
  checks pass; the 6 FAILs are exactly the L4 extension-tier surface
  CORE-PROFILE §9 defers (status+events, replay, dispute, cancel ×3).
- Self-test **15/15**, including canonical vectors **73/73** with a
  hand-rolled canonicalizer.
- Time ~2 min wall clock for an LLM implementer — **not comparable** to
  the §12 human estimate, which remains unvalidated. The effort shape
  matched §12: canonicalization + approval verification were the bulk.

Honest scope: this is an in-repo, same-project test build by an AI
agent, **not** an unaffiliated independent implementation and not an
adopter. It evidences spec implementability; it does not move the
zero-adopter fact or Gate B/D independent-implementation blockers,
which require unaffiliated implementers. L3 pass also ≠ full Core
checklist: the validator does not probe cap-equality, over-collection,
replay variants, or rate limits (adversarial harness not run against
it; it expects cancel, beyond Core).

## Spec gaps found — all fixed this cycle

Ranked by the implementer; fixes landed in `spec/CORE-PROFILE.md`
unless noted:

1. **`agent_signing_key` shape undefined** — §5.2 said "validated
   closed" with no fields; the approval path depended on an
   undocumented structure. Now specified exactly:
   `{key_id, algorithm, public_key, status?}`, closed, Ed25519 for Core.
2. **HTTPS/domain-match vs localhost validator** undocumented. Now:
   sandbox declares a fake domain, advertises https endpoints, serves
   same paths on loopback; tooling origin-rewrite is a sandbox
   affordance, never production behavior. `conformance_level` in
   sandbox = declared target until §10 claim.
3. **§6 test vector unusable from profile alone** (input lived in
   CANONICALIZATION.md). Input fragment now inline; vectors-file
   `reject-nan`/`reject-infinity` parse-failure semantics noted.
4. **Capability-hash projection, absent optionals** unstated. Now:
   include only present fields, never null/default; hash what you serve.
5. **~10 error-code names missing.** Added to §7 table:
   `bap.consent.invalid_signature`,
   `bap.consent.delegated_approval_not_supported`,
   `bap.validation.malformed_json`, `bap.validation.request_too_large`
   (413), `bap.policy.cross_origin_forbidden`,
   `bap.validation.unknown_route`.
6. **Success statuses unspecified.** Now: `200` + bare object for
   quote/approval/receipt, no wrapper, no 201.
7. **One-live-approval-per-quote absent from §5.2.** Now stated,
   including re-approval after approval expiry.
8. **Request-envelope closedness unspecified.** Now: envelopes lenient
   (ignore unknown fields), commitment objects inside closed/strict.
9. **`pricing.fixed_amount` per-unit vs per-order unstated.** Now:
   unit of sale per title/input_schema, `pricing.notes` must disambiguate
   when quantity is an input; quote price/line_items authoritative.
10. **`conformance_level` chicken-and-egg** — covered by fix 2.
11. **conformance/README drift** — "27 checks" → 31; L4 list now
    includes event replay. Fixed in `conformance/README.md`.
12. **`BAP-Extensions` grammar undefined.** Now: comma-separated
    `reverse-domain-id[;required]`, no version parameter in 0.1.
13. **Sandbox payment acceptance ungated.** Now: test instruments
    succeed only on sandbox capability/test mode; production must not
    accept arbitrary opaque tokens.
14. **Transport numbers missing.** Now: 256 KiB body cap → 413,
    rate limits keyed per source IP minimum.

What needed no fix: schemas carried most semantics; §5.2 checklist was
directly implementable; validator L1–L3 matched profile claims exactly.

## Claims audit update

- No certification/production-ready/live-payment overclaims found in
  README, llms.txt, spec/, docs/, registry/SDK/example READMEs
  (grep audit 2026-12-20; hits were negations, plans, or other
  protocols' partners).
- **Stale count fixed:** README "live responses validated 38/38" →
  **40/40**, verified by running `tools/validate_live.py` against the
  reference server 2026-12-20.
- **Independent-implementation wording qualified** everywhere
  (README, llms.txt, KNOWN-ISSUES, CORE-PROFILE): "zero **unaffiliated**
  independent implementations", with the spec-only test build disclosed
  as implementability evidence, not an adopter.
- **Open tension, not silently resolved:** README publicly says
  "seeking design partners" while Gates A/B are NOT passed and nobody
  has been contacted. Recruiting inbound criticism is arguably fine
  pre-Gate-B; claiming Gate B is not. Jing's call whether README
  wording should carry the gate qualifier.
- Validator "shares no code with the reference server" re-checked:
  `conformance/validate.mjs` imports only `node:crypto` (plus node
  builtins) — claim stands.

## Wiring

CI step added: independent example self-test (15/15) + validator
`--require L3` against it, so the spec-only build cannot silently rot
against future spec/validator changes. Note the asymmetry this creates
and why it is honest: if a future spec change breaks this server, CI
fails — that is the point; fixing it by reading the reference would
destroy the evidence, so fixes must come from the spec text.

## Gates

A–D still **NOT passed**. Gate B's "no independent implementation"
blocker is narrowed (implementability evidenced in-repo) but not
closed (needs unaffiliated implementer/external review). Next units
unchanged: Jing publishes SDKs, hygiene decision, unaffiliated
implementation or external review, design-partner sandbox
conversations after gates/Jing's call.

## Files changed (loop 9)

`examples/core-independent/{server.mjs,test.mjs,README.md,package.json,IMPLEMENTATION-LOG.md}`,
`spec/CORE-PROFILE.md`, `conformance/README.md`,
`.github/workflows/ci.yml`, `README.md`, `llms.txt`,
`docs/KNOWN-ISSUES.md`, `docs/ITERATION-BASIS.md`,
`docs/reviews/cycle-9.md`. No push (parent handles).
