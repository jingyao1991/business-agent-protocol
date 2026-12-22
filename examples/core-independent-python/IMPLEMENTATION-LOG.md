# Implementation log — independent Core implementation #2 (Python)

Clean-room rules followed: read only `spec/CORE-PROFILE.md`,
`schemas/*.json`, `conformance/vectors/*.json`; ran the validator CLI
(`--help`, then `--require L3`, plus one `--json` run) without reading its
source; did not read `reference/`, `examples/core-independent/`, `sdk/`,
`adapters/`. No spec edits.

## Timeline / effort (2026-12-20, UTC)

| Time | Step |
|---|---|
| 23:35:42 | Start; listed allowed inputs; validator `--help` (usage line only) |
| 23:35–23:36 | Read CORE-PROFILE.md in full; discovery/capability/quote/approval/receipt/error schemas; `common.schema.json` `$defs`; vector case inventories (73 canonical, 18 signature) |
| 23:36 | Wrote `server.py` (~700 lines incl. pure-Python Ed25519 + JCS-subset canonicalizer) and `test_server.py` |
| ~23:36:53 | Self-tests green first run (8 tests, 0.75 s): all canonical vectors, spec hash vector, Ed25519 signature vectors, lifecycle, adversarial |
| ~23:36:53 | Validator `--require L3`: **L3 achieved, 25/31, exit 0** — first run, no fix iterations needed |
| 23:37:04 | Fresh-server re-run with `--json`: L3, 25/31, exit 0 (repeatable) |
| 23:37+ | README + this log |

Wall-clock ≈ 2 minutes of agent execution. This says nothing about the
profile's human "weekend" estimate (§12): the implementer is an AI writing
from a very detailed profile, and the validator's L1–L3 surface (25 checks)
is far shallower than the profile's own checklist — most adversarial
behavior below is self-tested only, not validator-verified.

## What the profile made easy

- §2 endpoint table + §5.2 approval verification list + §7 error table are
  close to a build spec; the capability-hash projection field list (§4)
  and projection construction rule (omit absent, never null) removed the
  usual hash-binding guesswork.
- Sandbox rule (§3: fake domain, https advertised, loopback served,
  tooling rewrites origins) worked exactly as written.
- `example_input` reference extension meant the validator could quote
  without parameter guessing; approval agent-key extension shape (§5.2) is
  specified closed, so signature verification interop worked first try.
- Canonical test vector + 73-case artifact: canonicalizer verified before
  anything was built on it, as §6 instructs.

## Ambiguities / gaps (spec feedback; none blocked L3)

1. **Unpinned error codes.** §7 pins many, but these situations have no
   named code and I invented within-taxonomy names a peer cannot predict:
   invalid capability parameters (`merchant-agent-protocol.validation.invalid_parameters`),
   generic approval shape failures (`invalid_approval`), unknown approval
   at execute (`unknown_approval`), stale/future `approved_at` (mapped to
   `approval_expired`/`invalid_approval`), missing agent signing key
   (mapped to `invalid_signature`), missing `payment_authorization`
   (mapped to `payment_authorization_invalid`), `valid_until` beyond
   approval/quote expiry (mapped to `binding_mismatch`). Interop tests
   that assert exact codes will diverge here.
2. **HTTP status mapping is exemplary, not normative** ("e.g. 400…403…
   404…409…410"). I chose: unknown capability 404, cap/hash/signature
   403, replay/already-recorded/idempotency-reuse 409, expired 410.
   Another conformant server could choose differently.
3. **Sandbox payment token format is unspecified, and §5.4 pulls both
   ways**: the validator "executes with a test payment authorization and
   expects a completed receipt", yet test instruments must be gated and
   arbitrary opaque tokens refused. Nothing says what a test token looks
   like. I accept tokens containing `test`/`sandbox` or prefixed `tok_`
   on this sandbox capability — a heuristic a real business cannot derive
   from the text. A named test-token convention (e.g. `tok_test_…`) in
   the profile would close this.
4. **Exact-approval resubmission**: §5.2 says `approval_id` not previously
   recorded / `nonce` unseen (refuse) and one-live-approval-per-quote
   (refuse second *distinct*), but a byte-identical approve retry after a
   dropped connection is neither clearly replay-refused nor
   idempotently returned. I refuse with `approval_replay`. Unknown-outcome
   guidance (§5.3) covers execute, not approve.
5. **`business` equality**: approval/payment `business` must "match" the
   quote, but `business_ref` has optional `legal_name` — domain-only or
   whole-object equality? I require domain equal and legal_name equal
   *if present*. Same question for `payer.platform` (I ignore it).
6. **`signer` self_asserted validation depth**: schema requires
   `authority/platform_domain/key_id/algorithm`, profile only says
   unresolvable claims fail closed. I check authority + key match but not
   `platform_domain` presence/plausibility vs `approver.platform`.
7. **Rate-limit value vs validator volume**: declared limits must be
   enforced as declared, but no guidance on headroom for conformance
   runs; I declared 300/min (a guess). A validator that floods to test
   429 must exceed whatever is declared — interplay unspecified.
8. **Validator probes unadvertised L4 surface**: it reported FAILs for
   events/dispute/cancel that discovery never advertised (declared as
   graceful gaps). Harmless at `--require L3`, but it means the report
   shows failures for correctly-unadvertised features; a Core-profile
   mode (profile §13 open question) would report this more honestly.
9. **Idempotency payload identity**: "same key + same payload" — payload
   defined as `{quote_id, approval_id}` here; envelope is lenient, so do
   extra envelope fields make it a different payload? Unspecified.
   Likewise idempotency scope `(business, capability, key)` when the
   quote (hence capability) is unknown but the key exists: I return
   reuse-conflict before unknown-quote.
10. **Check ordering** when several violations coincide (e.g. wrong hash
    *and* bad signature; expired quote *and* replayed nonce) is
    unspecified; I do semantic checks before signature so specific
    consent codes surface. A peer asserting one code could see another.
11. **Integral floats in parameters** (`quantity: 1.0`, `1e3`): canonical
    vectors accept them as integers; JSON-Schema `integer` also accepts.
    I normalize to int in the echoed quote parameters — the profile
    doesn't say whether echo must be byte-identical to the request value.
12. **Duplicate JSON keys** are last-wins per the vector file — noted as
    parser behavior, but for signed approvals that means the signed
    canonical form is over the parsed object, not the wire bytes; worth
    an explicit statement in the profile (it is only in vectors).
13. **`payment_authorization.purpose`/`provider`** values are not
    validated beyond presence (purpose enum exists in schema; profile
    doesn't say a mismatched purpose, e.g. `deposit` on a full-payment
    quote, must be refused). I accept any schema-enum-or-not value.
14. **Discovery/key freshness bounds**: no max age for `updated_at`, no
    minimum quote TTL or hold duration, no bound on `valid_until`
    horizon. I chose 10-minute quotes, 1-year key.
15. **Stdlib-only constraint vs §6 advice**: profile says use an existing
    JCS/Ed25519 implementation, don't hand-roll; Python stdlib has
    neither, so this example hand-rolls both (verified against vectors).
    Fine for a sandbox, but the profile could name a minimum bar for
    hand-rolled crypto (constant-time etc.) — pure-Python Ed25519 here
    is not side-channel hardened.

## Validator result (verbatim summary)

```
25/31 checks passed — level achieved: L3 (required: L3), exit 0
L1 9/9, L2 9/9, L3 7/7; L4 0/6 (events, dispute evidence, cancel —
extension-tier, declared in graceful_gaps, not advertised)
```
Run twice on fresh servers (ports 8791/8792), identical result.
