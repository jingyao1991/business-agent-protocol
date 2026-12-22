> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 14 (loop 14: pilot readiness + simulation)

Date: 2026-12-20. No push/contact/publish (parent handles push).
Scope: `docs/pilot/*.md` (runbook, onboarding, demo, metrics,
risk/consent, simulation log), `examples/pilot-partner/`,
`tools/keygen.mjs`, and the loop-14 diffs (compiler discovery-field
passthrough + `pricing.fixed_amount`, validator `example_input`/
consent/no-crash, SDK consent defaults). Attacks were probed
empirically against the code, not just read.

## Claims vs gates — clean

The pilot pack is honest to a fault: every document states Draft
0.1, zero adopters, zero unaffiliated implementations, simulated
payments, nobody contacted, Gates A–D not passed, and that the pack
authorizes no outreach/pilot/registry listing. RUNBOOK Phase 1 makes
outreach a per-batch Jing decision with the Gate A position stated
in the invitation itself; Phase 2 L3 is explicitly "not a public
conformance claim"; METRICS rejects vanity metrics and requires
denominators + gate status on any external number; DEMO-SCRIPT
speaks the limits aloud and names same-author proof. README/SANDBOX
agree. **No claim found that outruns evidence.** The residual risk
is quotation out of context (the simulation's "~1s", "25/31 L3"),
addressed below.

## Findings (ranked)

- **P0 unchanged:** zero adopters/unaffiliated implementations, no
  host speaks BAP, SDKs unpublished, payments simulated, nobody
  contacted. Loop 14 is readiness + a fictional simulation; it
  moves no gate and no proof tier. Gate B's substance (real
  partners sandboxing) has not happened.
- **P1 FIXED — compiler passthrough smuggled consent/private fields
  into signed discovery.** `graceful_gaps`, `scopes_supported`,
  `conversation_policy`, `extensions_supported` were copied
  verbatim with only shallow shape checks, violating the compiler's
  own doctrine (unknown consent-bearing fields are rejected) and
  the schemas' `additionalProperties: false`. Probe: a manifest
  carrying `private_key_pem` and `approval_requirement: "none"`
  inside `graceful_gaps`/`scopes_supported`/`conversation_policy`
  (`auto_approve: true`), a `javascript:` graceful-gap alternative,
  an `http:` feedback endpoint, duplicate scope ids with
  conflicting risk hints (benign `read/none` + real
  `destructive/sensitive`), a malformed scope id, and
  `extensions_supported: [42, null, {private_key_pem}]` compiled
  cleanly into `business-agent.json`. Capability `scopes` (the
  derivation source) were not validated at all. Fix: whitelist-pick
  emission + full validation (unknown nested fields rejected,
  scope id/enums, duplicate/conflicting hints rejected, explicit
  top-level hints may not understate capability scopes,
  feedback endpoint https, alternative scheme https/tel/mailto or
  plain text, extensions `{id,version,required?}` reverse-domain,
  deduped); manifest schema `extensions_supported` tightened to the
  discovery shape. Regression test added; compiler 27/27, schemas
  22/22, all three in-repo manifests still compile. Residual: a
  business can still *claim* fabricated scopes/gaps in its own
  signed discovery — the compiler is an authoring tool, not a truth
  oracle; the claim is at least now schema-shaped and held to it.
- **P1 FIXED — Python SDK explicit empty consent was widened.**
  `data_fields_consented=[]` (caller consents to nothing) is falsy,
  so `data_fields_consented or required_fields` silently replaced
  it with every required field — the exact consent erosion the new
  default risks, in its purest form. TS (`??`) was correct. Fix:
  `is not None` check, dedupe in both SDKs, docstrings in both now
  state the default *is* consent, must be rendered first
  (`approvalPreview`/`approval_preview` list the fields), and that
  a business adding a required field widens the default with no
  integrator code change. Regression test (explicit `[]` refused
  by the business, not widened); Python 172/172, TS 94/94.
- **P1 (design, documented, not code-fixed) — SDK consent default
  is fail-open widening, defensible only with the preview.** Before
  loop 14, a business adding a required field (address, phone)
  made `approve()` fail closed until the integrator explicitly
  consented — a forcing function to notice. Now approval succeeds
  silently for any required field the business declares, including
  sensitive ones, *if* the integrator's surface doesn't render
  `data_required`. Mitigations that make this acceptable for
  Draft 0.1: the commitment hash binds `data_required`, the
  canonical preview lists every field, APPROVAL-UX §1.5 makes
  rendering mandatory, explicit lists (incl. `[]`) now always win,
  and businesses still refuse under-consent (pilot test asserts
  both directions). It remains a posture choice a design partner
  must consciously accept; pinning `dataFieldsConsented` is the
  strict option and is now documented as such.
- **P1 FIXED — keygen followed dangling symlinks and ate flags.**
  `existsSync` follows links, so `--out` as a dangling symlink
  wrote the private key to the link target (and chmod'ed it);
  check-then-write was also racy. `--key-id --out x` consumed the
  flag as the key id and wrote a key literally named `--out`;
  missing parent dir produced a raw stack trace; replacing a
  published `key_id` in the manifest was silent (rotation without
  overlap/revocation — and the pilot simulation depended on it to
  replace the template example key). Fix: `flag: "wx"`
  (O_CREAT|O_EXCL, refuses existing files and dangling symlinks),
  key-id pattern + flag-as-value usage errors, `--out` ≠
  `--manifest`, clean IO errors with recovery instructions if the
  manifest write fails after the key file exists, replacement of a
  published key_id refused unless explicit `--replace` (template/
  example keys; wired into simulate + pilot README), warning when
  the manifest ends up with multiple active keys. Tests 3→6.
  Residual: private key is unencrypted PEM (documented; secret
  manager is the answer), 1-year validity is hardcoded, and
  `--out` inside a repo is warned about only after writing.
- **P1 FIXED — pilot server bound all interfaces while logging
  loopback.** `server.listen(PORT)` exposes unauthenticated
  quote/approve/execute (and, with `BAP_KEY_FILE`, a real signing
  key) to the LAN; the log line claimed `127.0.0.1`. Now binds
  `127.0.0.1` unless `HOST` is set explicitly. Same pattern exists
  in older examples (seller/appointments/core-independent/
  reference/gateway) — out of loop-14 scope, worth a sweep.
  Also fixed: an executed booking double-counted crew capacity
  (unexpired quote + receipt), so one booking blocked both crews.
- **P1 open — quote-stage personal data precedes consent.** The
  pilot's central vertical sends the exact service address in
  quote `parameters` before any approval records consent to
  `service.address`; approval consent is partly retroactive
  (SIMULATION-LOG #9). Elevated into RISK-AND-CONSENT §3
  (minimise quote-stage data; open spec question). A real partner
  vertical may not be able to minimise — this needs a spec answer
  (consent-by-submission vs pre-quote consent step) before Phase 3
  fit claims, not after.
- **P1 open — validator still executes for real.** Loop 14 made
  the validator consent to required fields and stop crashing, but
  it still approves + executes against whatever base URL it is
  given with a test token; pointed at a production endpoint it
  would attempt a real booking (KNOWN-ISSUES #7 test-mode mandate,
  carried from cycle 13). Pilot docs correctly restrict it to test
  endpoints; the tool itself does not. `example_input` from any
  extension is fine (business-supplied parameters sent back to that
  business; array-shaped inputs now guarded), but a partner's
  example containing real-looking data would be transmitted.
- **P2 — simulation validity.** Same author wrote partner, server
  (adapted from `core-independent`), manifest (copied from
  examples), validator, and fixes, knowing validator internals;
  0.93–1.04s is scripted happy-path machine time excluding ~6 KB
  manifest + ~420-line server authoring and all reading. It found
  real friction (the five fixes are genuine), but it is not
  onboarding evidence and not time-to-L3 (partner-reported hours,
  unvalidated 19–37h Core estimate). SIMULATION-LOG now says so
  explicitly; pilot README's "honoured via the human fallback"
  corrected (the fallback URL is fictional). Biggest remaining
  onboarding gap is unchanged: no shared Core server kit, so every
  partner copy-pastes the consent-bearing approve/execute checks
  (log #6), and the pilot example itself is L3-only while RUNBOOK
  Phase 3 requires cancel/dispute evidence it cannot produce.
- **P2 — smaller:** pilot manifest declares 400-day retention for
  `service.address` (teaches partners long retention for a home
  address; RISK says delete at pilot exit — the example should
  model minimisation); unauthenticated quotes hold crew slots for
  15 min (trivial slot exhaustion, sandbox-acceptable, do not copy
  to production); receipt GET is unauthenticated by UUID;
  `graceful_gaps: {unsupported: []}` compiles but cannot pass
  validator L1 (no feedback route) — compiler/validator asymmetry
  remains, now at least not a smuggling vector; onboarding
  checklist still points at Northwind/Maren rather than the pilot
  manifest as the copyable template.

## Tests run

Compiler 27/27 (incl. new smuggling regression), keygen 6/6
(incl. symlink/flag/replace regressions), pilot-partner 13/13,
`simulate.mjs` 0.93s validator 25/31 L3, TS SDK 94/94, Python SDK
172/172 (incl. explicit-empty-consent regression), schemas 22/22.

## Gates / verdict

Gates A–D still NOT passed; zero adopters, nobody contacted. Loop
14 delivers honest pilot *readiness* and a friction-finding
simulation whose five fixes (compiler passthrough, validator
example/consent/crash, SDK consent defaults, keygen,
`fixed_amount`) are real — and this review found the passthrough
and consent-default fixes had themselves opened consent/safety
holes, now closed or explicitly documented. Nothing here
authorizes outreach: the next step is Jing's Phase 1 decision
(named batch, invitation text, Gate A posture, public-tree
hygiene) or parking the pack. Do not quote the simulation as
partner evidence in any of those decisions.
