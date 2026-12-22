> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 16 (hardening: Gate A remainder + top known issues)

Date: 2026-12-20. No contact/publish/post/tag. Scope per Jing:
0–30d promotion prep first (separate track), then hardening —
Gate A remainder, KNOWN-ISSUES top items: security-review pass,
duplicate-JSON-key rejection (#9), validator test-mode (#7),
agent-key ES256/RS256 parity (#8 residual), reference/PAP verifier
parity.

## Verdict first (honest non-movement)

This loop closed real in-repo holes and **did not move the binding
constraint**: zero adopters, zero unaffiliated implementations, no
host, SDKs unpublished, payments simulated, below proof tier,
Gates A–D all NOT passed. Gate A remainder is now claims audit +
public-tree hygiene decision + CI green on the exact final head —
two of those three are Jing decisions / push-time facts, not code.
Anyone reading cycle 16 as adoption progress is misreading it;
it is announce-readiness hardening, labelled fallback in basis v3.

## Shipped

1. **Duplicate JSON keys rejected (#9 closed).** Strict parsers
   (Node `identity/strict-json.mjs`, TS SDK, Python SDK, reference,
   validator, kit, core-independent ×2) reject duplicates at any
   depth, decoded-key comparison (`"a"` vs `"\u0061"` collide),
   before canonicalization/signature verification. Malformed JSON
   keeps its existing codes (parse precedence). Wire code
   `bap.validation.duplicate_keys` 400/retryable:false, registered
   as the 198th error code; foreign surfaces (MCP/A2A JSON-RPC,
   Poppy, registry, resolver) keep their shape and name the code.
   Canonical vectors: duplicate case flipped last-wins → reject,
   73 cases now 55 valid / 18 reject, runners strict-parse raw
   `input_json` per implementation. Strict-json 31/31.
   Not wired (deliberate): local operator files (key/state/manifest
   inputs), demo clients, harness webhook receivers — not
   counterparty wire documents.
2. **Validator/registry test-mode (#7 mechanism closed).** Signed
   discovery `environment: "test"|"production"` (optional in 0.1,
   absent/invalid = not test). Validator runs approve/execute/
   cancel/dispute probes only for loopback, signed test over HTTPS,
   or `--allow-production-probes=<exact-host>` (loud, recorded);
   otherwise read-only checks run, 14 mutating checks SKIP, level
   capped. Registry submit/reverify inherit the gate; override is
   operator-config only, submitter-supplied override tested ignored;
   badges record environment/mutating_probes. Prototypes default
   test, `NODE_ENV=production` without explicit `BAP_ENVIRONMENT`
   defaults production, invalid value fails startup. Adversarial
   harness external targets gated the same way. Validate.test
   24/24, registry 94/94. Honest limit: declaration is
   honesty-based; quote probes still mutate/hold (R4).
3. **Verifier + agent/principal-key parity (#8 closed).**
   `verifyWithSigningKey` (key_id AND algorithm binding, strict
   §2.1 encodings, DER/PSS/`none`/padded refused) in shared
   verifier; reference/PAP/seller/appointments/gateway/kit now
   verify ES256/RS256 business documents and agent/principal
   approvals/mandates/grants/subscriptions. Schema widened with
   per-algorithm key-length patterns. Signing stays Ed25519
   (RECOMMENDED) everywhere. Agent-key-parity 61/61, verify
   123/123, kit 106/106, PAP 83/83. Residual: spec-only
   core-independent examples Ed25519-only (flagged, not hidden);
   grant binding still keys on public_key alone (length-disjoint
   encodings make this safe today; explicit algorithm field is
   future work).
4. **Security-review pass (Gate A item, same-author).**
   `docs/SECURITY-REVIEW-2026-12-20.md`: threat-model-vs-code
   table; F1–F7 fixed (test-mode gate, sandbox token rename,
   validator arg parsing, registry child-env secret isolation,
   terminal-escape stripping, domain/host mismatch warning,
   malformed-path 400) plus integration fixes (adversarial gate,
   gateway admin-token constant-time compare). Residuals ranked:
   R2 registry/validator SSRF DNS guard, R3 sandbox-token
   server-side enforcement, R4 quote-probe mutation, R6
   authenticated-reads/signer-authority defaults, R7 Sybil
   buckets, R8 ephemeral defaults, R9 gateway-wide environment,
   R10 all-interfaces bind. **Not an external audit** — Gate A
   box checked as "review pass done", not "secure".

## Adversarial notes / what could still bite

- Duplicate rejection is a behaviour tightening shipped in 0.1
  (error code `introduced:"0.1"`): a hypothetical 0.1 producer
  emitting duplicates now gets 400s. With zero adopters that is
  the right trade; it is recorded here so it is not discovered
  later as silent breakage. Same for `environment`: additive
  optional field, but validator behaviour against undeclared
  remote endpoints changes from "probe" to "refuse mutating
  probes" — intended, and the override is exact-host only.
- Test-mode trust is declaration-based: a production business
  declaring `test` over HTTPS will be probed. Mitigation is
  reputational/conformance, stated in the review doc; do not
  oversell the gate as proof of sandboxing.
- Parity widened the verification surface: every new algorithm
  path is new attack surface, mitigated by reusing the 17
  signature vectors as agent keys + confusion/DER/PSS refusals
  on the same quote (quote unburned) in the parity suite.
- Concurrent-track editing (promotion prep + three hardening
  tracks in one tree) is itself a risk: counts in prose drift.
  This cycle updated KNOWN-ISSUES/ROBUSTNESS/BASIS/CANONICALIZATION/
  ERROR-REGISTRY/llms/kit README counts (198 codes, 55/18, kit
  106); promotion docs may still carry pre-cycle-16 counts —
  claims audit (Gate A remainder) must re-check them.

## Gates / tiers

A NOT passed (claims audit, hygiene decision, final-head CI).
B NOT passed (A + unaffiliated proof + live identity).
C/D not close. Below proof tier. Next unit remains Jing's
distribution decision (publish SDKs / hygiene / outreach batch),
not cycle 17 readiness.

## Verification

Full CI-step sweep run locally at integration: **52/52 steps pass**
(48 direct + 4 Python steps re-run with `python3`, this box has no
`python` alias; schemas 22/22, profiles 26/26, Python SDK 178/178,
interop 7/7). New suites wired into CI: strict-json,
agent-key-parity, validate.test.
