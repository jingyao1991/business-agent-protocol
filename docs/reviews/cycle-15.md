> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 15 (loop 15: convergence + 0.2 proposal)

Date: 2026-12-20. No push/contact/publish/tag (parent handles push;
publishing, outreach, and tagging are Jing decisions).
Scope: cycles 11–14 convergence, `docs/0.2-PROPOSAL.md`, shared Core
server kit (`kit/core.mjs`), iteration basis v3 (loops 16–20).

## Cycles 11–15 verdict

Loops 11–15 were distribution- and proof-first by design; what
actually landed was distribution *readiness* without distribution:

| Loop | Shipped | Evidence (2026-12-20) |
|---|---|---|
| 11 | Poppy live guest surface; MCP streamable HTTP; never-auto-approve on both | PAP 79/79, upstream offline validator 8/0/0/6 on live-generated poppy.json; MCP HTTP 57/57, stdio 35/35 |
| 12 | External-review packet + human-time study protocol; second spec-only build (Python) | Validator L3 25/31 first run, zero fix iterations; self-tests 8/8 |
| 13 | Live CIMD/Web Bot Auth resolver; shared ES256/RS256 verifier in registry/gateway/MCP/A2A; error-code registry | Resolver 34/34 (faked transport); parity 73/73; 197 codes CI-checked |
| 14 | Pilot pack (runbook/onboarding/demo/metrics/risk) + fictional simulation; 5 friction fixes | Pilot 13/13, simulate ~1s validator L3; compiler-passthrough and consent-widening holes found and closed in review |
| 15 | 0.2 proposal; shared Core kit; basis v3 | Kit 90/90; pilot refactored onto kit, still 13/13; registry checker 0 errors |

Every loop's adversarial verdict was the same sentence: binding
constraint unchanged. That is now five loops of evidence that the
constraint is not in-repo. **Success-tier re-score: still below proof
tier** (no unaffiliated implementation or external review; SDKs
unpublished). MCP-gap: inspector + funnel first success present;
SDK/registry mechanics ready but empty; Core minimalism mitigated;
host day-one, pre-built real-system servers, governance traction
absent — unchanged since cycle 10, because none of those move
without other people. Gates A–D: **all still NOT passed.**

## Shipped this loop

**0.2 proposal** (`docs/0.2-PROPOSAL.md`, 364 lines, proposal only —
no wire change): cut trigger is external evidence or a forcing
function, not in-repo tidiness; live money and multi-party explicitly
out (multi-party deferred in writing). Error alias convergence table
verified against `spec/error-registry.json` (197 codes): 7 clusters
collapse to survivors (cross-origin, malformed, too-large,
content-type, grant, stock, slot); 3 clusters deliberately not
collapsed (approval-reuse is over-merged — only
`approval_already_used` → `approval_replay`; internal-error pair is
rule-bound by outcome-known vs unknown; both `cap_mismatch` kept by
stage). Consent pinning: pinned explicit consent set, SDK
default-consent removed in 0.2 (fail-closed when a business adds a
field), narrow consent-by-submission for declared quote-stage fields
with retention cap, new sensitivity tier gating a pre-quote consent
step, signed rendering/consent record. Wire bundle: `signed_at` into
signed body, `protocol_version` required + header/body equality,
duplicate-key MUST-reject, validator test-mode via discovery
`environment` declaration, agent-key ES256/RS256 parity,
transport-binding doc. Skew matrix, CHANGELOG/deprecation plan,
tagging left to Jing.

**Shared Core kit** (`kit/core.mjs`, 347 lines zero-dep;
`kit/core.test.mjs` 90/90 incl. all 73 canonical vectors and a
~50-case approval matrix; `kit/README-core.md`): canonicalize, hash,
Ed25519 sign/verify, envelope/body/origin/rate-limit helpers, and
`verifyApproval` encapsulating the full consent floor in original
check order with wire-identical codes. Pilot-partner refactored onto
it: 426 → 271 lines, pilot tests still 13/13, simulation still
validator L3. Core-independent deliberately **not** refactored — its
value is spec-only independence evidence. Divergences found and
resolved stricter: kit enforces `strong_approval` (pilot lacked the
branch) and pilot now rejects cross-origin POSTs
(`403 bap.policy.origin_rejected`, browser-only change).

**Claims fixes**: ERROR-REGISTRY.md said 196 codes (197) and checker
"not yet wired into CI" (it is, ci.yml) — both corrected; checker
now 0 errors / 0 warnings over 1,449 occurrences. The 0.2 proposal's
proposed new code initially tripped the checker as an unregistered
emitted code — reworded, which is the checker working as designed.

## Adversarial findings / limits (ranked)

- **P0 unchanged:** zero adopters, zero unaffiliated implementations,
  no host, SDKs unpublished, payments simulated, nobody contacted.
  Loop 15 removes "every partner copy-pastes consent checks" and
  "0.2 is a vague intention" — it does not move proof tier or any
  gate. A sixth readiness loop without a Jing distribution decision
  would be the failure mode cycle 10 named, now with more evidence.
- **P1:** the kit is unpublished and importable only by relative
  path; its approval helper is Ed25519/self-asserted only, state is
  caller's in-memory problem, and `verifyApproval` trusts stored-quote
  shape (documented). It lowers partner copy-paste risk only once a
  partner exists or SDKs publish.
- **P1:** 0.2 proposal quality is untested against the people it
  breaks — alias survivors, consent pinning, and test-mode are
  same-author judgments. Cutting 0.2 before external evidence would
  spend the one cheap breaking change on guesses; the proposal says
  so, and that restraint is itself unvalidated.
- **P1 carried:** duplicate-key rejection (#9), validator test-mode
  (#7), reference/PAP ES256 parity residual (#8), quote-stage
  personal data before consent, resolver zero live evidence,
  all-interfaces bind in older examples (cycle-14 sweep not done).
- **P2:** source contradictions remain from the proposal's §6 list
  (dispute category omitted from ERROR-REGISTRY §1 / CORE-PROFILE §7
  category lists; `bap.dispute.evidence_incomplete` declared but
  never emitted; GRANTS freshness leaning on unauthenticated
  `signed_at`) — fixable in-repo, none gate-moving.

## Gates / next

Gates A–D still NOT passed. Basis v3 (`docs/ITERATION-BASIS.md` +
PDF) re-aims loops 16–20 at the only moves that change the score:
publish SDKs, get one unaffiliated implementation/review, run a real
host, pilot with real partners — each gated on a named Jing decision,
with in-repo fallback work explicitly labelled as fallback. Next
unit is a human decision, not another loop of readiness.
