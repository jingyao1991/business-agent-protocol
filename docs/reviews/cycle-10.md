> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial + convergence review — cycle 10 (loop 10)

Date: 2026-12-20. Inputs: `docs/ITERATION-BASIS.md` (loops 6–10),
`docs/reviews/cycle-6.md` … `cycle-9.md`, `docs/KNOWN-ISSUES.md`,
brief. Jing's redirect that opened this arc: "keep iterating, far from
the success; consider how successful MCP is and how widely it's
adopted." Loop 10 converges loops 6–9, re-scores the MCP gap, defines
success measurably, and re-bases the next five loops (basis v2).

## What changed in loops 6–9

| Loop | Attack | Shipped | Evidence (dated 2026-12-20) |
|---|---|---|---|
| 6 | MCP adoption mechanics | Inspector CLI `tools/bap.mjs` (discover/capabilities/quote/dry-run, verified approval preview, deliberately no approve command); verified 5-minute quickstart; SDK ergonomics helpers both languages | Inspector 14/14; quickstart 3/3 ~1s CI-timed; TS SDK 76/76, Python 78/78 |
| 7 | Spec minimalism, second vertical, publishability | Named Core Profile (selection, not dialect; 15-row extension-tier table; 19–37h estimate, unvalidated); appointments reference server (8 capabilities); SDK dist readiness + `docs/PUBLISHING.md` (not published) | Appointments 54/54, validator L4 31/31; `npm pack --dry-run` + `twine check` pass |
| 8 | Empty registry, partner first session, Gate A | Honest registry seeding (4 labelled reference entries, structurally never verified/badged, `known_adopters:0` dated); one-command sandbox; ES256/RS256 implemented + vectored; 73-case canonical vector artifact; known-issues published | Registry 85/85; sandbox 35/35 ~2.3s CI; signatures 17/17; canonical 73/73; full sweep 41/41 test steps |
| 9 | Can a stranger implement Core from the spec alone? | Spec-only independent build under isolation; 14 spec gaps found and fixed in CORE-PROFILE; claims audit | Validator **L3 first attempt** (25/31; 6 FAILs = deferred L4 surface); self-test 15/15; canonical 73/73 hand-rolled |

Net movement: the top of the adoption funnel now exists and is
CI-guarded (inspector → quickstart → sandbox → Core Profile →
spec-only build passing L3). Two of five Gate A items closed
(vectors, ES256/RS256), known-issues published. The binding
constraint did not move: **zero adopters, zero unaffiliated
implementations, no host, SDKs unpublished, nobody contacted.**

## MCP gap, re-scored (cycle 6 list)

1. **Host day one** — still absent. No personal-agent platform speaks
   BAP, Muse included. Unchanged P0; cannot be coded around.
2. **Pre-built servers for real systems** — still absent. Four
   fictional businesses (reference, seller, appointments, gateway
   tenants) + one spec-only test build. Utility is demonstrated, not
   real.
3. **Published SDKs** — readiness done (loop 7), publication not.
   `npm install` / `pip install` still fail for an outsider. This is
   now purely a Jing-account action; it is the cheapest distribution
   step available and it has not happened.
4. **Inspector** — done (loop 6), with one deliberate divergence:
   no approve command, because approval is the user's act, not a
   debugging convenience. Correct divergence; keep it.
5. **Registry with listings** — mechanics done, listings honest and
   empty of real businesses (loop 8). An honest empty registry beats
   a padded one, but it still signals no ecosystem.
6. **Spec minimalism** — mitigated, not solved. Core Profile is the
   weekend target and loop 9 evidences implementability, but the
   profile itself is ~830 lines and the human 19–37h estimate is
   still unvalidated by any human.
7. **Neutral governance** — docs ahead of traction, as MCP's was
   behind it. Not the bottleneck; do not invest further until
   adopters exist.
8. **Zero-auth first success** — narrowed: sandbox + quickstart make
   the first session one command and ~seconds, simulated payments,
   loopback. Still heavier than MCP's local subprocess, inherently:
   BAP's first success involves a binding quote and an approval.
   The funnel now carries that weight; it cannot remove it.

Score: 2 of 8 MCP factors present (inspector, funnel-carried first
success), 2 mechanics-ready-but-empty (SDKs, registry), 1 mitigated
(minimalism), 3 absent (host, real systems, governance traction).
Loops 6–9 built everything buildable in-repo. What remains is
distribution and external proof, which need Jing decisions and other
people.

## What "success" means (definition, anti-vanity)

Vanity metrics explicitly rejected: commits, lines of spec, test
counts, stars without implementations, listings we seeded ourselves.
Success is other people running this against real businesses. Tiers,
each measurable and dated:

- **Proof tier** (next): ≥1 unaffiliated implementation passing
  validator L3+ built without our code, **or** a deep external
  security/spec review with findings addressed; SDKs published to
  npm + PyPI under names Jing controls. Exit from "same-author
  artifact."
- **Traction tier**: 3–5 design partners running the sandbox against
  their own vertical (appointments/reservations first), ≥1 real
  business listing earned through the validator in the registry,
  ≥1 agent/host integration speaking a BAP binding (Poppy/A2A/MCP)
  end-to-end. Exit from "nobody uses it."
- **Standard tier** (Gate D): ≥2 independent implementations
  interoperating, ≥3 production design partners ≥90 days, live
  payments through a real rail under Gate C, multi-maintainer
  governance + patent policy, one exercised deprecation.
- **MCP-comparable tier** (the long arc Jing named): a host people
  already use ships BAP-binding support by default; rival hosts
  follow; registry listings are mostly real businesses we did not
  recruit one-by-one; the contract layer is boring infrastructure.
  This tier is a partnership/standards outcome, not an engineering
  milestone, and no loop plan should pretend otherwise.

Current position: below proof tier. Loops 11–15 are ranked to reach
proof, then traction; standard/MCP tiers are gated on those.

## Fixed this cycle

1. **Claims tension closed** (cycle 9 flag): README/llms.txt
   "seeking design partners" now carries the gate qualifier —
   "seeking criticism and (pre-Gate-B, sandbox-only) design-partner
   conversations; Gates A/B not yet passed; nobody has been
   contacted." Recruiting inbound criticism pre-Gate-B is honest;
   implying Gate B is passed would not be. Jing may still choose
   stronger/weaker wording (decision list).
2. **KNOWN-ISSUES #15 closed**: the validator's own canonicalizer is
   now checked against all 73 canonical vectors in CI
   (`conformance/canonical-vectors.mjs`, four implementations: TS
   SDK, reference, Python SDK, validator). Validator CLI entry is
   guarded so importing it does not start a run; independence claim
   preserved (checked against vectors, code not shared with
   servers). 73/73; validator still passes core-independent at L3
   (25/31) and usage error still exits 2.
3. **Basis v2**: `docs/ITERATION-BASIS.md` rewritten for loops
   11–15 (state after loops 6–10, MCP-gap score, success tiers,
   ranked loops with exit criteria, decisions) and rendered to
   `docs/ITERATION-BASIS.pdf` (verified text-extractable).

No other P0 was found that is fixable in-repo; the remaining P0s
(no host/adopters, unpublished SDKs, hygiene, live identity,
simulated payments) are decision- or external-party-bound, ranked
in basis v2 §4.

## Gates / verdict

Gate A–D still **NOT passed**. Gate A: vectors + ES256/RS256 +
known-issues + claims qualifier done; security-review pass, hygiene
decision, and CI-on-final-head remain. Gate B blocker narrowed by
loop 9 (implementability evidenced in-repo) but requires
unaffiliated implementation/external review + live identity.

Verdict: loops 6–9 did the right work in the right order — funnel,
minimal target, honest registry/sandbox, spec-only proof — and
loop 10's adversarial conclusion is that **another same-author loop
of the same kind would now be the failure mode**. The next unit of
progress is Jing's decisions (publish SDKs, hygiene, framing,
design-partner posture) executed, then external proof. Basis v2
ranks loops 11–15 accordingly, with distribution first.
