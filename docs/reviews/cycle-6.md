> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial + adoption review — cycle 6 (loop 6)

Date: 2026-12-20. Prompt: Jing — "keep iterating, far from success;
consider how successful MCP is and how widely it's adopted."
Inputs: `docs/ITERATION-BASIS.md`, cycles 1–5, brief. Note: basis
proposed loop 6 = Gate A/hygiene; Jing redirected to adoption. Gate A
blockers remain open and are re-ranked below, not forgotten.

## Why MCP won (the comparison that matters)

MCP did not win on spec elegance. It won on distribution mechanics:

1. **A host people already used shipped it day one** (Claude Desktop,
   Nov 2024), then rival hosts adopted the same surface (OpenAI,
   VS Code, Cursor…). N×M collapsed to N+M only because both sides
   actually showed up.
2. **Pre-built servers for real systems** at launch (Drive, Slack,
   GitHub, Postgres…) — immediate utility, not a demo business.
3. **SDKs in the two languages developers reach for**, published,
   `pip install` / `npm install`, with a 5-minute server quickstart.
4. **An inspector** to poke at a server, see tools, call them, debug —
   the adoption funnel's debugging step.
5. **A registry + community server list** — discovery of what exists.
6. **Spec minimalism**: tools/resources/prompts, JSON-RPC, two
   transports. A weekend implementation is plausible; semantics are
   deliberately left to servers.
7. **Neutral governance** eventually (AAIF/Linux Foundation, Dec 2025)
   — after adoption, not before. Governance followed traction.
8. **Local-first, zero-auth start**: stdio subprocess, no OAuth, no
   keys, no money, no liability. The first success is free and safe.

## BAP against that list — ranked adoption blockers

### P0 — no distribution surface at all
1. **No host.** No personal-agent platform speaks BAP (Muse included,
   honestly stated). MCP's #1 factor is entirely absent and cannot be
   coded around; it is a partnership/standards outcome (Poppy/A2A
   bindings are the hedge — a business reachable via Poppy/A2A/MCP
   bindings is reachable by hosts that exist). Every loop that adds
   BAP-only surface without binding/host progress is polishing a door
   nobody walks through.
2. **SDKs unpublished.** `npm install @business-agent-protocol/sdk`
   fails; PyPI likewise. Relative-path imports in examples are the
   tell. Publishing needs Jing's npm/PyPI accounts + a compiled `dist/`
   (TS ships raw `.ts`, Node ≥22.6 only — excludes most production
   Node). Until then there is no 5-minute path for an outside
   developer, only for a repo cloner.
3. **No real business, no real utility.** Reference = fictional
   studio; seller = fictional ceramics. MCP launched against GitHub/
   Slack/Postgres. BAP's equivalent is one vertical-SaaS design
   partner's sandbox — blocked on hygiene/Gate decisions + outreach
   approval, not code.
4. **First success is expensive and scary.** MCP: local subprocess,
   read a file. BAP: keys, canonicalization, signed quotes, approval
   UX, payment authorization, liability defaults, conformance levels.
   The contract layer is inherently heavier — which is why the
   inspector/quickstart/gateway paths must carry the first five
   minutes, and why "implement the protocol" must never be the
   small-business pitch.

### P1 — funnel gaps (fixable in-repo; top ones fixed this cycle)
5. **No inspector/debugger** — fixed: `tools/bap.mjs`
   (discover/capabilities/quote/dry-run, verified approval preview,
   `--json`, deliberately no approve command). 14/14.
6. **Quickstart unverified / demo-only** — fixed:
   `examples/quickstart/` (~40-line agent + README), verified timed
   in CI (`verify.mjs`, 3/3, ~1s). Quickstarts rot; CI is the cure.
7. **SDK ergonomics**: approval rendering + money formatting +
   simulated payment were reinvented per consumer — fixed:
   `approvalPreview`/`formatMoney`/`simulatedPaymentAuthorization`
   (TS) and Python parity. TS 76/76, Python 78/78.
8. **Registry is a prototype with nothing in it.** MCP registry value
   = listings. BAP registry needs seeded, honest listings (reference/
   seller/gateway tenants labelled as examples) and a submission path;
   empty registry signals dead ecosystem.
9. **Spec surface vs minimalism.** ~4,000 lines of spec across 14
   files vs MCP's small core. Mitigation is layering, not deletion:
   a named "BAP Core Profile" (discovery + capabilities + lifecycle +
   canonicalization) as the weekend-implementation target, everything
   else (grants, subscriptions, mandates, multiparty) explicitly
   extension-tier. Not done this cycle; proposed loop 7.
10. **Examples teach one vertical.** Appointments profile has no
    reference server; retail seller is the only runnable business
    besides reference. MCP had many servers; BAP needs the
    appointments server (basis loop 7) more than more spec.

### P2 — later / decision-bound
11. Community surface (Discussions/Discord, server/business directory,
    conformance badge program) — premature before Gate A/hygiene.
12. Governance depth — MCP donated *after* traction; BAP governance
    docs ahead of adopters is fine, institution-building is not the
    bottleneck.
13. Naming/framing ("protocol" invites MCP comparison BAP loses on
    distribution; "profile/kit" per brief) — Jing decision, carried.

## Fixed this cycle
- `tools/bap.mjs` inspector CLI + `tools/bap.test.mjs` 14/14, CI.
- `examples/quickstart/` agent + README + `verify.mjs` 3/3 timed, CI.
- SDK helpers both languages + tests (TS 70→76, Python 74→78).
- README/SDK READMEs point at inspector + quickstart.

## Verification
Inspector 14/14, quickstart 3/3 (~1.0s), TS SDK 76/76, Python SDK
78/78. (Full sweep: see parent report; CI steps added for inspector +
quickstart.)

## Gates / verdict
Gate A–D unchanged: NOT passed. Adoption verdict: BAP is a hardened
contract layer with, as of this cycle, a working top-of-funnel
(inspector + verified quickstart) and still no distribution (no host,
unpublished SDKs, no real business). Next progress unit is
distribution, in order: publish SDKs (Jing accounts), seed registry
honestly, appointments reference server, core-profile minimalism,
then design-partner sandbox. More same-author hardening without
distribution progress is the failure mode Jing named.
