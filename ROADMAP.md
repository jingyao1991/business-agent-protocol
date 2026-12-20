# Business Agent Protocol — Synthesis & Roadmap (2026-12-19; status notes 2026-12-20)

> Status 2026-12-20: Draft 0.1, zero adopters, zero independent
> implementations, simulated payments only. Items 1-4 below largely
> exist as prototypes/self-tested code; item 5 (design partners) has
> not happened — nobody has been contacted. Test counts and upstream
> evidence: docs/CONFORMANCE-BY-BINDING.md. This roadmap is a dated
> synthesis, not a claim of adoption.

Research: research/pap-deep-dive.md, research/market-landscape.md, research/adoption-strategy.md

## Thesis
The agent stack is stratifying: MCP=tools, PAP=session/identity, UCP/ACP=retail
checkout, AP2=payment mandates, Visa=agent legitimacy. Nobody owns the general
business contract layer: typed capabilities, binding quotes, approval bound to
exact payload, signed receipts, modify/cancel/dispute lifecycle, liability
defaults, conformance. BAP aims at that layer, designed to interoperate over PAP/MCP/UCP/AP2
(PAP mapping is spec-only; no live Poppy session yet).

## Reality checks
- PAP: 102 design partners, ~16 actually serving poppy.json (2026-12-18 check);
  no reference implementation; approvals agent-asserted; roadmap #1 signed
  approvals/mandates, #2 payments — exactly BAP territory, so move fast and/or
  align formats (reuse AP2 mandates).
- Autonomous checkout <1% of purchases; reliability/contracts are the bottleneck.
- Winners donate to neutral foundations; governance credibility is table stakes.

## Wedge
Appointment/reservation businesses via vertical SaaS first (quote/hold/cancel/
receipt pain, simpler payments); local-services marketplaces second. Avoid
head-on retail checkout. First adopters = platform-shaped: vertical SaaS/SMB
platforms (one integration, thousands of businesses), plus agent builders.

## Build sequence
1. Public repo, Apache-2.0 (spec text intended CC-BY, not yet separately
   licensed), neutrality commitment.
2. Core schemas: capability, quote/commitment, approval/mandate, receipt,
   lifecycle events, dispute evidence bundle.
3. Reference implementations BOTH sides (business server, agent client),
   TS + Python SDKs, conformance validator + badges, end-to-end demo.
4. Adapters: PAP session/operations, MCP binding, AP2 mandates, ARD registry entry.
5. 5-10 implementing design partners; verified registry (anti-spam).
6. Community: GitHub Discussions, Discord, working groups, proposal process;
   2027 venues AGNTCon+MCPCon, LangChain Interrupt, AI Engineer World's Fair.
7. Foundation handoff when neutrality becomes the bottleneck.

## Risks
Platform absorption (PAP roadmap, UCP vertical councils), chicken-and-egg,
liability ambiguity, spec-only death, registry spam, sponsor-surface pivots.
