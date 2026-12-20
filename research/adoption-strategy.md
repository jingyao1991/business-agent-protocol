# Business Agent Protocol — Adoption & Growth Strategy Research
Date: 2026-12-19. Read-only research; no outreach performed.

## Executive takeaway
Every successful agent protocol so far won on distribution + running code +
neutral governance, in that order. MCP had Anthropic's client and pre-built
servers; A2A had Google + 50 launch partners; PAP had Meta's Muse checking
every site and Shopify auto-publishing for every merchant. An independent
protocol cannot out-distribute platforms. It wins by (1) occupying a layer the
platforms left open (business commitments: quote/approve/execute/receipt,
payments, disputes), (2) interoperating with PAP/MCP/UCP instead of competing,
(3) shipping reference implementations on BOTH sides plus a validator so
adoption costs an afternoon, and (4) recruiting platform-shaped first adopters
(vertical SaaS / SMB platforms) whose one integration brings thousands of
businesses, exactly as Shopify did for PAP.

## How the incumbents built adoption

### MCP (Anthropic, Nov 2024)
- Launched open-source with Python/TypeScript SDKs and pre-built servers
  (Drive, Slack, GitHub, Git, Postgres, Puppeteer); "USB-C for AI" framing.
- Competitor adoption was the inflection: OpenAI adopted MCP Mar 2025 across
  Agents SDK/Responses API/ChatGPT desktop.
- Official registry became the discovery surface; by Dec 2026 ~99k listings,
  SDK downloads >700M/month. Lesson: registry + SDKs in many languages beat
  spec prose; also unvetted registries create a security/vetting gap (hundreds
  of CVEs) — a conformance/badge tier is an opportunity.
- Governance: donated Dec 9, 2025 to Agentic AI Foundation (Linux Foundation),
  co-founded Anthropic/Block/OpenAI; SEP proposal process, working groups,
  contributor ladder, public Discord; MCP Dev Summit (now AGNTCon+MCPCon).
- Sources: https://www.landbase.com/blog/mcp-statistics ;
  http://agentscamp.com/guides/mcp/mcp-ecosystem-statistics ;
  https://mcp.directory/blog/mcp-foundation-linux-foundation-aaif-2026-explained

### A2A (Google, Apr 2025)
- Launched with 50+ named partners; donated to Linux Foundation within ~10
  weeks (Jun 2025) with 7 founding partners; IBM's ACP merged in Aug 2025.
- By Apr 2026: 150+ orgs, 22k GitHub stars, 5 SDK languages, v1.0 stable,
  embedded in Azure AI Foundry, Bedrock AgentCore, Google platforms.
- Lesson: partner logos at launch + fast neutral-governance handoff +
  platform embedding. Enterprise skew (supply chain, finance, insurance, IT).
- Source: https://www.linuxfoundation.org/press/a2a-protocol-surpasses-150-organizations-lands-in-major-cloud-platforms-and-sees-enterprise-production-use-in-first-year

### PAP / Poppy (Sierra + Meta, Oct 2026)
- Announced Oct 6 with Shopify/Stripe/Walmart etc.; draft + 35 more partners
  Oct 9; v1.0 Nov 13 after 5 weeks of partner testing; 100+ design partners.
- Distribution is the story: Shopify auto-publishes poppy.json for every
  merchant (zero merchant work); Meta Muse checks PAP first on every site.
- Artifacts: spec site, company implementation kit (coding-agent skill:
  survey/design/build/verify/report), CLI validator acting as test agent.
  No reference implementation of the APIs; spec still labelled draft.
- Lesson: platform auto-enablement >> recruiting businesses one by one;
  implementation kit + validator lowers cost; staged adoption levels help.
- Sources: https://frontiernow.dev/en/news/sierra-poppy/ ;
  http://dev.to/shamuddin/personal-agent-protocol-poppy-10-ships-as-shopify-and-meta-muse-switch-it-on-4eo

### Commerce protocols (context)
UCP (Google/Shopify) live checkout; ACP (OpenAI/Stripe) beta, ChatGPT moved
away from in-chat checkout Mar 2026; AP2 signed mandates donated to FIDO.
Only ~3% of transactions involve an agent while 89% of merchants prepare —
protocols shipped faster than volume. Lesson: don't build only for today's
volume; build for the commitment/trust layer every surface will need, and
expect sponsors to pivot surfaces (ACP lesson).
Sources: https://www.recommendedbyagents.com/insights/agentic-commerce-protocols/ ;
https://kiwiagencies.com/blog/agentic-commerce-2026-live-vs-pilot/

## Where the community gathers
- GitHub orgs + Discussions + SEP-style proposals (MCP model); Discord for
  working groups (decisions recorded publicly).
- AGNTCon + MCPCon North America, Apr 28-29 2027, Moscone SF (AAIF/Linux
  Foundation) — the protocol room. Europe Sep 15-16 2027 London.
- LangChain Interrupt, Mar 24-25 2027 SF; AI Engineer World's Fair Jun 29-Jul 1
  2027 SF; AI DevWorld Feb 9-11 2027 Santa Clara.
- Sources: https://www.linuxfoundation.org/press/agentic-ai-foundation-announces-first-keynote-speakers-for-agntcon-mcpcon-north-america-2027 ;
  https://interrupt.langchain.com/ ; https://events.linuxfoundation.org/calendar/ai-conferences/

## Credible launch sequence for an independent protocol (2027)
Phase 0 (now): public repo, core spec, positioning vs PAP/MCP/UCP, Apache-2.0
code + CC-BY spec text, governance charter committing to neutral stewardship
(foundation track) once 2+ independent implementations exist.
Phase 1: schemas + reference implementations BOTH sides (business server,
personal-agent client) in TypeScript + Python; validator/conformance suite
with badges L1-L4; demo business + demo agent doing quote->approve->execute->
receipt end-to-end; docs site with llms.txt and 30-minute quickstarts.
Phase 2: design partners, not logos: 5-10 partners who implement and give
feedback weekly — target profiles below. Publish partner implementations.
Phase 3: registry/directory of conformant businesses with verification tiers
(the anti-MCP-registry-spam play); coding-agent implementation skill like
PAP's kit; adapters: PAP session binding, MCP tool binding, UCP profile.
Phase 4: community: GitHub Discussions, Discord, working groups (core,
payments, verticals), proposal process, contributor ladder; talks/workshops
at AGNTCon+MCPCon / Interrupt / AI Engineer; hackathon with a wedge vertical.
Phase 5: governance handoff path (AAIF/Linux Foundation or FIDO-style) once
adoption makes neutrality the bottleneck; conformance certification program.

## Wedge verticals (pick one to prove, keep core general)
Best first: appointment/reservation businesses via vertical SaaS (restaurants,
salons, clinics, home services) — quote/hold/approve/receipt + cancellation
terms are the pain, payments simpler than retail checkout, platforms aggregate
SMBs. Second: local services marketplaces (job quote -> approve -> pay ->
dispute). Avoid head-on retail checkout vs UCP/ACP initially.

## First-adopter profiles (in priority order)
1. Vertical SaaS / SMB platforms (one integration = thousands of businesses;
   the Shopify-for-PAP pattern).
2. Agent builders who need a business counterparty contract (they bring demand
   side and implement the client reference).
3. PSPs / booking engines (payments + receipts are their language).
4. Individual flagship businesses for case studies, not scale.

## Artifacts checklist
Spec (versioned, frozen snapshots), JSON Schemas, TS+Python SDKs, business
reference server, agent reference client, validator + conformance suite +
badges, demo (hosted), docs site + llms.txt, implementation skill for coding
agents, registry, security/threat model, governance + contribution docs.

## Governance & licensing
Apache-2.0 for code/schemas (patent grant matters to enterprises), CC-BY-4.0
for spec prose, trademark separate with conformance-based usage. Start
single-maintainer for velocity but publish the neutrality commitment and
handoff triggers early; MCP/A2A/AP2 all ended at foundations.

## Risks
- Platform absorption: PAP/UCP extend into commitments/receipts. Mitigate:
  interop + speed + conformance credibility; be the layer they adopt.
- Chicken-and-egg demand: mitigate via platform adopters + agent builders.
- Trust/liability ambiguity kills enterprise adoption: publish liability
  defaults and dispute evidence model early.
- Spec-only death: no reference impl = no adoption (running code principle).
- Registry spam/security: verification tiers from day one.
- Sponsor-surface pivot (ACP lesson): stay surface-agnostic.
