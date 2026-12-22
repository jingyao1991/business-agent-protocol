# Rename options 2 — descriptive name (2026-12-21)

Jing revision: name must stay explicitly similar to "Business Agent
Protocol" or people get confused; Counterbound alone is too opaque.
No rename executed in this pass.

Local repo state check (no browser): workspace folder is still
`~/workspace/business-agent-protocol/` (no local .git); in-tree README
already points at `github.com/jingyao1991/counterbound` from the
2026-12-20 Counterbound sweep, i.e. links anticipate a repo rename
that has not been verified done. Remote rename status: unverified
locally — parent/browser must confirm before push.

## Collision checks (2026-12-21)

Web search + npm/PyPI/GitHub-org registry probes. All five long
slugs below returned 404 on npm, PyPI, and GitHub org lookup that
day (unclaimed there; not trademark clearance). Domain availability
NOT verified — local DNS is proxied/wildcard, registrar check needed.

| Candidate | Web collision | Confusion risk | Verdict |
|---|---|---|---|
| Business Agent Contract Protocol | No exact-name protocol found; Enna surfaces for "contract" (work contract) | Moderate vs Enna: shares Business Agent + contract, differs by the inserted word and scope (customer-facing quote/approve/receipt vs org work record) | **#1 with Counterbound brand** |
| Business Agent Commerce Protocol | No exact hit, but ACP = Agentic Commerce Protocol (OpenAI/Stripe) owns "commerce protocol" | High vs ACP/UCP checkout; implies retail checkout we deliberately don't own | Reject |
| Agent-Business Protocol | No exact hit | Awkward word order; reads as agent's business, mirrors PAP badly | Reject |
| Business-to-Agent Protocol (B2A) | B2A = established category term (a16z "B2A economy" Nov 2026, Visa B2AI); no single protocol owner found | Low vs Enna/PAP; generic category name, hard to own; B2A also = business-to-administration historically | **#2** |
| Merchant Agent Protocol | No exact protocol found | Merchant = retail/checkout framing (ACP/UCP/Shopify); excludes appointments/services wedge; MAP acronym crowded | #3, weak |
| Business Agent Transaction/Commitment Protocol | No exact hit; "Agent Commit Protocol" concept exists (UngerAI) | Transaction = payments connotation; Commitment long | Reserve |

## Recommendation: brand + descriptive expansion

**Counterbound: the Business Agent Contract Protocol**
Tagline: "Binding quotes, approved deals, signed receipts — how a
business contracts with a customer's agent."

- First mention always expanded; thereafter Counterbound. People
  instantly place it next to PAP (Personal Agent Protocol) and
  understand the slot; Counterbound remains the ownable/searchable
  brand, packages, namespace, wire identifiers — no second wire
  rename needed if Jing accepts this framing.
- "Contract" names our differentiator (quote→approve exact hash→
  receipt→dispute) vs PAP session/identity, MCP tools, ACP/UCP
  checkout, AP2 payment mandates.
- Enna disambiguation line required in README/announce: "Not Enna,
  the Business Agent Protocol (Further Machines, org work records);
  Counterbound covers a business contracting with a customer's
  personal agent." Distinct scope sentence does the work.
- Avoid acronym BACP in public copy initially (generic, search-noisy);
  spell out. If acronym needed later, test search first.

## Alternatives

2. **Counterbound: the Business-to-Agent (B2A) Protocol** — rides an
   established category term; most instantly understood by commerce
   audience. Costs: generic, unownable, category may be claimed by
   bigger players; B2A framing is seller-to-agent commerce, narrower
   than services/appointments.
3. **Merchant Agent Protocol** — shortest descriptive option, but
   retail framing fights the small-business/services wedge.

## If Jing wants descriptive name as the primary name

Then: repo `business-agent-contract-protocol`, namespace interim
`jingyao1991.github.io/business-agent-contract-protocol/schemas/0.1/`,
packages `@business-agent-contract-protocol/sdk` (clunky) — another
full wire sweep. Not recommended: long names lose to coined brands
(MCP/Poppy pattern is brand + expansion), and we already paid the
Counterbound sweep. Brand+expansion gets Jing's clarity at zero
additional wire cost.
