# Rename options — PRIVATE DRAFT (2026-12-20)

Trigger: Enna (Further Machines) published "Business Agent Protocol / BAP"
draft 0.1 on 2026-10-10 and controls businessagentprotocol.org, which this
repo uses as schema namespace (~128 occurrences / 30 files; 119 in
json/md alone). Jing chose: rename project + move schema namespace.
Jing chose Counterbound 2026-12-20; rename executed in-tree same day (docs/RENAME.md). No publish/contact yet.

Positioning to preserve: the business **contract layer** — binding quotes,
approval bound to exact deal, signed receipts, disputes — as a
profile/extension + hosted layer over Poppy (PAP) / A2A / MCP / UCP-AP2,
small-business wedge (manifest compiler + gateway), appointments first.
Name should say commitment/counter, not payments/checkout (ACP/UCP/AP2
own that), not session/identity (PAP), not tools (MCP).

Collision checks 2026-12-20: web search + npm registry + PyPI + GitHub
user/org existence (404 = no package/org found that day; not a trademark
clearance). Domain availability NOT verified (RDAP checks inconclusive);
verify at registrar before committing.

## Candidates

| Name | Idea | Collision check | Verdict |
|---|---|---|---|
| **Counterbound** | counter (shop) + bound (commitment) | npm/PyPI/GitHub-org all 404; no web protocol found (nearby: Counterseal, Sealbound — approval-gate tools, different name) | **Shortlist #1** |
| **Quotebound** | binding quote, the core primitive | npm/PyPI/GitHub-org 404; no web hit | **Shortlist #2** |
| **Counterpart Protocol** | business as agent's counterpart | npm/PyPI/GitHub-org 404, but "counterparty protocol" phrase already used in agent-commerce writing; generic/descriptive, weak to own | **Shortlist #3** |
| Shopseal | shop + signed seal | npm/PyPI/GitHub 404; seal-family crowded (Sealbound/Counterseal) | Reserve |
| Open Counter | open shop counter | GitHub org taken; generic | Reject |
| Accord (Protocol) | agreement | TAKEN in-field: Mysten Accord (agent payments, npm/PyPI live) + Ergo Accord Protocol (agent work agreements) | Reject |
| Pact Protocol | signed agreement | TAKEN: Cobo Pact Protocol (agent authorization), PACT lending protocol, others | Reject |
| Counterline | counter + line | Multiple commerce/POS/receptionist products | Reject |
| OpenTill / Tillmark | till/POS | Existing POS products | Reject |
| Quoteseal | quote + seal | npm/PyPI/GitHub 404 but near-identical quoting SaaS "Quotseal" | Reject |
| Tradebind | trade + bind | GitHub org taken | Reject |
| Storefront Protocol | descriptive | npm/PyPI/GitHub 404, but storefront/checkout framing collides ACP/UCP/Shopify Storefront MCP; too retail | Reject |
| Merchant Commitment Protocol | descriptive | npm/PyPI/GitHub 404; long, acronym MCP collides Model Context Protocol | Reject |

## Top 3

### 1. Counterbound — recommended
- Says both halves: the shop **counter** (small-business wedge, human
  place) and **bound** (binding quote, hash-bound approval).
- Coined compound → ownable, searchable, no in-field protocol found.
- Package shapes: npm `@counterbound/sdk`, PyPI `counterbound`,
  GitHub org `counterbound` (all unclaimed 2026-12-20).
- Risks: "bound" seal-family neighbours (Sealbound) — distinct enough;
  needs tagline to explain ("the contract layer for agent commerce");
  domain unverified.

### 2. Quotebound
- Names the differentiator exactly: the quote binds. Very legible to
  vertical SaaS / appointments partners.
- Same clean registry picture as Counterbound.
- Risks: narrower — receipts/disputes/gateway outgrow "quote";
  sounds like a quoting SaaS feature, less like a standard.

### 3. Counterpart Protocol
- Most descriptive/standard-sounding; pairs naturally with PAP
  ("personal agent ↔ counterpart").
- Risks: generic phrase already in use in agent-commerce writing;
  hard to own/search/trademark; long package names.

## Namespace plan

Problem: schema `$id`s point at a domain we don't control. Fix in the
rename commit, before any SDK publish or soft post (nothing external
depends on current IDs yet — zero adopters is an advantage here).

Option A — GitHub Pages namespace (immediate, zero cost):
`https://jingyao1991.github.io/counterbound/schemas/0.1/...`
- Controlled today, matches docs site, no registrar dependency.
- Downside: personal username in a standard's namespace; awkward if
  governance later moves to a foundation/org.

Option B — own domain (preferred before public launch):
register e.g. `counterbound.org` (availability unverified — check
registrar; fallbacks `.dev`, `counterboundprotocol.org`), namespace
`https://counterbound.org/schemas/0.1/...`, docs at same domain.
- Clean, portable, survives org/foundation moves.
- Cost/trademark check is Jing's step; do not publish SDKs until held.

Recommendation: B if domain obtainable at sane price; A as interim so
rename isn't blocked. Either way: one mechanical sweep replacing
`businessagentprotocol.org/schemas/0.1` + BAP acronym + package names,
keep a "formerly developed as Business Agent Protocol (draft, renamed
2026-12 to avoid collision with Enna)" note in README/CHANGELOG for
honesty, re-run full sweep + validator + site build, push, verify CI.

Also rename: repo (GitHub redirects old URL), well-known filename
(`business-agent.json` → e.g. `counterbound.json`, keep alias during
draft), error-code prefix `bap.` → new prefix, CLI `tools/bap.mjs`,
env vars `BAP_*`. All cheap now, expensive after adopters.
