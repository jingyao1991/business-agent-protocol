# Standards watchlist

Status: 2026-12-20. Per the fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf` §7): upstream standards
Merchant Agent Protocol profiles over, what would change our code/spec when they move, and
when to re-check. Research base: `research/pap-deep-dive.md`,
`research/market-landscape.md` (both 2026-12-19). Dates below are
re-check triggers, not predictions — if a date passes with no news,
record "checked, no change" and set the next date.

Cadence: monthly sweep of every row; immediate re-check on any
upstream release announcement. Owner: maintainer. Each re-check ends
with either "no change" or a filed issue/PR updating the affected
adapter/spec and [CONFORMANCE-BY-BINDING.md](CONFORMANCE-BY-BINDING.md).

| # | Watch | Known state (2026-12-20) | Re-check | If it moves, we… |
|---|---|---|---|---|
| 1 | **Poppy/PAP 1.1** | 1.0 frozen 2026-11-14; 1.1 draft since 2026-11-17, explicitly not for implementers yet. Known deltas: ID replacement, `requires`/`satisfies` one-time codes in operations approvals, tighter CIMD host rules. | 2027-01-20, then monthly | Diff vs 1.0; update `adapters/pap/` mapping + `poppy.example.json`; re-run kit validator (§7 of conformance doc) before claiming 1.1. |
| 2 | **Poppy payments / signed approvals / push** | Roadmap #1 signed approvals/mandates, #2 payments, then push notifications, delegated sign-in, attachments. None in 1.0. | 2027-01-20, then monthly | Align formats, don't compete: adopt their signed-approval/mandate shape in Merchant Agent Protocol approval + `spec/PAYMENTS-AND-LIABILITY.md`; map push to `spec/EVENTS-AND-LIFECYCLE.md`. This is the highest-overlap risk/opportunity. |
| 3 | **A2A 1.1** | 1.0.0 2026-03-12, 1.0.1 stable, 1.1 at release candidate (brief). AAIF Growth Stage project since Aug 2026. Registry/discovery beyond known domain still open. | 2027-01-20, then monthly | Diff Agent Card/task shapes; update `adapters/a2a/` dialect handling; run official SDK interop; if a registry lands, evaluate listing Merchant Agent Protocol businesses there. |
| 4 | **UCP next release** | Spec v2026-08-25; next release had slipped to 2027-01-07 (market research). Vertical councils: payments, hotels, food; local services/B2B nominations Nov 2026 — encroachment risk on Merchant Agent Protocol's services wedge. | **2027-01-08** (day after slated release), then monthly | Re-validate compiler UCP stub shape; check local-services council output vs our appointments profile; decide build-vs-stub for checkout. |
| 5 | **IETF agentproto WG** | Chartered 2026-10-08 to define baseline agent dialog protocol + reference architecture. Not implementable yet. https://datatracker.ietf.org/group/agentproto/about/ | 2027-02-20, then quarterly | Read adopted drafts; ensure Merchant Agent Protocol identity/session assumptions don't diverge from the baseline; comment via issues if our profile experience is relevant. |
| 6 | **IETF WIMSE AIMS / Web Bot Auth** | Agent identity draft composing OAuth + workload identity; Web Bot Auth (RFC 9421 signatures) in webbotauth WG; Visa TAP builds on it. | 2027-02-20, then quarterly | Align caller-identity trust policy (`spec/TRUST-AND-IDENTITY.md`) with published-key/Web Bot Auth verification; don't invent identity. |
| 7 | **MCP spec revisions** | 2026-07-28: stateless core, formal extensions framework, deprecation policy. AAIF-governed. | 2027-01-20, then monthly | Audit `adapters/mcp/` vs stateless core + extensions; adopt lifecycle/deprecation policy alignment already mirrored in `spec/MUST-IGNORE-AND-VERSIONING.md`. |
| 8 | **AP2 / Verifiable Intent (FIDO)** | AP2 v0.2, donated to FIDO 2026-04-28; Gemini pays via AP2 since 2026-11-17. Disputes out of scope. | 2027-01-20, then monthly | Reuse mandate format for Merchant Agent Protocol payment authorization; keep dispute/evidence layer as Merchant Agent Protocol's addition. |
| 9 | **ACP (OpenAI/Stripe)** | Beta, spec 2026-04-17; pivoted to discovery feeds + merchant-owned checkout after Instant Checkout retirement. | 2027-02-20, then quarterly | Optional ChatGPT-visibility channel only; no core dependency. Watch merchant-control lessons. |
| 10 | **Foundation / governance moves** | MCP + A2A under AAIF (Linux Foundation); AP2 → FIDO; x402 → Linux Foundation. Poppy + UCP still founder-run (Sierra/Meta; Google/Shopify), no foundation named. | 2027-01-20, then monthly | If Poppy/UCP move to a foundation: raise Merchant Agent Protocol extension proposals through that process. Merchant Agent Protocol's own path: neutral governance + foundation intent already in `GOVERNANCE.md`; trigger formal move when neutrality becomes the adoption bottleneck. |
| 11 | **PACT (Decagon/Instinct)** | Open-sourced 2026-10-06; sign-in + receipts on A2A + OAuth; authors joined Poppy WG. | 2027-02-20, then quarterly | Reference for receipts design; watch for merge into Poppy (then row 2 applies). |
| 12 | **WebMCP / ARD (AI Catalog)** | WebMCP: W3C CG draft, Chrome origin trial, little agent consumption. ARD: federated discovery, v0.91 proposal late 2026. | 2027-03-20, then quarterly | Later bindings: in-page tools (WebMCP), register Merchant Agent Protocol discovery as ARD entries. No core changes expected. |
| 13 | **Meta Merchant Agent Protocol channel** | Global since 2026-06-03; connects to business HTTP APIs / remote MCP. Same capability model can feed WhatsApp/IG/Messenger. | 2027-02-20, then quarterly | Ensure manifest/MCP binding stays sufficient for this channel; it's distribution for hosted-gateway tenants. |

## Re-check log

| Date | Rows checked | Outcome |
|---|---|---|
| 2026-12-20 | all (baseline) | Watchlist created from fundamentals brief + 2026-12-19 research. No upstream validator runs yet — see CONFORMANCE-BY-BINDING.md §7. |
