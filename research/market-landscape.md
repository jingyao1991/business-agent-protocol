# Market Landscape: Agent/Business Protocols (Dec 2026)

Research date: 2026-12-19. Purpose: position Business Agent Protocol (BAP) —
business-first contract layer (discovery, identity, consent, typed capabilities,
quote -> approve -> execute -> receipt, payments, disputes).

## Executive takeaway
The stack is stratifying, not converging to one protocol. Tool transport (MCP)
and agent messaging (A2A) are settled-ish under the Linux Foundation's Agentic
AI Foundation (AAIF). Commerce checkout is a two-horse race (ACP vs UCP) tied to
ChatGPT vs Google surfaces. Authorization proof (AP2/FIDO), agent legitimacy
(Visa TAP), machine micropayments (x402), in-page tools (WebMCP), discovery
(ARD/AI Catalog), and personal-agent sessions (PAP/Poppy) each own a layer.
Nobody owns the general business contract layer across verticals: typed
capabilities with binding quotes, approval bound to exact payload, signed
receipts, modify/cancel/dispute lifecycle, liability defaults, conformance.
That is BAP's opening — if it interoperates rather than competing head-on.

## Layer map
| Layer | Incumbent(s) | BAP stance |
|---|---|---|
| Discovery | ARD/AI Catalog, PAP poppy.json, UCP /.well-known/ucp, schema.org | Publish BAP entry into all of them |
| Identity/session | PAP/Poppy, OAuth/OIDC, A2A signed cards | Ride PAP/OAuth; add business identity attestation |
| Tool transport | MCP, WebMCP (in-page) | Capabilities can bind to MCP/OpenAPI/WebMCP |
| Agent conversation | A2A, PAP conversations | Business Agent channel over A2A/PAP |
| Commerce checkout | ACP (ChatGPT), UCP (Google/Shopify) | Generalize beyond retail checkout |
| Authorization proof | AP2 mandates (FIDO), Verifiable Intent | Reuse mandate format for approval |
| Agent legitimacy | Visa TAP/Web Bot Auth | Accept TAP signals; registry-agnostic |
| Payment rails | Card tokens (Visa/MC), Stripe SPT, x402 stablecoins | Payment-agnostic, bound to commitment hash |
| Contract/receipt/dispute | **Nobody general** | **BAP core** |

## Protocol by protocol

### MCP — Model Context Protocol
- Owner: Anthropic origin; donated Dec 9, 2025 to AAIF (Linux Foundation),
  co-founded with Block/OpenAI; ~286 member orgs by Oct 2026.
- Scope: agent-to-tool/data transport ("USB-C for AI"): tools, resources,
  prompts; Tasks/Elicitation GA Nov 2026; spec 2026-07-28 stateless.
- Adoption: dominant. ~47k active registry servers Oct 2026 (some counts ~98k
  listed Dec 19), >700M SDK downloads/month Nov 2026, clients incl. ChatGPT,
  Claude, Cursor, Gemini, Copilot, VS Code.
- Layer: transport. Overlap/gap: no business semantics — no quotes, consent
  scoping, receipts, liability. BAP capabilities should be invocable via MCP.
- Sources: https://aihubhq.com/news/mcp-ecosystem-growth/ ;
  https://www.landbase.com/blog/mcp-statistics ;
  https://www.scrapeless.com/en/blog/state-of-mcp-h1-2026

### A2A — Agent2Agent
- Owner: Google origin Apr 2025; Linux Foundation Jun 2025; joined AAIF Aug 2026.
  TSC: AWS, Cisco, Google, IBM, Microsoft, Salesforce, SAP, ServiceNow.
- Scope: opaque agent-to-agent task delegation; Agent Cards (signed in v1.0,
  Mar 2026), JSON-RPC/gRPC/WebSocket, multi-tenancy.
- Adoption: 150+ supporting orgs Apr 2026; production in enterprise suites
  (Gemini Enterprise, Agentforce, watsonx, Joule, Azure AI Foundry); SDK usage
  far below MCP (~11M vs ~257M monthly, mid-2026); thin in startups/consumer.
- Layer: agent messaging. Gap: enterprise-flavored, no consumer consent,
  commerce, or receipt semantics. BAP Business Agent channel can ride A2A.
- Sources: https://tomrochette.com/agents/a2a/ ;
  https://cryptothreads.io/insights/a2a-protocol-linux-foundation/

### ACP — Agentic Commerce Protocol
- Owner: OpenAI + Stripe (Apache 2.0); Meta lead maintainer/TSC seat since
  Apr 24, 2026. Beta; spec 2026-04-17 (cart, feed, orders, auth, MCP support).
- Scope: merchant catalog feeds, checkout, delegated payment (Stripe Shared
  Payment Tokens); merchant stays merchant of record.
- Adoption: powered ChatGPT Instant Checkout Sep 2025; OpenAI retired native
  checkout Mar 24, 2026 ("not flexible enough"), ACP pivoted to product
  discovery/feeds with merchant-owned checkout. Named discovery integrations:
  Target, Sephora, Nordstrom, Lowe's, Best Buy, Home Depot, Wayfair; Shopify/
  Etsy catalogs; PayPal payment support. ChatGPT merchant onboarding is
  application-gated by OpenAI.
- Layer: retail commerce on the ChatGPT surface. Gap: retail-only, surface-
  gated, no general services/booking/support contract, weak receipts/disputes.
  Lesson for BAP: native in-agent checkout alone didn't satisfy merchants —
  merchant control/flexibility matters.
- Sources: https://agenticcommerceprotocol.info/standards/acp ;
  https://presenc.ai/research/acp-merchant-adoption-tracker-2026 ;
  https://www.appbrew.com/blogs/agentic-commerce-protocol

### AP2 — Agent Payments Protocol
- Owner: Google origin Sep 2025; donated to FIDO Alliance Apr 28, 2026 (v0.2),
  with Mastercard Verifiable Intent. FIDO agentic auth/payments WGs; card
  networks co-chair payments, OpenAI chairs authentication.
- Scope: cryptographically signed mandates (Checkout + Payment) proving a human
  authorized a specific purchase/amount; human-present and human-not-present;
  payment-method agnostic; built as A2A extension; embeds in UCP.
- Adoption: spec quiet since v0.2; adoption news Nov 17, 2026: Gemini pays via
  AP2 with Visa/Mastercard tokens, user spending cap, confirmation/pre-approval.
  Pre-1.0; dispute resolution explicitly out of scope.
- Layer: authorization proof. Gap: proves approval, not the business contract
  (quote terms, fulfillment, cancellation, dispute). BAP should reuse/align
  mandate format instead of inventing approval proofs.
- Sources: https://www.bigcommerce.com/articles/ecommerce/agent-payments-protocol/ ;
  https://aiagentinterviews.com/blog/agent-payments-november-2026-ap2-ucp-x402-mpp ;
  https://www.neuralpartners.ai/resources/agent-payment-rails-explained/

### UCP — Universal Commerce Protocol
- Owner: Google-led, co-developed with Shopify, Etsy, Wayfair, Target, Walmart;
  launched Jan 11, 2026 at NRF; Apache 2.0. Governing council incl. Stripe
  (Apr 2026); tech council seats Amazon, Meta, Microsoft, Salesforce; vertical
  councils: payments, hotels, food; local services/B2B nominations Nov 2026.
- Scope: catalog, cart, identity linking, checkout, orders, fulfillment,
  policies; AP2-compatible; profile at /.well-known/ucp; spec v2026-08-25,
  next release slipped to Jan 7, 2027.
- Adoption: strongest merchant footprint via platform defaults: ~1.2M sites
  (~32% of live ecommerce read) publish valid UCP profiles, mostly Shopify/Wix
  templates; only ~4.6% of top-10k sites. Checkout live in Google AI Mode/
  Gemini US, Canada Nov 4, 2026; Universal Cart Oct 2026; TikTok Buy Direct
  requires UCP. Council seats != live checkout; rollout still select-merchant.
- Layer: retail commerce on Google/Shopify surfaces, expanding to hotels/food.
  Gap: commerce-shaped; general business actions (services, support, claims,
  subscriptions lifecycle, disputes) only via vertical councils. BAP must
  interop (UCP profile can advertise BAP capabilities) and differentiate on
  non-retail + contract/receipt layer.
- Sources: https://ucpchecker.com/blog/state-of-agentic-commerce-november-2026 ;
  https://www.stevenwilsonbeales.com/guides/universal-commerce-protocol/ ;
  https://blog.bogozi.com/universal-commerce-protocol-update/

### Visa Trusted Agent Protocol (TAP) + Agentic Ready
- Owner: Visa (with Cloudflare), launched Oct 14, 2025; part of Visa
  Intelligent Commerce. Mastercard runs parallel Agent Pay/Verifiable Intent.
- Scope: agent legitimacy — approved agents sign requests (RFC 9421 HTTP
  Message Signatures / Web Bot Auth), merchant/CDN verifies against Visa
  directory; agentic network tokens for payment. Protocol-agnostic across
  ACP/UCP/AP2/MCP.
- Adoption: Agentic Ready expanded Nov 17, 2026 to acceptance side: 140+
  participants (Adyen, Checkout.com, Fiserv, Global Payments, J.P. Morgan
  Payments, PayPal, Stripe...) joining 175+ issuers in 45 markets. Testing/
  readiness program, no published agent-specific fees; not yet mandatory.
- Layer: trust/legitimacy + card payment token. Gap: says agent is registered,
  not what user approved or what business promised. BAP should accept TAP
  signals and stay registry-agnostic to avoid network gatekeeping.
- Sources: https://usa.visa.com/about-visa/newsroom/press-releases.releaseId.22991.html ;
  https://chatbotmedia.net/en/visa-agentic-ready-140-partners-ai-commerce

### x402
- Owner: Coinbase origin May 2025; x402 Foundation under Linux Foundation,
  operational Jul 14, 2026; 40+ members (Visa, Mastercard, Amex, Stripe, AWS,
  Google, Shopify, Cloudflare...), 50+ by Oct 2026.
- Scope: HTTP 402 machine micropayments, stablecoin (USDC ~99%) settlement,
  pay-per-API-call without accounts/keys; Bazaar endpoint catalog (~46.7k
  paid endpoints Dec 7, 2026).
- Adoption: huge counts, tiny dollars: >212M cumulative transactions but only
  ~$44-53M settled by Dec 2026; 4-6M payments/month through most of 2026 after
  late-2025 spike collapsed ~92%; TRM Labs estimates only 0.6-7.5% of value is
  genuinely agent-driven. Strongest developer footprint of payment protocols
  (npm ~485k/week Oct 2026; 214 MCP servers name it).
- Layer: machine-to-machine payment rail. Gap: no identity/consent/contract;
  final settlement, no disputes. BAP: optional payment handler for digital
  goods/APIs, not the core rail for consumer business.
- Sources: https://www.anchorterminal.com/blog/x402-in-ai-tools-the-sellers-got-there-first ;
  https://www.datawallet.com/crypto/x402-protocol-explained ;
  https://www.pinkwallet.pro/agentic/research/agent-payment-protocols-tracker-2026/

### WebMCP
- Owner: Google + Microsoft editors, W3C Web Machine Learning Community Group;
  not a W3C standard/track yet.
- Scope: web page exposes structured tools to an in-browser agent
  (search_products, book_slot) instead of DOM clicking.
- Adoption: Chrome origin trial from Chrome 149, extended to Chrome 162; Edge
  trial to Mar 30, 2027; Firefox neutral->positive Dec 2026, Safari/WebKit
  opposed. Shopify/Commerce.com/Stripe ship tools by default (~1% of Chrome
  page loads register tools) but agent invocation ~0.00001% of page loads
  mid-Dec 2026. API still breaking between releases.
- Layer: in-page tool surface. Gap: browser-bound, no identity/consent/
  payment/receipt. BAP: a capability binding for web fallback, not a rival.
- Sources: https://www.ogeninfo.com/blog/webmcp-explained/ ;
  https://nohacks.co/blog/what-is-webmcp ; https://angeo.dev/webmcp-for-ecommerce/

### Discovery: schema.org, ARD / AI Catalog
- schema.org: incumbent structured-data vocabulary (products, offers, local
  business) agents already read; no actions/consent.
- ARD (Agentic Resource Discovery): Google/Microsoft co-shipped Jun 17, 2026;
  contributors Cisco, Databricks, GitHub, GoDaddy, Hugging Face, Nvidia,
  Salesforce, ServiceNow, Snowflake (notably no OpenAI/Anthropic). Builds on
  Linux Foundation AI Catalog WG. Primitives: ai-catalog.json manifest at
  /.well-known (also ard.json in v0.91) + Registry API with trust metadata.
  Spec v0.91 proposal through Nov/Dec 2026; site lists v1.0 release Dec 17,
  2026. Reference: Hugging Face Discover, Google Cloud Agent Registry.
- Layer: federated discovery directory. Gap: finds resources, defines nothing
  about execution/consent. BAP: register BAP capability documents as ARD
  entries; reuse urn:air identifiers.
- Sources: https://agenticresourcediscovery.org/spec/ ;
  https://turva.dev/guides/agentic-resource-discovery ;
  https://theloop.techdani.cc/posts/ard-spec-microsoft-google-rss-for-agents

### PAP / Poppy — Personal Agent Protocol (Sierra + Meta)
- Owner: Sierra + Meta, announced Oct 6, 2026; partners Genesys, Instinct,
  Rocket, Shopify, Stripe, Walmart; 100+ design partners by 1.0.
- Scope: discovery (/.well-known/poppy.json), agent identity, OAuth sign-in
  (guest or account, read/write), session across website/APIs (MCP, OpenAPI,
  UCP)/company agent; extensions (Shopify commerce extension links UCP).
- Adoption: v1.0 Nov 13/14, 2026 after 5-week draft sprint (0.1-0.4 breaking);
  draft 1.1 since Nov 17. Sierra claims Shopify enabled Poppy for every
  merchant (auto-published file, 175+ countries), Muse checks Poppy first on
  every site, Mercury/Synchrony/Turkish Airlines going live. Independent
  confirmation of Shopify/Meta claims not found in secondary coverage;
  design partner != shipped implementation. Repo is docs site + company kit
  (validator), not a reference implementation. Payments on roadmap, not in 1.0.
- Layer: personal-agent session/authorization. Gap vs BAP: no typed capability
  contract, binding quotes, approval-to-payload binding, signed receipts,
  dispute/lifecycle semantics, conformance levels, runnable reference impl.
  BAP rides PAP sessions; do not re-specify sign-in.
- Sources: https://sierra.ai/blog/releasing-poppy ;
  https://agenticcommerceatlas.com/news/personal-agent-protocol-1-0-shopify-muse/ ;
  https://sierra.ai/blog/introducing-personal-agent-protocol

## Market size signals
- Forecasts (definitional spread is the story): McKinsey $3-5T global
  orchestrated revenue by 2030 (up to $1T US B2C); Bain $300-500B US (15-25%
  of ecommerce); Morgan Stanley $190-385B US; eMarketer ~$144B by 2029
  (in-platform sales only); Juniper ~$8B (2026) -> $1.5T (2030) transaction
  value. Median US 2030 ~$342B.
  Sources: https://www.bain.com/insights/2030-forecast-how-agentic-ai-will-reshape-us-retail-snap-chart/ ;
  https://driven-metrics.com/blog/agentic-commerce-statistics/
- Reality Dec 2026: AI-referred traffic is real and valuable (Adobe: Cyber
  Monday LLM traffic +91% YoY, converts +72%, revenue/visit +103%; Salesforce:
  AI influenced $77.5B of Cyber Week global online sales, ~1 in 4 dollars),
  but autonomous agent checkout is still well under 1% of purchases
  (Accertify), agent traffic hits errors on 1 in 10 retail pages / 1 in 8
  searches (Adobe), and Visa testing found 42.8% task failure across models.
  Translation: influence >> autonomous transaction; reliability/contract
  layer is the bottleneck BAP addresses.
  Sources: https://news.adobe.com/news/2026/12/adobe-unveils-new-tools.html ;
  https://www.gspann.com/insights/blog/ai-shopping-agents-holiday-report-card

## Buyers / adopters
- Platforms/agents: Meta (Muse), OpenAI, Google, Anthropic, Microsoft — each
  pushing its surface protocol; all hedging via foundations.
- Commerce platforms: Shopify (UCP+PAP+WebMCP defaults), Wix, Salesforce,
  Adobe — distribution through templates/defaults beats merchant-by-merchant.
- Payments: Stripe, Visa, Mastercard, PayPal, Adyen — monetize tokens/
  authorization; protocol-agnostic positioning.
- Enterprises/brands: design-partner logos are cheap; live implementations
  concentrate where platform defaults switch them on.
- SMB/local/services: underserved by ACP/UCP retail focus; PAP partners hint
  at banking, airlines, scheduling, insurance, healthcare — BAP's wedge.

## Standards-war dynamics
- Neutral-home pattern: winners donate to foundations (MCP/A2A -> AAIF,
  AP2 -> FIDO, x402 -> Linux Foundation) once momentum exists; governance
  credibility is now table stakes.
- Surface owners still gatekeep distribution (ChatGPT merchant approval,
  Google select-merchant checkout, Visa agent directory).
- Convergence pressure: AAIF Agentic Commerce WG (chair Shopify, vice-chair
  OpenAI, ~201 members) explicitly will not write a competing protocol; it
  seeks common ground on discovery/negotiation/payment authorization, and
  shared spending-limit/approval guidance across ACP/UCP/AP2 (Nov 2026).
  FIDO owns auth/delegation; NIST/W3C/OpenID run parallel identity work.
- Implication: a new entrant wins by (1) filling an unowned layer, (2) being
  implementable in an afternoon with reference code + validator, (3) riding
  existing discovery/session/payment rails, (4) recruiting design partners
  in an underserved vertical, (5) planning foundation donation from day one.
  Source: https://trendblog.net/openai-anthropic-and-google-back-shared-agent-commerce-rules-through-the-linux-foundations-aaif/ ;
  https://www.spreedly.com/guides/agentic-payments-landscape-protocols-network-program-psp

## Risks to BAP thesis
- UCP vertical councils (hotels, food, local services, B2B) expand into BAP
  territory with Google/Shopify distribution.
- PAP extensions (commerce first) add operations/payments and absorb the
  contract layer inside Sierra/Meta governance.
- AAIF/FIDO guidance hardens into de facto approval/receipt standards.
- Autonomous transaction volume stays <1% longer than forecasts; influence
  layer (discovery/feeds) captures value first.
