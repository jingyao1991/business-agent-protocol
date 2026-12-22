# Rename: Business Agent Protocol → Counterbound (2026-12-20)

Decision by Jing, 2026-12-20, before any SDK publish, soft post, or
outreach. Trigger: Enna (Further Machines) published a different
"Business Agent Protocol / BAP" draft 0.1 on 2026-10-10 and controls
businessagentprotocol.org, which this repo had used as its schema
namespace without controlling it. Zero adopters made a clean rename
cheap; after publish it would not have been.

## Naming decisions

- **Name:** Counterbound (shop counter + bound commitment). No
  abbreviation — "CB" is ambiguous and not used; write the name out.
- **Slug / packages:** `counterbound`; npm `@counterbound/sdk`,
  PyPI `counterbound`, Python import `counterbound`
  (all unclaimed when checked 2026-12-20; re-check before publish).
- **Schema namespace (interim):**
  `https://jingyao1991.github.io/counterbound/schemas/0.1/`
  — a namespace we control today. Move to an owned domain
  (e.g. counterbound.org, availability unverified) before public
  launch if obtainable; that is a second, deliberate namespace
  change and must happen before adopters depend on the IDs.
- **Wire identifiers renamed cleanly** (zero adopters, Draft 0.1):
  well-known `/.well-known/counterbound.json`, paths `/counterbound/…`,
  headers `Counterbound-*`, OpenAPI `x-counterbound*`, error codes
  `counterbound.*`, discovery field `counterbound_version`, MCP tools
  `counterbound_*`, env vars `COUNTERBOUND_*`, CLI
  `tools/counterbound.mjs`, extension keys
  `jingyao1991.github.io/counterbound` and reverse-DNS
  `io.github.jingyao1991.counterbound.*`. No compatibility aliases:
  nothing external depended on the old identifiers, and aliases would
  perpetuate the colliding name. The generic actor role
  `business_agent` is unchanged (it is a role, not the brand).
- **Historical record preserved:** `docs/reviews/*`, the dated
  security review, hygiene audit, rename-options research, and
  `research/` keep the old name as written, with a banner where
  applicable. They are not rewritten to pretend the old name never
  existed.

## Still Jing's steps (not done by this rename)

1. Rename the GitHub repo `jingyao1991/business-agent-protocol` →
   `jingyao1991/counterbound` (GitHub redirects the old URL; docs
   site URL changes accordingly). Until then, repo URLs in this tree
   point at the future name.
2. Register/verify an owned domain if wanted; decide final schema
   namespace before publish.
3. Create npm org `counterbound` + PyPI/TestPyPI accounts, re-check
   name availability, then publish per docs/PUBLISHING.md.
4. Approve soft post / reviewer batch only after 1–3.

---

# Rename 2: Counterbound → Merchant Agent Protocol (2026-12-21)

Decision by Jing, 2026-12-21, still before any SDK publish, soft post,
or outreach. "Counterbound" alone was too opaque — people could not
place it next to Personal Agent Protocol (PAP) / MCP / UCP. Jing chose
the descriptive **Merchant Agent Protocol** over brand+expansion
options (see `docs/RENAME-OPTIONS-2.md`, which ranked it #3 for retail
framing; that risk is mitigated in copy: "merchant" is defined
everywhere as any business selling goods *or services*, with
appointments/local services as the wedge, not retail checkout).
Tagline: "Binding quotes, approved deals, signed receipts — how a
business contracts with a customer's agent."

## Naming decisions

- **Name:** Merchant Agent Protocol. No abbreviation — "MAP" is
  ambiguous/crowded and is not used; write the name out.
- **Slug / packages:** `merchant-agent-protocol`; npm
  `@merchant-agent-protocol/sdk`, PyPI `merchant-agent-protocol`,
  Python import `merchant_agent_protocol`
  (long slugs returned 404 on npm/PyPI/GitHub-org checks 2026-12-21;
  re-check immediately before publish — not trademark clearance).
- **Schema namespace (interim):**
  `https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/`
  (Jing chose to skip registering a domain for now and keep the
  interim github.io namespace; move to an owned domain before
  adopters depend on the IDs if wanted).
- **Wire identifiers renamed cleanly again** (still zero adopters,
  Draft 0.1, nothing published): well-known
  `/.well-known/merchant-agent-protocol.json`, paths
  `/merchant-agent-protocol/…`, headers `Merchant-Agent-Protocol-*`,
  OpenAPI `x-merchant-agent-protocol*`, error codes
  `merchant-agent-protocol.*`, discovery field
  `merchant_agent_protocol_version`, MCP tools
  `merchant_agent_protocol_*`, env vars `MERCHANT_AGENT_PROTOCOL_*`,
  CLI `tools/merchant-agent-protocol.mjs`, extension keys
  `jingyao1991.github.io/merchant-agent-protocol` and reverse-DNS
  `io.github.jingyao1991.merchant-agent-protocol.*`, classes
  `MerchantAgentProtocolClient/Error/VerificationError`. No
  compatibility aliases for Counterbound identifiers either: nothing
  external depended on them. Generic actor role `business_agent`
  unchanged.
- **Historical record preserved:** `docs/reviews/*`, dated security
  review, hygiene audit, rename-options research, and `research/`
  keep prior names as written, banners updated to point here.

## Still Jing's steps (not done by this rename)

1. Rename the GitHub repo `jingyao1991/counterbound` →
   `jingyao1991/merchant-agent-protocol` (it was renamed to
   `counterbound` on 2026-12-21 before this decision; in-tree URLs
   already point at the new name, so links break until renamed).
2. Create npm org `merchant-agent-protocol` + PyPI/TestPyPI accounts,
   re-check availability, then publish per docs/PUBLISHING.md.
3. Approve soft post / reviewer batch only after 1–2.
4. Domain registration skipped for now per Jing; revisit before
   public launch if a final namespace is wanted.
