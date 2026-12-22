# Positioning vs Personal Agent Protocol (PAP / "Poppy")

Researched 2026-12-19.
- Announcement: Sierra + Meta, 2026-10-06, partners incl. Shopify, Stripe, Walmart;
  35 more design partners named 2026-10-09 (Bank of America, OpenAI, Visa, United...).
- Spec: personalagentprotocol.org; v1.0 frozen 2026-11-14; draft 1.1 in progress.
- Code: github.com/personal-agent-protocol/personal-agent-protocol (Apache-2.0).
  It is the docs site source + a company implementation kit (skill, schemas,
  validator). It is NOT a reference implementation of the protocol APIs.
- Muse already consumes PAP 0.3/0.4 companies via its browser (Poppy connector).

## What PAP 1.0 covers
Discovery (/.well-known/poppy.json), OAuth-based sign-in (direct/device),
agent identity, sessions spanning web/APIs (MCP, OpenAPI)/company-agent
conversations, task coverage, security considerations.

## What PAP does not cover (our opening)
- Typed business capabilities with commitment semantics (binding quotes, holds)
- User approval bound to an exact action/price payload
- Payments authorization bound to commitments
- Signed receipts, dispute evidence, liability defaults
- Cancellation/modification/refund lifecycle as protocol objects
- Business-side conformance levels and a runnable reference implementation
- Reputation/abuse economics for scarce actions

## Merchant Agent Protocol stance
Do not fork or compete at the session layer. Merchant Agent Protocol = the business contract layer
that can run over PAP sessions (or plain OAuth/MCP/OpenAPI): capabilities,
quote -> approve -> execute -> receipt, payments, disputes, conformance.
Interoperate first; differentiate on commitments and receipts.
