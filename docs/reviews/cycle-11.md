> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 11 (loop 11: live host bindings)

Date: 2026-12-20. Jing chose host bindings before SDK publishing.
Scope: Poppy live surface + MCP streamable-HTTP remote server.
No push/publish/contact in this loop (parent handles push).

## Shipped

**Poppy (`adapters/pap/server.mjs`, zero-dep, ~1,980 lines)** wraps one
BAP business: live-generated `/.well-known/poppy.json` from verified
signed BAP discovery, BAP cross-advertised via
`businessagentprotocol.org/bap` extension, only real interfaces
advertised; conversations/messages/events (cursor/long-poll/SSE),
handoff/cancel/close, Direct Conversations, tasks/feedback;
operations v3 mapping where revision = `commitment_hash` and terms
embed the full signed quote; ES256 Poppy-Session verification
(delegated key + CIMD `jwks_uri`, aud/htm/htu/iat/jti-replay, SSRF
containment); honest guest auth (`auth.disabled`, OAuth
authorization-server metadata 501 not fake RFC 8414, bearer 401).
**79/79** local checks (real ES256 JWTs, throwaway CIMD, 6
approval-refusal paths). Upstream kit validator offline on
live-generated poppy.json: **8 passed / 0 failed / 0 warnings /
6 skipped, exit 0** (upstream `1eef4ec`).

**MCP remote (`adapters/mcp/http-server.mjs`, zero-dep)** streamable
HTTP wrapping the same 8 tools: initialize/ping/tools, protocol
negotiation 2025-06-18/2025-03-26, sessions (TTL/cap/DELETE),
Origin+Host DNS-rebinding guards, loopback default, optional static
bearer, honest GET 405 (no server SSE), no batching. **57/57**
protocol tests incl. full quote→approve→execute→receipt→cancel;
stdio regression **35/35** after transport-agnostic refactor.
Official MCP SDK client unavailable offline (no cache) — no network
install; protocol-level evidence only.

**Never-auto-approve verified on both bindings**: execute without
approval, unrecorded approval, missing hash/user_confirmed,
operations `approver:"agent"`, undeclared extension, missing payment
authorization all refused; payment auth never fabricated; free text
is support data, never consent.

## Adversarial findings / limits (ranked)

- P0 unchanged: zero adopters/unaffiliated implementations, no host
  ships BAP, SDKs unpublished (Jing accounts), payments simulated.
  Loop 11 removes "bindings are paper" — it does not move proof tier.
- P1: Poppy guest-only — no sign-in/OAuth scopes/browser-join/
  mandates; live upstream validator needs HTTPS on dotted domain =
  business domain (deployment + domain evidence, Jing decision);
  no real PAP agent has talked to this code; CIMD fetch DNS-rebinding
  TOCTOU remains; in-memory state.
- P1: MCP no OAuth 2.1 resource flow (static bearer only), no GET
  SSE, no 2024-11-05 HTTP, process-global state = one tenant/process,
  official-SDK/real-host interop unrun.
- P2: both adapters single-business wrappers; gateway-hosted
  multi-tenant versions are the design-partner shape (loop 14).

## Gates / verdict

Gates A–D still NOT passed. KNOWN-ISSUES #4/#10 narrowed with dated
evidence; conformance-by-binding §2/§4 updated; PAP test wired into
CI. Next: SDK publish (Jing) or loop 12 unaffiliated proof; live
validator once a real domain deployment exists.
