# MCP adapter (Merchant Agent Protocol → Model Context Protocol)

A zero-dependency Node MCP server that bridges **one Merchant Agent Protocol business** to
any MCP host — Claude Desktop, Claude Code, or another MCP client. It
fetches the business's signed discovery document and typed capabilities
and exposes the Merchant Agent Protocol lifecycle (quote → approve → execute → receipt) as
MCP tools, so a model can transact with a business first-party instead
of scraping its website.

Two transports, same tools and same approval safety:

- **stdio** (`server.mjs`) — newline-delimited JSON-RPC 2.0, launched
  by a local MCP host.
- **Streamable HTTP** (`http-server.mjs`) — the remote-host binding:
  `POST /mcp` JSON-RPC (protocol 2025-03-26 / 2025-06-18) with
  `Mcp-Session-Id` sessions, for hosts that connect by URL. Binds
  loopback by default; see "Remote (HTTP) transport" below.

Node.js builtins only — no `npm install`. Requires Node >= 18 (global
`fetch`).

## Quick start

Against the reference business in this repo:

```bash
# terminal 1: reference Merchant Agent Protocol business on :8787
node ../../reference/typescript/src/server.ts

# terminal 2: the adapter (stdio — normally launched by your MCP host)
MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8787 node server.mjs
```

Or run the end-to-end tests, which start both and drive the adapter
exactly as an MCP host would:

```bash
node test.mjs        # stdio transport (or: npm test)
node http-test.mjs   # Streamable HTTP transport (or: npm run test:http)
```

Expected: `initialize`, `tools/list`, `merchant_agent_protocol_discover`,
`merchant_agent_protocol_list_capabilities`, `merchant_agent_protocol_quote`, refused approvals (missing
commitment hash / no user confirmation), then approve → execute →
receipt → status → cancel — all checks pass. The HTTP test (57 checks)
additionally covers session assignment/enforcement, protocol-version
negotiation, the Origin/Host DNS-rebinding guard, `GET /mcp` 405,
`DELETE` session termination, execute-without-approval failure, and
bearer auth. It is a protocol-level test written against the
Streamable HTTP transport rules — **not** the official
`@modelcontextprotocol/sdk` client (not vendored in this repo and not
available offline when this was written; no network install was done)
and not an upstream MCP conformance suite. Driving it with the
official SDK client / a real remote host remains an open interop
check, like the stdio host check in
[`docs/CONFORMANCE-BY-BINDING.md`](../../docs/CONFORMANCE-BY-BINDING.md) §7.

## MCP client configuration

### Claude Desktop

Add to `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "northwind-studio-merchant-agent-protocol": {
      "command": "node",
      "args": ["/absolute/path/to/merchant-agent-protocol/adapters/mcp/server.mjs"],
      "env": {
        "MERCHANT_AGENT_PROTOCOL_BASE_URL": "http://127.0.0.1:8787"
      }
    }
  }
}
```

### Claude Code

```bash
claude mcp add northwind-studio-merchant-agent-protocol \
  -e MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8787 \
  -- node /absolute/path/to/merchant-agent-protocol/adapters/mcp/server.mjs
```

### Any MCP host

Launch `node server.mjs` with `MERCHANT_AGENT_PROTOCOL_BASE_URL` set; speak MCP over stdio
(`initialize`, `tools/list`, `tools/call`). One adapter process bridges
one business — run one per business, named for the business.

## Remote (HTTP) transport

```bash
# terminal 1: reference Merchant Agent Protocol business on :8787 (as above)
# terminal 2: the adapter over Streamable HTTP, loopback :8796
MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8787 node http-server.mjs
# MCP endpoint: http://127.0.0.1:8796/mcp   (GET /health = liveness)
```

Point a remote-capable MCP host at that URL, e.g. Claude Code:

```bash
claude mcp add --transport http northwind-studio-merchant-agent-protocol http://127.0.0.1:8796/mcp
```

or the equivalent `{"type": "http", "url": "http://127.0.0.1:8796/mcp"}`
server entry in hosts that take JSON config (add an
`Authorization: Bearer …` header entry if `MCP_AUTH_TOKEN` is set).

Transport behavior, honestly scoped:

- `POST /mcp` only. `initialize` assigns an `Mcp-Session-Id`; clients
  must send it back on every subsequent request (missing → 400,
  unknown/expired → 404, re-initialize), `DELETE /mcp` terminates a
  session, notifications get `202` with no body, and the
  `MCP-Protocol-Version` header (2025-06-18) is validated against the
  negotiated session version. Responses are single JSON bodies (or a
  one-event SSE body if the client accepts `text/event-stream` but
  not JSON).
- **`GET /mcp` is 405**: no server-initiated SSE stream is offered
  (tools only, `listChanged: false`, no sampling/elicitation), which
  the transport allows a server to decline. JSON-RPC batching is
  refused (removed from MCP in 2025-06-18). 2024-11-05 is not offered
  on this transport (its HTTP binding was the old HTTP+SSE pair);
  such clients negotiate to 2025-06-18 or disconnect.
- **Loopback by default** (`HOST=127.0.0.1`, `PORT=8796`). Origin
  validation is enforced on every request (same-host or
  loopback-to-loopback or `MCP_ALLOWED_ORIGINS`; anything else → 403),
  and a non-loopback `Host` header against a loopback bind is refused
  — the DNS-rebinding guard. No CORS headers are emitted.
- **Auth is a static bearer token, not OAuth.** `MCP_AUTH_TOKEN`, when
  set, is required as `Authorization: Bearer …` on `/mcp`. That is
  not the MCP OAuth 2.1 resource-server flow (no protected-resource
  metadata, no per-user tokens); deployments needing OAuth must
  terminate it in a gateway in front. Exposing beyond loopback
  (`HOST=0.0.0.0`) without a token logs a startup warning — set the
  token and put TLS in front first.
- **One process = one business = one trusted host/tenant.** Sessions
  are protocol sessions, not tenant isolation: stored quotes/approvers
  and the ephemeral agent signing key are process-global, exactly as
  in the stdio adapter. Do not expose one process to mutually
  distrusting clients. Sessions live in memory (idle TTL
  `MCP_SESSION_TTL_MS`, default 30 min) and die with the process.

For a production business, point `MERCHANT_AGENT_PROTOCOL_BASE_URL` at its public origin,
e.g. `https://studio.example`. The adapter reads
`/.well-known/merchant-agent-protocol.json` there, verifies the discovery
document's Ed25519 signature against its published active signing keys
before trusting it, and follows its `endpoints.capabilities` /
`endpoints.actions` URLs under endpoint-origin containment:
`MERCHANT_AGENT_PROTOCOL_BASE_URL` must use https unless it is a loopback development
base, and discovery endpoints must be https and same-origin with the
base (cross-origin/downgrade endpoints are refused even when validly
signed). Against a loopback base, canonical endpoint pathnames are
rewritten onto the base origin (same host/port) and the named public
host is never contacted. The Merchant Agent Protocol bearer token is sent only to the
configured base origin, and redirects are refused rather than followed.

## Tools

| Tool | Merchant Agent Protocol call | Notes |
|---|---|---|
| `merchant_agent_protocol_discover` | `GET /.well-known/merchant-agent-protocol.json` | Signed discovery: identity, signing keys, endpoints, policies, conformance level. |
| `merchant_agent_protocol_list_capabilities` | `GET endpoints.capabilities` | Typed actions with input/output JSON Schemas, pricing, commitment terms, approval requirement, data required. |
| `merchant_agent_protocol_quote` | `POST endpoints.actions/quote` | Signed, binding quote: exact price, terms, expiry, `commitment_hash`. |
| `merchant_agent_protocol_approve` | `POST endpoints.actions/approve` | Records the user's approval of one exact quote. See approval safety below. |
| `merchant_agent_protocol_execute` | `POST endpoints.actions/execute` | Idempotent via caller-supplied `idempotency_key`; returns the signed receipt. |
| `merchant_agent_protocol_receipt` | `GET endpoints.actions/receipts/:id` | Signed receipt: outcome, amount charged, terms snapshot, dispute window/route. |
| `merchant_agent_protocol_status` | `GET endpoints.actions/status/:id` | Status, outcome, signed lifecycle events. |
| `merchant_agent_protocol_cancel` | `POST endpoints.actions/cancel` | Idempotent cancellation; returns a signed cancellation receipt. |

Tool results carry the Merchant Agent Protocol object both as JSON text content and as MCP
`structuredContent`. Merchant Agent Protocol errors pass through unwrapped
(`{code: "merchant-agent-protocol.<category>.<code>", category, message, retryable, ...}`,
per [`schemas/error.schema.json`](../../schemas/error.schema.json)) as
tool results with `isError: true`.

## Approval safety — never auto-approve

`merchant_agent_protocol_approve` is the consent boundary of the protocol, and this adapter
treats it that way:

- The caller must supply the quote's **exact `commitment_hash`**, explicit
  **`approver`** fields (`type`, per-business `pseudonymous_id` — never
  raw user identity — and `platform`), the consented **`scope`**
  (max amount + exact data fields), the quote's **`expires_at`**, and
  **`user_confirmed: true`**. Missing or malformed fields are refused
  before anything is signed or sent.
- The adapter constructs a schema-shaped, single-use approval bound to
  that hash (plus the optional payment authorization, which must be
  bound to the same hash and carry token references only — never raw
  card/bank credentials), signs it with its Ed25519 agent key, and
  forwards it. A wrong hash is rejected by the business with
  `merchant-agent-protocol.consent.commitment_hash_mismatch`.
- `user_confirmed` is a guardrail, not proof of consent: a model can set
  it. **The MCP host must gate `merchant_agent_protocol_approve` (and `merchant_agent_protocol_cancel`, which
  also requires `user_confirmed: true`) behind a real user approval
  surface** that renders the exact quote — who, what, worst-case amount,
  undo terms, data shared (see
  [`spec/APPROVAL-UX.md`](../../spec/APPROVAL-UX.md)). A model deciding
  to call the tool is not user consent.

## Environment

| Variable | Required | Meaning |
|---|---|---|
| `MERCHANT_AGENT_PROTOCOL_BASE_URL` | yes | Base URL of the Merchant Agent Protocol business, e.g. `http://127.0.0.1:8787` or `https://studio.example` (https required for non-loopback; discovery endpoints must be same-origin). |
| `MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN` | no | Sent as `Authorization: Bearer <token>` on Merchant Agent Protocol requests (e.g. a PAP/OAuth session token). Never logged. |
| `MERCHANT_AGENT_PROTOCOL_AGENT_KEY_ID` | no | `key_id` for the adapter's approval signing key. Default `merchant-agent-protocol-mcp-adapter-1`. |
| `MERCHANT_AGENT_PROTOCOL_TIMEOUT_MS` | no | Per-request timeout. Default `15000`. |
| `HOST` | no (HTTP only) | Listen host. Default `127.0.0.1` (loopback only). |
| `PORT` | no (HTTP only) | Listen port. Default `8796`. |
| `MCP_AUTH_TOKEN` | no (HTTP only) | If set, `/mcp` requires `Authorization: Bearer <token>`. Static shared secret, not OAuth. Never logged. |
| `MCP_ALLOWED_ORIGINS` | no (HTTP only) | Comma-separated exact `Origin` values additionally allowed past the DNS-rebinding guard. |
| `MCP_SESSION_TTL_MS` | no (HTTP only) | Idle MCP session lifetime. Default `1800000` (30 min). |

## Deliberate simplifications

- **Ephemeral agent key.** The approval signing key is generated per
  process and carried in the namespaced
  `io.github.jingyao1991.merchant-agent-protocol.reference` extension, exactly like the
  reference client. Production deployments should use a persistent
  platform key resolvable from the agent platform's own discovery
  document ([`spec/TRUST-AND-IDENTITY.md`](../../spec/TRUST-AND-IDENTITY.md)).
- **No account linking.** Guest flow only; `MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN` is a
  pass-through seam for a PAP/OAuth session, not a login flow.
- **Tools only, both transports.** No resources or prompts, no
  server-initiated SSE stream (`GET /mcp` → 405), no JSON-RPC
  batching, no MCP OAuth flow (static `MCP_AUTH_TOKEN` only) — see
  "Remote (HTTP) transport" for the full list. Tools are all the Merchant Agent Protocol
  lifecycle needs; the rest is deliberately not claimed.
- **Signatures are verified by the adapter** before anything is
  presented or signed against: discovery (active signer, exactly one
  matching key, `use: "discovery"`, signed domain bound to the
  serving host for non-loopback bases), capability semantics hashes
  against signed discovery, and every quote / receipt / lifecycle
  event (signature, commitment/event hash, payee and capability
  binding, closed terms). Approval is only signed against a quote
  this adapter itself fetched and verified — caller-supplied
  business/cap/hash for an unknown quote is refused. The business
  verifies the approval signature and commitment hash on its side.
