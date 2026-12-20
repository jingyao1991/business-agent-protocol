# MCP adapter (Business Agent Protocol → Model Context Protocol)

A zero-dependency Node MCP server (stdio, newline-delimited JSON-RPC 2.0)
that bridges **one BAP business** to any MCP host — Claude Desktop,
Claude Code, or another MCP client. It fetches the business's signed
discovery document and typed capabilities and exposes the BAP lifecycle
(quote → approve → execute → receipt) as MCP tools, so a model can
transact with a business first-party instead of scraping its website.

Node.js builtins only — no `npm install`. Requires Node >= 18 (global
`fetch`).

## Quick start

Against the reference business in this repo:

```bash
# terminal 1: reference BAP business on :8787
node ../../reference/typescript/src/server.ts

# terminal 2: the adapter (stdio — normally launched by your MCP host)
BAP_BASE_URL=http://127.0.0.1:8787 node server.mjs
```

Or run the end-to-end test, which starts both and drives the adapter
over stdio JSON-RPC exactly as an MCP host would:

```bash
node test.mjs        # or: npm test
```

Expected: `initialize`, `tools/list`, `bap_discover`,
`bap_list_capabilities`, `bap_quote`, refused approvals (missing
commitment hash / no user confirmation), then approve → execute →
receipt → status → cancel — all checks pass.

## MCP client configuration

### Claude Desktop

Add to `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "northwind-studio-bap": {
      "command": "node",
      "args": ["/absolute/path/to/business-agent-protocol/adapters/mcp/server.mjs"],
      "env": {
        "BAP_BASE_URL": "http://127.0.0.1:8787"
      }
    }
  }
}
```

### Claude Code

```bash
claude mcp add northwind-studio-bap \
  -e BAP_BASE_URL=http://127.0.0.1:8787 \
  -- node /absolute/path/to/business-agent-protocol/adapters/mcp/server.mjs
```

### Any MCP host

Launch `node server.mjs` with `BAP_BASE_URL` set; speak MCP over stdio
(`initialize`, `tools/list`, `tools/call`). One adapter process bridges
one business — run one per business, named for the business.

For a production business, point `BAP_BASE_URL` at its public origin,
e.g. `https://studio.example`. The adapter reads
`/.well-known/business-agent.json` there, verifies the discovery
document's Ed25519 signature against its published active signing keys
before trusting it, and follows its `endpoints.capabilities` /
`endpoints.actions` URLs under endpoint-origin containment:
`BAP_BASE_URL` must use https unless it is a loopback development
base, and discovery endpoints must be https and same-origin with the
base (cross-origin/downgrade endpoints are refused even when validly
signed). Against a loopback base, canonical endpoint pathnames are
rewritten onto the base origin (same host/port) and the named public
host is never contacted. The BAP bearer token is sent only to the
configured base origin, and redirects are refused rather than followed.

## Tools

| Tool | BAP call | Notes |
|---|---|---|
| `bap_discover` | `GET /.well-known/business-agent.json` | Signed discovery: identity, signing keys, endpoints, policies, conformance level. |
| `bap_list_capabilities` | `GET endpoints.capabilities` | Typed actions with input/output JSON Schemas, pricing, commitment terms, approval requirement, data required. |
| `bap_quote` | `POST endpoints.actions/quote` | Signed, binding quote: exact price, terms, expiry, `commitment_hash`. |
| `bap_approve` | `POST endpoints.actions/approve` | Records the user's approval of one exact quote. See approval safety below. |
| `bap_execute` | `POST endpoints.actions/execute` | Idempotent via caller-supplied `idempotency_key`; returns the signed receipt. |
| `bap_receipt` | `GET endpoints.actions/receipts/:id` | Signed receipt: outcome, amount charged, terms snapshot, dispute window/route. |
| `bap_status` | `GET endpoints.actions/status/:id` | Status, outcome, signed lifecycle events. |
| `bap_cancel` | `POST endpoints.actions/cancel` | Idempotent cancellation; returns a signed cancellation receipt. |

Tool results carry the BAP object both as JSON text content and as MCP
`structuredContent`. BAP errors pass through unwrapped
(`{code: "bap.<category>.<code>", category, message, retryable, ...}`,
per [`schemas/error.schema.json`](../../schemas/error.schema.json)) as
tool results with `isError: true`.

## Approval safety — never auto-approve

`bap_approve` is the consent boundary of the protocol, and this adapter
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
  `bap.consent.commitment_hash_mismatch`.
- `user_confirmed` is a guardrail, not proof of consent: a model can set
  it. **The MCP host must gate `bap_approve` (and `bap_cancel`, which
  also requires `user_confirmed: true`) behind a real user approval
  surface** that renders the exact quote — who, what, worst-case amount,
  undo terms, data shared (see
  [`spec/APPROVAL-UX.md`](../../spec/APPROVAL-UX.md)). A model deciding
  to call the tool is not user consent.

## Environment

| Variable | Required | Meaning |
|---|---|---|
| `BAP_BASE_URL` | yes | Base URL of the BAP business, e.g. `http://127.0.0.1:8787` or `https://studio.example` (https required for non-loopback; discovery endpoints must be same-origin). |
| `BAP_BEARER_TOKEN` | no | Sent as `Authorization: Bearer <token>` on BAP requests (e.g. a PAP/OAuth session token). Never logged. |
| `BAP_AGENT_KEY_ID` | no | `key_id` for the adapter's approval signing key. Default `bap-mcp-adapter-1`. |
| `BAP_TIMEOUT_MS` | no | Per-request timeout. Default `15000`. |

## Deliberate simplifications

- **Ephemeral agent key.** The approval signing key is generated per
  process and carried in the namespaced
  `org.businessagentprotocol.reference` extension, exactly like the
  reference client. Production deployments should use a persistent
  platform key resolvable from the agent platform's own discovery
  document ([`spec/TRUST-AND-IDENTITY.md`](../../spec/TRUST-AND-IDENTITY.md)).
- **No account linking.** Guest flow only; `BAP_BEARER_TOKEN` is a
  pass-through seam for a PAP/OAuth session, not a login flow.
- **Stdio transport only.** No HTTP/SSE MCP transport, no resources or
  prompts — tools only, which is all the BAP lifecycle needs.
- **Discovery signature is verified by the adapter** (active signer,
  exactly one matching key) before its endpoints are trusted or
  followed. Quote/receipt signatures are passed through: the
  host/agent should verify them against the discovery `signing_keys`
  before trusting them (the reference client and conformance validator
  show how). The business verifies the approval signature and
  commitment hash on its side.
