# Capability manifest: one model, many bindings

A business should describe itself **once** and be discoverable everywhere
personal agents look. The capability manifest is that single authoring model;
the compiler (`tools/compile_manifest.mjs`) generates each protocol's
discovery document from it. The manifest itself is **not a wire protocol and
not a competing standard** — it is build-time input. Every generated document
is a profile/binding of an existing standard, owned by that standard's
governance. Merchant Agent Protocol's contribution is the shared capability model and the
contract semantics (binding quote → hash-bound approval → signed receipt)
that ride inside those bindings without forking them.

## Compile

```bash
node tools/compile_manifest.mjs examples/manifest/maren-and-oak.manifest.json --out dist/well-known
node tools/compile_manifest.mjs examples/manifest/northwind-appointments.manifest.json --out dist/well-known
```

Output is deterministic: sorted keys, capabilities sorted by id, no wall
clock (`updated_at` comes from the manifest). Same manifest in, byte-identical
documents out — safe to diff in code review and CI.

| Generated file | Publish at | Binding of |
|---|---|---|
| `merchant-agent-protocol.json` | `/.well-known/merchant-agent-protocol.json` | Merchant Agent Protocol discovery ([schemas/discovery.schema.json](../schemas/discovery.schema.json)) |
| `poppy.json` | `/.well-known/poppy.json` | PAP 1.0, Merchant Agent Protocol riding its domain-namespaced extension ([adapters/pap](../adapters/pap/README.md)) |
| `agent-card.json` | `/.well-known/agent-card.json` | A2A agent card; capabilities become skills |
| `mcp-tools.json` | served by your MCP server (`tools/list`) | MCP tool list; one tool per capability |
| `openapi.json` | `/merchant-agent-protocol/openapi.json` (advertised as discovery `endpoints.openapi`) | OpenAPI 3.1 wire API: core lifecycle (quote/approve/execute/receipt/cancel/status/events/subscriptions/grants) + one operation per capability, schema refs to the canonical Merchant Agent Protocol schemas, error taxonomy, approval semantics in `x-merchant-agent-protocol` + descriptions. The reference/seller/gateway servers also serve this document live at that path (gateway: tenant-scoped `/brands/:domain/merchant-agent-protocol/openapi.json`), generated from their actual capabilities — see below |
| `ucp-profile.json` | `/.well-known/ucp` | UCP profile **stub** (see caveats) |

## The model

Schema: [schemas/manifest.schema.json](../schemas/manifest.schema.json).
A manifest carries business identity, public signing keys, policies, human
fallback, and `capabilities[]` — each a Merchant Agent Protocol capability
([schemas/capability.schema.json](../schemas/capability.schema.json)) minus
the business ref, which the compiler injects. Optional `bindings` hints
(PAP scopes, A2A streaming, MCP tool prefix, UCP checkout) tune a generated
binding; hints never change capability semantics, consent, or pricing.

Examples: [Maren & Oak](../examples/manifest/maren-and-oak.manifest.json)
(independent retail seller, matching
[examples/independent-seller](../examples/independent-seller/README.md)),
[Northwind appointments](../examples/manifest/northwind-appointments.manifest.json)
(matching [profiles/appointments](../profiles/appointments/README.md)), and
[BrightNest Cleaning](../examples/pilot-partner/manifest.json) — a fictional
design-partner pilot whose manifest drives a runnable server end to end
([examples/pilot-partner](../examples/pilot-partner/README.md), simulated
in CI; friction log in [docs/pilot/SIMULATION-LOG.md](pilot/SIMULATION-LOG.md)).

Discovery-level declarations are manifest fields too: `graceful_gaps`,
`scopes_supported`, `conversation_policy`, and `extensions_supported` pass
through to compiled `merchant-agent-protocol.json` (the validator requires the
first three at L1). They are never fabricated: absent stays absent, except
`scopes_supported`, which the compiler derives from capability `scopes`
when the manifest omits it. `pricing.fixed_amount` (with
`pricing.model: "fixed"`) is authorable and hash-bound, mirroring
[schemas/capability.schema.json](../schemas/capability.schema.json).

## Rules the compiler enforces

- **Must-ignore unknown descriptive fields; reject unknown consent-bearing
  ones.** Unknown top-level/business/bindings fields are ignored and never
  affect output. Unknown fields inside a capability (or its
  commitment/pricing/data_required) are consent/price-bearing: the compiler
  rejects them rather than silently dropping a consent condition
  (spec/MUST-IGNORE-AND-VERSIONING.md §2.1). Known fields with wrong types
  are errors.
- **No silent commitment.** A capability with `binding_quote: true` and
  `approval_requirement: "none"` refuses to compile. An agent must never be
  able to commit the user without approval, in any binding.
- **Approval semantics are never dropped.** A2A skills, MCP tools, and
  OpenAPI capability operations carry `approval_requirement` /
  `binding_quote` / `capability_hash` in metadata (`x-merchant-agent-protocol` in OpenAPI) and
  descriptions, because none of those formats has a native equivalent.
  Transactable OpenAPI capability operations return a signed quote, never
  an execution. An MCP host must still gate
  transactable tools behind a real approval surface; annotations are hints,
  not consent. Silent degradation through adapters is non-conformant
  ([spec/PROFILES-AND-EXTENSIONS.md](../spec/PROFILES-AND-EXTENSIONS.md)).
- **No private keys in manifests.** Public keys only; a manifest containing
  private key material fails validation. See
  [docs/KEY-CUSTODY.md](KEY-CUSTODY.md).
- **Identity anchors agree.** Every binding names the same domain and points
  back to the same Merchant Agent Protocol discovery URL, so an agent arriving via PAP, A2A, MCP,
  OpenAPI, or UCP can cross-check it is talking to the same business.
- **Capability semantics are hash-bound.** The compiler computes each
  capability's `capability_hash` (SHA-256 of the canonical semantic
  projection, spec/MUST-IGNORE-AND-VERSIONING.md §4.2) into signed
  discovery `capabilities[]`, A2A/MCP metadata, and OpenAPI `x-merchant-agent-protocol`; the
  business's quotes carry the same hash, so approval binds the exact
  semantics. Advertising `endpoints.openapi` commits the business to
  serving the generated document — a dead URL is non-conformant. Since
  cycle 5 the three in-repo servers honour that themselves: each serves
  `GET /merchant-agent-protocol/openapi.json` (gateway tenant-scoped at
  `/brands/:domain/merchant-agent-protocol/openapi.json`, unknown tenant 404, suspended 410)
  generated live from its actual `capabilities()` via the compiler's
  shared `buildOpenApi` — one source of truth, so the served document
  cannot drift from the compiler binding and its `x-merchant-agent-protocol`
  `capability_hash` values equal the signed-discovery hashes — and
  advertises `endpoints.openapi` in signed discovery, base URL = the
  public/brand origin, read rate-limit bucket
  (`conformance/cycle5-openapi.mjs`, 39 checks, CI). Honest caveats:
  per-capability OpenAPI operations remain a binding definition, not a
  claim the servers route `POST /merchant-agent-protocol/capabilities/:id` — the generic
  lifecycle paths are the ones they implement; the gateway prototype has
  no Host-based canonical-brand route, so the brand-origin URL in
  discovery/the document is served via the `/brands/:domain/` prefix
  until a CNAME/reverse proxy maps the brand domain onto it; and the
  shared import means copying a server directory standalone now also
  requires copying `tools/compile_manifest.mjs` (adjusting the import).

## Signing

Without `discovery_signature` in the manifest, `merchant-agent-protocol.json` carries
a clearly marked `UNSIGNED-...` placeholder. Sign the generated document
with the active key (canonicalization:
[spec/CANONICALIZATION.md](../spec/CANONICALIZATION.md)) before publishing,
or supply a pre-computed `discovery_signature`. The compiler never holds
private keys.

First key, for a partner who has none yet:

```bash
node tools/keygen.mjs --key-id acme-2026-01 \
  --out ~/.merchant-agent-protocol-keys/acme.json --manifest manifest.json
```

That writes the key file (mode 0600, refuses to overwrite) and inserts
the public half into the manifest's `signing_keys`. Keep the key file
out of the repo / in a secret manager; rotate later with
`tools/rotate_key.mjs` (see [docs/KEY-CUSTODY.md](KEY-CUSTODY.md)).

## Caveats, honestly

- **PAP/A2A/UCP field names** follow those specs as researched in this repo
  (PAP: [adapters/pap/poppy.example.json](../adapters/pap/poppy.example.json);
  UCP: [research/market-landscape.md](../research/market-landscape.md)).
  Verify against the current upstream schemas before publishing; the UCP
  output is explicitly a stub — checkout stays UCP/ACP's system of record,
  Merchant Agent Protocol carries the quote/approval/receipt lifecycle around it.
- Generated documents advertise capabilities; they do not implement them.
  The endpoints must actually serve Merchant Agent Protocol actions and pass
  [conformance](../conformance/README.md) before any conformance claim.
- Draft 0.1, no adopters yet. The manifest format will change; must-ignore is
  what makes that survivable.

## Tests

```bash
node tools/compile_manifest.test.mjs   # shape, determinism, must-ignore, validation
node conformance/cycle5-openapi.mjs    # all three servers serve + advertise openapi.json live
python3 tools/validate_schemas.py      # manifest schema + generated discovery validate
```
