# Capability manifest: one model, many bindings

A business should describe itself **once** and be discoverable everywhere
personal agents look. The capability manifest is that single authoring model;
the compiler (`tools/compile_manifest.mjs`) generates each protocol's
discovery document from it. The manifest itself is **not a wire protocol and
not a competing standard** — it is build-time input. Every generated document
is a profile/binding of an existing standard, owned by that standard's
governance. BAP's contribution is the shared capability model and the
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
| `business-agent.json` | `/.well-known/business-agent.json` | BAP discovery ([schemas/discovery.schema.json](../schemas/discovery.schema.json)) |
| `poppy.json` | `/.well-known/poppy.json` | PAP 1.0, BAP riding its domain-namespaced extension ([adapters/pap](../adapters/pap/README.md)) |
| `agent-card.json` | `/.well-known/agent-card.json` | A2A agent card; capabilities become skills |
| `mcp-tools.json` | served by your MCP server (`tools/list`) | MCP tool list; one tool per capability |
| `ucp-profile.json` | `/.well-known/ucp` | UCP profile **stub** (see caveats) |

## The model

Schema: [schemas/manifest.schema.json](../schemas/manifest.schema.json).
A manifest carries business identity, public signing keys, policies, human
fallback, and `capabilities[]` — each a BAP capability
([schemas/capability.schema.json](../schemas/capability.schema.json)) minus
the business ref, which the compiler injects. Optional `bindings` hints
(PAP scopes, A2A streaming, MCP tool prefix, UCP checkout) tune a generated
binding; hints never change capability semantics, consent, or pricing.

Examples: [Maren & Oak](../examples/manifest/maren-and-oak.manifest.json)
(independent retail seller, matching
[examples/independent-seller](../examples/independent-seller/README.md)) and
[Northwind appointments](../examples/manifest/northwind-appointments.manifest.json)
(matching [profiles/appointments](../profiles/appointments/README.md)).

## Rules the compiler enforces

- **Must-ignore unknown fields.** Unknown fields at every level — top level,
  business, capability, bindings — are ignored and never affect output, so a
  newer manifest stays readable by older tooling. Known fields with wrong
  types are errors. This mirrors how PAP agents ignore unknown extensions:
  forward compatibility by ignoring, not by versioning everything.
- **No silent commitment.** A capability with `binding_quote: true` and
  `approval_requirement: "none"` refuses to compile. An agent must never be
  able to commit the user without approval, in any binding.
- **Approval semantics are never dropped.** A2A skills and MCP tools carry
  `approval_requirement` / `binding_quote` in metadata and descriptions,
  because neither format has a native equivalent. An MCP host must still gate
  transactable tools behind a real approval surface; annotations are hints,
  not consent. Silent degradation through adapters is non-conformant
  ([spec/PROFILES-AND-EXTENSIONS.md](../spec/PROFILES-AND-EXTENSIONS.md)).
- **No private keys in manifests.** Public keys only; a manifest containing
  private key material fails validation. See
  [docs/KEY-CUSTODY.md](KEY-CUSTODY.md).
- **Identity anchors agree.** Every binding names the same domain and points
  back to the same BAP discovery URL, so an agent arriving via PAP, A2A, MCP,
  or UCP can cross-check it is talking to the same business.

## Signing

Without `discovery_signature` in the manifest, `business-agent.json` carries
a clearly marked `UNSIGNED-...` placeholder. Sign the generated document
with the active key (canonicalization:
[spec/CANONICALIZATION.md](../spec/CANONICALIZATION.md)) before publishing,
or supply a pre-computed `discovery_signature`. The compiler never holds
private keys.

## Caveats, honestly

- **PAP/A2A/UCP field names** follow those specs as researched in this repo
  (PAP: [adapters/pap/poppy.example.json](../adapters/pap/poppy.example.json);
  UCP: [research/market-landscape.md](../research/market-landscape.md)).
  Verify against the current upstream schemas before publishing; the UCP
  output is explicitly a stub — checkout stays UCP/ACP's system of record,
  BAP carries the quote/approval/receipt lifecycle around it.
- Generated documents advertise capabilities; they do not implement them.
  The endpoints must actually serve BAP actions and pass
  [conformance](../conformance/README.md) before any conformance claim.
- Draft 0.1, no adopters yet. The manifest format will change; must-ignore is
  what makes that survivable.

## Tests

```bash
node tools/compile_manifest.test.mjs   # shape, determinism, must-ignore, validation
python3 tools/validate_schemas.py      # manifest schema + generated discovery validate
```
