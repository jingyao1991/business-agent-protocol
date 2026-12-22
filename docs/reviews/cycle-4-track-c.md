> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 4, track C (wire API + versioning + llms.txt)

Date: 2026-12-20. Scope: cycle-1 remaining P1s Spec #12 (no wire API
definitions), Spec #13 (versioning holes), Adoption #5 (served llms.txt
relative links 404). Fundamentals brief constraint: one manifest, many
bindings. No push.

## Findings and fixes

### 1. No wire API definitions; advertised OpenAPI URL was dead (P1)

Attack/gap: `poppy.json` advertised an `openapi` API URL
(`<base>/bap/openapi.json`) that nothing generated or served. Binding
conformance rested on metadata hints (A2A skill metadata, MCP `_meta`)
that peers may ignore; there was no machine-readable definition of the
core lifecycle wire contract at all.

Fix: the manifest compiler now emits a sixth binding, `openapi.json`
(OpenAPI 3.1, `tools/compile_manifest.mjs` `buildOpenApi`):

- Core lifecycle paths exactly as the reference servers route them:
  discovery, capabilities, quote, approve, execute, receipt, status,
  cancel, dispute, events replay, event subscriptions
  (create/list/renew/delete), grants (issue/list/audit/revoke/delete).
- One operation per capability (`POST /bap/capabilities/<capability_id>`)
  carrying its input/output schemas as components. Transactable
  operations return a signed `Quote` — explicitly **not an execution** —
  with `next_steps: approve → execute`; `approval_requirement: none`
  operations return their output schema and state they cannot commit.
  The generic quote request also discriminates transactable capabilities
  via `oneOf` variants. Per-capability operations are a binding
  definition for implementers; the reference/seller/gateway servers
  implement the generic lifecycle paths and do not yet serve
  `openapi.json` themselves (documented in
  docs/CONFORMANCE-BY-BINDING.md §4b — they also do not advertise it).
- Schema `$ref`s to the canonical BAP schemas (not inlined copies),
  wrapper schemas for request/response bodies that have no standalone
  schema (execute, receipt-ownership, status, event replay,
  subscription, grant issuance), bearer security scheme for management
  tokens, `BAP-Protocol-Version`/`BAP-Extensions`/authenticated-read
  header parameters.
- Error taxonomy as wire contract: `x-bap-error-taxonomy` (8 categories,
  code pattern, retryable categories) plus per-operation taxonomy error
  responses referencing the error schema.
- Approval semantics never dropped: `x-bap-approval-semantics`
  (commitment-hash binding, single-use, no execute-without-approval,
  strong = biometric/passkey, exact cap equality, none rule) and
  per-capability `x-bap` (approval_requirement, binding_quote,
  capability_hash, pricing model, data fields, error codes).
- Discovery now advertises `endpoints.openapi` (schema + compiler), so
  the advertised URL is the document the compiler emits. Advertising it
  commits the business to serving it; a dead URL is non-conformant.

### 2. Versioning holes (P1)

Attacks/gaps: (a) signed instances (quote/approval/receipt/grant/event)
carried no protocol version — a future breaking change would be
indistinguishable from corruption; (b) capability semantics were
unsigned and unbound — the capabilities endpoint is unsigned and signed
discovery named only capability ids, so approval_requirement/pricing/
data_required could change between discovery and quote unchecked;
(c) three breaking-change regimes contradicted each other
(MUST-IGNORE "0.x additive line" vs GOVERNANCE "pre-1.0 minors may
break" vs PROFILES "additive within profile major", plus two different
deprecation windows).

Fixes:

- `protocol_version` inside the signed body of every instance the three
  servers issue (quote, receipt incl. cancellation, grant, lifecycle
  event incl. subscription challenge) and enforced on signed requests
  they accept (approval, grant, subscription, cancel/dispute) and quote
  requests: present-but-unsupported →
  `bap.validation.unsupported_version`, no state change (a refused
  approval does not burn the quote). Missing means a pre-cycle-4 peer
  speaking 0.1 and becomes required at the next minor — the tightening
  itself rides the breaking-unit bump. SDKs (TS/Python), reference and
  seller clients, MCP/A2A adapters, and demos now emit it in approvals;
  schemas define it (`common#/$defs/protocol_version`) on
  quote/approval/receipt/grant/lifecycle-event. SDK quote-field
  allowlists updated so the new known fields are not refused as unknown
  critical fields (the must-ignore tension, handled explicitly).
- `capability_hash`: SHA-256 of the canonical capability semantic
  projection (id, version, action type, business, input/output schemas,
  pricing, commitment, approval requirement, data required, idempotency,
  scopes, vertical profiles, error codes, deprecation; descriptive/
  volatile fields excluded; non-canonical numbers refuse to compile).
  Bound in signed discovery `capabilities[]`, on each served capability,
  in A2A/MCP/OpenAPI metadata, and inside the signed quote
  (`capability_version` + `capability_hash`, covered by
  `commitment_hash`, so approval binds the exact semantics). TS/Python
  SDKs verify served capabilities and quotes against signed discovery
  and refuse on mismatch. Schemas: discovery `capabilities[]` +
  `endpoints.openapi`, capability/quote `capability_hash`.
- One breaking-change regime in MUST-IGNORE-AND-VERSIONING.md §4: single
  definition of breaking vs additive for core/profiles/capabilities/
  extensions; pre-1.0 the minor is the breaking unit (within a minor,
  additive only), from 1.0 major; one deprecation window
  (max(12 months, two minors) / pre-1.0 max(6 months, one minor));
  §4.1 instance versioning, §4.2 capability hash. GOVERNANCE.md and
  PROFILES-AND-EXTENSIONS.md §6 now defer to it instead of restating
  divergent rules. CORE.md §12 and DISCOVERY-AND-VERIFICATION.md point
  at the generated OpenAPI wire definition.

Honest limits: `protocol_version` is emit-and-enforce-mismatch in 0.1,
not yet required-on-the-wire (deliberate transition, §4.1); capability
hash binds semantics as served, but a business can still change
semantics and re-sign discovery — the hash makes silent drift between
discovery/quote detectable, it does not freeze a business's catalog;
reference servers do not serve `openapi.json` yet.

### 3. Served llms.txt relative links 404ed; build did not check (P1)

Attack/gap: `site/build.mjs` copied repo-root `llms.txt` verbatim into
`site/dist/`; its 25 repo-relative links (README.md, spec/CORE.md,
schemas/, …) resolve on GitHub but 404 on the served site, and
`verifyLinks` only scanned HTML.

Fix: build rewrites llms.txt links with the same rules as Markdown pages
(converted pages → relative `.html`, everything else → absolute GitHub
blob/tree URL), reports source links whose target does not exist in the
repo, and `verifyLinks` now also checks relative links in the served
llms.txt (including anchors). Any dead link fails the build. Source
`llms.txt` is unchanged (its relative links are correct on GitHub).
`site/build.test.mjs` (6 checks) covers rewrite, dead-link detection,
and dist resolution; CI gained site build + test steps (previously only
the Pages workflow built the site, so CI never caught this).

## Verification

- New harness `conformance/cycle4-wire-versioning.mjs` (CI + conformance
  package scripts): **40/40** — compiler OpenAPI for both manifests
  (10), per server (reference, seller, gateway ×10): discovery/served/
  quote capability hashes agree and recompute, tampered semantics do not
  match, quote/receipt/events/grant carry `protocol_version`,
  unsupported version refused on quote/approval/grant with the quote
  unburned.
- Compiler tests 20 → **24/24** (OpenAPI structure/refs/taxonomy/
  approval semantics, capability-hash binding + tamper + float refusal,
  six bindings). Site build tests **6/6**; site build 891 internal links
  checked (was 882; +9 served llms.txt links), all resolve.
- Full CI sweep run locally (Node v24 vs CI Node 22, `python` shimmed):
  schemas 22/22, profiles 26/26, reference demo L4 31/31, MCP 35/35,
  A2A 58/58, TS SDK 70/70, Python SDK 74/74, registry 50/50, seller
  36/36, faults 81/81, interop 7/7, key-lifecycle 27/27, persistence
  63/63, fundamentals 22/22, event-replay 78/78, load 25/25, payment
  25/25, subscriptions 93/93, grants 126/126, cycle-2 46/46, cycle-3
  61/61, cycle-4-consistency 79/79, cycle-4-wire-versioning 40/40,
  site build + tests green.
- Gateway 43/43, domain-control 44/44, outbound 84/84, webhook-retry
  18/18, adversarial 300/300 on re-run. (First sweep caught a parallel
  cycle-4 track mid-edit on inbound rate limiting — transient 429 and
  gateway failures, none in wire/versioning paths; all green once that
  work landed.) **31/31 CI steps green** locally. No push from this
  track.

## Remaining

1. Serve `openapi.json` from reference/seller/gateway (and advertise it
   there only once served); decide whether per-capability OpenAPI
   operations get routed aliases or stay binding definitions.
2. `protocol_version` required-on-the-wire + `signed_at` into the signed
   body at the 0.2 bump (§4.1).
3. Validator checks for capability-hash agreement against live
   businesses (SDKs already enforce; conformance validator does not yet).
