# Proposal (DRAFT — NOT SUBMITTED): Business-commitment extension for A2A

Status: local draft for maintainer review. Do not submit upstream
without explicit approval. Target: A2A extension mechanism / community
process (AAIF). A2A 1.0.0 (2026-03-12), 1.0.1 stable, 1.1 at release
candidate per fundamentals brief; this proposal asks for nothing in
A2A core.

## 1. Summary

Define an A2A extension, `https://jingyao1991.github.io/merchant-agent-protocol/a2a/extensions/business-commitment/v0.1`
(URI-namespaced per A2A extension convention), that gives A2A tasks
business-commitment semantics A2A deliberately does not define: a
signed binding quote artifact, approval bound to the exact quote hash
as the `input-required` boundary, idempotent execution, and a signed
receipt artifact — plus a first vertical profile, appointments/service
businesses (catalog, availability, booking create/change/cancel, quote
request, handoff). An A2A agent that ignores the extension sees an
ordinary task; one that implements it can transact with a business
first-party instead of treating it as an opaque chat endpoint.

## 2. Rationale

- A2A is the neutral, foundation-governed agent-to-agent layer (Agent
  Card, tasks, messages, artifacts, streaming, push) and the natural
  binding for business-to-Merchant Agent Protocols, which Poppy (consumer-to-
  company) does not address. Publishing this binding is the hedge if
  any single front-door protocol stalls.
- A2A auth is delegated to standard web mechanisms and left to the
  implementer; nothing in A2A binds a price, binds approval to exact
  terms, caps a payment, or proves what happened. PACT (Decagon +
  Instinct, on A2A + OAuth) independently reached the same gap for
  sign-in and receipts — evidence the layer is wanted.
- Service businesses (appointments, quotes, local services) have no
  agreed schema in UCP (retail-first) or elsewhere. One capability
  model published through several bindings (Poppy, A2A, MCP, UCP) is
  the pattern UCP itself uses; this proposal is the A2A binding of
  that model, generated from the same manifest (`docs/MANIFEST.md`).

## 3. What the extension defines

### 3.1 Agent Card declaration

Skills are generated 1:1 from typed capabilities (id, tags from action
type/profile, approval requirement and data-part convention in the
description, example inputs). The extension is declared in the card's
capabilities/extensions with `required: false`; streaming/push are
declared honestly (`false` until implemented — never advertised
unimplemented).

### 3.2 Task lifecycle mapping (implemented, `adapters/a2a/`)

| Merchant Agent Protocol step | A2A shape |
|---|---|
| Quote / quote-request | `SendMessage` with structured data part `{merchant_agent_protocol:{action:"quote",capability_id,parameters}}` → task `TASK_STATE_INPUT_REQUIRED`, signed quote as artifact |
| Approve + execute | Follow-up message on same task: `{merchant_agent_protocol:{action:"approve",user_confirmed:true,commitment_hash,approver,scope,payment_authorization,idempotency_key}}` → `TASK_STATE_COMPLETED`, signed receipt as artifact |
| Search / catalog / status | Completes immediately with results artifact |
| Cancel | `CancelTask`; post-execution requires explicit user confirmation, then signed cancellation-receipt artifact |
| Refusal / consent error | Task stays `input-required` with taxonomy error; quote is not burned |

Normative rules:

- **Never auto-approve.** Exact `commitment_hash` (checked against the
  task's quote), explicit approver/scope, and `user_confirmed:true`
  are required before an approval is signed/sent. Text parts are for
  humans/models and cannot by themselves create a binding quote or
  approval.
- The adapter/business verifies Ed25519 signatures on discovery/
  quote/receipt and recomputes the commitment hash; verification
  failure fails the task rather than passing through.
- Execute is idempotent by key across retries/duplicates; approval is
  single-use; payment authorization is bound to the hash with an
  amount cap; receipts are signed, stable, and dispute evidence.
- Dialects: A2A 1.0 shapes (`TASK_STATE_*`, `ROLE_USER`, `{text}`/
  `{data}` parts, `{task}` wrapper) and 0.3 aliases (`message/send`,
  `input-required`, `kind`-tagged parts) both served, chosen per
  request (`A2A-Version` header, else method name).

### 3.3 Appointments profile over A2A

The eight capabilities of `profiles/appointments/` (list_services,
search_availability, reserve, reschedule, cancel, status,
request_quote, request_handoff) map to skills unchanged; quote terms
(total price, deposit, free-cancel deadline, exact late-cancel/no-show
fees, `amount_cap`) travel in the signed quote artifact, so an A2A
client can render exact approval terms without profile-specific code,
and profile-aware clients can compare policies machine-readably via
the namespaced extension object in the quote.

## 4. Schema references

- Capability / quote / approval / receipt / lifecycle-event / error /
  dispute-evidence JSON Schemas (draft 2020-12, closed objects,
  must-ignore except price/consent/safety-bearing unknowns):
  `schemas/*.schema.json`
- Appointments profile + examples: `profiles/appointments/`
- A2A adapter (zero-dependency, seller + reference e2e, 37/37;
  official `@a2a-js/sdk` 1.3.0 client interop 2026-12-20, 1.0 +
  v0.3 compat transports): `adapters/a2a/README.md`, `server.mjs`,
  `test.mjs`, `interop-sdk.mjs`
- Manifest compiler emitting Agent Card + poppy.json + MCP tools +
  UCP profile from one model: `tools/compile_manifest.mjs`,
  `docs/MANIFEST.md`
- Canonicalization (hash/signature rules): `spec/CANONICALIZATION.md`;
  scopes with reversibility hints: `spec/SCOPES.md`

## 5. Compatibility

- **No A2A core change.** Agent Card discovery at
  `/.well-known/agent-card.json`, JSON-RPC binding, task states, and
  artifacts are used as specified. Extension is optional
  (`required: false`); unknown extension data is ignored by
  non-implementers.
- **Versioning:** extension URI carries its major version; independent
  lifecycle draft → RC → stable → deprecated (≥12-month sunset) →
  removed, mirroring MCP/A2A practice; archival receipt verification
  indefinite.
- **Auth:** standard mechanisms only (OAuth 2.x + PKCE, DPoP, API keys,
  mTLS as A2A allows; Web Bot Auth signatures for operator identity).
  Scopes gate account access, never substitute for per-commitment
  approval. Pairwise pseudonymous user ids; no raw identity by default.
- **Honest gaps in current implementation** (declared, not hidden): no
  streaming/SSE, push notifications, JWS-signed agent cards, extended
  card, or gRPC/HTTP+JSON bindings yet; in-memory adapter tasks; not
  yet run against the official A2A conformance suite/SDKs, so wire
  compatibility across the 1.0/0.3 dialect split is best-effort.
  Running the official suite is a pre-submission task.

## 6. Alignment asks / open questions for A2A community

1. Is a commitment-semantics extension (quote/approve/receipt
   artifacts + input-required approval boundary) the right shape, or
   should parts of it (e.g. signed receipt artifact type) be proposed
   as core artifact conventions?
2. Registry/discovery beyond a known domain is an open A2A topic; our
   verified-registry prototype (validator-checked listings, signed
   expiring badges, no pay-to-rank) is offered as implementation
   evidence, not as a competing registry claim.
3. Relationship to PACT: converge receipt/approval shapes with PACT
   authors (now in the Poppy working group) before either hardens.
4. Extension URI ownership/naming expectations for community
   extensions under AAIF governance.

## 7. Evidence offered

Working A2A adapter + manifest compiler + appointments profile +
conformance/adversarial/fault harnesses in this repo, Apache-2.0,
Draft 0.1, zero adopters claimed. Payments simulated; no independent
implementations yet.
