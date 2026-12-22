# Conformance by binding

Status: Draft 0.1, 2026-12-20. Per the fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`): Merchant Agent Protocol is a conformance
profile + extension set over existing standards, not a competing wire
protocol. One capability manifest compiles to every binding
([MANIFEST.md](MANIFEST.md)); this document says what "conformant"
means per binding, what we test ourselves, and what still needs the
upstream projects' own validators.

**Honest status up front:** internal suites below run in CI. On
2026-12-20, with maintainer approval, the **Poppy upstream kit
validator was executed offline** (`check --file`, no network) against
manifest-compiler-generated `poppy.json` for both example manifests:
**8 passed, 0 failed, 0 warnings, 6 skipped** (network-only checks)
each, exit 0 (§2, §7). Later the same day (loop 11) a **live Poppy
guest surface** (`adapters/pap/server.mjs`) passed **79/79 local
checks**, and the upstream validator was re-run offline on its
live-generated `poppy.json`: **8/0/0/6, exit 0** (§2). Still not
tested: HTTPS deployment, the upstream live validator, sign-in/OAuth,
or a real PAP host/agent.
Also on 2026-12-20 the **official A2A SDK client**
(`@a2a-js/sdk` 1.3.0) was driven against the A2A adapter end-to-end
(1.0 transport and v0.3 compat transport; §3, §7) — that is SDK
interop, not the A2A conformance suite, and no UCP upstream
validator has run. Claim only "Merchant-Agent-Protocol-conformant (self-tested); Poppy
1.0 discovery document passes upstream offline check 2026-12-20;
A2A adapter interoperates with official @a2a-js/sdk 1.3.0 client
2026-12-20" — never "Poppy/A2A/UCP certified".

Legend: ✅ implemented + internal test in CI · 🟡 implemented,
partial/manual check · ⬜ not implemented / not yet run.

## 1. Merchant Agent Protocol core (the contract layer we own)

Discovery `/.well-known/merchant-agent-protocol.json`, typed capabilities,
quote → approve (hash-bound) → execute (idempotent) → receipt,
cancel/dispute/support, graceful gaps, scopes, disclosure/handoff.

- [x] ✅ Signed discovery; identity anchor = domain; keys with
  rotation/revocation (`conformance/key-lifecycle.mjs`)
- [x] ✅ Binding signed quotes; approval bound to commitment hash;
  wrong-hash / replay / backdated approval rejected
  (`conformance/adversarial.mjs`, `conformance/faults.mjs`)
- [x] ✅ Idempotent execute incl. dropped-response and restart
  (`conformance/persistence-test.mjs`, `faults.mjs`)
- [x] ✅ Signed receipts, cancel, dispute evidence bundle
  (`conformance/validate.mjs` — L1–L4, 31/31 vs reference)
- [x] ✅ Must-ignore unknown fields; safety-critical unknowns refused
  (`conformance/fundamentals.mjs`, `spec/MUST-IGNORE-AND-VERSIONING.md`)
- [x] ✅ Scope vocabulary with change/reversibility/personal-data hints
  (`spec/SCOPES.md`); graceful gaps + feedback endpoint in discovery
- [x] ✅ Cross-implementation canonicalization (TS/Python/validator)
  (`tools/interop_test.py`)
- [ ] ⬜ Independent (non-repo) implementation passing L3/L4 unassisted
  — the real conformance proof; zero so far

Levels: L1 discoverable · L2 quotable · L3 transactable · L4 full
lifecycle. Registry badges are issued only from a live validator pass
and expire in 90 days.

## 2. Poppy / PAP 1.0 (front door: discovery, session, sign-in)

Spec: https://personalagentprotocol.org/docs/1.0/spec ·
Adapter: [adapters/pap/](../adapters/pap/README.md) ·
Research: [research/pap-deep-dive.md](../research/pap-deep-dive.md)

- [x] ✅ `poppy.json` generated from manifest, Merchant Agent Protocol advertised via
  domain-namespaced extension (`tools/compile_manifest.test.mjs`)
- [x] ✅ Identity-anchor match across poppy.json / merchant-agent-protocol.json
  / serving host (compiler-enforced)
- [x] 🟡 Session carriage specified: Merchant Agent Protocol calls ride `Poppy-Session`
  JWT + OAuth token; guest = session only; scopes gate account access,
  never per-commitment approval (loop 11: guest session verification implemented in `adapters/pap/server.mjs`, ES256 delegated-key + CIMD jwks_uri; sign-in/OAuth not implemented)
- [x] 🟡 Operations-extension mapping (refuse-with-terms → approve →
  retry) documented in `adapters/pap/mapping.md`
- [x] ✅ **Upstream kit validator executed (offline)** 2026-12-20
  (maintainer-approved): upstream commit `1eef4ec` (2026-12-19),
  `node kit/company/validate/index.ts check --file <poppy.json>`
  (offline mode inspected first: discovery-document checks only, no
  network requests). Generated `poppy.json` from both
  `examples/manifest/maren-and-oak.manifest.json` and
  `examples/manifest/northwind-appointments.manifest.json`, plus
  `adapters/pap/poppy.example.json`: each **8 passed / 0 failed /
  0 warnings / 6 skipped, exit 0**. Passed: `discovery.json`,
  `discovery.schema`, `discovery.protocol-version` (1.0),
  `discovery.interface-present`, `discovery.extension-names`,
  `discovery.sign-in-disabled`, `discovery.web-disabled`,
  `discovery.web-unscoped`. Skipped (need network/host):
  `discovery.https`, `discovery.redirects-https`,
  `discovery.redirects-well-known`, `discovery.supported-versions`,
  `discovery.versions-same-company`, `discovery.domain-matches-host`.
  The run found no defects; reviewing its output against the brief
  did surface one gap the validator doesn't check: generated
  `auth` omitted `scopes`/`scope_hints` (PAP 1.0 spec 3.1 recommends
  describing offered scopes). Compiler now emits both from
  `bindings.pap.oauth_scope_details` (manifest schema + examples
  updated, test assertions added); regenerated documents re-ran
  through the upstream validator same day: still 8/0/0/6, exit 0.
  Scope limit:
  document shape only — interfaces/sign-in/extensions milestones
  were not exercised (offline mode runs discovery checks only).
  Preceding static pre-check, same date, same commit:
  (2026-12-19, validator targets PAP 1.0): generated `poppy.json`
  (Maren & Oak manifest) and `adapters/pap/poppy.example.json` compared
  field-by-field with the kit's discovery schema and discovery checks.
  Four defects found in our output and fixed in
  `tools/compile_manifest.mjs` + example, with regression assertions in
  `tools/compile_manifest.test.mjs` (20/20):
  1. `agent.protocols` was a list of URL strings; PAP requires
     `{type, endpoint, description}` objects.
  2. `apis` entries lacked the required `description`.
  3. `extensions` values were objects (operations version a number);
     PAP requires a list of entries with a string `version` per
     extension — Merchant Agent Protocol payload now rides inside the version-1 entry.
  4. `supported_versions` pointed "1.0" at the spec URL; it maps
     *other* versions to that version's document on the same host, so
     the compiler now omits it.
  Post-fix, the generated document satisfied every statically
  checkable discovery rule we could read — and then passed the
  executed offline validator above.
- [x] 🟡 **Live Poppy surface (loop 11, 2026-12-20)** —
  `adapters/pap/server.mjs` wraps a Merchant Agent Protocol business: serves live-generated
  `/.well-known/poppy.json` (verified signed Merchant Agent Protocol discovery, Merchant Agent Protocol
  cross-advertised), conversations/messages/events/handoff/cancel,
  Direct Conversations, tasks/feedback, operations v3 mapping
  (revision = commitment_hash, terms embed signed quote, never
  auto-approve), honest guest auth (`auth.disabled`, OAuth metadata
  501, bearer rejected). 79/79 local checks with real ES256
  Poppy-Session JWTs vs throwaway CIMD. Upstream offline validator on
  live-generated document: 8/0/0/6 exit 0 (commit `1eef4ec`). Not
  done: HTTPS deployment + live validator, sign-in/OAuth scopes,
  browser-join, real PAP agent. Never "Poppy certified".
- [ ] ⬜ Sign-in / handoff / Direct Conversations checked against a
  real PAP personal agent — manual-only even in the upstream kit
- [ ] ⬜ PAP 1.1 alignment (draft, not for implementers at research
  time) — see [WATCHLIST.md](WATCHLIST.md)

## 3. A2A 1.0 (neutral agent-to-agent binding)

Spec: https://a2a-protocol.org/ · Adapter:
[adapters/a2a/](../adapters/a2a/README.md)

- [x] ✅ Agent Card at `/.well-known/agent-card.json` generated live
  from signed Merchant Agent Protocol discovery; capabilities → skills; approval semantics
  carried in skill metadata, never dropped
- [x] ✅ Task lifecycle: quote → `TASK_STATE_INPUT_REQUIRED` + signed
  quote artifact; approve+execute → `TASK_STATE_COMPLETED` + signed
  receipt artifact; cancel → `TASK_STATE_CANCELED`
  (`node adapters/a2a/test.mjs`, 37/37, 1.0 + 0.3 dialects)
- [x] ✅ Never auto-approve: exact commitment hash +
  `user_confirmed` required; refusals keep task input-required
- [x] 🟡 **Official A2A SDK interop run 2026-12-20** —
  `@a2a-js/sdk` 1.3.0 (npm, installed in /tmp; adapter stays
  zero-dependency) driven via `adapters/a2a/interop-sdk.mjs`
  against seller + adapter: `ClientFactory.createFromUrl` card
  resolution, `getAgentCard`, quote → `TASK_STATE_INPUT_REQUIRED`
  + signed quote artifact, unconfirmed approval refused,
  approve+execute → `TASK_STATE_COMPLETED` + signed receipt
  artifact, `getTask`, `listTasks` (status/historyLength/
  includeArtifacts honored), `cancelTask` + cancellation-receipt
  artifact, unknown-task `JsonRpcTaskNotFoundError` — all pass,
  on both the 1.0 transport and the SDK's v0.3 compat transport
  (forced via the card's 0.3 interface). Bugs found by the SDK
  and fixed: `GetTask`/`CancelTask` must return the bare Task
  (only `SendMessage` wraps `{task: ...}`); `ListTasks` filters/
  pagination were ignored and response lacked
  `nextPageToken`/`pageSize`/`totalSize`; card lacked 1.0
  `capabilities.extendedAgentCard: false` and empty
  `securitySchemes`/`securityRequirements`. Observed SDK-side
  gating consistent with the card: push-config calls fail
  client-side (`PushNotificationNotSupportedError`),
  `sendMessageStream` falls back to non-streaming send when
  `streaming: false`. This is client interop, **not** the
  official A2A conformance suite.
- [ ] ⬜ Streaming/SSE, push notifications, JWS-signed cards, gRPC /
  HTTP+JSON bindings (declared `false`/absent on the card)
- [ ] ⬜ **Official A2A conformance suite run** — not yet run
  (see §7); SDK interop above covers the JSON-RPC client path only

## 4. MCP (tools/data binding)

Adapter: [adapters/mcp/](../adapters/mcp/README.md)

- [x] ✅ Lifecycle as MCP tools (`merchant_agent_protocol_discover`,
  `merchant_agent_protocol_list_capabilities`, `merchant_agent_protocol_quote`, `merchant_agent_protocol_approve`, `merchant_agent_protocol_execute`,
  `merchant_agent_protocol_receipt`, `merchant_agent_protocol_status`, `merchant_agent_protocol_cancel`) over stdio JSON-RPC
  (`node adapters/mcp/test.mjs`, 35/35)
- [x] ✅ Manifest compiler emits MCP `tools/list` shape with approval
  semantics in descriptions/`_meta`
- [x] ✅ Refused approvals without commitment hash / user confirmation
- [x] 🟡 Remote (Streamable HTTP) MCP transport
  (`adapters/mcp/http-server.mjs`, zero-dependency, same tools/logic
  as stdio): `POST /mcp` initialize/tools/list/tools/call, protocol
  negotiation 2025-03-26/2025-06-18, `Mcp-Session-Id` sessions
  (400 missing / 404 unknown-expired / DELETE terminates), honest
  `GET /mcp` 405 (no server-initiated SSE), Origin/Host
  DNS-rebinding guard, loopback bind by default, optional static
  `MCP_AUTH_TOKEN` bearer. Protocol-level test
  `node adapters/mcp/http-test.mjs` 57/57 vs the reference business,
  incl. execute-without-approval and approve-without-hash/confirmation
  failing over HTTP (never auto-approve survives the binding).
  Limits: the official `@modelcontextprotocol/sdk` client was not
  available offline (not in npm cache/node_modules; no network
  install), so no SDK/host interop claim yet (§7.4); no JSON-RPC
  batching; 2024-11-05 not offered on this transport; sessions are
  in-memory and process-global state means one process serves one
  trusted host/tenant, not multi-tenant isolation.
- [ ] ⬜ OAuth resource binding as PAP profiles it (static bearer token
  only today; no protected-resource metadata or per-user tokens)
- [ ] ⬜ MCP 2026-07-28 stateless-core / extensions-framework audit
  against the live spec — see [WATCHLIST.md](WATCHLIST.md)

## 4b. OpenAPI (wire API binding)

- [x] ✅ Manifest compiler emits `openapi.json` (OpenAPI 3.1): core
  lifecycle paths as the reference servers route them
  (quote/approve/execute/receipt/cancel/status/events/subscriptions/
  grants), one operation per capability with its input/output schemas,
  `$ref`s to the canonical Merchant Agent Protocol schemas, the error taxonomy, and
  approval semantics in `x-merchant-agent-protocol` + descriptions — transactable
  capability operations return a signed quote, never an execution
  (`tools/compile_manifest.test.mjs`, `conformance/cycle4-wire-versioning.mjs`)
- [x] ✅ Discovery advertises `endpoints.openapi`; poppy.json's openapi
  API entry now points at a document the compiler actually emits
- [x] ✅ Serving `openapi.json` from the reference/seller/gateway servers
  themselves (cycle 5): each serves `GET /merchant-agent-protocol/openapi.json` generated
  live from its actual `capabilities()` via the compiler's shared
  `buildOpenApi` (one source of truth — served document cannot drift
  from the compiler binding) and advertises `endpoints.openapi` inside
  signed discovery; base URL = public/brand origin, `x-merchant-agent-protocol`
  `capability_hash` equals the signed-discovery hash for every
  capability, approval semantics preserved, read rate-limit bucket.
  Gateway is tenant-scoped (`/brands/:domain/merchant-agent-protocol/openapi.json`, no
  cross-tenant name/domain/hash leakage, unknown tenant 404, suspended
  410). Proven by `conformance/cycle5-openapi.mjs` (39/39, CI).
  Caveats, honestly: per-capability OpenAPI operations are still a
  binding definition for implementers, not a claim that the servers
  route `POST /merchant-agent-protocol/capabilities/:id` — the generic lifecycle paths are
  the ones they implement; the gateway prototype has no Host-based
  canonical-brand route, so the brand-origin URL advertised in
  discovery is fetched via the `/brands/:domain/` prefix until a
  CNAME/reverse proxy maps the brand domain onto the gateway; the
  shared builder import means copying a server directory standalone now
  also requires copying `tools/compile_manifest.mjs`. No upstream
  OpenAPI validator has been run against the served document (§7) —
  internal harness only.

## 5. UCP (commerce: catalog/cart/checkout) — stub only

- [x] 🟡 Manifest compiler emits `ucp-profile.json` **stub** pointing
  at a checkout endpoint; retail enabled / services disabled logic
  tested (`tools/compile_manifest.test.mjs`)
- [ ] ⬜ Real UCP catalog/cart/checkout implementation — deliberately
  not built; checkout stays UCP/ACP's system of record, Merchant Agent Protocol supplies
  quote/approval/receipt semantics around it
- [ ] ⬜ **UCP profile validation against upstream schemas/checker** —
  not yet run (see §7). Do not publish the stub as a live
  `/.well-known/ucp` claiming checkout support that doesn't exist.

## 6. Payments (AP2 / ACP / wallets) — reuse, never reinvent

- [x] 🟡 Payment authorization bound to commitment hash + amount cap
  in core lifecycle; simulated in examples (no live rails)
- [ ] ⬜ AP2 mandate format alignment (v0.2, FIDO) — reuse their
  signed-mandate shape rather than inventing approval proofs
- [ ] ⬜ Any live-money path — gated on hardening Gate C
  ([HARDENING-PLAN.md](HARDENING-PLAN.md))

## 7. Test plan vs public upstream validators (Poppy offline + A2A SDK interop done 2026-12-20; rest not yet run)

Run in this order; record date, upstream version/commit, command, and
result in this file when done. A failure here downgrades the binding's
claim above until fixed.

1. **Poppy kit validator.** Source: PAP repo
   `github.com/personal-agent-protocol/personal-agent-protocol`,
   `kit/company` (dependency-free Node validator; covers survey +
   foundation + signed-out interfaces, offline `poppy.json` check).
   Status 2026-12-20: **offline check executed and passed** (both
   example manifests + adapter example: 8 pass / 0 fail / 0 warn /
   6 network-skips, exit 0; §2). Reproduce: generate via
   `node tools/compile_manifest.mjs examples/manifest/maren-and-oak.manifest.json --out /tmp/merchant-agent-protocol-bindings`,
   then in a clone of the PAP repo at `1eef4ec` run
   `node kit/company/validate/index.ts check --file /tmp/merchant-agent-protocol-bindings/poppy.json`.
   Remaining: the live
   signed-out checks additionally need a deployment that actually
   serves the advertised Poppy surface over HTTPS on a dotted host
   (§2 live-seller gap) plus a registered test personal-agent
   identity; the current seller alone is not that deployment. Expect
   manual-only gaps: sign-in, handoff, Direct Conversations,
   extensions. Spec reference:
   https://personalagentprotocol.org/docs/1.0/spec
2. **A2A conformance / SDK interop.** Source: https://a2a-protocol.org/
   (spec + SDKs; AAIF/Linux Foundation).
   Status 2026-12-20: **SDK interop executed and passed** with
   official `@a2a-js/sdk` 1.3.0 (1.0 + v0.3 compat transports;
   §3 lists checks and the three adapter bugs it exposed, all
   fixed). Reproduce: `npm install @a2a-js/sdk@1.3.0` in a scratch
   dir, then `A2A_SDK_DIR=<scratch> node adapters/a2a/interop-sdk.mjs`
   (spawns seller + adapter itself). Remaining: the official A2A
   conformance suite proper (server-side validation beyond one
   SDK client), and re-running on SDK/spec minor releases.
3. **UCP profile check.** Only after a real checkout endpoint exists
   (not the stub). Validate `/.well-known/ucp` against current UCP
   schemas (spec v2026-08-25 at research time; next release was
   slated 2027-01-07 — re-check, see WATCHLIST). Until then the stub
   stays unpublished.
4. **MCP host interop.** Load `adapters/mcp/server.mjs` in a real MCP
   host (Claude Desktop/Code config in adapter README) and complete a
   quote → approve → execute → receipt flow against the reference
   business. Internal stdio test already covers the protocol shapes;
   this checks host-side tool-schema acceptance.
5. **Re-run cadence:** on every upstream minor release for a binding
   we claim, and before any public conformance claim or design-partner
   onboarding. Internal CI stays the gate for Merchant Agent Protocol core.

## 8. Claim rules

- Claim per binding, with level and date: e.g. "Merchant Agent Protocol L4 (self-tested
  2026-12-20); Poppy live guest surface 79/79 local checks and
  upstream offline validator 8/0/0/6 on the live-generated
  `poppy.json` 2026-12-20 (no HTTPS deployment, live validator,
  sign-in, or real PAP host); A2A adapter
  interoperates with official @a2a-js/sdk 1.3.0 client 2026-12-20
  (conformance suite not run); UCP upstream validator not yet run".
- A binding generated by the compiler advertises; it does not
  implement. Generated `poppy.json`/Agent Card/UCP profile without
  the serving endpoints behind them is not conformance.
- Approval/commitment semantics must survive every binding; a binding
  that drops them is non-conformant even if upstream-valid.
