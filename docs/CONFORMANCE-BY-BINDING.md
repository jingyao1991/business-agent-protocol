# Conformance by binding

Status: Draft 0.1, 2026-12-20. Per the fundamentals brief
(`research/fundamentals-brief-2026-12-20.pdf`): BAP is a conformance
profile + extension set over existing standards, not a competing wire
protocol. One capability manifest compiles to every binding
([MANIFEST.md](MANIFEST.md)); this document says what "conformant"
means per binding, what we test ourselves, and what still needs the
upstream projects' own validators.

**Honest status up front:** internal suites below run in CI. **No
upstream validator (Poppy kit, A2A, UCP) has been run against this
repo's outputs yet.** Until the test plan in §7 is executed, claim
only "BAP-conformant (self-tested)" per binding — never "Poppy/A2A/UCP
certified".

Legend: ✅ implemented + internal test in CI · 🟡 implemented,
partial/manual check · ⬜ not implemented / not yet run.

## 1. BAP core (the contract layer we own)

Discovery `/.well-known/business-agent.json`, typed capabilities,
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

- [x] ✅ `poppy.json` generated from manifest, BAP advertised via
  domain-namespaced extension (`tools/compile_manifest.test.mjs`)
- [x] ✅ Identity-anchor match across poppy.json / business-agent.json
  / serving host (compiler-enforced)
- [x] 🟡 Session carriage specified: BAP calls ride `Poppy-Session`
  JWT + OAuth token; guest = session only; scopes gate account access,
  never per-commitment approval (spec text in adapter; no live PAP
  session implementation in this repo)
- [x] 🟡 Operations-extension mapping (refuse-with-terms → approve →
  retry) documented in `adapters/pap/mapping.md`
- [ ] ⬜ **Upstream kit validator run** — not yet run (see §7)
- [ ] ⬜ Sign-in / handoff / Direct Conversations checked against a
  real PAP personal agent — manual-only even in the upstream kit
- [ ] ⬜ PAP 1.1 alignment (draft, not for implementers at research
  time) — see [WATCHLIST.md](WATCHLIST.md)

## 3. A2A 1.0 (neutral agent-to-agent binding)

Spec: https://a2a-protocol.org/ · Adapter:
[adapters/a2a/](../adapters/a2a/README.md)

- [x] ✅ Agent Card at `/.well-known/agent-card.json` generated live
  from signed BAP discovery; capabilities → skills; approval semantics
  carried in skill metadata, never dropped
- [x] ✅ Task lifecycle: quote → `TASK_STATE_INPUT_REQUIRED` + signed
  quote artifact; approve+execute → `TASK_STATE_COMPLETED` + signed
  receipt artifact; cancel → `TASK_STATE_CANCELED`
  (`node adapters/a2a/test.mjs`, 35/35, 1.0 + 0.3 dialects)
- [x] ✅ Never auto-approve: exact commitment hash +
  `user_confirmed` required; refusals keep task input-required
- [ ] ⬜ Streaming/SSE, push notifications, JWS-signed cards, gRPC /
  HTTP+JSON bindings (declared `false`/absent on the card)
- [ ] ⬜ **Official A2A conformance suite / SDK interop run** — not
  yet run (see §7); wire compatibility is best-effort until then

## 4. MCP (tools/data binding)

Adapter: [adapters/mcp/](../adapters/mcp/README.md)

- [x] ✅ Lifecycle as MCP tools (`bap_discover`,
  `bap_list_capabilities`, `bap_quote`, `bap_approve`, `bap_execute`,
  `bap_receipt`, `bap_status`, `bap_cancel`) over stdio JSON-RPC
  (`node adapters/mcp/test.mjs`, 27/27)
- [x] ✅ Manifest compiler emits MCP `tools/list` shape with approval
  semantics in descriptions/`_meta`
- [x] ✅ Refused approvals without commitment hash / user confirmation
- [ ] ⬜ Remote (HTTP) MCP transport + OAuth resource binding as PAP
  profiles it; current adapter is local stdio
- [ ] ⬜ MCP 2026-07-28 stateless-core / extensions-framework audit
  against the live spec — see [WATCHLIST.md](WATCHLIST.md)

## 5. UCP (commerce: catalog/cart/checkout) — stub only

- [x] 🟡 Manifest compiler emits `ucp-profile.json` **stub** pointing
  at a checkout endpoint; retail enabled / services disabled logic
  tested (`tools/compile_manifest.test.mjs`)
- [ ] ⬜ Real UCP catalog/cart/checkout implementation — deliberately
  not built; checkout stays UCP/ACP's system of record, BAP supplies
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

## 7. Test plan vs public upstream validators (not yet run)

Run in this order; record date, upstream version/commit, command, and
result in this file when done. A failure here downgrades the binding's
claim above until fixed.

1. **Poppy kit validator.** Source: PAP repo
   `github.com/personal-agent-protocol/personal-agent-protocol`,
   `kit/company` (dependency-free Node validator; covers survey +
   foundation + signed-out interfaces, offline `poppy.json` check).
   Steps: clone at a pinned commit; generate `poppy.json` via
   `node tools/compile_manifest.mjs examples/manifest/maren-and-oak.manifest.json --out /tmp/bap-bindings`;
   run the kit's offline discovery check against it, then its
   signed-out interface checks against a locally served seller +
   generated `poppy.json`. Expect manual-only gaps: sign-in, handoff,
   Direct Conversations, extensions. Spec reference:
   https://personalagentprotocol.org/docs/1.0/spec
2. **A2A conformance / SDK interop.** Source: https://a2a-protocol.org/
   (spec + SDKs; AAIF/Linux Foundation). Steps: start seller + A2A
   adapter (`adapters/a2a/README.md` quick start); fetch
   `/.well-known/agent-card.json`; drive `SendMessage`/`GetTask`/
   `CancelTask` with an official A2A SDK client (not our test) through
   quote → approve → receipt; validate card + task shapes against the
   1.0 schemas. Record dialect mismatches as adapter bugs.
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
   onboarding. Internal CI stays the gate for BAP core.

## 8. Claim rules

- Claim per binding, with level and date: e.g. "BAP L4 (self-tested
  2026-12-20); Poppy 1.0 discovery generated, upstream validator not
  yet run".
- A binding generated by the compiler advertises; it does not
  implement. Generated `poppy.json`/Agent Card/UCP profile without
  the serving endpoints behind them is not conformance.
- Approval/commitment semantics must survive every binding; a binding
  that drops them is non-conformant even if upstream-valid.
