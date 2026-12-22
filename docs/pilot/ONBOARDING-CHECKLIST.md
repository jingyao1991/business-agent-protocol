# Pilot onboarding checklist — manifest → L3 (sandbox only)

For a design partner who has already said yes under
[RUNBOOK.md](RUNBOOK.md) Phase 1/2. This checklist onboards nobody
by itself: Draft 0.1, zero adopters, simulated payments, Gates A/B
not passed, no real money, no real customer data, no production
endpoint. If any box cannot be checked honestly, stop and record
why — an unchecked box with a reason is pilot evidence; a checked
box without evidence is a false claim.

Paths: gateway-hosted first for small businesses ("don't implement
it yourself", [docs/GATEWAY.md](../GATEWAY.md)); manifest + own
endpoint for vertical SaaS / platforms; Core Profile build for
agent/business implementers who want to write code.

## A. Partner checklist

### A0. Before touching code

- [ ] Read the honest-limits section of [SANDBOX.md](../SANDBOX.md)
      and [KNOWN-ISSUES.md](../KNOWN-ISSUES.md) P0 list; confirm in
      writing: sandbox evaluation, not production, not certification.
- [ ] Read [RISK-AND-CONSENT.md](RISK-AND-CONSENT.md); confirm test
      data only, simulated payments only, stop conditions accepted.
- [ ] Name a technical contact and a product contact.
- [ ] Pick the one vertical slice to sandbox (appointments/
      reservations preferred): one capability end-to-end beats five
      half-modelled ones.
- [ ] Node ≥ 22.6 available (reference/SDK TypeScript source;
      seller/appointments examples alone run on Node ≥ 18).
      No `npm install` — SDKs are not published to npm/PyPI yet.

### A1. See it run (before modelling your own business)

```bash
git clone https://github.com/jingyao1991/merchant-agent-protocol
cd merchant-agent-protocol
node tools/sandbox.mjs        # terminal 1; Ctrl-C stops everything
# terminal 2:
node tools/merchant-agent-protocol.mjs dry-run http://127.0.0.1:8791   # seller approval preview
node tools/merchant-agent-protocol.mjs dry-run http://127.0.0.1:8793   # appointments preview
node examples/quickstart/agent.mjs http://127.0.0.1:8787
node conformance/validate.mjs http://127.0.0.1:8793 --require L4
```

- [ ] Sandbox banner seen; reference (8787), seller (8791),
      appointments (8793) identified.
- [ ] Approval preview read as a user: who, what, worst-case total,
      cancellation terms. Note anything you would have missed.
- [ ] Quickstart lifecycle completed: signed discovery → quote →
      hash-bound approval → idempotent execute → signed receipt.

### A2. Describe your business once (manifest)

Start from the worked examples —
[examples/manifest/northwind-appointments.manifest.json](../../examples/manifest/northwind-appointments.manifest.json)
or
[examples/manifest/maren-and-oak.manifest.json](../../examples/manifest/maren-and-oak.manifest.json)
— and [docs/MANIFEST.md](../MANIFEST.md). Schema:
[schemas/manifest.schema.json](../../schemas/manifest.schema.json).

- [ ] Business identity uses a test/`*.example.com`-style domain
      for the pilot, not a production domain, unless Jing and the
      partner explicitly agree otherwise in the pilot log.
- [ ] Capabilities modelled with typed parameters, pricing,
      `data_required` (minimum fields only), cancellation policy,
      human fallback URL.
- [ ] No capability with `binding_quote: true` and
      `approval_requirement: "none"` (compiler refuses; that refusal
      is the consent model working).
- [ ] Public keys only in the manifest. **No private key material**
      (compiler rejects it); private keys never committed, never
      pasted in chat/issues — see [KEY-CUSTODY.md](../KEY-CUSTODY.md).
- [ ] Compile and diff the bindings:

```bash
node tools/compile_manifest.mjs <your-manifest.json> --out dist/well-known
```

- [ ] Generated `merchant-agent-protocol.json` / `poppy.json` /
      `agent-card.json` / `mcp-tools.json` / `openapi.json`
      reviewed. `ucp-profile.json` understood as a **stub** — not
      published as live checkout support.
- [ ] Understood: generated documents *advertise*; something must
      still serve the endpoints (gateway prototype or your server),
      and unsigned `merchant-agent-protocol.json` carries an
      `UNSIGNED-...` placeholder until signed with the active key.
      The compiler never holds private keys.

### A3. Serve the lifecycle (test endpoint only)

Choose one, record which in the pilot log:

- [ ] **Gateway-hosted:** onboard the test brand on the
      [gateway](../../gateway/) prototype; domain-control proof,
      delegated signing key, order webhooks to a test receiver.
      Known gap: no Host-based canonical-brand route yet — brand
      origin is served via `/brands/:domain/` prefix (MANIFEST.md).
- [ ] **Own endpoint:** implement the
      [Core Profile](../../spec/CORE-PROFILE.md) minimal subset
      (discovery, capabilities, quote → approve → execute →
      receipt, canonicalization/signing, errors, must-ignore);
      grants/mandates/subscriptions/multi-party are extension-tier
      and out of pilot scope unless explicitly agreed. The
      [kit](../../kit/SKILL.md) is written to hand to a coding agent.
- [ ] **Agent side:** point `MerchantAgentProtocolClient`
      ([sdk/typescript](../../sdk/typescript/) or
      [sdk/python](../../sdk/python/)) at a sandbox/partner test
      URL; approval rendered on your surface, never auto-approved.

Whichever path:

- [ ] Loopback or partner test host only; HTTPS + persistent keys
      are production concerns explicitly deferred past Gate B/C.
- [ ] Simulated payment authorization only
      (`simulatedPaymentAuthorization` helper); token references
      checked for shape/cap/purpose, no rail, no wallet, no charge.
- [ ] Execute is idempotent under same-key retry; fresh key after
      execution correctly returns `409 approval_already_used`
      (approvals are single-use).
- [ ] Approval binds to the exact `commitment_hash`; a one-cent
      different total is rejected — demonstrate this, don't assert it.

### A4. Prove it like a skeptic (→ L3 pilot milestone)

```bash
node tools/merchant-agent-protocol.mjs discover     <your-test-base-url>
node tools/merchant-agent-protocol.mjs capabilities <your-test-base-url>
node tools/merchant-agent-protocol.mjs dry-run      <your-test-base-url>
node conformance/validate.mjs   <your-test-base-url> --require L3
```

- [ ] Inspector dry-run preview matches what your user would approve.
- [ ] Validator **L3** passes; dated full output saved to pilot log.
      (L1 discoverable → L2 quotable → L3 transactable → L4 full
      lifecycle; L4 is welcome evidence, not required to exit
      Phase 2, and neither level is certification or a badge.)
- [ ] Known-issue exposure checked for your path: e.g. reference/
      PAP paths verify Ed25519 only (KNOWN-ISSUES #8), duplicate
      JSON keys not yet rejected (#9), `signed_at` unauthenticated
      (#5) — freshness judged from the signed body, not `signed_at`.
- [ ] Every spec ambiguity hit filed as an issue quoting the text
      and the two readings (CONTRIBUTING). Ambiguity = spec bug.

### A5. Vertical fit + approval review (RUNBOOK Phase 3)

- [ ] Your real transaction *shape* (test data) run end-to-end,
      including cancel and dispute-evidence bundle.
- [ ] Approval preview reviewed against
      [spec/APPROVAL-UX.md](../../spec/APPROVAL-UX.md): worst-case
      amount/`amount_cap` and cancellation terms not skippable,
      no dark patterns. Reviewers labelled honestly (staff ≠ users).
- [ ] Fit report drafted: what fit, what didn't, what the spec
      must change. "It fit perfectly" with no friction is treated
      as an unexamined report, not a success.

## B. Maintainer checklist (per partner)

- [ ] Phase 1 approval on record for this partner/batch; invitation
      text as sent saved. No approval → no onboarding, however warm
      the inbound interest; inbound criticism/sandbox conversation
      is a Jing call, claiming Gate B is not available.
- [ ] Consent boundaries acknowledged in writing both sides
      ([RISK-AND-CONSENT.md](RISK-AND-CONSENT.md)); stop conditions
      named; no-production/no-certification stated.
- [ ] Pilot log opened for the partner: contacts, path chosen
      (gateway / own endpoint / agent), vertical slice, dates.
- [ ] Sandbox + demo verified on current head before the first
      session: `node tools/sandbox.test.mjs` green; demo script
      rehearsed ([DEMO-SCRIPT.md](DEMO-SCRIPT.md)).
- [ ] First session run from the demo script, honest limits spoken
      aloud, not buried in a doc link.
- [ ] Validator L3 output (or failure output) saved dated; failures
      triaged per [METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md),
      spec ambiguities fixed in spec with tests where feasible.
- [ ] No partner name, logo, quote, or metric used publicly without
      that partner's written consent for that use.
- [ ] Weekly check-in held or explicitly skipped in the log;
      slippage reported, exit criteria never quietly compressed.
- [ ] Close-out: exit interview offered, test data/keys deleted or
      rotated per RISK-AND-CONSENT §4, funnel numbers recorded with
      denominators, gate/tier re-score proposed to Jing.
