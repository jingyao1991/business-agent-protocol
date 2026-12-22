# BrightNest Cleaning — fictional design-partner pilot

A simulated design-partner onboarding, end to end and **local only**:
BrightNest Home Cleaning is fictional, payments are simulated, nothing
is published, and nobody was contacted. Draft 0.1, zero adopters — this
example exists to find the friction a first real partner would hit, and
to keep that path working in CI. Every friction point found, with
timings, is logged in
[docs/pilot/SIMULATION-LOG.md](../../docs/pilot/SIMULATION-LOG.md).

The partner capability is deliberately ordinary and coherent:
`cleaning.book_visit` (reserve) — standard/deep/move-out cleans priced
by bedrooms and add-ons, a crew slot held by the signed quote (two
crews per start time), free cancellation until 24 hours before the
visit, and a **required service address** in `data_required` (a crew
cannot clean a home it cannot find). That last detail is what exposed
the consent-default bugs in the validator and both SDKs.

## Run the whole pilot

```bash
node examples/pilot-partner/simulate.mjs   # ~1s, six timed steps
node examples/pilot-partner/test.mjs       # simulation + cleaning rules (13 checks, CI)
```

`simulate.mjs` does exactly what a partner would, in order:

1. **Keygen** — `tools/keygen.mjs` creates the first signing key
   (0600 key file in a temp dir) and puts the public half into a copy
   of [manifest.json](manifest.json). The committed manifest carries
   only an example public key; private material never enters it.
2. **Compile** — `tools/compile_manifest.mjs` turns the manifest into
   the six bindings (Merchant Agent Protocol discovery, PAP, A2A, MCP, OpenAPI, UCP stub).
   The compiled discovery carries an `UNSIGNED-…` placeholder until
   the server signs it with the partner key.
3. **Serve** — [server.mjs](server.mjs) is manifest-driven: it compiles
   the manifest at boot, signs the compiled discovery, and serves the
   Core lifecycle (`quote → approve → execute → receipt`) plus
   `GET /merchant-agent-protocol/capabilities` and `GET /merchant-agent-protocol/openapi.json`. The served
   `capability_hash` is the compiler's hash, so manifest, bindings,
   discovery, and quotes cannot drift apart.
4. **Inspect** — `tools/merchant-agent-protocol.mjs dry-run` renders the exact approval
   preview (USD 154.00 for the published `example_input`: standard,
   2 bedrooms, inside-fridge) and approves nothing.
5. **Transact** — the TypeScript SDK discovers, quotes, approves the
   shown commitment hash (consenting to `user.pseudonymous_id` +
   `service.address`), executes idempotently, and verifies the signed
   receipt.
6. **Validate** — `conformance/validate.mjs --require L3` passes
   (25/31; the 6 failures are the L4 extension tier — cancel/dispute/
   status/events — declared in `graceful_gaps` with a human-fallback
   alternative, per the Core Profile; the fallback URL is fictional
   like the business, so nothing is actually honoured by it).

## Run the business alone

```bash
PORT=8795 node examples/pilot-partner/server.mjs
# ephemeral signing key unless MERCHANT_AGENT_PROTOCOL_KEY_FILE is set (sandbox only)
node tools/merchant-agent-protocol.mjs dry-run http://127.0.0.1:8795 cleaning.book_visit
node conformance/validate.mjs http://127.0.0.1:8795 --require L3
```

With a persistent key (the partner path):

```bash
cp examples/pilot-partner/manifest.json /tmp/manifest.json
node tools/keygen.mjs --key-id brightnest-2026-01 \
  --out ~/.merchant-agent-protocol-keys/brightnest.json --manifest /tmp/manifest.json --replace
# --replace: the template manifest carries an example public key under
# this key_id; keygen refuses to replace a published key without it
MERCHANT_AGENT_PROTOCOL_MANIFEST=/tmp/manifest.json MERCHANT_AGENT_PROTOCOL_KEY_FILE=~/.merchant-agent-protocol-keys/brightnest.json \
  PORT=8795 node examples/pilot-partner/server.mjs
```

## Honest limitations

- In-memory state; restart loses quotes/bookings/receipts.
- Simulated payments: token references only, capture recorded on the
  receipt, no rail.
- L3 only: no in-protocol cancel/dispute/status/events/grants
  (declared in discovery `graceful_gaps`).
- The domain is `brightnest-cleaning.example.com`; discovery endpoints
  are canonical https URLs on that domain, mapped onto localhost by
  the validator/inspector. A real partner serves this on its own
  domain over HTTPS and re-validates there before any conformance
  claim.
- Copying this directory standalone also means copying
  `tools/compile_manifest.mjs` (and adjusting the import), plus the
  SDK path used by `simulate.mjs`/`test.mjs`.
