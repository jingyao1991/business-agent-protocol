# Core Profile — independent implementation

A minimal **Merchant Agent Protocol Core Profile 0.1 (Draft 0.1), business server**, capability
`shop.order_widget` (fixed-price widget order, USD 12.00/unit, quantity 1–10),
written from scratch from `spec/CORE-PROFILE.md`, `schemas/*.schema.json`,
`schemas/README.md`, `conformance/vectors/*.json`, and `conformance/README.md`
only — no reference/example/SDK code was read. See `IMPLEMENTATION-LOG.md`
for every ambiguity and guess encountered; that log is the point of the exercise.

Zero dependencies, Node ≥ 18, in-memory state, ephemeral Ed25519 key per boot
(sandbox only — a real deployment needs persistent key custody, HTTPS on the
business's own domain, and durable idempotency/approval records).

## Run

```sh
node server.mjs            # PORT=8791, MERCHANT_AGENT_PROTOCOL_DOMAIN=core-independent.example.com
node test.mjs              # canonical vectors + full lifecycle self-test
node ../../conformance/validate.mjs http://127.0.0.1:8791 --require L3
```

Routes: `GET /.well-known/merchant-agent-protocol.json`, `GET /merchant-agent-protocol/capabilities`,
`POST /merchant-agent-protocol/actions/quote|approve|execute`, `GET /merchant-agent-protocol/actions/receipts/{id}`.

Extension-tier features (cancel/dispute/events/grants/mandates/payment rails)
are declared in discovery `graceful_gaps` and honoured via the human fallback,
per CORE-PROFILE §9. Payment is the §5.4 binding floor only: any opaque
sandbox token reference is accepted, no money moves.

## Claim

Merchant Agent Protocol Core Profile 0.1 (Draft 0.1), business server, `shop.order_widget`;
conformance validator run 2026-12-20 against a local sandbox:
**25/31 checks, level achieved L3** (`--require L3`, exit 0; the 6 failures
are the L4 extension-tier checks). Not an L4 claim; discovery
`conformance_level: "L3"` is a sandbox/target declaration until served from a
real domain and re-validated there.
