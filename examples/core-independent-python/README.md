# Core Profile — second independent implementation (Python)

A clean-room Merchant Agent Protocol **Core Profile 0.1 (Draft 0.1)** business server, built
reading only `spec/CORE-PROFILE.md`, `schemas/*.json`, and
`conformance/vectors/*.json` — no reference implementation, SDK, adapter, or
validator source. Python standard library only.

Sandbox only: fake domain `core-independent-python.example.com`, loopback
HTTP, in-memory state, ephemeral signing key (set `MERCHANT_AGENT_PROTOCOL_SEED_HEX` for a
deterministic test key), one paid sandbox capability
(`sandbox.reserve_slot`, fixed 2500 USD minor units/unit, `user_approval`)
that accepts only test payment instruments. Extension-tier features
(grants, mandates, events/webhooks, in-protocol cancel/modify/refund/dispute,
account access, subscriptions, payment rails) are declared in
`graceful_gaps` with a human fallback and refused by taxonomy error where
attempted. This is not a production server: in particular the pure-Python
Ed25519 below exists because stdlib has no Ed25519 — production code should
use an audited library.

## Run

```sh
python3 server.py --port 8787
# discovery: http://127.0.0.1:8787/.well-known/merchant-agent-protocol.json
```

Routes: signed discovery, `GET /merchant-agent-protocol/capabilities`,
`POST /merchant-agent-protocol/actions/{quote,approve,execute}`,
`GET /merchant-agent-protocol/actions/receipts/{id}` (advertised as `https://…/merchant-agent-protocol/…` per the
Core Profile sandbox rule; conformance tooling rewrites origins on loopback).

## Test

```sh
python3 -m unittest test_server -v   # vectors + lifecycle + adversarial
node ../../conformance/validate.mjs http://127.0.0.1:8787 --require L3
```

Result 2026-12-20: self-tests green (all 73 canonical vectors, Ed25519
signature vectors, full lifecycle, replay/idempotency/transport adversarial
cases); conformance validator **L3 achieved, 25/31 checks, exit 0** on two
fresh-server runs. The 6 failing checks are L4 (lifecycle events, dispute
evidence, cancel) — extension-tier here and not advertised. Per Core
Profile §10 this supports an "Merchant Agent Protocol 0.1 L3" claim for this sandbox capability
only with a current validator report; the Core Profile claim itself is
out-of-band.

See `IMPLEMENTATION-LOG.md` for the clean-room log, ambiguities, and gaps
found while implementing from the profile alone.
