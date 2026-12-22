# Protocol overview (draft)

## Actors
User, Personal Agent, Business, Merchant Agent Protocol (optional), Payment Provider, Registry/Verifier (optional).

## Flow
1. Discover: GET /.well-known/merchant-agent-protocol.json
2. Verify: business identity (domain + signing key), protocol version negotiation.
3. Connect: user links business account via OAuth-like flow; scoped grants.
4. Explore: capabilities list with action schemas, pricing, policies, rate limits.
5. Propose: agent submits an action proposal; business returns a quote/commitment with expiry.
6. Approve: user approves exact payload + price on agent surface.
7. Execute: business executes idempotently; returns signed receipt.
8. Follow up: status, changes, cancellation, support conversation, dispute.

## Minimal subset: Merchant Agent Protocol Core Profile

First implementers should build the [Core Profile](CORE-PROFILE.md): signed
discovery, typed capabilities, quote → approve → execute → receipt,
canonicalization/signing, the error taxonomy, and must-ignore — guest/
pseudonymous, single-party, synchronous, atomic. Connect/grants, mandates,
subscriptions/events, multi-party, payment rails, and in-protocol
modify/cancel/dispute/support are extension-tier there, declared as
graceful gaps with a human fallback. The Core Profile is an implementation
target, not a conformance level: L1–L4 claims still require a current
validator pass (CORE.md §12).

## Errors

All errors use the closed `merchant-agent-protocol.<category>.<name>` taxonomy; every code is registered in [ERROR-REGISTRY.md](ERROR-REGISTRY.md) / [error-registry.json](error-registry.json), which also defines unknown-code client behaviour and retry semantics.

## Open questions
- Naming, governance, versioning
- Trust registry vs domain-only identity
- Payment rails and liability
- Agent reputation / abuse prevention
- Conformance test suite and certification
