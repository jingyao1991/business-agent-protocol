# Protocol overview (draft)

## Actors
User, Personal Agent, Business, Business Agent (optional), Payment Provider, Registry/Verifier (optional).

## Flow
1. Discover: GET /.well-known/business-agent.json
2. Verify: business identity (domain + signing key), protocol version negotiation.
3. Connect: user links business account via OAuth-like flow; scoped grants.
4. Explore: capabilities list with action schemas, pricing, policies, rate limits.
5. Propose: agent submits an action proposal; business returns a quote/commitment with expiry.
6. Approve: user approves exact payload + price on agent surface.
7. Execute: business executes idempotently; returns signed receipt.
8. Follow up: status, changes, cancellation, support conversation, dispute.

## Open questions
- Naming, governance, versioning
- Trust registry vs domain-only identity
- Payment rails and liability
- Agent reputation / abuse prevention
- Conformance test suite and certification
