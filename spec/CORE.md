# Business Agent Protocol — Core Specification (Draft 0.1)

Status: Draft for discussion. 2026-12-19.

## 1. Purpose
A general, business-first protocol that lets a business expose itself to personal
agents as a first-class counterparty: discoverable, verifiable, consent-based,
transactable, and auditable — without bespoke connectors or browser automation.

Non-goals: replacing MCP (tool transport), A2A (agent messaging), OAuth/OIDC
(identity), or payment networks. This protocol is the business contract layer
above them.

## 2. Actors
- User: the human principal.
- Personal Agent (PA): acts for the user (e.g. Muse).
- Business: legal/commercial entity offering goods/services.
- Business Agent (BA): optional software agent speaking for the business.
- Payment Provider: moves money; may be embedded or external.
- Verifier/Registry (optional): attests business identity/reputation.

## 3. Discovery
Business publishes https://<domain>/.well-known/business-agent.json containing:
- protocol versions supported
- business identity (legal name, domain, signing keys, verification claims)
- endpoints: connect, capabilities, actions, conversation, webhooks
- policies: data use, retention, agent conduct, rate limits, service areas
- supported action types and vertical profiles
- human fallback URL and support channels
Discovery document is signed; key rotation via well-known key set.
Discovery also declares `scopes_supported` (SCOPES.md),
`extensions_supported` and `graceful_gaps` — what the business will
not do via agents, alternatives, and a feedback endpoint — plus a
`conversation_policy` (AI disclosure, human handoff). Unknown
fields/types/events are must-ignore except price/consent/safety
material (MUST-IGNORE-AND-VERSIONING.md).

## 4. Identity and trust
- Business identity anchored in domain control + signing key; optional registry
  attestation for legal identity, licensing, insurance.
- Agent identity: PA presents platform identity + per-user pseudonymous ID.
  Businesses never receive raw user identity by default.
- Mutual authentication on every session; signed requests; replay protection.

## 5. Connection and consent
- User links a business account (OAuth-style) OR transacts as guest.
- Grants are scoped: capability, data fields, spending limits, expiry, purpose.
- Consent is revocable; revocation propagates to sessions and webhooks.
- Data minimization: each action declares required fields; PA releases only
  fields covered by grant + approval.

## 6. Capabilities
Business advertises typed capabilities, each with:
- action type (search, quote, reserve, order, pay, modify, cancel, support,
  subscribe, claim, return, ...)
- input/output JSON Schemas
- pricing model (fixed, quoted, metered, auction)
- commitment semantics (binding quote, hold duration, cancellation terms)
- approval requirement (none, user approval, strong approval/payment auth)
- idempotency, rate limits, SLA, error taxonomy

## 7. Action lifecycle
1. Propose: PA submits intent + parameters.
2. Quote: Business returns a signed commitment: exact price, terms, expiry,
   cancellation policy, data required. A quote is binding until expiry.
3. Approve: User approves the exact commitment hash on the PA surface.
   Approval cannot be reused for a different payload.
4. Execute: PA submits approval + payment authorization; business executes
   idempotently (idempotency key required).
5. Receipt: Business returns a signed receipt: what happened, amount, terms,
   references, dispute window, support route.
6. Follow-up: status queries, modifications, cancellations, refunds, support
   conversation — all referencing the receipt.

## 8. Conversation
Optional BA channel for advice, negotiation within declared bounds, and support.
Conversation cannot expand consent: any commitment still goes through
Quote -> Approve -> Execute. Humans may join; transcript is auditable.
Every participant is disclosed as human or ai_agent
(support-message.schema.json); handoff AI<->human is a first-class
disclosed state, never a silent substitution.

## 9. Payments
- Payment authorization is separate from action approval but bound to the
  same commitment hash and amount cap.
- Support card wallets, bank, invoicing, escrow/holds where vertical needs it.
- Refunds/chargebacks reference receipts; protocol defines evidence bundle.

## 10. Errors, disputes, liability
- Standard error taxonomy: validation, consent, payment, capacity, policy,
  transient, business_fault, agent_fault.
- Dispute flow with evidence: discovery doc version, quote, approval, receipt.
- Liability defaults: business bound by signed quotes/receipts; PA platform
  bound by approval integrity; user bound by approved commitments.

## 11. Abuse and reputation
- Agent rate limits, proof of user intent for scarce actions, deposit/hold
  options for reservations, reputation signals both directions.
- Businesses may declare agent-conduct policies; violations are auditable.

## 12. Versioning and conformance
- Semantic protocol versions; capability-level versioning; deprecation windows
  (MUST-IGNORE-AND-VERSIONING.md, mirroring the MCP lifecycle).
- Conformance levels: L1 discoverable, L2 quotable, L3 transactable,
  L4 full lifecycle (modify/cancel/dispute/support).
- Public test suite and reference implementations for PA and Business sides.

## 13. Vertical profiles (follow core)
Restaurants, local services, travel, retail, healthcare scheduling, finance,
home services... Profiles add action types/schemas/policies, never weaken core
consent, receipt, or identity rules.

## Open questions
Naming/governance; registry model; payment liability allocation; agent
reputation portability; offline/queued actions; multi-party actions (group
orders/bookings); accessibility of approval surfaces.
