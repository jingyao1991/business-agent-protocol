# Merchant Agent Protocol — Core Specification (Draft 0.1)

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
- Merchant Agent Protocol (BA): optional software agent speaking for the business.
- Payment Provider: moves money; may be embedded or external.
- Verifier/Registry (optional): attests business identity/reputation.

## 3. Discovery
Business publishes https://<domain>/.well-known/merchant-agent-protocol.json containing:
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
- Grants are scoped: capability, data fields, spending limits, expiry, purpose
  (grant object, binding rules, and revocation cascade:
  GRANTS-AND-REVOCATION.md; schemas/grant.schema.json).
- Consent is revocable; revocation cascades atomically to bound
  subscriptions, pending approvals, and uncaptured payment
  authorizations, with signed events and an audit log.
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

**Silent-commitment closure (cycle 2).** `approval_requirement: "none"`
is permitted only for free, non-binding search/support capabilities with
no required raw personal data (`user.pseudonymous_id` identification
excepted), and a quote carrying it must be free (price 0, payment not
required, cap 0). A binding, paid, or state-changing commitment with
`none` is invalid everywhere: manifest compilers refuse to compile it,
businesses must not issue it, agents must refuse to approve/execute it,
and there is no execute-without-approval path — receipts always carry
`approval_id`. `strong_approval` means the approval method must be
`biometric` or `passkey`; `explicit_confirmation`/`delegated_mandate`
do not satisfy it.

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

**Receipt IDs are identifiers, not capabilities (cycle 2).** Mutating or
evidence-releasing follow-ups (cancel, dispute) require a signed
ownership request: requester = the receipt approval's approver, signed
by the same agent key that signed the approval, fresh `requested_at`,
single-use nonce (idempotent cancel replay excepted). Knowing a
receipt_id alone authorizes nothing. Read/status by unguessable UUID
remains a bearer read in Draft 0.1 core reference implementations when authenticated reads are off — responses
are `no-store`/`no-referrer`, IDs must never be logged or put in URLs
shared with third parties, and production deployments should require
authenticated reads. The appointments example requires authenticated
reads always (cycle 20: its status capability is authenticated, so GET
receipt/status and receipt-subject event replay are not a UUID bypass,
and cancel/reschedule quotes require a signed quote request from the
booking owner's agent key before disclosing anything). Cancel/dispute
existence is masked behind the ownership proof everywhere (cycle 20),
and execute/quote idempotency keys are scoped per agent+capability so
a low-entropy key is neither a cross-agent oracle nor a disclosure
channel. All mutating endpoints require
`application/json` and reject cross-origin `Origin` (CSRF closure).

## 8. Conversation
Optional BA channel for advice, negotiation within declared bounds, and support.
Conversation cannot expand consent: any commitment still goes through
Quote -> Approve -> Execute. Humans may join; transcript is auditable.
Every participant is disclosed as human or ai_agent
(support-message.schema.json); handoff AI<->human is a first-class
disclosed state, never a silent substitution.

## 9. Payments
- Payment authorization is separate from action approval but bound to the
  same commitment hash and amount cap. One worst-case number per deal:
  quote cap = approval `scope.max_amount` = authorization `amount_cap`,
  exactly, same currency (PAYMENTS-AND-LIABILITY §1.1).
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
- One breaking-change regime for core/profiles/capabilities/extensions,
  signed instances carrying `protocol_version`, and capability semantics
  hash-bound in discovery and quotes (MUST-IGNORE-AND-VERSIONING.md §4,
  mirroring the MCP lifecycle). The wire API is defined by the OpenAPI 3.1
  document generated from the capability manifest
  (`tools/compile_manifest.mjs` → `openapi.json`): core lifecycle endpoints
  plus one operation per capability, approval semantics never dropped.
- Conformance levels: L1 discoverable, L2 quotable, L3 transactable,
  L4 full lifecycle (modify/cancel/dispute/support). Namespace rule
  (cycle 4): `L1`–`L4` denote conformance only; attestation tiers are
  `T0`–`T4` (TRUST-AND-IDENTITY.md §2) and are assessed by the
  PA/registry, never self-declared in discovery. No other ladder may
  reuse either namespace.
- Public test suite and reference implementations for PA and Business sides.

## 13. Vertical profiles (follow core)
Restaurants, local services, travel, retail, healthcare scheduling, finance,
home services... Profiles add action types/schemas/policies, never weaken core
consent, receipt, or identity rules.

## Open questions
Naming/governance; registry model; payment liability allocation; agent
reputation portability; offline/queued actions; multi-party actions (group
orders/bookings); accessibility of approval surfaces.
