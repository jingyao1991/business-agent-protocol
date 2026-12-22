# PAP Concept → Merchant Agent Protocol Concept → Gap Filled

Status: Draft 0.1. 2026-12-19. Companion to [README.md](README.md).
PAP references are to the 1.0 spec/extensions as researched in
[research/pap-deep-dive.md](../../research/pap-deep-dive.md); 1.1 items
are marked *(1.1 draft)* and are not requirements.

| PAP concept | Merchant Agent Protocol concept | Relationship / gap Merchant Agent Protocol fills |
|---|---|---|
| `/.well-known/poppy.json` discovery | `/.well-known/merchant-agent-protocol.json` discovery | Coexist on same domain, cross-advertised. PAP says *where* + how to sign in; Merchant Agent Protocol document is signed and says *what* the business can do, at what commitment terms, with which keys/policies/conformance level |
| `organization{name,domain,logo_uri}` | Business identity (legal name, domain, signing keys, verification claims) | Same domain anchor. Merchant Agent Protocol adds signing keys with rotation, attestation tiers T0–T4 (self-asserted, continuity, legal entity, licensing/insurance, conformance-verified; reputation is a separate signal); PAP trust stops at domain control |
| `auth{issuer,disabled}` + OAuth protected-resource metadata | Connection/consent (guest or account linking, scoped grants) | PAP OAuth profile is reused as-is for account access. Merchant Agent Protocol adds per-action consent: capability/data-field/spending-limit/purpose grants, revocable, data minimization per capability |
| Agent identity via CIMD (`client_id` = HTTPS metadata URL) | PA platform identity | Reused directly. Merchant Agent Protocol adds conduct policies, reputation both directions, abuse economics on top of the identified agent |
| Direct / Device Sign-In (+ Mediated, transitional) | Account linking | Reused. Merchant Agent Protocol adds nothing to sign-in mechanics; guest Merchant Agent Protocol works with `auth.disabled` businesses |
| DPoP-bound refresh, audience-scoped access tokens, revocation endpoint | Session/token hygiene | Reused. Merchant Agent Protocol rule: scopes gate account access only, never substitute for commitment approval |
| Scopes with hints (coarse, e.g. `orders:read`) | Approval requirement per capability + mandates | Gap: PAP consent is scope-based, not action/amount-based. Merchant Agent Protocol adds per-commitment approval and standing mandates with amount/category/frequency/expiry limits |
| `Poppy-Session` JWT (ES256, request-bound, delegated key) | Signed requests + replay protection | Reused as transport. Merchant Agent Protocol adds execution-level idempotency keys; fresh session JWT + same idempotency key on retry |
| Pairwise pseudonymous user ID (`sub`) | Per-user pseudonymous ID | Same construction, adopted. Merchant Agent Protocol adds: no raw identity beyond declared `data_required`; de-anonymization = conformance failure. *(1.1 draft: ID replacement / aging)* |
| Session vs account-access separation | Guest vs linked transactions | PAP's best idea, adopted: signed-out session = Merchant Agent Protocol guest flow; signed-in adds account authority, not consent |
| `apis[]` (OpenAPI / remote MCP) | Capabilities + actions endpoints | Merchant Agent Protocol endpoints ride the PAP API channel. Gap: PAP leaves API semantics per-company; Merchant Agent Protocol types them (schemas, pricing, commitment, approval, SLA, errors) |
| Web browsing / browser-join (token never enters browser) | Human fallback | Reused for fallback/support. Merchant Agent Protocol rule: commitments reached in browser still execute via Quote → Approve → Execute; page confirmation ≠ receipt |
| Conversations (company agent, human handoff, Direct Conversations) | Merchant Agent Protocol channel (CORE §8) | Reused as transport. Gap: PAP conversation binds nothing; Merchant Agent Protocol adds negotiation-within-declared-bounds and the rule that conversation cannot expand consent — commitments still go through the lifecycle |
| Task coverage: excluded tasks, skills, feedback | Capability list + agent-conduct policies | Complementary: PAP lists what agents *can't* do; Merchant Agent Protocol types what they *can*, with terms. Feedback loop adopted for capability gaps |
| Extensions model (reserved plain names, `domain/name`, `extension_required`) | Merchant Agent Protocol advertised as domain-namespaced extension | Reused for cross-advertisement in `poppy.json`. Merchant Agent Protocol conformance itself is claimed/verified via Merchant Agent Protocol discovery + validator, not PAP extension presence |
| Operations extension: refuse-with-terms → approve revision → retry → at-most-once | Quote → Approve → Execute | Closest PAP mechanism; mapping in README §5. Gaps: operation `terms` are company-defined JSON (Merchant Agent Protocol: signed binding quote + commitment hash); approval is agent-asserted (Merchant Agent Protocol: single-use, hash-bound, mandate-capable); no payment binding, no receipt |
| Operations `summary` (restricted Markdown) | Approval rendering from signed commitment | Summary must be rendered from the quote; summary/quote conflict blocks approval. Merchant Agent Protocol APPROVAL-UX adds mandatory rendering set, dark-pattern bans, accessibility |
| UCP extension (catalog/cart/checkout/payment) | Payments + lifecycle referencing receipt | Retail checkout stays UCP. Merchant Agent Protocol adds: payment authorization bound to commitment hash + cap for non-retail, holds/escrow, refunds, modify/return/dispute lifecycle; one system of record per transaction |
| Browser-control extension (user must take steps) | Strong approval / step-up handoff | Complementary: handoff surface may collect Merchant Agent Protocol approval if it renders the exact commitment and binds the hash; otherwise refuse, never degrade |
| Disclosures / links extensions | Terms, policies, human fallback in discovery + quote | Merchant Agent Protocol makes disclosures part of the signed commitment (cancellation, data, dispute route), not just marked message notices |
| Security model: company content is data, secrets out of model | Same, adopted normatively | Shared stance. Merchant Agent Protocol adds adversarial conformance battery: approval reuse/tamper, quote tamper, event forgery, consent expansion, data-minimization checks |
| Web Bot Auth operator recognition | Operator authentication before app handling | Reused identically on Merchant Agent Protocol endpoints |
| — (roadmap #1: signed approvals, mandates) | Hash-bound approval + mandates + delegated approval | **Gap Merchant Agent Protocol fills now.** Align formats if/when PAP ships it |
| — (roadmap #2: payments tied to approved terms) | Payment authorization bound to hash + cap; signed payment records | **Gap Merchant Agent Protocol fills now** (AP2 mandate reuse where applicable) |
| — (roadmap #3: push notifications) | Signed lifecycle event webhooks (sequence, retry, replay) | **Gap Merchant Agent Protocol fills now**; status polling remains the reliability floor |
| — (no capability taxonomy / pricing / holds) | Typed capabilities, binding quotes/holds with expiry + cancellation | **Gap Merchant Agent Protocol fills** — the core contract layer |
| — (no receipts / disputes / liability) | Signed receipts, dispute evidence bundle, liability defaults | **Gap Merchant Agent Protocol fills** — makes failure attributable |
| — (no modify/cancel/refund lifecycle objects) | Follow-up operations referencing the receipt | **Gap Merchant Agent Protocol fills** (L4) |
| — (domain-only trust; no reputation/abuse economics) | Verification tiers, attestation, portable reputation, proof-of-intent/deposits/rate-limit contract | **Gap Merchant Agent Protocol fills** |
| — (kit validator: foundation/signed-out; no reference implementation) | L1–L4 conformance, public behavioural validator, reference implementations both sides, expiring badges | **Gap Merchant Agent Protocol fills** — verification as a loop, not a logo |
| — (non-commerce semantics outsourced to UCP or nothing) | Vertical profiles: reservations, appointments, local services, healthcare scheduling, finance actions | **Gap Merchant Agent Protocol fills** — wedge where UCP doesn't reach |
| — (multi-party / delegated actions absent) | Roles, per-share approval, split payment, completion policies | **Gap Merchant Agent Protocol fills** |
| Governance: Sierra+Meta-led, issues-not-PRs, Apache-2.0 | Neutral governance, proposal process, foundation intent | Differentiator, not a protocol mapping; Merchant Agent Protocol interoperates regardless |

## Reading the table

PAP rows with a Merchant Agent Protocol counterpart are **reuse** — Merchant Agent Protocol deliberately does not
re-specify discovery mechanics, OAuth, sessions, or channel pluralism.
Rows marked **gap** are the contract layer PAP leaves to companies, UCP,
or its roadmap; they are Merchant Agent Protocol's reason to exist. If PAP closes a gap
(signed approvals, payments, push), the correct move is format alignment
and an adapter revision — not defending duplicate machinery.
