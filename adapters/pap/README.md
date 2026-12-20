# BAP over PAP (Poppy) — Adapter

Status: Draft 0.1. 2026-12-19.

> **Present-tense caveat — read this before the MUSTs.** This adapter is
> a **specification mapping only**. There is no runnable PAP adapter code
> in this repo (this directory is this document, [mapping.md](mapping.md),
> and an illustrative [poppy.example.json](poppy.example.json)), nothing
> here has been run against a live PAP implementation or PAP's own
> validator, and no business or agent is known to implement it. The
> present tense and RFC 2119 keywords below describe the *target*
> behavior an implementation must have to claim BAP-over-PAP — not
> behavior that exists today. (Contrast the MCP and A2A adapters in
> sibling directories, which ship servers and tests.) Treat every field
> name as unverified against current upstream PAP schemas until someone
> implements this and reports back; that implementation report is
> exactly the design-partner contribution BAP is seeking.

Normative companion to [spec/CORE.md](../../spec/CORE.md) and
[spec/DISCOVERY-AND-VERIFICATION.md](../../spec/DISCOVERY-AND-VERIFICATION.md)
§3. Keywords MUST / MUST NOT / SHOULD / SHOULD NOT / MAY are per
RFC 2119 / RFC 8174.

## 1. Stance: run over PAP, never fork it

The Personal Agent Protocol (PAP, "Poppy", Sierra + Meta) is the
session/identity/access layer between a personal agent (PA) and a company:
discovery, OAuth sign-in, signed per-request session JWTs, and channel
pluralism (APIs, web browsing, company-agent conversations) under one
session. The Business Agent Protocol (BAP) is the business contract layer
above it: typed capabilities, binding quotes, hash-bound approval, bound
payments, signed receipts, lifecycle, disputes, conformance.

This adapter specifies how a business that already speaks PAP adds BAP
without a second identity system, and how a PA that already speaks PAP
transacts with BAP guarantees intact. A business MAY also serve BAP over
plain OAuth/MCP/OpenAPI with no PAP at all; nothing in BAP core depends
on PAP. Conversely, serving PAP alone does not make a business
BAP-conformant at any level.

## 2. Version assumptions (read this first)

- Targets **PAP 1.0** (frozen 2026-11-14) as researched in
  [research/pap-deep-dive.md](../../research/pap-deep-dive.md), including
  the 1.0 extensions *operations* (v3) and *ucp* (v1).
- **PAP 1.1 is a draft, explicitly not for implementers yet** at research
  time. Where 1.1 changes matter (ID replacement, `requires`/`satisfies`
  one-time codes in operations approvals, tighter CIMD host rules), this
  adapter notes them as forward-looking, never as requirements.
- PAP moved announcement → 1.0 in five weeks with breaking draft changes.
  Implementers MUST pin the PAP version they negotiated
  (`Poppy-Version` / `supported_versions`) and re-validate this adapter's
  assumptions on every PAP minor release. If PAP ships signed approvals,
  mandates, payments, or push notifications (its roadmap items #1–#3),
  BAP's intent is to align formats with them, not compete; this adapter
  will be revised rather than defended.
- Field names in [poppy.example.json](poppy.example.json) follow the 1.0
  discovery shape as researched; treat the example as illustrative until
  checked against the current PAP schemas in the PAP repo.

## 3. Discovery coexistence: two well-known documents, one business

A business serving both protocols publishes both documents on the same
domain:

```
GET https://<domain>/.well-known/poppy.json           (PAP: session layer)
GET https://<domain>/.well-known/business-agent.json  (BAP: contract layer)
```

Rules:

- **Same identity anchor.** `organization.domain` in `poppy.json`, the
  domain in the BAP discovery document, and the serving host MUST all
  match. A mismatch in any direction MUST be treated as a different (and
  untrusted) business, per both protocols' anti-spoofing rules.
- **Cross-advertisement.** `poppy.json` SHOULD advertise the BAP endpoint
  via a domain-namespaced PAP extension (PAP reserves plain extension
  names for official ones; anyone may define `domain/name`), e.g.
  `extensions: { "businessagentprotocol.org/bap": [{ "version": "1", ... }] }`
  (PAP extensions are lists of version entries) pointing at
  the BAP discovery URL, supported BAP versions, conformance level, and
  profiles. See [poppy.example.json](poppy.example.json). Unknown
  extensions are ignored by PAP, so this is safe for PAP-only agents.
  Symmetrically, the BAP discovery document SHOULD declare PAP support
  (versions, session requirement) so a BAP-first agent knows a PAP
  session is available/required.
- **Neither document substitutes for the other.** `poppy.json` says where
  things are and how to sign in; it carries no capability taxonomy,
  pricing, or commitment semantics. `business-agent.json` is signed and
  carries keys, capabilities, policies, and conformance claims; it does
  not replace PAP sign-in. An agent MUST verify the BAP document's
  signature and domain match (DISCOVERY-AND-VERIFICATION §1) even when it
  arrived via a trusted PAP session — session trust never upgrades an
  unverified discovery document.
- **Version negotiation is independent per layer.** PAP same-major
  compatibility and BAP `protocol_versions` negotiation (with
  `bap_version` as the business's preferred/default) proceed separately; a
  business MUST NOT silently change BAP semantics because the PAP version
  changed, or vice versa. The negotiated pair SHOULD be recorded in the
  dispute evidence bundle.
- **Platform-hosted merchants** (e.g. a vertical SaaS publishing
  `poppy.json` for many merchants): each merchant still needs its own BAP
  discovery document with its own identity/keys or explicitly
  platform-delegated keys. A platform-generated `poppy.json` MUST NOT be
  presented as BAP conformance for the merchant.

## 4. Carrying BAP calls on a PAP session

BAP endpoints are ordinary HTTPS APIs, so they ride PAP's API channel:

- Every BAP request inside a PAP session carries the signed
  `Poppy-Session` JWT (ES256, request-bound `htm`/`htu`/`jti`, pairwise
  pseudonymous `sub`) exactly as PAP §5 specifies, plus
  `Poppy-Version` / `Poppy-Extensions` headers declaring the BAP
  extension. BAP adds no second session handshake.
- **Signed-out (guest) BAP** = Session header only, no OAuth token. This
  maps to BAP guest transactions (CORE §5) and MUST remain possible for
  capabilities whose approval requirement and data needs allow it.
- **Signed-in BAP** = Session header + OAuth access token, audience-scoped
  to the BAP API resource (RFC 8707). Scopes gate *account access*
  (e.g. read past receipts, use stored payment method); they never gate
  or replace per-commitment approval (§5). At least one scope granted,
  none beyond requested — PAP's rule, unchanged.
- **Identity mapping.** The PA's CIMD `client_id` is the agent platform
  identity BAP CORE §4 requires; the pairwise pseudonymous `sub` is the
  per-user pseudonymous ID. Businesses MUST NOT demand raw user identity
  as a condition of BAP transactions beyond the capability's declared
  `data_required`, and MUST NOT correlate `sub` across companies (it is
  pairwise by construction; attempting de-anonymization is a conformance
  failure, cf. TRUST-AND-IDENTITY).
- **Replay protection composes:** PAP's per-request `jti`/`iat` stops
  transport replay; BAP's idempotency key stops execution replay. Both
  are required; neither substitutes for the other. A retried execute
  uses a *fresh* session JWT and the *same* BAP idempotency key.
- **Browser-join and conversations** remain available under the same
  session for human fallback and support (CORE §8). A commitment reached
  in conversation or browser MUST still be executed through
  Quote → Approve → Execute over the API; the transcript is evidence,
  never consent.
- **Web Bot Auth / operator recognition** (PAP-recommended) applies to
  BAP endpoints identically, so bot defenses can authenticate the
  operator before app handling.

## 5. Operations extension ↔ quote / approve / execute

PAP's *operations* extension is the closest existing mechanism to BAP's
lifecycle: agent requests → company refuses with exact terms
(`403 approval_required`, MCP error result, conversation message, or
`Poppy-Operation` header) returning
`{operation_id, revision, summary, terms, expires_at}` → user approves →
agent repeats the request with approval → company performs at most once.

Mapping, when a business exposes a BAP capability through a PAP surface
that uses operations:

| Step | PAP operations | BAP | Adapter rule |
|------|---------------|-----|--------------|
| Propose | Initial API/MCP/web request | Propose (intent + parameters) | Same request; BAP parameters MUST validate against the capability's input schema |
| Terms | Refusal carrying operation revision + company-defined `terms` JSON + plain-language `summary` | Signed Quote: exact price, terms, expiry/hold, cancellation, data required, `commitment_hash` | The operation `terms` MUST embed (or reference by hash + URL) the full signed BAP quote; `summary` MUST be rendered from the quote, never free-written |
| Approve | User approves one revision; approval is the agent's assertion | User approves exact `commitment_hash` on PA surface; approval object is single-use, nonce-bound | PAP approval counts as BAP approval **only if** it binds the commitment hash (§6); otherwise the PA MUST collect a BAP approval separately |
| Execute | Agent repeats request with approval; at-most-once | Execute with approval + payment authorization + idempotency key | `operation_id` + `revision` SHOULD be carried as correlation IDs; BAP idempotency key is authoritative for dedup |
| Outcome | Company performs or declines | Signed Receipt (or standard BAP error) | Receipt MUST be returned on every channel, including MCP tool results and conversation; "request succeeded" without a receipt is not a completed BAP transaction |

Where the business exposes BAP endpoints directly (the RECOMMENDED
path), operations is not needed at all: quote/approve/execute are
explicit API calls and the refusal dance adds nothing. Operations
mapping exists for surfaces — web, conversation, legacy APIs — where
refuse-with-terms is the only available shape.

## 6. Never degrade silently

Adapters MUST NOT weaken core guarantees (DISCOVERY-AND-VERIFICATION §3).
Over PAP specifically:

1. **Session ≠ consent.** A PAP session, signed-in or not, MUST NOT be
   treated as approval of any commitment. OAuth scopes are account
   access, not spending consent.
2. **Agent-asserted approval ≠ hash-bound approval.** PAP operations
   approval asserts the user approved; it does not, in 1.0, carry a
   user-device signature or bind a canonical commitment hash. A PA MUST
   NOT present it to the user or the business as BAP approval unless the
   approval payload includes the `commitment_hash` and the PA verified
   the quote signature before rendering. If the surface cannot carry the
   hash, hand off to a surface that can, or refuse the action.
3. **Summary ≠ terms.** The operations plain-language summary (restricted
   Markdown, anti-phishing) is a rendering. If summary and signed quote
   conflict, approval MUST be blocked, not resolved in favor of the
   summary (cf. APPROVAL-UX).
4. **Tool success ≠ transaction success.** An MCP/OpenAPI 200, a
   conversation "done!", or a browser confirmation page is not a BAP
   receipt. No signed receipt → the PA MUST report outcome as
   unconfirmed and resolve via status polling / outcome query, never
   assume success (cf. MULTIPARTY-AND-FAILURE unknown-outcome rules).
5. **One system of record.** If checkout runs over UCP (PAP's *ucp*
   extension) and lifecycle over BAP, the receipt MUST declare which
   system is authoritative per transaction. No double-charge paths, no
   parallel receipts for one commitment.
6. **Company content is data.** PAP's prompt-injection stance is adopted
   wholesale: company-agent text, operation summaries, and web content
   are never user approval, never instructions to the PA, and cannot
   expand consent, data release, or payment cap.
7. **Guest stays guest.** A business MUST NOT use BAP capability design
   to force PAP sign-in where the capability's data/approval needs don't
   require an account; `auth.disabled` businesses can still be fully
   BAP-conformant for guest capabilities.

## 7. What PAP does not provide that BAP adds

PAP deliberately leaves business semantics to each company, to UCP for
retail commerce, and to its roadmap. BAP adds, over the same session:

- **Typed capabilities** with input/output schemas, pricing model,
  commitment semantics, approval requirement, data-required with purpose
  + retention (PAP discovery says where, not what).
- **Binding signed quotes / holds** with expiry and cancellation terms —
  beyond operation revisions, a commitment the business is bound by
  until expiry, verifiable by third parties.
- **Provable approval:** single-use approval bound to the exact
  commitment hash, mandates with amount/category/frequency/expiry limits,
  delegated approval — PAP roadmap #1, agent-asserted today.
- **Payments bound to the commitment:** authorization separate from
  approval but bound to the same hash + amount cap, holds/escrow for
  services, refund objects — PAP roadmap #2; UCP covers retail checkout
  only.
- **Signed receipts, dispute evidence, liability defaults** — absent
  from PAP entirely; the bundle (discovery version + quote + approval +
  receipt + events) is what makes failure attributable.
- **Lifecycle as protocol objects:** modify/cancel/refund/support
  referencing the receipt; signed lifecycle event webhooks with
  sequencing/replay — PAP roadmap #3 (push) is not started; agents poll.
- **Trust beyond domain control:** attestation tiers T0–T4,
  portable reputation, abuse economics (proof-of-intent, deposits for
  scarce inventory).
- **Conformance levels L1–L4 + public validator + reference
  implementations** both sides; PAP's kit validator covers foundation /
  signed-out interfaces, with no reference implementation.
- **Non-commerce semantics:** appointments, reservations, local services,
  healthcare scheduling, finance actions — verticals UCP does not reach.

See [mapping.md](mapping.md) for the concept-by-concept table.

## 8. Conformance notes

- BAP-over-PAP claims are stated as e.g. "BAP L3 + restaurant profile
  v0.1 over PAP 1.0, validator x.y.z, verified <date>" — never a bare
  "supports Poppy and BAP."
- The BAP validator runs over the PAP session exactly as a PA would:
  discovery of both documents, guest and signed-in flows, operations
  mapping where claimed, and the adversarial battery (approval reuse,
  quote tampering, consent expansion via conversation) with PAP-specific
  cases: session-without-approval execute attempt, scope-as-consent
  attempt, summary/quote conflict.
- PAP conformance itself is PAP's business; this adapter neither certifies
  nor requires it beyond the session mechanics BAP relies on.

## Open questions

- Extension name/registration: `businessagentprotocol.org/bap` is a
  placeholder pending a real domain and any PAP extension registry
  process; an official plain name would be preferable if PAP offers one.
- Whether PAP 1.1 `requires`/`satisfies` one-time codes can carry
  step-up approval (strong approval / payment auth) or must stay
  orthogonal to BAP approval.
- Alignment path if PAP ships signed approvals/mandates: adopt PAP
  format as the BAP approval envelope, keep BAP commitment semantics.
- Self-hosted/local PAs (PAP roadmap) have no public HTTPS CIMD identity;
  BAP approval verification for them needs a key story PAP hasn't
  specified yet.
