# Merchant Agent Protocol over PAP (Poppy) — Adapter

Status: Draft 0.1. 2026-12-20.

> **Present-tense caveat — read this before the MUSTs.** Merchant Agent Protocol is Draft 0.1
> with **zero adopters**, and no business or personal agent outside this
> repo is known to implement Merchant-Agent-Protocol-over-PAP. This directory now ships a
> **runnable live surface** ([server.mjs](server.mjs), zero-dependency
> Node, with [test.mjs](test.mjs)) that wraps one Merchant Agent Protocol business and serves
> Poppy 1.0 discovery, conversations, tasks, and feedback — but it is a
> **guest/signed-out surface only**: no OAuth issuer, no sign-in, no
> browser-join, no remote MCP, in-memory conversation state, and payments
> are whatever the wrapped Merchant Agent Protocol business does (simulated in every example
> in this repo; no live rails). It has been tested against this repo's
> Merchant Agent Protocol seller with real signed Poppy-Session JWTs (79 checks), and its
> generated `poppy.json` passed the upstream Poppy kit validator
> **offline** on 2026-12-20 (upstream `1eef4ec`,
> `check --file`: **8 passed, 0 failed, 0 warnings, 6 skipped** — the
> skips are the network/host checks offline mode cannot run). That
> validates the discovery document's shape only: the live validator has
> **not** been run against a deployed HTTPS surface, and no real PAP
> personal agent has talked to this code. Claim "Merchant Agent Protocol Draft 0.1
> (self-tested); Poppy 1.0 discovery document passes upstream offline
> check 2026-12-20; live Poppy surface untested by upstream" — never
> "Poppy certified". The RFC 2119 keywords below describe the *target*
> behavior for claiming Merchant-Agent-Protocol-over-PAP; §9 states exactly which parts the
> shipped server does and does not implement.

Normative companion to [spec/CORE.md](../../spec/CORE.md) and
[spec/DISCOVERY-AND-VERIFICATION.md](../../spec/DISCOVERY-AND-VERIFICATION.md)
§3. Keywords MUST / MUST NOT / SHOULD / SHOULD NOT / MAY are per
RFC 2119 / RFC 8174.

## 1. Stance: run over PAP, never fork it

The Personal Agent Protocol (PAP, "Poppy", Sierra + Meta) is the
session/identity/access layer between a personal agent (PA) and a company:
discovery, OAuth sign-in, signed per-request session JWTs, and channel
pluralism (APIs, web browsing, company-agent conversations) under one
session. The Merchant Agent Protocol is the business contract layer
above it: typed capabilities, binding quotes, hash-bound approval, bound
payments, signed receipts, lifecycle, disputes, conformance.

This adapter specifies how a business that already speaks PAP adds Merchant Agent Protocol
without a second identity system, and how a PA that already speaks PAP
transacts with Merchant Agent Protocol guarantees intact. A business MAY also serve Merchant Agent Protocol over
plain OAuth/MCP/OpenAPI with no PAP at all; nothing in Merchant Agent Protocol core depends
on PAP. Conversely, serving PAP alone does not make a business
Merchant-Agent-Protocol-conformant at any level.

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
  Merchant Agent Protocol's intent is to align formats with them, not compete; this adapter
  will be revised rather than defended.
- Field names in [poppy.example.json](poppy.example.json) follow the 1.0
  discovery shape; the example and the live server's generated document
  both pass the upstream kit validator's offline discovery check
  (2026-12-20, §9). Live-surface field shapes follow the upstream 1.0
  spec/schemas as read that day and are self-tested only.

## 3. Discovery coexistence: two well-known documents, one business

A business serving both protocols publishes both documents on the same
domain:

```
GET https://<domain>/.well-known/poppy.json           (PAP: session layer)
GET https://<domain>/.well-known/merchant-agent-protocol.json  (Merchant Agent Protocol: contract layer)
```

Rules:

- **Same identity anchor.** `organization.domain` in `poppy.json`, the
  domain in the Merchant Agent Protocol discovery document, and the serving host MUST all
  match. A mismatch in any direction MUST be treated as a different (and
  untrusted) business, per both protocols' anti-spoofing rules.
- **Cross-advertisement.** `poppy.json` SHOULD advertise the Merchant Agent Protocol endpoint
  via a domain-namespaced PAP extension (PAP reserves plain extension
  names for official ones; anyone may define `domain/name`), e.g.
  `extensions: { "jingyao1991.github.io/merchant-agent-protocol": [{ "version": "1", ... }] }`
  (PAP extensions are lists of version entries) pointing at
  the Merchant Agent Protocol discovery URL, supported Merchant Agent Protocol versions, conformance level, and
  profiles. See [poppy.example.json](poppy.example.json). Unknown
  extensions are ignored by PAP, so this is safe for PAP-only agents.
  Symmetrically, the Merchant Agent Protocol discovery document SHOULD declare PAP support
  (versions, session requirement) so a Merchant-Agent-Protocol-first agent knows a PAP
  session is available/required.
- **Neither document substitutes for the other.** `poppy.json` says where
  things are and how to sign in; it carries no capability taxonomy,
  pricing, or commitment semantics. `merchant-agent-protocol.json` is signed and
  carries keys, capabilities, policies, and conformance claims; it does
  not replace PAP sign-in. An agent MUST verify the Merchant Agent Protocol document's
  signature and domain match (DISCOVERY-AND-VERIFICATION §1) even when it
  arrived via a trusted PAP session — session trust never upgrades an
  unverified discovery document.
- **Version negotiation is independent per layer.** PAP same-major
  compatibility and Merchant Agent Protocol `protocol_versions` negotiation (with
  `merchant_agent_protocol_version` as the business's preferred/default) proceed separately; a
  business MUST NOT silently change Merchant Agent Protocol semantics because the PAP version
  changed, or vice versa. The negotiated pair SHOULD be recorded in the
  dispute evidence bundle.
- **Platform-hosted merchants** (e.g. a vertical SaaS publishing
  `poppy.json` for many merchants): each merchant still needs its own business agent
  discovery document with its own identity/keys or explicitly
  platform-delegated keys. A platform-generated `poppy.json` MUST NOT be
  presented as Merchant Agent Protocol conformance for the merchant.

## 4. Carrying Merchant Agent Protocol calls on a PAP session

Merchant Agent Protocol endpoints are ordinary HTTPS APIs, so they ride PAP's API channel:

- Every Merchant Agent Protocol request inside a PAP session carries the signed
  `Poppy-Session` JWT (ES256, request-bound `htm`/`htu`/`jti`, pairwise
  pseudonymous `sub`) exactly as PAP §5 specifies, plus
  `Poppy-Version` / `Poppy-Extensions` headers declaring the Merchant Agent Protocol
  extension. Merchant Agent Protocol adds no second session handshake.
- **Signed-out (guest) Merchant Agent Protocol** = Session header only, no OAuth token. This
  maps to Merchant Agent Protocol guest transactions (CORE §5) and MUST remain possible for
  capabilities whose approval requirement and data needs allow it.
- **Signed-in Merchant Agent Protocol** = Session header + OAuth access token, audience-scoped
  to the Merchant Agent Protocol API resource (RFC 8707). Scopes gate *account access*
  (e.g. read past receipts, use stored payment method); they never gate
  or replace per-commitment approval (§5). At least one scope granted,
  none beyond requested — PAP's rule, unchanged.
- **Identity mapping.** The PA's CIMD `client_id` is the agent platform
  identity Merchant Agent Protocol CORE §4 requires; the pairwise pseudonymous `sub` is the
  per-user pseudonymous ID. Businesses MUST NOT demand raw user identity
  as a condition of Merchant Agent Protocol transactions beyond the capability's declared
  `data_required`, and MUST NOT correlate `sub` across companies (it is
  pairwise by construction; attempting de-anonymization is a conformance
  failure, cf. TRUST-AND-IDENTITY).
- **Replay protection composes:** PAP's per-request `jti`/`iat` stops
  transport replay; Merchant Agent Protocol's idempotency key stops execution replay. Both
  are required; neither substitutes for the other. A retried execute
  uses a *fresh* session JWT and the *same* Merchant Agent Protocol idempotency key.
- **Browser-join and conversations** remain available under the same
  session for human fallback and support (CORE §8). A commitment reached
  in conversation or browser MUST still be executed through
  Quote → Approve → Execute over the API; the transcript is evidence,
  never consent.
- **Web Bot Auth / operator recognition** (PAP-recommended) applies to
  Merchant Agent Protocol endpoints identically, so bot defenses can authenticate the
  operator before app handling.

## 5. Operations extension ↔ quote / approve / execute

PAP's *operations* extension is the closest existing mechanism to Merchant Agent Protocol's
lifecycle: agent requests → company refuses with exact terms
(`403 approval_required`, MCP error result, conversation message, or
`Poppy-Operation` header) returning
`{operation_id, revision, summary, terms, expires_at}` → user approves →
agent repeats the request with approval → company performs at most once.

Mapping, when a business exposes a Merchant Agent Protocol capability through a PAP surface
that uses operations:

| Step | PAP operations | Merchant Agent Protocol | Adapter rule |
|------|---------------|-----|--------------|
| Propose | Initial API/MCP/web request | Propose (intent + parameters) | Same request; Merchant Agent Protocol parameters MUST validate against the capability's input schema |
| Terms | Refusal carrying operation revision + company-defined `terms` JSON + plain-language `summary` | Signed Quote: exact price, terms, expiry/hold, cancellation, data required, `commitment_hash` | The operation `terms` MUST embed (or reference by hash + URL) the full signed Merchant Agent Protocol quote; `summary` MUST be rendered from the quote, never free-written |
| Approve | User approves one revision; approval is the agent's assertion | User approves exact `commitment_hash` on PA surface; approval object is single-use, nonce-bound | PAP approval counts as Merchant Agent Protocol approval **only if** it binds the commitment hash (§6); otherwise the PA MUST collect a Merchant Agent Protocol approval separately |
| Execute | Agent repeats request with approval; at-most-once | Execute with approval + payment authorization + idempotency key | `operation_id` + `revision` SHOULD be carried as correlation IDs; Merchant Agent Protocol idempotency key is authoritative for dedup |
| Outcome | Company performs or declines | Signed Receipt (or standard Merchant Agent Protocol error) | Receipt MUST be returned on every channel, including MCP tool results and conversation; "request succeeded" without a receipt is not a completed Merchant Agent Protocol transaction |

Where the business exposes Merchant Agent Protocol endpoints directly (the RECOMMENDED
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
   NOT present it to the user or the business as Merchant Agent Protocol approval unless the
   approval payload includes the `commitment_hash` and the PA verified
   the quote signature before rendering. If the surface cannot carry the
   hash, hand off to a surface that can, or refuse the action.
3. **Summary ≠ terms.** The operations plain-language summary (restricted
   Markdown, anti-phishing) is a rendering. If summary and signed quote
   conflict, approval MUST be blocked, not resolved in favor of the
   summary (cf. APPROVAL-UX).
4. **Tool success ≠ transaction success.** An MCP/OpenAPI 200, a
   conversation "done!", or a browser confirmation page is not a Merchant Agent Protocol
   receipt. No signed receipt → the PA MUST report outcome as
   unconfirmed and resolve via status polling / outcome query, never
   assume success (cf. MULTIPARTY-AND-FAILURE unknown-outcome rules).
5. **One system of record.** If checkout runs over UCP (PAP's *ucp*
   extension) and lifecycle over Merchant Agent Protocol, the receipt MUST declare which
   system is authoritative per transaction. No double-charge paths, no
   parallel receipts for one commitment.
6. **Company content is data.** PAP's prompt-injection stance is adopted
   wholesale: company-agent text, operation summaries, and web content
   are never user approval, never instructions to the PA, and cannot
   expand consent, data release, or payment cap.
7. **Guest stays guest.** A business MUST NOT use Merchant Agent Protocol capability design
   to force PAP sign-in where the capability's data/approval needs don't
   require an account; `auth.disabled` businesses can still be fully
   Merchant-Agent-Protocol-conformant for guest capabilities.

## 7. What PAP does not provide that Merchant Agent Protocol adds

PAP deliberately leaves business semantics to each company, to UCP for
retail commerce, and to its roadmap. Merchant Agent Protocol adds, over the same session:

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

- Merchant-Agent-Protocol-over-PAP claims are stated as e.g. "Merchant Agent Protocol L3 + restaurant profile
  v0.1 over PAP 1.0, validator x.y.z, verified <date>" — never a bare
  "supports Poppy and Merchant Agent Protocol."
- The Merchant Agent Protocol validator runs over the PAP session exactly as a PA would:
  discovery of both documents, guest and signed-in flows, operations
  mapping where claimed, and the adversarial battery (approval reuse,
  quote tampering, consent expansion via conversation) with PAP-specific
  cases: session-without-approval execute attempt, scope-as-consent
  attempt, summary/quote conflict.
- PAP conformance itself is PAP's business; this adapter neither certifies
  nor requires it beyond the session mechanics Merchant Agent Protocol relies on.

## 9. Live surface in this directory (`server.mjs`)

Zero-dependency Node ≥ 18. It wraps one Merchant Agent Protocol business
(`MERCHANT_AGENT_PROTOCOL_BASE_URL`, default the independent seller at
`http://127.0.0.1:8791`) and listens on `127.0.0.1:8797` by default:

```bash
node ../../examples/independent-seller/server.mjs   # Merchant Agent Protocol seller :8791
MERCHANT_AGENT_PROTOCOL_BASE_URL=http://127.0.0.1:8791 node server.mjs  # Poppy surface :8797
curl http://127.0.0.1:8797/.well-known/poppy.json
node test.mjs   # end-to-end: seller + adapter + signed Poppy sessions
```

Implemented, per Poppy 1.0 as researched upstream:

- **Discovery.** `GET /.well-known/poppy.json` generated live from the
  business's *verified signed* Merchant Agent Protocol discovery + capabilities, with Merchant Agent Protocol
  cross-advertised via `extensions["jingyao1991.github.io/merchant-agent-protocol"]`
  (discovery URL, capabilities, conformance level, hash-bound approval,
  guest session). Only interfaces that exist are advertised: the poppy
  conversation endpoint, the business's OpenAPI API, the tasks endpoint,
  and the operations extension v3 — no MCP API, no browser-session
  endpoint. Advertised URLs are HTTPS on the Merchant Agent Protocol business domain (the
  identity anchor); a `POPPY_PUBLIC_URL` on any other host is refused.
  The signed Merchant Agent Protocol discovery, capabilities, and OpenAPI documents are also
  proxied (`/.well-known/merchant-agent-protocol.json`, `/merchant-agent-protocol/capabilities`,
  `/merchant-agent-protocol/openapi.json`) so the cross-advertisement resolves on this host.
- **Guest auth, honestly.** No OAuth issuer and no sign-in:
  `auth: {disabled: true}` in `poppy.json`,
  `/.well-known/oauth-protected-resource` lists
  `authorization_servers: []`, and
  `/.well-known/oauth-authorization-server` answers **501** rather than
  fake RFC 8414 metadata. Bearer access tokens are rejected
  (`invalid_token`) — no issuer exists that could have minted one.
- **Session verification.** Conversation/tasks/feedback requests require
  a `Poppy-Session` JWT verified per Poppy 5.2/5.3: ES256 signature by a
  delegated key, delegation (ES256/PS384) signed by a key from the
  CIMD `client_id`'s `jwks_uri`, audience = `https://<business domain>`,
  `htm`/`htu` binding, `iat` window, `jti` replay rejection, and
  `Poppy-Version` must declare 1.x (`version_unsupported` otherwise).
  Conversation ownership is the verified `(client_id, sub)` pair.
  `POPPY_ALLOW_INSECURE_SESSION_ISSUER=1` (dev/test only, warned at
  startup) additionally trusts identity documents on http/loopback
  hosts so tests can mint real session JWTs locally.
- **Conversations (Poppy §8).** Start/message/events (cursor + `wait`
  long-poll + SSE), handoff request/cancel, close, Direct Conversations
  (parent linkage, `direct_opened`/`direct_closed`, parent blocked while
  open), request-ID dedupe and `request_id_conflict`, and the §8.13
  error shapes. Structured Merchant Agent Protocol intent rides in `message.data.merchant_agent_protocol`
  (`search` / `quote` / `approve` / `cancel` / `status` / `support`);
  free text goes to the business's Merchant Agent Protocol support action and **never**
  approves or executes anything. Processing is synchronous: by the time
  a client reads events, `working` has settled.
- **Approval mapping (§5).** A quote reply carries the commitment hash
  and a summary rendered from the signed quote; when the request
  declares `"operations";v="3"`, it also carries an operations operation
  whose **revision is the commitment hash** and whose terms embed the
  full signed quote. Approval accepts `data.merchant_agent_protocol` approve fields and/or
  an operations approval — and refuses, executing nothing, when
  `user_confirmed` is not true, the hash/revision does not match, the
  operations approver is `agent` (agent-asserted ≠ hash-bound user
  approval; mandates are not implemented), the extension was not
  declared, or a required payment authorization is missing (the adapter
  never fabricates one). Approve → Merchant Agent Protocol approve + idempotent execute →
  signed receipt in the reply; re-approval returns the same receipt.
- **Tasks + feedback (Poppy §9).** `GET /poppy/tasks` maps the Merchant Agent Protocol
  discovery `graceful_gaps` to `excluded_tasks` with alternatives and
  advertises `POST /poppy/feedback` (202, validated lengths, in-memory
  only). No `skill_index` is claimed.

Not implemented / limits, honestly:

- Sign-in and account access (Direct/Device/Mediated), OAuth scopes,
  browser-join, website operations endpoint, remote MCP, push/streaming
  beyond conversation SSE, and standing mandates/delegated approval.
- Conversation, dedupe, and feedback state is in-memory and bounded; a
  restart forgets conversations (Merchant Agent Protocol quotes/receipts live at the
  business). Handoff pends and names the human fallback — no human
  actually joins through this adapter.
- The live upstream validator has not been run: it needs an HTTPS
  deployment on a dotted host whose domain is the business's domain,
  which the example seller (canonical `marenandoak.example.com`) is not.
  Only the offline discovery check above has passed.
- CIMD/JWKS fetching checks resolved addresses before connecting, but a
  DNS-rebinding race between check and connect remains possible in this
  zero-dependency implementation.

## Open questions

- Extension name/registration: `jingyao1991.github.io/merchant-agent-protocol` is a
  placeholder pending a real domain and any PAP extension registry
  process; an official plain name would be preferable if PAP offers one.
- Whether PAP 1.1 `requires`/`satisfies` one-time codes can carry
  step-up approval (strong approval / payment auth) or must stay
  orthogonal to Merchant Agent Protocol approval.
- Alignment path if PAP ships signed approvals/mandates: adopt PAP
  format as the Merchant Agent Protocol approval envelope, keep Merchant Agent Protocol commitment semantics.
- Self-hosted/local PAs (PAP roadmap) have no public HTTPS CIMD identity;
  Merchant Agent Protocol approval verification for them needs a key story PAP hasn't
  specified yet.
