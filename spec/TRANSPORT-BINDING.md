# Merchant Agent Protocol — Transport Binding (Draft 0.1)

Status: Draft 0.1 normative (cycle 21). Keywords MUST / MUST NOT /
SHOULD / SHOULD NOT / MAY are per RFC 2119 / RFC 8174.

This document is the normative **HTTPS/JSON binding**: how Merchant
Agent Protocol messages move on the wire. It defines no message
semantics of its own — those live in [CORE.md](CORE.md),
[CORE-PROFILE.md](CORE-PROFILE.md),
[MUST-IGNORE-AND-VERSIONING.md](MUST-IGNORE-AND-VERSIONING.md),
[EVENTS-AND-LIFECYCLE.md](EVENTS-AND-LIFECYCLE.md), and the JSON
Schemas in `../schemas/`. Where this document and a semantic document
appear to disagree, the semantic document wins and this one has a bug.

Honest scope, stated once: Draft 0.1 has **zero adopters, zero
unaffiliated implementations, and simulated payments**, and no live
HTTPS deployment evidence (KNOWN-ISSUES #1, #2, #10). This binding
codifies the convention the reference server, independent seller,
appointments server, hosted gateway, both SDKs, and the three adapters
already implement, so an independent implementer no longer has to
reverse-engineer it from code. It is not evidence that the binding has
survived contact with a real host.

## 1. Which bindings exist

- **HTTPS/JSON (this document) is the only normative binding in
  Draft 0.1.** A conformance claim (L1–L4, CORE-PROFILE §10) is a claim
  about this binding.
- The MCP, A2A, and PAP/Poppy adapters in `../adapters/` are
  **bridges**: they speak another protocol to the agent/host and this
  binding to the business. Bridging does not create a second Merchant
  Agent Protocol binding, and adapter conformance claims belong to the
  bridged protocol, not to this document.
- Server-sent events, WebSocket, voice, and other non-HTTP surfaces
  are **not defined** in Draft 0.1. A surface that cannot carry the
  signed documents byte-for-byte (canonical form) cannot claim
  conformance by analogy; it needs its own binding document first.
  Event delivery in Draft 0.1 is HTTPS webhook POST plus replay/status
  polling (EVENTS-AND-LIFECYCLE §§5, 8, 9).

## 2. Endpoints and methods

Discovery is at a fixed well-known path on the business's own domain;
every other endpoint is taken from the signed discovery document's
`endpoints` object. Agents MUST use the advertised URLs, not construct
paths by convention, except for the relative routes under
`endpoints.actions` defined here. A business MUST NOT advertise an
endpoint it does not serve (CORE-PROFILE §3).

Core surface (required of every conforming business):

```
GET  https://<domain>/.well-known/merchant-agent-protocol.json
                                             signed discovery, no auth
GET  {endpoints.capabilities}               {capabilities: [...]}
POST {endpoints.actions}/quote              signed binding quote
POST {endpoints.actions}/approve            recorded approval
POST {endpoints.actions}/execute            signed receipt (idempotency key required)
GET  {endpoints.actions}/receipts/{id}      signed receipt (status floor)
```

Extension-tier routes, served only when the corresponding feature is
implemented and advertised (semantics in the cited documents; the
transport rules of this document apply to all of them):

```
POST {endpoints.actions}/search             capability search (CORE §7)
POST {endpoints.actions}/support            support message (CORE §8)
GET  {endpoints.actions}/status/{id}        status + lifecycle events (EVENTS §9)
POST {endpoints.actions}/cancel             signed ownership proof (CORE §7)
POST {endpoints.actions}/dispute            signed ownership proof (CORE §10)
GET  {endpoints.events}                     event replay (EVENTS §8)
POST {endpoints.events}/subscriptions       register webhook (EVENTS §4)
GET  {endpoints.events}/subscriptions       list subscriptions
DELETE {endpoints.events}/subscriptions/{id}
POST {endpoints.grants}                     issue grant (GRANTS §3)
GET  {endpoints.grants}                     list grants
POST {endpoints.grants}/{id}/revoke         revoke + cascade
DELETE {endpoints.grants}/{id}              same as revoke
GET  {endpoints.grants}/{id}/audit          grant audit log
GET  {endpoints.openapi}                    generated OpenAPI 3.1 document
```

Method rules:

- `GET` routes are safe and idempotent; they MUST NOT create holds,
  consume approvals, or change lifecycle state. (Expiry sweeps that
  materialize an already-lapsed quote as `quote.expired` are the one
  sanctioned exception: the state change is the passage of time, not
  the read.)
- Mutating routes are `POST`/`DELETE` only. A wrong method on a known
  route and an unknown route alike get a taxonomy error
  (`merchant-agent-protocol.validation.unknown_route`, 404), never an
  HTML error page.
- Identifiers in paths are percent-encoded by the sender and decoded
  exactly once by the receiver. Query parameters follow
  MUST-IGNORE-AND-VERSIONING §1: unknown parameters are ignored,
  never an error.

## 3. Version and extension negotiation on the wire

The negotiation *semantics* are MUST-IGNORE-AND-VERSIONING §§3–4;
this section pins the wire mechanics (cycle 21: the SDKs and adapters
now implement the client half, which previously existed only as
server-side refusal):

1. The agent fetches discovery **without** a version header —
   negotiation reads the signed document first, so a business that
   has moved to a newer version can still be discovered and refused
   cleanly instead of erroring the fetch.
2. The agent verifies the discovery signature, then selects the
   highest version present in both the discovery `protocol_versions`
   list and its own supported list.
   `merchant_agent_protocol_version` (the business's preferred
   version) MUST be a member of `protocol_versions`; an inconsistent
   or malformed declaration (empty, duplicated, or non-`major.minor`
   entries) is refused, not repaired by guessing.
3. With **no mutual version**, the agent MUST NOT send any further
   request to the business. It surfaces a clear error naming both
   version lists (taxonomy code
   `merchant-agent-protocol.validation.unsupported_version`) and
   offers the discovery `human_fallback`. Silently transacting at a
   version the business did not declare — or one the agent does not
   implement — is prohibited in both directions.
4. On every post-discovery request the agent sends
   `Merchant-Agent-Protocol-Protocol-Version: <negotiated>` and stamps
   the same value as `protocol_version` in signed request bodies
   (quote request, approval, cancel/dispute ownership proof).
   Caller-supplied headers MUST NOT override the negotiated value.
5. The business MUST refuse a present version header it does not
   speak with `unsupported_version` **before** route or state handling
   (cycle 18), and MUST send
   `Merchant-Agent-Protocol-Protocol-Version` on every response,
   naming the version it is actually speaking. An absent request
   header means 0.1 in Draft 0.1 only; that tolerance ends with the
   next minor version.
6. If a response version header is present and differs from the
   negotiated version, the agent MUST refuse the document: that is a
   silent downgrade/switch, whatever the body says. (An absent
   response header is tolerated in Draft 0.1 so pre-cycle-21 peers
   still work at the negotiated 0.1; the MUST in rule 5 is the
   producer obligation regardless.)
7. Signed instances carry `protocol_version` inside the signed body
   (MUST-IGNORE-AND-VERSIONING §4.1). A receiver refuses a present
   value other than the negotiated version; a missing value means 0.1
   and is tolerated only when 0.1 was negotiated.
8. Re-discovery mid-session that would negotiate a different version
   MUST be refused by the agent; renegotiation means a new client
   session, so in-flight quotes/approvals are never reinterpreted
   under new semantics.
9. Extension negotiation rides the
   `Merchant-Agent-Protocol-Extensions` request header and the
   `Merchant-Agent-Protocol-Extensions-Accepted` response header
   exactly as MUST-IGNORE-AND-VERSIONING §3 defines; an unknown
   `;required` extension is refused
   (`merchant-agent-protocol.validation.unsupported_extension`),
   never silently downgraded.

## 4. Message format

- Request and response bodies are a single JSON object, UTF-8,
  `Content-Type: application/json`. Mutating routes MUST reject a
  non-JSON content type with
  `merchant-agent-protocol.validation.unsupported_content_type`
  (415). Agents send `Accept: application/json`.
- Duplicate object keys at any depth MUST be rejected at parse time
  (`merchant-agent-protocol.validation.duplicate_keys`, cycle 16) —
  last-wins parsing is a parser-divergence hole, not a convenience.
- Malformed JSON, a non-object body where an object is required, and
  non-canonical numbers in signed material get taxonomy errors
  (`malformed_json`, `non_canonical_number`), never a 500 or a stack
  trace (CORE-PROFILE §§5.5, 7).
- Unknown fields and unknown non-required headers are ignored per
  MUST-IGNORE-AND-VERSIONING §1, subject to its §2 safety exception
  for commitment objects. Ignoring never means strip-and-resign:
  signed documents are preserved in canonical form, unknown fields
  included.
- Error responses are the unwrapped taxonomy object
  (`../schemas/error.schema.json`) with the HTTP status its category
  implies (CORE-PROFILE §7, ERROR-REGISTRY.md). There is no
  transport-level error envelope distinct from the protocol error.

## 5. Size limits, timeouts, and rate limits

- Businesses MUST refuse request bodies over **256 KiB** with
  `merchant-agent-protocol.validation.request_too_large` (413)
  before parsing (CORE-PROFILE §5.5; every Draft 0.1 server enforces
  exactly this bound). Agents MUST NOT send larger bodies; large
  attachments are referenced by signed URL, never inlined.
- Event envelopes SHOULD stay under 64 KB (EVENTS §5); webhook
  receivers may cap delivery bodies at 64 KiB and treat larger
  deliveries as failures.
- Agents SHOULD apply a per-request timeout (the SDKs/adapters use
  10–15 s) and treat a timeout on a mutating request as **unknown
  outcome**, resolved by idempotent replay or status polling — never
  by blind retry with a fresh idempotency key
  (MULTIPARTY-AND-FAILURE Part B).
- Declared rate limits are enforced as declared: `429` +
  `merchant-agent-protocol.policy.rate_limited` + `Retry-After`, no
  shadow-bans (CORE-PROFILE §5.5). Agents MUST honour `Retry-After`
  on both API responses and webhook deliveries (EVENTS §5).

## 6. TLS, origins, and redirects

- Production endpoints are HTTPS with a publicly valid certificate
  for the business domain; `business.domain` in discovery MUST match
  the serving domain. Plain HTTP is a loopback-development affordance
  only (CORE-PROFILE §3 sandbox rules) and MUST NOT be advertised to
  real agents.
- Discovery endpoints MUST be same-origin with the business base the
  agent configured. A signed discovery document does not license
  steering the agent — or its credentials — to another origin,
  subdomain, port, or an HTTP downgrade; agents refuse such endpoints
  before fetching them (the SDKs'/adapters' endpoint-origin
  containment). The loopback sandbox rewrite of advertised origins
  onto a configured loopback base is tooling behaviour, never a
  production behaviour.
- Redirects are **never followed** on Merchant Agent Protocol
  requests or webhook deliveries. A 3xx is a delivery/request failure,
  not an instruction: following one could carry `Authorization` or a
  signed body cross-origin. A moved endpoint is re-advertised in
  signed discovery (or re-registered, for webhooks), not redirected to.
- Mutating routes MUST reject cross-origin `Origin` headers (CSRF
  closure, CORE-PROFILE §5.5). Authentication material (bearer
  tokens, signed-read headers, subscription secrets) is sent only to
  the configured business origin, over TLS, and never logged.

## 7. Headers

Request headers defined by this binding (names are case-insensitive
per HTTP; senders use the canonical casing shown):

| Header | Where | Meaning |
|---|---|---|
| `Merchant-Agent-Protocol-Protocol-Version` | every post-discovery request; every response | negotiated version (§3) |
| `Merchant-Agent-Protocol-Extensions` | request, optional | extension negotiation (MUST-IGNORE §3) |
| `Merchant-Agent-Protocol-Extensions-Accepted` | response, SHOULD | extensions the business accepted |
| `Merchant-Agent-Protocol-Read-*` | authenticated receipt/status/event reads, quote-subject replay, execute | signed owner proof (TRUST-AND-IDENTITY §4.5): requester, platform, nonce, requested-at, key-id, signature, plus public-key/algorithm when presenting an unapproved quote's signed-request key |
| `Merchant-Agent-Protocol-Event-Id` / `-Event-Type` / `-Subscription-Id` / `-Signature` | webhook delivery | cheap pre-filtering; the signed envelope is authoritative (EVENTS §5) |
| `Merchant-Agent-Protocol-Subscription-Secret` | webhook delivery, optional | junk pre-filter; never substitutes for the envelope signature (EVENTS §6.2) |
| `Authorization: Bearer …` | request, optional | session/bearer pass-through where the business requires it; never sent cross-origin |
| `Retry-After` | 429 responses, webhook 429s | rate-limit backoff (§5) |

Response hygiene: non-discovery responses carry
`Cache-Control: no-store` and `Referrer-Policy: no-referrer` (receipts,
quotes, and status are personal/financial data). Discovery is the one
cacheable document: `max-age` ≤ 3600, no authentication, no cookies
(CORE-PROFILE §3).

## 8. Idempotency and unknown outcomes on the wire

- `POST {actions}/execute` requires a client-generated
  `idempotency_key`; cancel/dispute carry one in the signed body.
  Retrying with the same key returns the original result; a refused
  request (including a version refusal) consumes neither the approval
  nor the key. Approve is deliberately **not** idempotent-return:
  byte-identical retry is `approval_replay`, and unknown-outcome
  recovery is via execute/status (CORE-PROFILE §7).
- A connection failure after the request was sent is not evidence the
  action did not happen. The recovery path is always: replay with the
  same idempotency key, or poll `GET {actions}/status/{id}` /
  `receipts/{id}` — the status floor exists for exactly this
  (EVENTS §9).

## 9. Webhook delivery transport

Event delivery is HTTPS POST of the signed envelope JSON with the
headers of §7, success = any 2xx within 10 seconds, retry/backoff/
dead-letter/replay semantics exactly as EVENTS-AND-LIFECYCLE §§4–8
define — including the SSRF guard on callback URLs (public addresses
only, validated-IP pinning, redirects never followed, port 443 unless
explicitly allowed otherwise). This document adds nothing to those
rules; it exists so the transport facts sit in one place.

## 10. Conformance hooks

- Version negotiation, both halves: server refusal of an unsupported
  header/body version before state handling
  (`conformance/cycle18-version.mjs`); client selection from signed
  discovery, header sending, no-mutual-version refusal, and
  response-echo mismatch refusal in both SDKs and all three adapters
  (`conformance/cycle21-version-events.mjs` plus the SDK test suites).
- Body cap, content-type, duplicate-key, malformed-JSON, and
  cross-origin refusals are exercised by the adversarial/fault
  harnesses and cycle-16/17/18 suites named in
  `../docs/KNOWN-ISSUES.md`.
- A binding claim beyond this document (SSE/WebSocket/voice) requires
  its own normative document and conformance suite; until then it is
  a graceful gap, declared as such.

## Open questions

- Whether the absent-response-version-header tolerance (rule 6) and
  absent-request-header-means-0.1 (rule 5) both end at 0.2, or one
  rides a later minor (docs/0.2-PROPOSAL.md).
- A pull-stream (SSE) binding reusing the event envelope, if an
  always-on agent surface ever needs it (EVENTS open questions).
- Response size limits for capabilities/status documents: request
  bodies are capped (§5), response bodies are not yet bounded by
  anything but agent-side timeouts and memory.
