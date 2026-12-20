# Personal Agent Protocol (PAP / "Poppy") — Deep Dive

Researched 2026-12-19 from the cloned repo at commit `1eef4ec` (2026-12-19),
the 1.0 spec/extensions/guides, the company kit, Sierra's posts, and independent
trackers. Primary sources:

- Repo: https://github.com/personal-agent-protocol/personal-agent-protocol
- Spec 1.0: https://personalagentprotocol.org/docs/1.0/spec
- Announcement (2026-10-06): https://sierra.ai/blog/introducing-personal-agent-protocol
- 1.0 release (2026-11-13): https://sierra.ai/blog/releasing-poppy
- Independent partner tracker: https://poppy.md/ecosystem/partners
- Independent adoption check (2026-12-18): https://agentready.co/personal-agent-protocol
- Standards map entry: https://frmoretto.github.io/agentic-standards-map/entries/pap.html

## 1. What it is, in one paragraph

PAP is an open protocol, co-developed by Sierra and Meta, defining how a
Personal Agent acting for one User works with a Company: discovery, identity,
account access, and interaction across the company's APIs, website, and company
agent. Its stated goal is to cover everything a company and a personal agent
can do together so each side implements once. Principles (introduction):
built on existing standards (OAuth, JWT, HTTPS, OpenAPI, MCP); controls not
policy (each side chooses); secure/private (pairwise pseudonymous user IDs);
progressive adoption; extensible. Version 1.0 froze 2026-11-14 after five weeks
of drafts (0.1 Oct 9 → 0.4 Nov 10); draft 1.1 is in progress and explicitly
not for implementers yet.

Crucial framing: PAP is a **session/identity/access layer**, not a business
semantics layer. It deliberately leaves what actions mean, what they cost, and
what happens after execution to the company's own APIs, to UCP for commerce,
and to its roadmap.

## 2. Architecture / layers (spec §1.1)

| Layer | Mechanism |
|---|---|
| Discovery | `/.well-known/poppy.json` + OAuth protected-resource metadata |
| Operator recognition | Web Bot Auth signature (recommended) so bot defenses can authenticate the operator before app handling |
| Sessions | Signed `Poppy-Session` JWT per request; pseudonymous user + agent identity; continuity across channels |
| Account access | Standard OAuth; signed-out needs no OAuth server |
| Interaction channels | APIs (OpenAPI/MCP), web browsing (browser join), conversations (company agent, human handoff) |
| Task coverage + extensions | Excluded tasks, feedback, skills; optional extensions (operations approvals, UCP, etc.) |

Sessions and account access are independent: signed-out = Session header only;
signed-in = Session header + OAuth access token. This separation is the
protocol's best idea and worth reusing: identity-of-visit vs authority-over-account.

## 3. Discovery (spec §3)

- Company MUST publish `https://{domain}/.well-known/poppy.json`. Redirects
  allowed but must land exactly on the well-known path (anti-upload-spoofing).
- Document speaks for the serving host; `organization.domain` must match it;
  OAuth issuer (found via protected-resource metadata) must reciprocally list
  the domain. Company identifier = issuer, else HTTPS domain.
- Fields: `protocol_version`, `supported_versions` (map to per-version docs),
  `organization{name,domain,logo_uri}`, `auth{issuer,disabled}`,
  `agent{protocols[]}`, `tasks{endpoint}`, `web{browser_session_endpoint,disabled}`,
  `apis[]` (type openapi|mcp, url), `extensions{}`.
- `auth.disabled` = no sign-in offered; `web.disabled` = "please don't browse,
  use API/agent" — a polite, machine-readable anti-scraping signal.
- Version negotiation: same-major compatibility; agent picks newest compatible
  document; declares `Poppy-Version` and `Poppy-Extensions` headers per session.
- Extensions: plain names reserved for official ones; anyone can define
  `domain/name` extensions; unknown extensions ignored; `extension_required`
  refusal. This is a genuinely open extension model.

Weakness: discovery says *where* things are, not *what the business can do*.
No capability taxonomy, no pricing, no service area, no policies beyond
auth/web toggles. An agent must read OpenAPI/MCP descriptions or converse to
learn semantics — i.e. per-company integration work remains.

## 4. OAuth and agent identity (spec §4)

- Personal Agent is a confidential OAuth client. Agent identity via Client ID
  Metadata Document (CIMD draft): `client_id` is an HTTPS URL returning
  metadata (name, logo, `jwks_uri`, `redirect_uris`, `private_key_jwt`).
  Keys/redirects must be same-domain (1.1 tightens to same host).
- Sign-in types: Direct Sign-In (preferred; authorization-code style with PAR
  when required, exact redirect matching, `iss` in response), Device Sign-In
  (RFC 8628-style with host checks), plus Mediated Sign-In extension
  (credentials grant, explicitly transitional, retirement planned 2027-03-17).
- Refresh token from every sign-in, DPoP-bound; access tokens audience-scoped
  (RFC 8707 resource indicators; no `resource` = all company resources);
  revocation endpoint required; scopes described in discovery with hints;
  at least one scope granted, none beyond requested.
- Companies can allowlist/refuse agents by `client_id`, turn off sign-in
  entirely, or offer less to agents than to humans.
- §4.8 is admirably explicit about every deviation/choice vs stock OAuth.

Strength: reuses battle-tested OAuth with a tight profile instead of inventing
auth. Weakness: consent is scope-based (coarse: `orders:read`), not
action/amount-based. Spending limits, purpose binding, and per-action consent
live outside core (operations extension partially, mandates only on roadmap).

## 5. Sessions (spec §5)

- Session = one User, one Company, one Personal Agent; multiple parallel
  sessions allowed. No session-start handshake: first request with a new `sid`
  starts it.
- `Poppy-Session` JWT signed per request with a delegated key (ES256;
  `poppy_dlg` delegation vouches for the key against the agent's published
  JWKS). Claims include iss/aud/sid/sub/htm/htu/iat/jti (+ optional agent_id,
  ath when a token is attached) — request-bound, replay-resistant.
- User IDs are pairwise pseudonymous identifiers assigned by the agent per
  company: stable, opaque, must not be derived from PII even via keyed hash.
  Anonymous-browsing IDs allowed (fresh per session, no token). 1.1 adds ID
  replacement (user-initiated data clearing; aging out after 28 days unused).
- Sign-in binds account to session; sign-out, ending sessions, and joining
  browser state are specified in detail.

Strength: privacy-preserving continuity without cookies or fingerprinting.
Weakness: session state semantics (cart, hold, draft) are company-defined;
no shared object model for the things sessions carry.

## 6. APIs, web browsing, conversations (spec §6–8)

- APIs: OpenAPI 3.0/3.1 descriptions or remote MCP (Streamable HTTP,
  2025-06-18+). Every listed API must accept Session header + tokens and
  enforce scopes. Schema/semantics left to each API.
- Web browsing: browser-join flow — browser loads a company page, gets a
  one-time code, agent authorizes it out-of-band with Session header/token,
  company sets a session cookie. Access token never enters the browser.
  Signed-in join replaces prior login; signed-out join preserves it.
  If no browser-session endpoint, agent browses as ordinary signed-out visitor.
- Conversations: company lists conversation protocols (type/endpoint/
  plain-language description); message/event model with streaming, state,
  human-or-AI authorship disclosure, handoff to a person, Direct Conversations
  (user joins a linked thread without seeing agent-agent history), sign-in
  mid-conversation, structured errors.

Strength: channel pluralism with one session — the "same visit" across web,
API, and agent is a real UX/security advance. Weakness: conversation is a
transport, not a negotiation/commitment protocol; nothing binds what the
company agent says to what the company must honor.

## 7. Task coverage (spec §9)

Companies can list excluded tasks with alternatives ("wire transfers only in
the app after identity verification"), publish agent skills (context packs),
and receive structured feedback about tasks agents couldn't do. This is a
quietly important adoption feature: it turns silent agent failure into a
product signal for the business. 1.1 adds listed-task IDs in feedback.

## 8. Extensions (1.0)

| Extension | Ver | What it adds |
|---|---|---|
| operations | 3 | Approval of exact terms before a business-effect action; at-most-once execution |
| ucp | 1 | Bridge to Universal Commerce Protocol for catalog/cart/checkout/payment |
| browser-control | 1 | Company marks steps the user must take; agent hands over browser control (`navigator.poppy.controller`) |
| mediated-sign-in | 1 | Credential-based sign-in grant (transitional; retire 2027-03-17) |
| disclosures | 1 | Marked notices (e.g. allergen warnings) in messages |
| links | 1 | Structured links in messages |

### Operations — the most important extension for BAP
Flow: agent requests as usual → company refuses (403 `approval_required` on
APIs, MCP error result, conversation message, or `Poppy-Operation` header on
web) returning an operation `{operation_id, revision, summary, terms,
expires_at}` → user approves (or agent approves on standing instruction) →
agent repeats request with approval → company checks and performs at most
once, or declines. Guarantees: approval covers one revision of exact terms;
retry never double-executes. Terms are company-defined JSON; summary is
plain-language with restricted Markdown (no links/images/HTML — anti-phishing).
1.1 adds `requires`/`satisfies` (one-time codes in approvals).

Limits, stated by PAP itself (roadmap + Operations §8.1): approval is the
agent's assertion — the company trusts the personal agent that the user
approved. No user-device signature, no mandates with limits, no payment
binding, no receipt object, no dispute evidence model. This is precisely the
seam BAP should occupy — but note operations already covers "approve exact
terms + at-most-once," so BAP must go beyond it (signed approvals, mandates,
payment binding, receipts, lifecycle), not re-specify it.

### UCP extension
PAP finds/identifies/signs in; UCP does commerce (catalog, cart, checkout,
payment handler negotiation, order following, Ask conversations). Commerce
semantics are thus outsourced to UCP — a second protocol a business must
implement, with its own discovery (`/.well-known/ucp`) and negotiation.
For non-commerce businesses (services, bookings, support, finance actions)
there is no equivalent semantics layer. That asymmetry is BAP's opening.

## 9. Security model (spec §10)

- Company content is data, not instructions (prompt-injection stance is
  normative: MUST treat as data; MUST NOT act at company B because company A
  asked; company text is never user approval/consent).
- Secrets never reach the model; token/assertion audience binding; credential
  sign-in risks; browser-join attack analysis; delegated-key security;
  attacker-started sign-in (login CSRF) defenses.
- Trust anchor is the domain: "what a domain vouches for" is explicitly
  scoped — no legal-identity, licensing, or reputation attestation.
- Operator signatures (Web Bot Auth) for bot-defense compatibility; 1.1
  extends signing to authorization-server endpoints and allowlist decisions.

Strength: unusually mature threat modeling for a 1.0. Gaps: no business
identity assurance beyond domain control (phishing-by-lookalike-domain is
out of scope), no agent reputation/abuse economics, no rate-limit or
proof-of-intent standard (guides only), no liability allocation.

## 10. What PAP deliberately does NOT cover

From the roadmap (introduction, priority order) and spec scope:
1. **Signed approvals** — user-device signature over exact terms; mandates
   (sign once for a class of actions with limits). Proposals only.
2. **Payments** — paying tied to approved terms; credential bound to one
   operation; settlement evidence; EU SCA. Open; UCP covers commerce checkout.
3. **Push notifications** — company-initiated events (order shipped, flight
   cancelled). Not started; agents must poll.
4. **Delegated sign-in** — sign in once at an IdP, reuse across companies.
   Not started.
5. **Attachments** — receipts, labels, images, forms in messages/operations.
   Not started.
6. **Self-hosted personal agents** — desktop/phone agents without a public
   HTTPS identity. Roadmap.
7. Mediated Sign-In removal (2027-03-17 target).

Also absent and not roadmapped as protocol objects: capability taxonomy/
semantics for non-commerce actions, quotes/holds as binding commitments
beyond operation revisions, receipts, refunds/cancellation lifecycle,
disputes/evidence/liability, pricing transparency, conformance levels/
certification, business reputation, multi-party/group actions, offline or
queued actions, accessibility requirements for approval surfaces.

## 11. Implementation kit quality

Repo is the docs site (Next.js) + `kit/company`: an agent skill
(survey → design → milestones → validate → report), patterns (10), milestones
(foundation/interfaces/sign-in/extensions), 31 JSON Schemas, and a
dependency-free Node validator that acts as a personal agent against the
company's servers (pass/fail/warn/skip, redacted evidence, dispute links,
offline `poppy.json` check, test-identity keygen). Guides are extensive
(~1,400 lines: secrets, JWTs, key rotation, rate limits, consent pages,
scope descriptions, hosting several companies...).

Limits, stated in the kit itself: validator covers survey + foundation +
signed-out interfaces incl. browser sessions; sign-in, handoff, Direct
Conversations, and extensions are checklist/manual only. There is **no
reference implementation** of either side (company or personal agent) — the
kit helps your coding agent build one, and schemas pin message shapes, but
interop is tested against Sierra/Meta's own implementations (Muse) rather
than a public conformance suite. No tags/releases in repo as of late Nov;
spec text is versioned in-tree (0.1–1.1).

This is a strong kit by standards-project norms — and still leaves a
small business needing OAuth server work, session verification, and channel
plumbing before any business value appears. "Afternoon implementation" is
not yet true outside platforms (Shopify) that do it for merchants.

## 12. Governance and licensing

- Apache-2.0 for spec/repo/kit (names/logo excluded per trackers);
  contributions licensed Apache-2.0, feedback under separate contribution terms.
- Governance is Sierra+Meta-led: issues preferred over PRs; "specification
  authors take it from there and credit contributors." No foundation, no
  formal working group, no patent policy visible in repo, no trademark policy
  beyond name/logo exclusion. Design partners shape it via workshops.
- Velocity is extreme: announcement → 1.0 in five weeks, with breaking
  changes between drafts (0.2 had 24). 1.x promises non-breaking additions;
  some coverage still calls 1.0 a draft permitting fixes. Implementers must
  pin versions and re-validate.

Implication for BAP: governance openness is a differentiator. A neutral,
community-governed spec with a public conformance suite and reference
implementations can win the long tail even if PAP wins the platforms —
but only if BAP interoperates with PAP instead of forking its layer.

## 13. Design partners and adoption signals

- Launch (Oct 6): Meta, Genesys, Instinct, NiCE, Rocket, Shopify, Stripe,
  Walmart (Sierra/Meta lists differ slightly). Oct 9: +35 (OpenAI, Visa,
  Mastercard, PayPal, Bank of America, Target, United...). Nov 13 (1.0):
  +60, total 100+ design partners (Delta, Hyatt, Intuit, Salesforce, Zoom,
  Wix, Wayfair, Twilio, Cisco...). Official list: 102 named partners.
- Distribution, the real story: Shopify enabled Poppy for every merchant
  (auto-published poppy.json, no merchant setup); Muse looks for Poppy first
  on every site. Mercury, Synchrony, Turkish Airlines named as going live.
- Reality check (agentready.co, 2026-12-18): only 16 of 102 design partners
  actually served a poppy.json (13 on 1.0); 69 served none; 17 refused the
  check. Shopify-generated files found on 148 sampled stores. Even
  openai.com, meta.com, sierra.ai served no poppy.json that day.
- Personal-agent side: Meta (Muse), OpenAI, Manus, Instinct named; no public
  evidence yet of broad non-Meta agent implementation.

Read: partner logos ≫ live implementations. The live footprint is mostly
platform-generated (Shopify) plus a handful of motivated companies. The
long tail of businesses has not implemented anything — because there is
nothing yet that pays them to. That is the adoption gap BAP must close with
business-side value (commitments, payments, receipts, fewer support costs),
not more identity plumbing.

## 14. Strengths to reuse (do not reinvent)

1. Discovery at a well-known URL with anti-spoofing redirect/host rules.
2. Session vs account-access separation; pairwise pseudonymous user IDs.
3. OAuth profile + CIMD agent identity; DPoP-bound refresh; scope hints.
4. Channel pluralism under one session; browser-join without token exposure.
5. Operations pattern: refuse-with-terms → approve exact revision → retry →
   at-most-once. Extend it; don't replace it.
6. Extension model: reserved plain names, domain-namespaced third-party
   extensions, version declaration headers, `extension_required`.
7. Task coverage/feedback loop; excluded tasks with alternatives.
8. Prompt-injection and secrets-out-of-model as normative requirements.
9. Kit pattern: survey/design/milestones/validator/checklist/report, schemas
   for every message, dispute-the-check feedback.
10. Versioning discipline: frozen versioned docs, changelog with rationale,
    compatibility rules, retirement dates for transitional features.

## 15. Gaps/weaknesses BAP can exploit

1. **No business semantics.** Capabilities, quotes, holds, pricing, and
   lifecycle are per-company. BAP: typed capability profiles + commitment
   objects (quote/hold with expiry and cancellation terms) above PAP/UCP.
2. **Approval without proof.** Operations approvals are agent-asserted.
   BAP: signed user approvals, mandates with limits (amount, category,
   frequency, expiry), approval evidence bundles. (PAP roadmap item #1 —
   move faster or go deeper; risk they ship it.)
3. **Payments unbound.** No credential bound to an approved operation, no
   settlement evidence. BAP: payment authorization bound to commitment hash,
   escrow/holds for services, refund objects referencing receipts.
4. **No receipts/disputes/liability.** BAP: signed receipts, dispute flow,
   evidence bundle (discovery version, quote, approval, receipt), liability
   defaults. This is what makes businesses and insurers comfortable.
5. **No push/events.** Agents poll. BAP: signed webhooks/subscriptions for
   order/booking/support state changes, with replay protection.
6. **Domain-only trust.** No legal identity/licensing/reputation.
   BAP: optional attestation registry, vertical credentials (licensed,
   insured), reputation both directions, abuse economics (rate limits,
   proof-of-intent, deposits for scarce inventory).
7. **No conformance levels or reference implementation.** Validator covers
   foundation only. BAP: L1–L4 levels, runnable reference implementations
   both sides, public conformance suite, hosted sandbox. Win developers.
8. **Governance concentration.** Sierra+Meta authorship, issues-not-PRs.
   BAP: neutral governance, RFC-style process, patent/trademark clarity —
   credible neutrality for businesses wary of platform owners.
9. **Long-tail cost.** OAuth server + session verification is heavy for a
   small business. BAP: hosted/managed implementation profile (like Shopify
   did for PAP) and a minimal L1 that pays off immediately (discoverable
   capabilities + quote requests) before full sign-in.
10. **Non-commerce verticals unserved.** UCP covers retail checkout; services,
    bookings, healthcare scheduling, home services, finance actions have no
    semantics layer. BAP profiles can own these first.
11. **Multi-party and delegated actions absent.** Group orders/bookings,
    family/assistant delegation, account-holder vs member approval.
12. **Self-hosted/local agents** are roadmap-only; an identity story for
    on-device agents is open territory.

## 16. Bottom line for BAP

PAP has won the right to be the session/identity substrate: distribution via
Muse + Shopify, 100+ design partners, a mature security model, and a good
kit. Competing at that layer is a losing fight. The unclaimed layer —
business capabilities, binding commitments, provable approval, bound
payments, signed receipts, disputes, events, trust/reputation, conformance —
is exactly what businesses need before they implement anything beyond a
poppy.json file. BAP should: interoperate with PAP sessions and operations,
extend rather than fork, ship reference implementations and conformance
tests PAP lacks, govern neutrally, and recruit first adopters in one
non-commerce vertical where UCP doesn't reach and the commitment/receipt
value is obvious.
