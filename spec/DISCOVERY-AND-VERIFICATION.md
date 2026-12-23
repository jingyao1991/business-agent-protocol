# Merchant Agent Protocol — Discovery and Verification (Draft 0.1)

Status: Draft for discussion. 2026-12-19.
Normative companion to [CORE.md](CORE.md) §3 (Discovery), §4 (Identity and
trust), §12 (Versioning and conformance). Keywords MUST / MUST NOT / SHOULD
/ SHOULD NOT / MAY are per RFC 2119 / RFC 8174.

A protocol nobody finds, or whose claims nobody can check, is a PDF. This
document specifies (A) how agents and developers discover Merchant Agent Protocol businesses
and the protocol itself, and (B) how "supports Merchant Agent Protocol" becomes a testable,
expiring, adversarially-checked claim instead of a logo.

---

# Part A — Discoverability

## 1. Machine discoverability: the well-known document

Every Merchant Agent Protocol business publishes:

```
GET https://<domain>/.well-known/merchant-agent-protocol.json
```

- Served over HTTPS, `Content-Type: application/json`, no authentication,
  no cookies required, cacheable (`Cache-Control` max-age ≤ 3600;
  PAs MUST NOT rely on a cached copy older than 1 hour for a new
  commitment — that bound is what makes key/delegation revocation
  propagation finite, GRANTS-AND-REVOCATION.md §5.1 — and MUST
  re-fetch on signature failure or key rotation signals, rate-limited
  per EVENTS-AND-LIFECYCLE §6.3).
- Contents per CORE §3: protocol versions, business identity (legal name,
  domain, signing keys with `key_id`/algorithm/validity windows, verification
  claims), endpoints (connect, capabilities, actions, conversation,
  events/subscriptions), policies (data use, retention, rate limits,
  event retention, agent conduct), supported capabilities/profiles,
  human fallback + support.
- The document is **signed** with a key it itself lists, and the domain in
  the document MUST match the domain serving it. Self-signed-by-domain is
  the floor (proves domain control + key continuity); registry attestation
  (§5) layers legal identity on top. A PA MUST verify the signature and
  domain match before trusting endpoints or keys, and MUST pin keys per
  business, alerting on unexpected key change outside a published rotation.
- Version negotiation: document lists `protocol_versions`; PA picks the highest
  mutually supported; capability-level versions ride in capability
  metadata (CORE §12). A business MUST NOT silently serve different
  protocol semantics at the same version.
- Subdomain businesses (marketplaces, vertical SaaS hosting many
  merchants): each merchant SHOULD have its own discovery document
  (subdomain or path-scoped well-known via the platform's document listing
  merchant documents), with its own identity and keys or platform-delegated
  keys explicitly marked as delegated. "Platform signed it" must never be
  indistinguishable from "the business signed it."

## 2. Federated discovery: registries and catalogs

Well-known documents only help an agent that already knows the domain.
Discovery of *which* business can do X is federated:

- **ARD / AI Catalog registration:** Merchant Agent Protocol businesses (or their platforms)
  register catalog entries pointing at the well-known document, with
  capability/profile tags. Merchant Agent Protocol defines the entry fields (domain, profiles,
  conformance level + badge reference §6, service area, languages) so any
  catalog can index them; Merchant Agent Protocol does not require a single central catalog.
- **Verified registry (§5):** the Merchant Agent Protocol registry is one such catalog with
  teeth — listings only for businesses currently passing conformance
  re-verification. Other catalogs MAY list unverified entries but MUST
  distinguish verified status and its expiry.
- Registry entries are signed by the business and countersigned by the
  registry with verification timestamp + level + validator version, so a
  PA can check freshness offline and detect stale/forged listings.
- Anti-spam is structural, not editorial: listing requires a live endpoint
  passing the validator (§6) from the registry's vantage point, domain
  control proof, and periodic re-test. No pay-to-list, no self-declared
  levels, no logo wall. (The MCP registry's spam problem is the cautionary
  tale; verification-gated listing is the fix.)

## 3. Adapter discoverability: meeting agents where they are

Most agents will first meet Merchant Agent Protocol through protocols they already speak.
Adapters are first-class, specified, and conformance-tested — not
afterthoughts:

| Surface | Adapter | Rule |
|---------|---------|------|
| **PAP / Poppy** | Merchant Agent Protocol capabilities exposed inside a PAP session; PAP operations approval maps to Merchant Agent Protocol approval only if it binds the commitment hash | Session ≠ consent: a PAP session MUST NOT be treated as approval of any commitment |
| **MCP** | Each Merchant Agent Protocol capability exposed as an MCP tool with the capability's JSON Schema; quote/execute/receipt as structured tool results | Tool call success ≠ transaction success; receipt semantics preserved end-to-end |
| **UCP / ACP** | Retail checkout stays UCP/ACP; Merchant Agent Protocol references the checkout receipt for lifecycle (modify/return/dispute) where the merchant supports both | No double-charge paths: one system of record per transaction, declared in receipt |
| **OpenAPI** | OpenAPI 3.1 wire API generated from the capability manifest (`openapi.json`, advertised as discovery `endpoints.openapi`): core lifecycle + capability operations, schema refs, error taxonomy, approval semantics in `x-merchant-agent-protocol` | Generated, never hand-maintained in parallel; advertising the endpoint commits the business to serving the document (no dead URLs); a capability operation returns a quote, never a silent execution |
| **WebMCP / in-page** | Page-declared tools MAY bootstrap discovery (point at well-known doc) | In-page declaration is a hint, never trust anchor; verify via well-known |
| **AP2 mandates** | Payment authorization reuses AP2 mandate format bound to commitment hash + share | Reuse, don't reinvent, payment consent |

An adapter MUST NOT weaken core guarantees: approval bound to exact
commitment, idempotent execute, signed receipt, data minimization. If a
surface cannot carry a guarantee (e.g. a chat surface that cannot render
the exact commitment for approval), the adapter MUST hand off to a surface
that can, or refuse the action — never degrade silently.

## 4. Developer discoverability

Protocols win when implementing is easier than not implementing:

- **Docs as data:** every spec page published as Markdown + HTML, with
  `llms.txt` (compact protocol map for agents) and per-page raw-Markdown
  URLs, so coding agents can read and implement Merchant Agent Protocol directly. Schemas are
  versioned, `$id`-addressable, and served from a stable URL.
- **Implementation skill:** a maintained agent-executable kit (survey →
  design → implement → validate → report, in the style of PAP's company
  kit) so a business can point its coding agent at Merchant Agent Protocol and get a
  conforming endpoint. The kit is tested against the reference
  implementation in CI; a kit that produces non-conforming code is a bug
  in the kit.
- **SDKs:** TypeScript and Python first (business server + agent client),
  generated types from schemas, published to npm/PyPI with semver matching
  protocol version. Zero-dependency reference implementation remains the
  ground truth SDKs are tested against.
- **Quickstarts per wedge:** "Add Merchant Agent Protocol to your reservation system in an
  afternoon" — copy-paste, runnable, ending in a validator pass. Time-to-
  first-quote is a tracked metric; if it regresses, that's a release
  blocker for docs.
- **Searchable verified registry** (§2/§5) with profile/service-area
  filters, so agent builders can find real endpoints to test against, and
  businesses get distribution value for implementing — the adoption
  flywheel is discoverability itself.

---

# Part B — Verification

## 5. Attestation tiers (canonical T0–T4)

Discovery proves domain control. Commerce needs more, in tiers a PA can
reason about and display. The single canonical ladder is
TRUST-AND-IDENTITY.md §2, restated here without redefinition (an earlier
draft of this section shifted every tier by one; that ladder is
withdrawn). `T` codes denote attestation only, `L` codes conformance
only (§6). A tier is assessed by the PA/registry from evidence and is
never self-declared in the discovery document.

| Tier | Meaning | Minimum evidence |
|------|---------|------------------|
| T0 | Self-asserted | Signed discovery doc only (domain control, §1) |
| T1 | Domain + continuity | T0 + pinned key history ≥ 30 days, no unresolved revocation |
| T2 | Legal entity verified | Signed `legal_identity` claim from an issuer the PA trusts (registry check against business registers / platform KYC) |
| T3 | Regulated/licensed | T2 + signed `licensing`/`insurance`/`professional_credential` claims covering the capability's vertical profile (healthcare, finance, home services…) |
| T4 | Conformance-verified | T1+ and a current signed `conformance` claim from a re-test (§7) at the conformance level the business advertises |

Transaction-history / reputation aggregates are an orthogonal signal
(TRUST-AND-IDENTITY.md §5), not a tier: a high-reputation T0 business is
still T0, and reputation MUST NOT be presented as attestation.

- Claims are explicit in the discovery document (`verification_claims`,
  canonical claim names per TRUST-AND-IDENTITY.md §2) with issuer +
  expiry; claims without a valid `issuer_signature` MUST be presented
  by PAs as self-declared. Expired or revoked attestation = claim gone,
  automatically, and the tier is recomputed from remaining evidence.
- PAs set policy by tier × action risk (e.g. T0 fine for a restaurant
  reservation, T3 required before a PA will route a healthcare booking).
  Merchant Agent Protocol standardizes the claims and their verification, not each PA's risk
  appetite.
- Agent-side symmetry: businesses verify PA platform identity and may set
  conduct policies (CORE §11); reputation signals flow both directions,
  with portability and anti-gatekeeping rules: reputation data about a
  business or agent MUST be exportable by its subject, and no single
  registry may be the only path to being transactable (tier T0 + conformance
  always suffices to participate).

## 6. Conformance levels (canonical L1–L4) — detailed criteria

Levels are cumulative. "Pass" means the public validator (§7) passes
against the live endpoint, at a stated validator version, within the
badge validity window (§8). Self-declaration without a current validator
pass is not a conformance claim and MUST NOT be marketed as one.

### L1 — Discoverable
- Well-known document served per §1; signature + domain match verify.
- Identity, keys (with rotation windows), endpoints, policies, human
  fallback present and schema-valid.
- Capability list retrievable; every capability has typed input/output
  JSON Schemas, pricing model, approval requirement, rate limits.
- Error taxonomy shape honoured on malformed requests.

### L2 — Quotable
- L1, plus: Propose → signed binding Quote with exact price, terms,
  expiry/hold, cancellation policy, data required; commitment hash =
  SHA-256 over canonical JSON (RFC 8785) of the commitment.
- Quotes honoured until expiry (validator executes against a quote near
  expiry; repricing or refusal = fail).
- Quote rate limits and abuse policies behave as declared; no user data
  demanded beyond declared `data_required` at quote stage.

### L3 — Transactable
- L2, plus: approval verification (hash + share binding; tampered/reused
  approval rejected), idempotent execute (§6 of MULTIPARTY-AND-FAILURE),
  unknown-outcome resolution, payment authorization bound to commitment
  hash + amount cap, signed receipt with dispute window + support route.
- Status polling per EVENTS-AND-LIFECYCLE §9; outcome queryable by quote
  ID and idempotency key.
- Atomicity declared; partial-failure compensation demonstrated in
  validator fault injection.
- No-margin/no-surprise-charge property: executed amount never exceeds
  approved cap in any validator scenario.

### L4 — Full lifecycle
- L3, plus: modify/cancel/refund/dispute as operations on the receipt;
  signed lifecycle event webhooks with subscription, retry, replay,
  sequencing (EVENTS-AND-LIFECYCLE); support conversation channel that
  cannot expand consent; multi-party roles/shares/completion policies
  where the profile requires them; reputation/abuse policies enforced as
  declared; key rotation demonstrated without breaking verification.

Profile conformance (e.g. `restaurant-reservations`) layers on top: core
level + profile schema/policy checks. A claim is always "L3 +
restaurant-reservations profile v0.1, validator x.y.z, verified <date>" —
never a bare "Merchant Agent Protocol certified."

## 7. The validator

- **Public, open-source, runnable by anyone** against any endpoint:
  `merchant-agent-protocol-validate https://business.example --level L3 --profile …` →
  machine-readable report (JSON) + human summary, per-check pass/fail with
  evidence (requests/responses, redacted) and spec references.
- **Behavioural, not just schema:** the validator transacts (in a
  declared test mode / sandbox capability businesses MUST provide, with
  test payment instruments), because schemas can't prove a quote is
  honoured or an approval can't be reused.
- **Adversarial test battery** (all MUST pass at claimed level):
  - *Replay:* resubmit a captured execute/approval → rejected or
    idempotently deduplicated, never double-executed.
  - *Approval reuse/tampering:* approval for quote A presented for quote
    B; approval with altered amount/share/recipient → rejected
    (`approval_mismatch`).
  - *Quote tampering:* modified price/terms under business signature →
    PA-side reference client rejects; business rejects execute against
    non-issued quote IDs.
  - *Event forgery/reorder/duplicate:* validator's PA harness receives
    forged, duplicated, reordered, gapped events → state stays correct
    (EVENTS-AND-LIFECYCLE §7).
  - *Spam/abuse:* quote flooding, hold squatting, invitation spam →
    declared rate limits/deposits engage; legitimate traffic unaffected.
  - *Consent expansion:* conversation channel attempts to add charges/
    data beyond approval → refused; price-change event without approval
    → not applied.
  - *Data minimization:* business requests undeclared fields → flagged;
    PA harness releases only declared fields and flow still completes.
- **Probes are mutating, quotes included (R4 decision, 2026-12-22):** a
  quote may hold capacity/inventory until expiry, so validator quote
  probes (including the error-taxonomy quote) are gated exactly like
  approve/execute/cancel/dispute: they run only against loopback
  endpoints, endpoints whose *signed* discovery declares
  `environment:"test"` over HTTPS, or an exact host the operator named
  as an override. Against production/undeclared endpoints only
  read-only discovery/capabilities checks run, refused checks are
  reported skipped, and the achieved level is capped below L2 (a
  production listing earns at most L1). The alternative — spec'ing
  quotes as no-hold-before-approval — was rejected: holds at quote time
  are existing, declared commitment semantics (TRUST-AND-IDENTITY
  §6.4), and a validator must not assume a business does not hold.
  Reports/badges record `quote_probes` alongside `mutating_probes`.
- **SSRF guard for submitter-chosen domains (R2):** a registry or
  validator fetching a domain someone else submitted MUST resolve DNS
  itself, refuse the fetch if *any* A/AAAA answer is non-public
  (private/loopback/link-local/CGNAT/documentation/transition-embedded
  — a mixed answer is a rebinding attempt), and pin the connection to
  the validated addresses with TLS SNI/certificate verification
  against the submitted hostname, re-validating on every request.
  HTTPS on port 443 only, no embedded credentials, redirects never
  followed, byte/time caps. A resolve-then-fetch check without pinning
  is false assurance (TOCTOU) and does not satisfy this. Relaxations
  (loopback development, operator-named staging/LAN targets) must be
  explicit operator opt-ins, loudly logged and recorded in the report
  (`ssrf_guard` mode); a registry must never apply them to
  submitter-chosen domains.
- **Deterministic + versioned:** validator version pinned in every report
  and badge; test suite changes are spec changes (proposal process),
  never silent bar-moving. Businesses can run the exact validator the
  registry runs — no secret tests.
- **Reference implementations as oracle:** business server + agent client
  in the repo pass the validator in CI on every commit; a spec change
  that breaks the reference implementation doesn't merge.

## 8. Badges, expiry, re-verification

- A badge is a signed statement: {business domain, level, environment
  (test/production/undeclared), mutating/quote probe outcome, profiles,
  discovery hash (semantic: canonical discovery minus
  signature/updated_at), merchant_agent_protocol_version,
  protocol_versions, abuse_policy summary, validator version,
  verified_at, expires_at, report URL/hash}. A badge earned against
  `environment: "test"` MUST surface that in every rendering (including
  the badge image), never as unqualified "verified". Embeddable
  (README/site) but always resolvable to the live registry record —
  a static image alone proves nothing and PAs MUST check the record, not
  the image.
- **Expiry:** badges expire after 90 days (RECOMMENDED; registry policy
  may shorten for T2+ attestation claims). Registry re-runs the validator
  automatically before expiry; pass → renewed, fail → badge lapses and
  listing shows lapsed status + failing checks. Claims decay unless
  re-proven — that is the point.
- **Continuous spot checks:** registry MAY re-validate at any time
  (key rotation, complaint, random sampling). Material failure (double
  charge, approval reuse accepted, forged receipt, broken discovery
  signature, domain mismatch) → immediate suspension
  pending fix + re-pass, with public incident note. Transient failure
  (endpoint unreachable, validator error, conformance temporarily lost)
  MUST NOT suspend on a single observation — especially where reverify
  is unauthenticated, or timing a check into a brief outage becomes a
  suspension attack. Registries record a degraded streak with
  exponential backoff and a grace window (reference registry: 24h
  grace, 15m→6h backoff, badge expiry never extended by a failure)
  and suspend only when the failure persists past grace. Claim/badge
  revocation deadlines: GRANTS-AND-REVOCATION.md §5.1 (revoke on
  determination; tier recomputed on seeing it).
- **Dispute feedback loop:** upheld disputes against a business feed its
  registry record (aggregate, privacy-preserving); patterns trigger
  re-validation. Verification is a loop, not a launch event.

## 9. What verification does not claim

Conformance proves protocol behaviour, not business quality, solvency, or
honesty outside the protocol surface. Registry copy and badges MUST say
so. Liability defaults (CORE §10) and dispute evidence (discovery version
+ quote + approval + receipt + events) exist precisely because verified
protocol behaviour still leaves real-world failure possible — verification
makes failure attributable, which is what makes it rare.

## Open questions

- Registry governance/funding without pay-to-list corruption (foundation
  model; see GOVERNANCE.md).
- Cross-registry federation protocol (multiple registries, PA trust
  policies) — design for plural registries from day one.
- Privacy-preserving reputation aggregates (orthogonal to tier, §5)
  without a central
  transaction ledger.
