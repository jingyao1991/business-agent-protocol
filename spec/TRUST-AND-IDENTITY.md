# Merchant Agent Protocol — Trust and Identity (Draft 0.1)

Status: Draft for discussion. 2026-12-19. Normative companion to
[CORE.md](CORE.md) §§3–4, 11. Keywords MUST, MUST NOT, SHOULD, SHOULD NOT,
MAY are as in RFC 2119 / RFC 8174.

This document defines how a personal agent (PA) decides *who it is talking
to*, how a business decides *which agent and which pseudonymous user* it is
talking to, and what happens when keys, claims, or behaviour go bad. It does
not define a single global registry, a single reputation score, or a
replacement for OAuth/OIDC, TLS, or PAP sessions. Merchant Agent Protocol trust is layered.
The layers are named, never numbered: the `L1`–`L4` namespace is reserved
exclusively for **conformance levels** (`conformance_level`,
DISCOVERY-AND-VERIFICATION.md §6) and the `T0`–`T4` namespace exclusively
for **attestation tiers** (§2 below). Any other use of an L- or T-code —
in specs, schemas, discovery documents, badges, or UI copy — is a
namespace collision and a conformance bug (cycle 4).

```
transport       TLS to the domain in the discovery document
domain control  signed /.well-known/merchant-agent-protocol.json on that domain
key continuity  signing keys with rotation/revocation history (TOFU+pin)
attestation     third-party claims (legal entity, licence, insurance…)
behaviour       receipts, dispute outcomes, conformance re-tests
```

A PA MUST be able to transact at attestation tier T0 (domain control
only) for low-value, reversible actions, and MUST surface the achieved
tier to the user when policy or value requires more (§8). No tier above
T0 is mandatory for protocol participation; that is the anti-gatekeeper
property.

## 1. Business identity

### 1.1 Identity anchor

- A business's Merchant Agent Protocol identity is the pair `(domain, key_set)`. The domain is
  the `business.domain` field of the discovery document; the key set is
  `signing_keys[]` (`key_id`, `algorithm`, `public_key`, `use`, `status`,
  `valid_from`, `valid_until`) — see `schemas/discovery.schema.json`.
- The discovery document MUST be served over HTTPS from
  `https://<domain>/.well-known/merchant-agent-protocol.json`, MUST be signed by a
  key in its own `signing_keys` with `use: "discovery"` (or no `use`, meaning
  all uses),
  and the TLS certificate MUST be valid for `<domain>`. A document whose
  `business.domain` differs from the serving host (after IDNA/punycode
  normalisation) MUST be rejected with error `identity.domain_mismatch`.
- Endpoints in the document MAY be on other hosts (e.g. a vertical-SaaS
  provider operating Merchant Agent Protocol for many businesses), but every endpoint response
  that creates a commitment (quote, receipt, lifecycle event) MUST be
  signed by a business key, not merely a provider key, unless the discovery
  document contains a signed `delegations[]` entry (§1.4).

### 1.2 Signature profile

- Algorithms: `Ed25519` (REQUIRED to verify, RECOMMENDED to sign),
  `ES256` and `RS256` (OPTIONAL to sign; a verifier MUST verify them
  or refuse the document, never ignore the signature).
  `algorithm: "none"` MUST NOT be accepted anywhere. Encodings are
  normative in [CANONICALIZATION.md](CANONICALIZATION.md) §2.1:
  strict unpadded base64url throughout; Ed25519 `public_key` is the
  32 raw bytes, ES256/RS256 `public_key` is DER SubjectPublicKeyInfo
  (P-256 / RSA ≥ 2048 bits); ES256 signatures are JOSE raw `R||S`.
  Agent/principal keys (`agent_signing_key`, `signer_authority`,
  mandate `principal_signing_key`) use the same three algorithms and
  encodings; no key class is Ed25519-only.
- Canonicalisation: **the single normative definition is
  [CANONICALIZATION.md](CANONICALIZATION.md)**. In short, the Merchant Agent Protocol canonical
  form is the RFC 8785 (JCS) canonical form restricted to the subset Merchant Agent Protocol
  signed objects use — sorted keys, no whitespace, integers only in signed
  objects — which is byte-identical to RFC 8785 on that subset. Signatures
  are computed over the canonical form of the object with its `signature`
  field removed. The signed object MUST carry
  `signature: {algorithm, key_id, value, signed_at}` where `value` is
  base64url. `signed_at` is unauthenticated (inside the removed signature object;
  see CANONICALIZATION) and advisory only. Freshness and archival
  validity MUST be judged from the signed body timestamp
  (`issued_at`/`approved_at`/`executed_at`/`requested_at` for signed
  requests such as subscription registration and grant issuance,
  cycle 21), within ±5 minutes of
  receipt time for live messages; archival verification (§7) uses that
  signed timestamp, never `signed_at` alone
  against key validity windows.
- Commitment hash: the schema hash object
  `commitment_hash = {"algorithm": "sha-256", "value": <lowercase hex>}`,
  where `value` is SHA-256 of the canonical quote with `signature` and
  `commitment_hash` removed (CANONICALIZATION.md §3, with test vector).
  Hash and signature are independent: the hash is what the user approves;
  the signature is who stands behind it.

### 1.3 Key lifecycle

Key `status` state machine:

```
            publish            activate           retire
  (absent) ───────► pending ──────────► active ──────────► retired
                                        │                     │
                                        │ compromise / loss   │ (terminal;
                                        ▼                     ▼  verify-only)
                                     revoked ◄────────────────┘
```

Rules:

- **Rotation (planned).** The business SHOULD publish the successor key as
  `pending` at least 7 days before activation, then mark it `active` and
  the predecessor `retired` with `valid_until` set. During overlap both
  keys verify; new signatures SHOULD use the newest `active` key. A PA
  MUST accept signatures from `retired` keys only for objects whose signed body
  timestamp (`executed_at`/`occurred_at`/…) precedes `valid_until`
  (never unauthenticated `signature.signed_at`; cycle 19) (e.g. old receipts in a dispute).
- **Revocation (unplanned).** On suspected compromise the business MUST
  immediately publish an updated discovery document (timeline:
  GRANTS-AND-REVOCATION.md §5.1) marking the key `revoked` with
  `revoked_at` and `revocation_reason` (`compromise | loss | superseded |
  cessation`), signed by a *different* active key. If no uncompromised key
  exists, revocation is asserted by domain control alone (new document over
  TLS) and PAs MUST downgrade the business to attestation tier T0 and
  warn on next transaction. Signatures from a revoked key whose signed body timestamp is at/after
  `revoked_at` MUST be rejected (`identity.key_revoked`); signatures
  with body timestamps before `revoked_at` remain verifiable but SHOULD be flagged in disputes.
- **Continuity / pinning.** A PA SHOULD pin `(domain → key_ids, first_seen)`
  on first contact (TOFU) and MUST warn the user — and require fresh
  approval, never a standing mandate — when *all* previously pinned keys
  disappear without a rotation chain signed by a pinned key. This is the
  domain-takeover / business-sale signal.
- **Key endpoint.** `endpoints.keys`, if present, returns the current key
  set plus a signed `key_history[]` (each entry: key, status transitions
  with timestamps, signed by predecessor where possible). Registries and
  PAs MAY archive key history; businesses MUST retain retired/revoked
  public keys in the discovery document or key history for at least the
  dispute window of any receipt signed with them (RECOMMENDED ≥ 400 days).

### 1.4 Delegation to a provider

```json
"delegations": [{
  "delegate_domain": "reservations.example-saas.com",
  "delegate_keys": [{"key_id": "saas-2026", "algorithm": "Ed25519",
                     "public_key": "…"}],
  "scope": ["capabilities:read", "quote", "execute", "receipt"],
  "valid_from": "2026-12-19T00:00:00Z",
  "valid_until": "2027-12-19T00:00:00Z"
}]
```

The delegation MUST be inside the business-signed discovery document. A
delegate signature is valid only within `scope` and validity window.
Delegation does not transfer liability: the business remains bound by
quotes/receipts issued under its delegation (see
[PAYMENTS-AND-LIABILITY.md](PAYMENTS-AND-LIABILITY.md) §6); the delegate is
liable to the business under their own contract, and to the PA for
misrepresentation of scope.

## 2. Verification claims and attestation tiers

`verification_claims[]` in the discovery document are *assertions*. A claim
is only as strong as its issuer. Claim object:

```json
{
  "claim": "domain_control | legal_identity | licensing | insurance |
            tax_registration | physical_premises |
            professional_credential | conformance",  // canonical wire names
  "issuer": "registry.example",          // domain of attesting party
  "subject": "trattoria.example",        // MUST equal business.domain
  "evidence_url": "https://registry.example/attestations/01J…",
  "issued_at": "2026-12-01T00:00:00Z",
  "expires_at": "2027-12-01T00:00:00Z",
  "details": {"jurisdiction": "US-CA", "licence_type": "food-service",
              "licence_id_hash": {"algorithm": "sha-256", "value": "…"}},
  "issuer_signature": {"key_id": "…", "algorithm": "Ed25519", "value": "…"}
}
```

- A claim without a valid `issuer_signature` over the canonical claim
  object (CANONICALIZATION.md; signature field excluded), verifiable against keys published at
  `https://<issuer>/.well-known/merchant-agent-protocol.json` or an issuer key
  document linked from `evidence_url`, MUST be treated as self-asserted
  (tier T0) regardless of the `issuer` string.
- Expired or revoked claims (`expires_at` past, or evidence URL
  returning a signed revocation) MUST be treated as absent, and the
  tier recomputed from the remaining evidence (GRANTS-AND-REVOCATION.md
  §5.1 timeline).
- Licence/identifier numbers SHOULD be published only as salted hashes
  (`licence_id_hash`) unless the identifier is public by law; the attester
  holds the mapping for dispute use.

Attestation tiers (a PA policy input, not a protocol gate). This table
is the single canonical T-ladder; DISCOVERY-AND-VERIFICATION.md §5
restates it and no other document may redefine a tier. The wire enum is
`schemas/common.schema.json#/$defs/attestation_tier`. A tier is
**assessed by the PA/registry from evidence** — a business MUST NOT
self-declare a tier in its discovery document (there is deliberately no
tier field there; `conformance_level` is the only self-declared ladder,
and it is verified only via a `conformance` claim). Reputation /
transaction-history aggregates are an orthogonal signal (§5), never a
tier rung.

| Tier | Meaning | Minimum evidence |
|------|---------|------------------|
| T0 | Self-asserted | Signed discovery doc only (domain control) |
| T1 | Domain + continuity | T0 + pinned key history ≥ 30 days, no unresolved revocation |
| T2 | Legal entity verified | Signed `legal_identity` claim from an issuer the PA trusts |
| T3 | Regulated/licensed | T2 + signed `licensing`/`insurance`/`professional_credential` claims covering the capability's vertical profile |
| T4 | Conformance-verified | T1+ and a current signed `conformance` claim from a re-test (§7) at the conformance level the business advertises |

Vertical profiles MAY require a tier for specific capabilities (e.g.
healthcare scheduling SHOULD require T3). Core Merchant Agent Protocol MUST NOT require T2+
for participation; requiring it would recreate the gatekeeper Merchant Agent Protocol exists
to avoid. A PA MUST NOT present T0/T1 businesses to the user as
"verified" without qualification.

## 3. Registries

Registries are optional, plural, and competitive. A registry:

- MAY crawl `/.well-known/merchant-agent-protocol.json`, archive key history,
  re-run conformance tests, issue signed claims (§2), and publish a
  searchable index with per-business attestation tier (T0–T4, §2) and
  conformance level (L1–L4).
- MUST publish its attestation methodology, claim-signing keys, revocation
  list, and re-test cadence. Conformance claims MUST expire (RECOMMENDED
  ≤ 90 days) and MUST be revoked immediately on failed re-test
  (GRANTS-AND-REVOCATION.md §5.1).
- MUST NOT be required for a PA to transact with a business, and a PA MUST
  support direct discovery without any registry. (A PA MAY default to a
  registry for search; it MUST NOT hard-block unregistered businesses
  except under explicit user/platform policy disclosed to the user.)
- SHOULD expose its index as signed, timestamped snapshots so PAs can
  detect registry tampering/split-view, and SHOULD support the ARD/AI
  Catalog entry format for federated discovery rather than inventing a
  silo.
- Listing MUST NOT be pay-to-rank in any surface labelled as trust or
  conformance; paid placement, if any, MUST be labelled as advertising
  and MUST NOT alter attestation-tier or conformance-level fields.

## 4. Agent identity and pseudonymous users

### 4.1 Agent platform identity

- A PA platform publishes its own discovery-style identity document at
  `https://<platform-domain>/.well-known/merchant-agent-protocol-client.json`:
  platform name, signing keys (same profile as §1.2), abuse contact,
  supported Merchant Agent Protocol versions, approval-surface attestation (§4.3).
- Every request that proposes, approves, or executes MUST be signed by a
  platform key and carry: `agent: {platform_domain, key_id}`,
  `request_id` (UUID, unique per request), `timestamp`, and a replay
  nonce. Businesses MUST reject stale (>5 min) or replayed
  `(platform_domain, request_id)` pairs within a 24h window
  (`identity.replay`).
- Where PAP/OAuth sessions exist, the Merchant Agent Protocol signature is *in addition to*,
  not instead of, session authentication; the session proves account
  linkage, the signature proves which platform asserted the approval.

### 4.2 Pseudonymous user identity

- The PA MUST present a per-business pseudonymous ID:
  `pseudonymous_id = base64url(HMAC-SHA256(user_secret,
  "merchant-agent-protocol:" + business_domain))` or an equivalent pairwise identifier
  (cf. OIDC pairwise `sub`). The same user at two businesses MUST be
  unlinkable from Merchant Agent Protocol messages alone; the same user returning to one
  business SHOULD be recognisable (for receipts, loyalty, abuse limits)
  unless the user rotates identity, which the PA MUST support.
- Raw user identity (legal name, email, phone, address) MUST NOT be sent
  by default. Fields are released only when (a) declared in the quote's
  `data_required`, (b) covered by the user's grant, and (c) shown in the
  approval surface (see [APPROVAL-UX.md](APPROVAL-UX.md)). Guest
  transactions MUST be supported for capabilities that do not legally
  require identity.
- Account linking (OAuth-style) is OPTIONAL and capability-scoped; linking
  MUST NOT silently upgrade data release beyond the grant. Revocation
  timelines are defined once, normatively, in
  GRANTS-AND-REVOCATION.md §5.1: grant revocation is honoured
  immediately at commit for new quotes/approvals/executions and future
  data release, bound webhook delivery stops in the same commit (outer
  bound 5 minutes for distributed deployments), and no 24-hour grace
  applies to any of these.
- Businesses MUST NOT require raw identity, account creation, or marketing
  consent as a condition of a quote for capabilities whose profile does
  not require it (`policy.identity_overreach` is a conformance failure at
  conformance level L2+).

### 4.3 Approval-integrity attestation

The business's core risk is a forged or inflated approval. Therefore:

- Approvals MUST be signed by the PA platform key over the canonical
  approval object (CANONICALIZATION.md), binding `commitment_hash`,
  `approver.pseudonymous_id`, `approved_at`, and `approval_method`
  (`explicit_confirmation | biometric | passkey | delegated_mandate`,
  per `schemas/approval.schema.json`), and, for delegated approvals, the
  mandate/delegation ID (APPROVAL-UX §§5–6).
- A platform SHOULD publish how its approval surface works (what the user
  sees, authentication strength) and MAY obtain third-party attestation of
  it; businesses MAY set policy floors (e.g. `explicit_confirmation` only above a value
  threshold) in capability definitions, declared *before* quoting, never
  retroactively.

### 4.4 Signer authority binding (cycle 3)

An approval signature proves possession of a key; it does not by itself
prove the key belongs to the platform named in `approver.platform`.
Approvals and grant-issuance requests therefore carry a first-class
`signer` object (`schemas/common.schema.json#/$defs/signer_authority`)
naming how the signing key is bound to a platform identity:

| `signer.authority` | Meaning | Business check |
|---|---|---|
| `self_asserted` | Key presented in the reference extension only | Possession only; no platform identity is proven. Dev/reference profile. |
| `platform_cimd` | `client_id` is an HTTPS Client ID Metadata Document URL (OAuth CIMD, as in PAP) on `platform_domain` | Resolve the platform's published keys from the CIMD; signing key MUST be an active, in-window key for that `client_id`. |
| `web_bot_auth` | Key published by `platform_domain` for HTTP Message Signatures (Web Bot Auth / RFC 9421) | Resolve from the platform's published key directory; same active/in-window check. |

Rules:

- `signer.key_id`/`algorithm` MUST equal the document signature's, and
  `signer.public_key`, when present, MUST equal both the presenting agent
  key and the resolved platform key. For platform-bound authority,
  `client_id` host, `platform_domain`, and the presenter platform
  (`approver.platform` / `grantor.platform`) MUST all be equal — a key
  from platform A can never present as platform B.
- An authority claim that cannot be resolved MUST fail closed
  (`merchant-agent-protocol.consent.signer_authority_unverifiable`); it MUST NOT be silently
  downgraded to self-asserted. Malformed/inconsistent claims are
  `merchant-agent-protocol.consent.signer_authority_invalid`.
- A business MAY require platform-bound authority, advertised in
  discovery `policies.signer_authority_required: true`; missing or
  self-asserted signers are then refused
  (`merchant-agent-protocol.consent.signer_authority_required`). The reference profile
  implements this via `MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY=1` with key
  resolution from a pinned directory snapshot
  (`MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE`: `{platforms:[{platform_domain,
  client_id, keys:[…]}]}`) — the verified result of fetching the CIMD /
  well-known key document, pinned by the operator. Production resolvers
  fetch live (SSRF-guarded, cached, key-continuity pinned per §1.3) and
  MUST apply the same active/status/validity/revocation checks against
  the signed body timestamp.
- Error codes use the `merchant-agent-protocol.consent.*` taxonomy (schemas/error.schema.json);
  older `identity.*` spellings in this document are descriptive, not wire
  codes.

### 4.5 Authenticated receipt/status reads (option)

Receipt IDs are identifiers, not capabilities (cycle 2 hardened
cancel/dispute). For reads, a business MAY require authenticated
receipt/status reads, advertised as discovery
`policies.authenticated_reads: true` (reference profile:
`MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS=1`). The reader signs
`{action: "receipt.read"|"status.read"|"events.read", receipt_id, requester, nonce,
requested_at}` with the approval's agent key and sends it in
`Merchant-Agent-Protocol-Read-Requester/-Platform/-Nonce/-Requested-At/-Key-Id/-Signature`
headers (Web Bot Auth style signed request; GET has no body). The
business MUST verify requester = approval approver, key = approval agent
key, freshness within ±5 minutes, and nonce single-use. Missing proof is
`401 merchant-agent-protocol.consent.authenticated_read_required`; invalid/stale/replayed
proof is `403 merchant-agent-protocol.consent.authenticated_read_invalid`. Businesses that
do not require authenticated reads MUST still serve reads `no-store`.

**Quote-subject replay and execute (cycle 21).** Under authenticated
reads the same signed-proof shape also gates the two remaining
UUID-possession paths, with the subject fields signed in place of
`receipt_id`: quote-subject event replay signs
`{action: "events.read", quote_id, requester, nonce, requested_at}`,
and execute — fresh and idempotent replay alike — signs
`{action: "execute", quote_id, approval_id, idempotency_key, requester,
nonce, requested_at}`. Quote+approval UUID possession alone MUST
neither trigger the commitment nor disclose the replayed receipt in
this posture. A quote nobody approved yet is bound to its signed quote
request instead of an approval: the caller additionally presents
`Merchant-Agent-Protocol-Read-Public-Key` / `-Read-Algorithm`, and
`sha256(public_key)` MUST equal the owner binding recorded at quote
issuance (persisted with the quote, retained while its quote-subject
events are retained); key possession is the binding and the requester
identity is self-asserted in that branch (signed as
`requester: {type: "user", pseudonymous_id, platform}`). An unsigned, unapproved
quote has no owner and MUST NOT be replayable by UUID under
authenticated reads (a configured events token still authorizes
replay). Execute proof nonces are single-use except that an exact
retry of the identical signed request (same nonce, same
quote/approval/idempotency-key) MAY repeat so unknown-outcome
resolution stays idempotent; the same nonce under a different
idempotency key MUST be refused. Businesses not requiring
authenticated reads ignore these headers, so clients SHOULD always
sign execute (the validator and both SDKs do). Bearer-UUID receipt,
quote-replay, and execute access therefore remains only in the test
posture (`authenticated_reads: false` in discovery); production
deployments MUST require authenticated reads (the reference profile
refuses to start in production without them, plus signer authority
and an events token).

**Existence-oracle rule (cycle 18; extended cycle 20).** Where a read or
management endpoint requires proof (authenticated reads, management
token, ownership signature), the proof check MUST run before any
existence disclosure. This includes cancel/dispute (ownership proof
against a dummy record for unknown receipts — never `unknown_receipt`
before proof), receipt- and quote-subject event replay under
authenticated reads (action `events.read`; neither UUID is a bypass),
execute fresh/replay under authenticated reads (action `execute`), and
booking-bound quote capabilities such as appointment cancel/reschedule
(signed quote request from the booking owner's agent key before any
booking/refund disclosure):
a nonexistent ID and an existent-but-not-yours ID return the same
status, code, and message to an unauthenticated caller (missing proof
→ the "required" error; present-but-invalid proof → the "invalid"
error; only a caller who passes proof may learn `unknown_*`). Token
comparison MUST run against a dummy hash for missing records so coarse
timing does not reintroduce the oracle. Unauthenticated surfaces
(support/conversation) MUST NOT confirm that a receipt exists or
disclose order/booking status, dates, or references; status belongs to
the authenticated read. Error responses MUST NOT echo internal error
detail (filesystem paths, state internals); a generic message plus
`correlation_id` is the contract. Personal-data responses are
`no-store`/`no-referrer` by default.

## 5. Reputation without a central gatekeeper

Reputation is *portable evidence*, not a score owned by a platform.

### 5.1 Portable reputation credentials

After a completed lifecycle, either side MAY issue a signed, minimal
reputation credential about the counterparty:

```json
{
  "credential_id": "01J…",
  "issuer": "trattoria.example",            // or platform domain
  "subject": {"type": "pseudonymous-user", "id": "…",
              "at_business": "trattoria.example"},
  "receipt_id": "r_01J…",
  "outcome": "completed | no-show | late-cancel | dispute-upheld |
              dispute-rejected | business_fault | agent_fault",
  "issued_at": "2026-12-26T00:00:00Z",
  "signature": {"key_id": "…", "algorithm": "Ed25519", "value": "…"}
}
```

- Credentials MUST reference a real `receipt_id` both parties hold; a
  credential about a transaction that never reached Receipt is invalid.
- The subject (via their PA) holds credentials and chooses which to
  present. A business evaluating a *new* pseudonymous user MAY accept
  credentials issued by other businesses/platforms as a substitute for a
  deposit (§6) — verification is signature + receipt-hash check, no
  central lookup required.
- Selective disclosure: presenting a credential reveals that one outcome,
  not a history. PAs SHOULD support presenting aggregate proofs (e.g.
  "≥10 completed, 0 no-shows in 12 months, attested by issuers X,Y") as
  signed summaries from an aggregator the user chooses; aggregators are
  plural like registries (§3).
- Free-text reviews are out of scope for core Merchant Agent Protocol. Outcome codes are
  deliberately coarse to limit defamation and gaming surface.

### 5.2 Anti-gaming rules

- Self-dealing: credentials where issuer and subject are controlled by the
  same party are worthless; verifiers SHOULD weight by issuer tier (§2)
  and diversity (distinct issuers, distinct verticals, time spread), and
  MUST NOT treat raw count alone as trust.
- A business MUST NOT demand reputation credentials for capabilities
  declared `approval_requirement: "none"` or for search/quote; reputation
  gates apply only to scarce/irreversible commitments, declared in the
  capability definition.
- Negative credentials (`no-show`, `dispute-upheld`) MUST be disputable:
  the subject's PA can attach the dispute evidence bundle; a credential
  contradicted by a signed receipt/dispute outcome MUST be discounted by
  verifiers. Issuers that repeatedly issue contradicted credentials lose
  tier via registry re-test (§7).

## 6. Abuse economics

Scarce inventory (tables, appointments, rooms, slots) is where agents can
do real damage: hold-and-abandon, scalping, quote-farming, spam. Merchant Agent Protocol makes
the cost of abuse explicit and declared in advance, never improvised.

### 6.1 Declared policies

Discovery `policies` MUST declare, before any quote (a capability MAY
carry its own `abuse_policy` overriding the discovery declaration for
that capability; the shape is `policies.abuse_policy` in
schemas/discovery.schema.json / schemas/capability.schema.json):

```json
"abuse_policy": {
  "signed_quote_requests": "optional | required | unsupported",
  "unsigned_live_holds_per_ip": 8,
  "signed_live_holds_per_agent": 64,
  "unsigned_hold_ttl_seconds": 300,
  "signed_hold_ttl_seconds": 900,
  "unsigned_global_hold_percent": 80,
  "contention_adaptive": true,
  "hold_weighting": "resource | count",
  "proof_of_intent": "none | approval | payment-hold | deposit",
  "holds_concurrent_per_user": 2
}
```

Deposit/no-show/cancellation economics are declared in the capability
commitment and fixed exactly in each signed quote; they are not
duplicated here.

Terms in a quote MUST NOT exceed the declared policy; a quote that does
is non-conforming and the PA SHOULD reject it
(`policy.terms_exceed_declared`).

### 6.2 Proof of intent ladder

For a hold/reservation, the business MAY require exactly one rung,
declared per capability:

1. `none` — free hold until `hold_expires_at` (RECOMMENDED default for
   low-scarcity).
2. `approval` — user approval of the commitment hash before the hold is
   firm; quote alone does not block inventory.
3. `payment-hold` — pre-authorisation hold (not a charge) bound to the
   commitment hash (PAYMENTS-AND-LIABILITY §4).
4. `deposit` — actual charge, refundable per declared terms, receipted.

Escalation beyond the declared rung for a specific user is permitted only
on objective, auditable criteria (e.g. ≥2 no-show credentials presented
or on file for that pseudonymous ID) and MUST be stated in the quote with
`escalation_reason`. Escalation based on protected characteristics or
raw identity is prohibited.

### 6.3 Rate limits and agent conduct

- Per-source-IP limits bucket IPv4 addresses exactly and IPv6
  addresses by /64 prefix (cycle 20): a host typically controls a
  whole /64, so keying the full address lets host-part rotation
  (privacy addresses included) mint a fresh bucket per request.
  IPv4-mapped IPv6 buckets as the IPv4 address. Distinct customers
  sharing one /64 share a bucket, as with shared IPv4 NAT; the
  signed tier is the escape hatch. Bucket keys are for limiting
  only — trusted-proxy matching, SSRF checks, and peer logging keep
  exact addresses.
- Limits apply per platform, per pseudonymous user, and per capability.
  Exceeding a limit returns `429` with error `policy.rate_limited`,
  `retry_after_seconds`, and the limit that was hit. Silent shadow-banning
  of conforming agents is a conformance failure; declared limits are the
  contract.
- Businesses MAY declare agent-conduct policies (no speculative holds
  across competing businesses for the same slot, honour `hold_expires_at`,
  identify as agent). Violations are evidenced by signed requests and
  receipts; sanctions escalate: warning → lower rate limits → deposit
  rung escalation → platform-level suspension with notice to the platform
  abuse contact and a stated appeal path. Sanctions MUST be appealable
  and time-bounded; permanent silent bans are non-conforming.
- Symmetrically, PAs MAY deprioritise businesses that dishonour quotes,
  and registries record it (§7). Abuse economics run both directions.

### 6.4 Hold state machine

```
 quoted ──approve──► held ──execute──► confirmed ──► completed
   │                  │                    │  │
   │ expiry           │ expiry/cancel      │  └──► no-show (fee per policy)
   ▼                  ▼                    ▼
 expired           released           cancelled (fee per policy)
```

- A `quoted` commitment MUST state `hold_expires_at`; inventory is only
  blocked from `held` onward unless the quote says otherwise. Because a
  quote *may* declare a hold from `quoted` onward (and reference
  implementations do hold at quote time), agents, validators, and
  registries MUST treat issuing a quote as potentially mutating —
  never as a read-only probe against a production endpoint
  (DISCOVERY-AND-VERIFICATION §7, R4 decision).
- Expiry MUST release inventory and any payment hold automatically;
  retaining a hold past expiry without execution is `business_fault`.
- Concurrent-hold limits (§6.1) are enforced at `held`, counted per
  pseudonymous ID. Where a quote itself holds inventory (reference
  implementations), the same limits MUST bound live quote holds, not
  only post-approval holds.

### 6.5 Signed quote requests and hold tiers (cycle 18)

A quote that holds scarce inventory is a mutating request, yet quote
requests were unsigned: per-IP buckets were the only brake, so a
distributed flooder (many source IPs, each under its cap) could exhaust
the global hold budget or slot calendar at zero identity cost and deny
legitimate agents. Businesses that hold at quote time SHOULD therefore
offer two declared tiers (`policies.abuse_policy`, §6.1):

- **Unsigned** — still accepted for discovery/first contact, with a
  smaller per-source-IP live-hold cap, a shorter hold TTL, and a global
  sub-budget (`unsigned_global_hold_percent` of live holds) so an
  unsigned flood can never consume the whole hold budget.
- **Signed** — proof of agent-key possession. The quote request body
  carries `agent_signing_key` `{key_id, algorithm, public_key}` and
  `quote_request` `{nonce, requested_at, audience, signature}`, where
  the signature covers the canonical object `{capability_id,
  parameters, nonce, requested_at, audience}` and `audience` is the
  business domain from signed discovery. Signed requests get the full
  declared TTL, a per-agent-key live-hold cap, and access to the
  reserved global headroom. SDKs sign by default.

Rules: a claimed signed tier that is malformed, stale (outside ±5
minutes), addressed to another business, or does not verify MUST be
rejected (`403 merchant-agent-protocol.validation.invalid_quote_request_signature`),
never silently downgraded to unsigned. Nonces are single-use per
(audience, agent key); reuse is `409
merchant-agent-protocol.consent.nonce_replay`. Nonce state is bounded and recorded only
after the signature verifies, so unsigned junk cannot fill it. Per-IP
caps across all agent keys still apply to the signed tier, so rotating
free keypairs from one address cannot multiply the allowance; Sybil
identities remain bounded by the unsigned sub-budget until they
actually transact. Under declared contention (many live holds from
many source IPs — flood posture, not one busy agent) a business MAY
halve the unsigned per-IP cap and TTL (`contention_adaptive: true`);
signed terms MUST NOT tighten under contention, and no tier may be
tightened beyond the declared policy silently: a `429` names the
resource, limit, and tier that was hit
(`merchant-agent-protocol.capacity.state_capacity_exceeded` with `details.resource` /
`details.tier`), so a conforming agent can sign, wait, or walk away.
This is a brake, not a proof: a sufficiently distributed attacker can
still consume the unsigned sub-budget and some signed headroom with
real keys; deposit/payment-hold rungs (§6.2) remain the stronger
economics for scarce inventory.

**Resource-weighted budgets (cycle 20).** Counting quotes underprices
heavy holds: one quote for 20 units, a party of 4, a long slot, or a
high-value item spent the same budget — including the signed reserve —
as one light hold. With `hold_weighting: "resource"` every live-hold
budget (unsigned per-IP, signed per-agent, per-IP across keys, the
unsigned global sub-budget, and the global cap) is spent in weighted
units priced from server-computed facts only (catalog quantity, slot
duration × party size, catalog price — never client-claimed values):
`weight = max(1, units, ceil(units × duration_minutes / 45),
ceil(amount_minor / 10000))`, so a single cheap unit or a baseline
45-minute party-of-1 slot weighs exactly 1 and light traffic is
unchanged. Admission is `live_weight + weight ≤ cap`; a single hold
heavier than a tier's whole budget is refused by that tier, and the
`429` names `details.hold_weight` alongside resource/limit/tier so
the agent can shrink the hold, sign, wait, or walk away. Absent
`hold_weighting` means `"count"` (pre-cycle-20 declarations); a
business MUST NOT declare `"resource"` while counting quotes, or
vice versa — declared limits are the contract (§6.1).

## 7. Verification, re-testing, and archival

- **Conformance claims** (§2, T4) are issued only by running the public
  conformance suite against the live endpoint, including adversarial
  cases: tampered quote, replayed approval, expired key, revoked key,
  terms exceeding declared policy, identity overreach. A claim names the
  suite version, conformance level, endpoint, and timestamp.
- **Re-verification:** claims expire (§3); when a conformance claim
  expires or is revoked the tier drops to the highest tier the
  remaining evidence supports (T4 is lost; T2/T3 claim evidence, if
  still current, still counts). Registries SHOULD re-test on key rotation,
  endpoint change, or credible complaint, not only on schedule.
- **Archival verification:** a dispute bundle (CORE §10) must verify
  offline years later: discovery document version + key history + quote +
  approval + receipt, each signature checked against key validity at
  `signed_at`. Businesses and PAs MUST retain these artefacts for at
  least the dispute window plus 1 year (RECOMMENDED 400 days minimum).
- **Transparency (OPTIONAL, RECOMMENDED for registries):** append-only log
  of issued/revoked claims and key-history snapshots, so a registry cannot
  quietly rewrite who was verified when.

## 8. PA trust policy (user-facing)

A PA MUST implement, at minimum:

- Show the business's tier in plain language at approval time when tier
  is T0/T1 and value or irreversibility is non-trivial ("New business,
  identity self-asserted" vs "Licensed, registry-verified").
- Block or strongly warn on: domain mismatch, revoked key, broken key
  continuity (§1.3), expired quote, terms exceeding declared policy.
- Let the user set floors: minimum tier by category/value, maximum
  deposit, whether mandate approvals (APPROVAL-UX §5) may be used at T0.
- Never silently fall back from a Merchant Agent Protocol endpoint to browser automation for
  the same commitment after a trust failure; fallback, if offered, is a
  new user decision with the failure disclosed.

## 9. Errors introduced by this document

| Code | Meaning | Retry? |
|------|---------|--------|
| `identity.domain_mismatch` | Discovery doc domain ≠ serving host | No |
| `identity.key_revoked` | Signature by revoked/expired key | No |
| `identity.key_continuity_broken` | All pinned keys gone, no signed rotation | User decision |
| `identity.claim_invalid` | Attestation signature/expiry failure | Claim absent; recompute tier |
| `identity.replay` | Reused `request_id`/nonce or stale timestamp | Fresh request |
| `policy.identity_overreach` | Raw identity demanded beyond profile need | No |
| `policy.terms_exceed_declared` | Quote terms exceed declared abuse policy | No |
| `policy.rate_limited` | Declared limit hit; see `retry_after_seconds` | After delay |
| `policy.proof_of_intent_required` | Higher rung required; stated in quote | With rung met |

## 10. Open questions

- Issuer trust bootstrapping: which registries does a PA trust by default,
  and how does a new registry earn inclusion without a central list?
- Privacy of reputation aggregates (unlinkability vs. Sybil resistance).
- Legal status of signed quotes/receipts as evidence by jurisdiction
  (see PAYMENTS-AND-LIABILITY §8 — legal review TODO).
- Hardware-backed platform keys / attestation for approval integrity.
