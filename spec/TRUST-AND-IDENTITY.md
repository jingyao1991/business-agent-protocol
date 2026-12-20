# Business Agent Protocol — Trust and Identity (Draft 0.1)

Status: Draft for discussion. 2026-12-19. Normative companion to
[CORE.md](CORE.md) §§3–4, 11. Keywords MUST, MUST NOT, SHOULD, SHOULD NOT,
MAY are as in RFC 2119 / RFC 8174.

This document defines how a personal agent (PA) decides *who it is talking
to*, how a business decides *which agent and which pseudonymous user* it is
talking to, and what happens when keys, claims, or behaviour go bad. It does
not define a single global registry, a single reputation score, or a
replacement for OAuth/OIDC, TLS, or PAP sessions. BAP trust is layered:

```
L0  transport        TLS to the domain in the discovery document
L1  domain control   signed /.well-known/business-agent.json on that domain
L2  key continuity   signing keys with rotation/revocation history (TOFU+pin)
L3  attestation      third-party claims (legal entity, licence, insurance…)
L4  behaviour        receipts, dispute outcomes, conformance re-tests
```

A PA MUST be able to transact at L1 for low-value, reversible actions, and
MUST surface the achieved level to the user when policy or value requires
more (§8). No level above L1 is mandatory for protocol participation; that
is the anti-gatekeeper property.

## 1. Business identity

### 1.1 Identity anchor

- A business's BAP identity is the pair `(domain, key_set)`. The domain is
  the `business.domain` field of the discovery document; the key set is
  `signing_keys[]` (`key_id`, `algorithm`, `public_key`, `use`, `status`,
  `valid_from`, `valid_until`) — see `schemas/discovery.schema.json`.
- The discovery document MUST be served over HTTPS from
  `https://<domain>/.well-known/business-agent.json`, MUST be signed by a
  key in its own `signing_keys` with `use: "discovery"` (or no `use`, meaning
  all uses),
  and the TLS certificate MUST be valid for `<domain>`. A document whose
  `business.domain` differs from the serving host (after IDNA/punycode
  normalisation) MUST be rejected with error `identity.domain_mismatch`.
- Endpoints in the document MAY be on other hosts (e.g. a vertical-SaaS
  provider operating BAP for many businesses), but every endpoint response
  that creates a commitment (quote, receipt, lifecycle event) MUST be
  signed by a business key, not merely a provider key, unless the discovery
  document contains a signed `delegations[]` entry (§1.4).

### 1.2 Signature profile

- Algorithms: `Ed25519` (REQUIRED to verify, RECOMMENDED to sign) and
  `ES256` (OPTIONAL). `algorithm: "none"` MUST NOT be accepted anywhere.
  Published `public_key` values are base64url-encoded raw public keys
  (for Ed25519, the 32 raw bytes).
- Canonicalisation: **the single normative definition is
  [CANONICALIZATION.md](CANONICALIZATION.md)**. In short, the BAP canonical
  form is the RFC 8785 (JCS) canonical form restricted to the subset BAP
  signed objects use — sorted keys, no whitespace, integers only in signed
  objects — which is byte-identical to RFC 8785 on that subset. Signatures
  are computed over the canonical form of the object with its `signature`
  field removed. The signed object MUST carry
  `signature: {algorithm, key_id, value, signed_at}` where `value` is
  base64url. `signed_at` MUST be within ±5 minutes of receipt time for
  live messages; archival verification (§7) uses the recorded `signed_at`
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
  MUST accept signatures from `retired` keys only for objects whose
  `signed_at` precedes `valid_until` (e.g. old receipts in a dispute).
- **Revocation (unplanned).** On suspected compromise the business MUST
  publish an updated discovery document marking the key `revoked` with
  `revoked_at` and `revocation_reason` (`compromise | loss | superseded |
  cessation`), signed by a *different* active key. If no uncompromised key
  exists, revocation is asserted by domain control alone (new document over
  TLS) and PAs MUST downgrade the business to L1 and warn on next
  transaction. Signatures from a revoked key with `signed_at` after
  `revoked_at` MUST be rejected (`identity.key_revoked`); signatures
  before `revoked_at` remain verifiable but SHOULD be flagged in disputes.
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
  "claim": "legal-entity | licence | insurance | tax-registration |
            physical-premises | professional-credential | conformance",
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
  `https://<issuer>/.well-known/business-agent.json` or an issuer key
  document linked from `evidence_url`, MUST be treated as self-asserted
  (tier T0) regardless of the `issuer` string.
- Expired claims (`expires_at` past, or evidence URL returning a signed
  revocation) MUST be treated as absent.
- Licence/identifier numbers SHOULD be published only as salted hashes
  (`licence_id_hash`) unless the identifier is public by law; the attester
  holds the mapping for dispute use.

Attestation tiers (a PA policy input, not a protocol gate):

| Tier | Meaning | Minimum evidence |
|------|---------|------------------|
| T0 | Self-asserted | Signed discovery doc only (L1) |
| T1 | Domain + continuity | T0 + pinned key history ≥ 30 days, no unresolved revocation |
| T2 | Legal entity verified | Signed `legal-entity` claim from an issuer the PA trusts |
| T3 | Regulated/licensed | T2 + signed `licence`/`insurance`/`professional-credential` claims covering the capability's vertical profile |
| T4 | Conformance-verified | T1+ and a current signed `conformance` claim from a re-test (§7) at the level the business advertises |

Vertical profiles MAY require a tier for specific capabilities (e.g.
healthcare scheduling SHOULD require T3). Core BAP MUST NOT require T2+
for participation; requiring it would recreate the gatekeeper BAP exists
to avoid. A PA MUST NOT present T0/T1 businesses to the user as
"verified" without qualification.

## 3. Registries

Registries are optional, plural, and competitive. A registry:

- MAY crawl `/.well-known/business-agent.json`, archive key history,
  re-run conformance tests, issue signed claims (§2), and publish a
  searchable index with per-business tier and conformance level.
- MUST publish its attestation methodology, claim-signing keys, revocation
  list, and re-test cadence. Conformance claims MUST expire (RECOMMENDED
  ≤ 90 days) and MUST be revoked on failed re-test.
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
  and MUST NOT alter tier/level fields.

## 4. Agent identity and pseudonymous users

### 4.1 Agent platform identity

- A PA platform publishes its own discovery-style identity document at
  `https://<platform-domain>/.well-known/business-agent-client.json`:
  platform name, signing keys (same profile as §1.2), abuse contact,
  supported BAP versions, approval-surface attestation (§4.3).
- Every request that proposes, approves, or executes MUST be signed by a
  platform key and carry: `agent: {platform_domain, key_id}`,
  `request_id` (UUID, unique per request), `timestamp`, and a replay
  nonce. Businesses MUST reject stale (>5 min) or replayed
  `(platform_domain, request_id)` pairs within a 24h window
  (`identity.replay`).
- Where PAP/OAuth sessions exist, the BAP signature is *in addition to*,
  not instead of, session authentication; the session proves account
  linkage, the signature proves which platform asserted the approval.

### 4.2 Pseudonymous user identity

- The PA MUST present a per-business pseudonymous ID:
  `pseudonymous_id = base64url(HMAC-SHA256(user_secret,
  "bap:" + business_domain))` or an equivalent pairwise identifier
  (cf. OIDC pairwise `sub`). The same user at two businesses MUST be
  unlinkable from BAP messages alone; the same user returning to one
  business SHOULD be recognisable (for receipts, loyalty, abuse limits)
  unless the user rotates identity, which the PA MUST support.
- Raw user identity (legal name, email, phone, address) MUST NOT be sent
  by default. Fields are released only when (a) declared in the quote's
  `data_required`, (b) covered by the user's grant, and (c) shown in the
  approval surface (see [APPROVAL-UX.md](APPROVAL-UX.md)). Guest
  transactions MUST be supported for capabilities that do not legally
  require identity.
- Account linking (OAuth-style) is OPTIONAL and capability-scoped; linking
  MUST NOT silently upgrade data release beyond the grant. Revocation of a
  grant MUST stop future data release and webhook delivery within 24h and
  MUST be honoured for new quotes immediately.
- Businesses MUST NOT require raw identity, account creation, or marketing
  consent as a condition of a quote for capabilities whose profile does
  not require it (`policy.identity_overreach` is a conformance failure at
  L2+).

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
- Free-text reviews are out of scope for core BAP. Outcome codes are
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
do real damage: hold-and-abandon, scalping, quote-farming, spam. BAP makes
the cost of abuse explicit and declared in advance, never improvised.

### 6.1 Declared policies

Discovery `policies` and each capability MUST declare, before any quote:

```json
"abuse_policy": {
  "rate_limits": {"quotes_per_hour_per_agent": 60,
                  "quotes_per_hour_per_user": 10,
                  "holds_concurrent_per_user": 2},
  "proof_of_intent": "none | approval | payment-hold | deposit",
  "deposit": {"amount": {"amount": "20.00", "currency": "USD"},
              "refund": "on-arrival | on-completion | credit"},
  "no_show_fee": {"amount": "20.00", "currency": "USD"},
  "cancellation": {"free_until_offset": "-2h", "late_fee": "…"}
}
```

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
  blocked from `held` onward unless the quote says otherwise.
- Expiry MUST release inventory and any payment hold automatically;
  retaining a hold past expiry without execution is `business_fault`.
- Concurrent-hold limits (§6.1) are enforced at `held`, counted per
  pseudonymous ID.

## 7. Verification, re-testing, and archival

- **Conformance claims** (§2, T4) are issued only by running the public
  conformance suite against the live endpoint, including adversarial
  cases: tampered quote, replayed approval, expired key, revoked key,
  terms exceeding declared policy, identity overreach. A claim names the
  suite version, level, endpoint, and timestamp.
- **Re-verification:** claims expire (§3); PAs SHOULD treat an expired
  conformance claim as T1. Registries SHOULD re-test on key rotation,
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
- Never silently fall back from a BAP endpoint to browser automation for
  the same commitment after a trust failure; fallback, if offered, is a
  new user decision with the failure disclosed.

## 9. Errors introduced by this document

| Code | Meaning | Retry? |
|------|---------|--------|
| `identity.domain_mismatch` | Discovery doc domain ≠ serving host | No |
| `identity.key_revoked` | Signature by revoked/expired key | No |
| `identity.key_continuity_broken` | All pinned keys gone, no signed rotation | User decision |
| `identity.claim_invalid` | Attestation signature/expiry failure | Treat as T0 |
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
