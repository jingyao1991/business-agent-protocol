> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 3 of 5

Date: 2026-12-20. Scope (from cycle-2 remaining P0s): approval signer
authority binding, mandate/delegation representation, grant-issuance
consent proof, float-in-signed-parameters canonicalization, authenticated
receipt/status reads. All fixes applied to all three servers (reference,
independent seller, gateway) unless noted. No push.

## Attacks and fixes

### 1. Signer authority was self-asserted (P0)

Attack: any keypair could sign an approval claiming
`approver.platform: "muse.example"`; the business verified key possession,
never that the key belongs to that platform. Same for grant issuance.

Fix: first-class `signer` object on approvals and grant-issuance requests
(`schemas/common.schema.json#/$defs/signer_authority`; spec
TRUST-AND-IDENTITY.md §4.4) with three authorities — `self_asserted`
(possession only, dev profile), `platform_cimd` (HTTPS Client ID Metadata
Document URL on the platform domain, PAP-aligned), `web_bot_auth` (key
published by the platform domain for HTTP Message Signatures). Rules
enforced server-side:

- `signer.key_id`/`algorithm` must equal the document signature's;
  `signer.public_key` when present must equal both the presenting agent
  key and the resolved platform key.
- For platform-bound authority, `client_id` host, `platform_domain`, and
  presenter platform (`approver.platform` / `grantor.platform`) must all
  be equal — platform A's key can never present as platform B.
- Unresolvable authority claims fail closed
  (`bap.consent.signer_authority_unverifiable`), never silently downgrade
  to self-asserted; inconsistent claims are
  `bap.consent.signer_authority_invalid`.
- Businesses may require platform-bound authority
  (`BAP_REQUIRE_SIGNER_AUTHORITY=1`, advertised as discovery
  `policies.signer_authority_required`); missing/self-asserted signers
  refused with `bap.consent.signer_authority_required`.
- Reference key resolution is a pinned directory snapshot
  (`BAP_TRUSTED_PLATFORMS_FILE`) representing the verified result of
  fetching the CIMD / well-known key document; resolved key must be
  Ed25519, active, public key matching, validity window covering the
  signed time, not revoked at/before it. Live fetching (SSRF-guarded,
  cached, continuity-pinned) remains a production-resolver concern,
  specified in §4.4 but not implemented.
- Error codes use the `bap.consent.*` taxonomy; older descriptive
  `identity.*` spellings in TRUST-AND-IDENTITY are not wire codes.

### 2. Mandates/delegation were normative but unrepresentable (P0)

Attack: `approval_method: "delegated_mandate"` and delegate approvers
existed in schema/spec with no mandate object to check — a delegate could
approve anything, unbounded, with nothing principal-signed behind it.
APPROVAL-UX also contradicted the schema (`"mandate"`/`"delegated"`
methods, decimal-string amounts).

Fix: optional `mandate` object on approval
(`#/$defs/mandate`; APPROVAL-UX §§5–6 aligned to schema enums and integer
minor units):

- Required iff `approval_method: "delegated_mandate"`; delegate approvers
  also require a delegation mandate; mandate with a non-delegated method
  is invalid (no decorative mandates). Missing →
  `bap.consent.mandate_required`.
- Shape: `{mandate_id, kind: standing_mandate|delegation, principal,
  delegate?, scope, valid_from, valid_until, sub_delegation_allowed:
  false, principal_signing_key, principal_signature, mandate_hash}`.
  Sub-delegation is not representable in Draft 0.1 (must be exactly
  `false`).
- `mandate_hash` and `principal_signature` both cover the mandate core
  (hash/signature removed); tampered scope fails as
  `bap.consent.mandate_invalid`.
- Every scope dimension must cover the commitment: capability, business
  domain, cap amount/currency, consented data fields, validity covering
  approval time and expiry; excess → scope-exceeded refusal. Conditions
  are closed-schema (`free_cancellation_required`, `no_recurrence` only)
  and checked against the quote; unverifiable conditions are refused,
  not ignored.
- Standing mandate: principal = approver, no delegate, approver type
  user, principal key = approving agent key. Delegation: approver type
  delegate, delegate = approver, principal distinct, relationship
  required (family/employee/assistant/caregiver/other).

Honest limit: the principal signature proves the principal key signed
this scope; it does not by itself prove legal authority or that the key
belongs to the named principal — that binding comes from signer
authority (§4.4) / OAuth account linking in production.

### 3. Grant issuance needed no user-consent proof (P0)

Attack: grant issuance required only an agent signature. A compromised or
over-eager agent could mint itself a 90-day spending grant the user never
saw, at any business.

Fix (GRANTS-AND-REVOCATION.md): issuance now requires `business` and
`consent` in all three servers.

- `business` is a closed ref `{domain, legal_name?}` that must match the
  serving business/tenant domain.
- `consent: {method, consented_at, terms_hash}` — method
  explicit_confirmation/biometric/passkey, `consented_at` within
  ±5 minutes, `terms_hash` = SHA-256 canonical hash over the exact
  normalized terms `{business, grantor, scopes, capability_ids,
  data_fields, spending_cap, purpose, expires_at}` shown to the user.
  Mismatch → `bap.consent.grant_consent_invalid`; wrong business →
  `bap.consent.business_mismatch`.
- Consent and any `signer` authority are stored and included on the
  signed public grant document; signer-authority policy applies to
  issuance as to approvals.
- Clients effectively supply explicit `expires_at` (the terms hash needs
  the normalized expiry).

Honest limit: consent proof is agent-presented explicit consent bound to
exact terms; it is not independent user authentication unless the
method/platform authority/OAuth session backs it.

### 4. Floats in signed parameters: schema-valid, uncanonicalizable (P1)

Attack: quote `parameters: {ratio: 0.25}` or a float inside approval
`extensions` passed schema, then canonicalization rejected it downstream
as a misleading signature failure (or worse, divergent handling across
implementations).

Fix (CANONICALIZATION.md §5): recursive `canonical_value` schema def
(null/boolean/string/safe integer/array/object thereof, ±2^53−1); quote
`parameters` values and extension values must be canonical-safe at the
schema layer. Servers additionally walk approval, grant, and
quote-parameter bodies and reject non-safe-integer numbers with
`bap.validation.non_canonical_number` and lone surrogates with
`bap.validation.non_canonical_string`, naming the field. Integral floats
(`4500.0`) remain canonical integers under JSON number semantics.
Fractions are encoded as integer minor units / basis points / strings.

### 5. Receipt/status reads were bearer-by-UUID (P1)

Attack: anyone who learned a receipt ID (log leak, forwarded link) could
read receipt and status; cycle 2 hardened cancel/dispute but left reads.

Fix: authenticated-reads option (TRUST-AND-IDENTITY.md §4.5;
`BAP_REQUIRE_AUTHENTICATED_READS=1`, advertised as discovery
`policies.authenticated_reads`). Reader signs canonical
`{action: "receipt.read"|"status.read", receipt_id, requester, nonce,
requested_at}` with the approval agent key, sent via `BAP-Read-*` headers
(Web Bot Auth style). Requester/platform/key must match the receipt's
approval; timestamp within ±5 minutes; nonce 16–256 chars, single-use.
Missing proof → 401 `bap.consent.authenticated_read_required`;
mismatch/stale/replay → 403 `bap.consent.authenticated_read_invalid`.
Default profile unchanged (reads still `no-store`/`no-referrer`).

Honest limit: nonce store is in-memory; restart clears replay memory,
bounded by the ±5-minute freshness window.

## Also changed

- Discovery policies advertise `authenticated_reads` and
  `signer_authority_required` booleans (schema + all three servers).
- TS/Python SDKs: `signer`/`mandate` types (TS) and approve() passthrough
  options (both). MCP/A2A adapters still sign with self-asserted adapter
  keys and will be refused by authority-required businesses until
  configured with platform authority — documented limitation, not fixed
  this cycle.
- `conformance/grants.mjs` updated to present business + consent proof.

## Verification

New harness `conformance/cycle3-authority.mjs` (wired into CI and
conformance package scripts): **61/61** — per server (reference, seller,
gateway): discovery flags, float quote parameter and float approval
extension rejected `non_canonical_number`, unverifiable/mismatched signer
authority refused, mandate missing/tampered/scope-exceeded/sub-delegation
refused, grant no-consent/wrong-terms/wrong-business refused and valid
consent issued with consent on the signed grant doc, valid standing
mandate executes, valid delegation accepted. Authority-required reference
(trusted-platform file + authenticated reads): missing and self-asserted
signers refused, valid `platform_cimd` approval executes, unauthenticated
receipt read 401, signed read accepted, nonce replay refused, wrong-key
status read refused, signed status read accepted.

Full sweep: **27/27 CI steps green** locally (schemas 22/22, profiles
26/26, adversarial 300/300, faults 81/81, grants 126/126, cycle-2 46/46,
cycle-3 61/61, TS SDK, Python SDK 74/74, interop 7/7, registry 50/50,
validator L4 31/31, load 25/25, fundamentals 22/22). Local Node v24 vs CI
Node 22; `python` shimmed to `python3`.

## Remaining for cycles 4–5 (ranked)

1. Live CIMD/Web Bot Auth key resolution (fetch, SSRF guard, cache,
   continuity pinning) replacing the pinned snapshot; adapter/SDK
   platform-authority configuration.
2. Multi-party shares/sub-receipts still largely unimplemented.
3. Inbound rate limiting / state eviction on reference servers.
4. Tier/level naming collisions; event envelope mismatch; revocation
   timeline conflicts; error-taxonomy format consistency.
5. Naming/framing ("protocol" vs profile/kit) and public-tree hygiene —
   Jing decisions.
6. `signed_at` still advisory (moving into signed body is a 0.2 breaking
   change, from cycle 1).
