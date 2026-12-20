# Must-Ignore and Versioning

Status: Draft 0.1 normative. Companion: [CORE.md](CORE.md),
[PROFILES-AND-EXTENSIONS.md](PROFILES-AND-EXTENSIONS.md),
[CANONICALIZATION.md](CANONICALIZATION.md), [../GOVERNANCE.md](../GOVERNANCE.md).

BAP evolves additively within a major version. An older agent must be
able to transact safely with a newer business (and vice versa) without
either side crashing on, or silently misreading, material it does not
understand. This document is the rule that makes that true.

## 1. The must-ignore rule

Receivers MUST ignore, without error:

- unknown object fields, at any nesting level, in any BAP message;
- unknown values in extensible enumerations (action types, lifecycle
  event types, error codes within a known category, scope ids,
  capability ids) — treat the containing item as not actionable for
  you, keep processing the rest;
- unknown lifecycle events: preserve sequence/hash-chain position,
  do not fail status/dispute processing, do not infer state from them;
- unknown optional extensions (see §3) and unknown `extensions` keys;
- unknown query parameters and unknown non-required headers.

Ignoring means: do not reject, do not strip-and-resign, and do not
present the unknown material to the user as if understood. When
forwarding or archiving a signed document, preserve it byte-for-byte
(canonical form) including unknown fields — signatures and
commitment hashes cover them.

## 2. The safety exception (never must-ignore)

Must-ignore stops where misunderstanding could change money, consent,
or safety. A receiver MUST NOT ignore — it must either understand or
refuse the transaction (taxonomy error, no state change) — unknown
material that is, or could reasonably be:

- **price-bearing**: unknown fields inside `price`, `line_items`,
  `payment`, amount caps, fees, deposits, refunds, or terms that
  alter the worst-case amount;
- **consent-bearing**: unknown fields in an approval, its `scope`,
  data fields consented, approver identity, or anything that widens
  what the user approved;
- **safety-bearing**: unknown required extensions (§3), unknown
  signature algorithms or key statuses, unknown commitment/cancellation
  semantics, eligibility/age/identity checks, or data-required fields
  marked required;
- **identity-bearing**: unknown fields that change which business,
  user, receipt, or quote a document refers to.

Concretely for signed objects (quote, approval, receipt, discovery):
unknown fields outside `extensions` are covered by the signature and
hash, so they cannot be tampered with — but a receiver that cannot
tell whether an unknown field is price/consent/safety-bearing MUST
refuse to approve/execute on it and say why
(`bap.validation.unknown_critical_field`), rather than render an
approval for a deal it did not fully parse. Producers therefore MUST
put non-critical additions in `extensions` (reverse-domain keys) and
MUST NOT hide price, consent, or safety semantics in ignorable fields
(PROFILES-AND-EXTENSIONS.md §4). This resolves hardening item H0.6:
ignore the ignorable, refuse the critical-unknown, never guess.

## 3. Extension negotiation

Extensions are declared in discovery as `extensions_supported`:
`[{id, version, required}]` with reverse-domain ids. Per request, a
personal agent MAY send:

```
BAP-Protocol-Version: 0.1
BAP-Extensions: org.example.loyalty;v=1, org.example.strict-kyc;v=2;required
```

- Unknown **optional** extensions: server ignores them, proceeds.
- Unknown **required** extensions (`;required`): server MUST refuse
  with `bap.validation.unsupported_extension` (400, not retryable)
  and list what it supports. Never silently downgrade a required
  extension — that is the safety exception applied to negotiation.
- Servers SHOULD echo accepted extensions in
  `BAP-Extensions-Accepted` and always send `BAP-Protocol-Version`.
- A business that requires an extension for a capability MUST declare
  it `required: true` in discovery and in that capability; agents
  that do not support it must not attempt the capability.

## 4. Version compatibility

- `protocol_versions` in discovery lists every version the business
  speaks; `bap_version` is its preferred/default. Agents select the
  highest mutually supported version and send it as
  `BAP-Protocol-Version`. No mutual version → refuse cleanly
  (`bap.validation.unsupported_version`), offer human fallback.
- Within a major version (0.x counts as one evolving line until 1.0,
  then semver applies): changes are additive only — new optional
  fields, new enum values, new event types, new capabilities, new
  optional extensions. Removing/renaming fields, tightening required
  fields, or changing semantics requires a new major version.
- Capability versions are independent semver; a capability may be
  `deprecated` with `deprecation_date` while its replacement runs
  alongside. Quotes/receipts already issued remain valid and
  verifiable under the version that issued them.

## 5. Lifecycle and deprecation (mirroring MCP)

Following the MCP specification lifecycle pattern:

1. **Draft**: changes land in the repo, marked draft, breaking
   changes allowed with changelog entry. 0.1 is here.
2. **Release candidate**: feature-frozen; only clarifications and
   bug fixes; conformance suite pinned to the candidate.
3. **Stable**: semver guarantees above apply; schemas immutable at
   their versioned `$id`.
4. **Deprecated**: a version/feature is marked deprecated with a
   published sunset date at least 12 months out (6 months pre-1.0),
   discovery keeps advertising it until sunset, and the validator
   warns rather than fails during the window.
5. **Removed**: after sunset, servers may refuse the version with
   `unsupported_version`; archival verification of old signed
   documents MUST keep working indefinitely (keys retained per
   TRUST-AND-IDENTITY.md).

Governance of transitions: GOVERNANCE.md proposal tiers. Every
release ships a changelog mapping added/changed/deprecated/removed,
and the conformance validator states which version it tests.

## 6. Conformance

Validators check: unknown optional field/extension/event tolerated;
unknown required extension refused; safety-critical unknown in a
signed quote refused by SDK approval paths; version header echoed;
discovery declares `extensions_supported`. See
`conformance/fundamentals.mjs`.
