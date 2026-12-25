# Must-Ignore and Versioning

Status: Draft 0.1 normative. Companion: [CORE.md](CORE.md),
[TRANSPORT-BINDING.md](TRANSPORT-BINDING.md) §3 (wire mechanics of
the negotiation defined here),
[PROFILES-AND-EXTENSIONS.md](PROFILES-AND-EXTENSIONS.md),
[CANONICALIZATION.md](CANONICALIZATION.md), [../GOVERNANCE.md](../GOVERNANCE.md).

Merchant Agent Protocol evolves additively within a major version. An older agent must be
able to transact safely with a newer business (and vice versa) without
either side crashing on, or silently misreading, material it does not
understand. This document is the rule that makes that true.

## 1. The must-ignore rule

Receivers MUST ignore, without error:

- unknown object fields, at any nesting level, in any Merchant Agent Protocol message;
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
(`merchant-agent-protocol.validation.unknown_critical_field`), rather than render an
approval for a deal it did not fully parse. Producers therefore MUST
put non-critical additions in `extensions` (reverse-domain keys) and
MUST NOT hide price, consent, or safety semantics in ignorable fields
(PROFILES-AND-EXTENSIONS.md §4). This resolves hardening item H0.6:
ignore the ignorable, refuse the critical-unknown, never guess.

### 2.1 Reconciliation with closed schemas (cycle 2)

Schemas are closed (`additionalProperties: false`) because they define
the *known-version* shape; must-ignore defines *wire* behavior toward
newer peers. The two reconcile by object class, not by blanket rule:

| Class | Unknown material | Behavior |
|---|---|---|
| Descriptive (discovery, capabilities list, status, support, error, manifest top level) | fields, enum values, extensions | **Ignore** (preserve if forwarding/archiving) |
| Commitment (quote, approval, receipt, grant, payment authorization, cancel/dispute request, **execute envelope**) | any field outside `extensions`; any field inside `price`/`payment`/`scope`/`approver`/`business`/money/**hash** objects; any field inside the **`signature` object** (excluded from the signed canonical form, so extras would be unsigned, post-signing-mutable terms) | **Refuse** `unknown_critical_field`, no state change (a refused execute consumes neither approval nor idempotency key) |
| Extensions bag | reverse-domain keys, opaque values | Ignore unknown; **never act** on them; producers MUST NOT put price/consent/identity/safety semantics there. Non-namespaced keys are refused. A *known* extension (e.g. the reference agent-signing-key extension) is identity-bearing and validated closed |
| Manifest capabilities | unknown capability/commitment/pricing/data fields | Compiler **rejects**; silently dropping a consent condition is a silent-commitment bug, not must-ignore |
| Required extension / unknown signature algorithm / unknown approval requirement | — | **Refuse**; never downgrade |

A receiver that refuses a critical-unknown is conforming, not brittle:
the producer's remedy is a version bump or a namespaced extension, not
an unversioned field in a signed commitment.

## 3. Extension negotiation

Extensions are declared in discovery as `extensions_supported`:
`[{id, version, required}]` with reverse-domain ids. Per request, a
personal agent MAY send:

```
Merchant-Agent-Protocol-Protocol-Version: 0.1
Merchant-Agent-Protocol-Extensions: org.example.loyalty;v=1, org.example.strict-kyc;v=2;required
```

- Unknown **optional** extensions: server ignores them, proceeds.
- Unknown **required** extensions (`;required`): server MUST refuse
  with `merchant-agent-protocol.validation.unsupported_extension` (400, not retryable)
  and list what it supports. Never silently downgrade a required
  extension — that is the safety exception applied to negotiation.
- Servers SHOULD echo accepted extensions in
  `Merchant-Agent-Protocol-Extensions-Accepted` and always send `Merchant-Agent-Protocol-Protocol-Version`.
- Cycle 18: the request `Merchant-Agent-Protocol-Protocol-Version`
  header is **read, never silently downgraded** — a present unsupported
  value refuses `unsupported_version` before route/state handling on
  every route (absent means 0.1 in Draft 0.1). Extension `;v=` params
  are checked against the supported version: a known id at an
  unsupported version is treated as unknown (refused when `;required`,
  ignored and not echoed as accepted otherwise).
- Cycle 18: price/timing semantics live in core structured fields
  (the quote payment object's `amount_due_on_execute` and
  `balance_due_on_fulfillment` fields),
  never only in an ignorable extension; an extension copy is descriptive
  and execute charges from core. Grant/subscription creation validates
  `extensions` and closes `signature` exactly like approval.
- Descriptive-schema precedence: closed descriptive schemas are the
  0.1 *producer* shape; the must-ignore table above is the *receiver*
  wire rule toward newer peers. `protocol_versions` MUST contain
  `merchant_agent_protocol_version` (validator/compiler-enforced; JSON
  Schema cannot express the sibling invariant).
- Per-profile approval verdicts (cycle 18): grant/mandate/delegate
  approvals are known core fields. Reference/seller/gateway evaluate
  them under grant/mandate rules; appointments and the shared kit
  refuse them with `consent.delegated_approval_not_supported` — never
  `unknown_critical_field`, which is reserved for truly unknown fields.
- Cycle 21: the client half is implemented, not just specified — both
  SDKs and all three adapters read `protocol_versions` from the
  signature-verified discovery document, select the highest mutual
  version, send it as the version header on every post-discovery
  request (the discovery fetch itself carries none), stamp it into
  signed bodies, and refuse with a clear
  `unsupported_version` error naming both lists when there is no
  mutual version — no further request is sent. A response version
  header differing from the negotiated version, a signed instance
  carrying a different `protocol_version`, and a mid-session
  re-discovery that would change the negotiated version are likewise
  refused. Wire mechanics: TRANSPORT-BINDING.md §3; evidence:
  `conformance/cycle21-version-events.mjs` + SDK test suites.
- A business that requires an extension for a capability MUST declare
  it `required: true` in discovery and in that capability; agents
  that do not support it must not attempt the capability.

## 4. Version compatibility — one breaking-change regime

Cycle 4: this section is the **single** breaking-change regime for core,
profiles, capabilities, and extensions. GOVERNANCE.md (proposal process)
and PROFILES-AND-EXTENSIONS.md §6 defer to it; where older text stated a
different rule ("0.x is one additive line" here, "pre-1.0 minors may
break" in GOVERNANCE, "additive within a profile major" in PROFILES),
this section replaces all three.

- `protocol_versions` in discovery lists every version the business
  speaks; `merchant_agent_protocol_version` is its preferred/default. Agents select the
  highest mutually supported version and send it as
  `Merchant-Agent-Protocol-Protocol-Version`. No mutual version → refuse cleanly
  (`merchant-agent-protocol.validation.unsupported_version`), offer human fallback.
- **What counts as breaking** (same definition everywhere): removing or
  renaming a field/enum value/event type; tightening a required field
  or a validation rule; changing the semantics of an existing field,
  enum value, error category, or lifecycle state; changing
  canonicalization, hash, or signature rules; weakening consent,
  approval, payment, or identity requirements; making a previously
  optional extension required. Anything not on this list is additive:
  new optional descriptive fields, new values in extensible
  enumerations, new capabilities/event types/error codes within a
  known category, new optional extensions, deprecation markings.
- **Where breaking changes may land:** pre-1.0, the minor version is
  the breaking unit (0.1 → 0.2 may break; within 0.1, additive only).
  From 1.0, breaking requires a major bump and minors are additive.
  Editorial/patch changes never break, at any version. A breaking
  release MUST ship a changelog (added/changed/deprecated/removed)
  and a migration path, and discovery MUST keep advertising the old
  version through the deprecation window (§5) unless it is unsafe to
  do so (security removal, stated in the changelog).
- Profiles and capabilities version independently under the same
  definition: profile/capability major (pre-1.0: minor) may break,
  minor/patch are additive. A profile declares the core version range
  it is compatible with; advertising an incompatible pairing is
  non-conformant. An extension that changes meaning MUST change its
  key — extensions have no breaking-change lane of their own.
- Capability versions are independent semver; a capability may be
  `deprecated` with `deprecation_date` while its replacement runs
  alongside. Quotes/receipts already issued remain valid and
  verifiable under the version that issued them.

### 4.1 Signed instances carry their protocol version

Discovery was versioned but the instances that move money were not: a
quote, approval, receipt, grant, or lifecycle event said nothing about
which semantics it was issued under, so a future breaking change would
be indistinguishable from corruption. Therefore:

- Every signed instance (quote, approval, receipt, grant, lifecycle
  event) carries `protocol_version` **inside the signed body**, so it
  is covered by the signature and, for quotes, by `commitment_hash`.
  Signed requests (grant issuance, event subscription, cancel/dispute
  ownership) carry it likewise.
- Producers MUST emit it. Receivers MUST refuse a present value they
  do not support with `merchant-agent-protocol.validation.unsupported_version` and no
  state change — never guess semantics. The version check runs
  **first** on signed/commitment requests (quote, approve, execute,
  grant, subscription, search, support), so a newer peer learns
  `unsupported_version` — the negotiation signal — not
  `unknown_critical_field` for its new fields or a state lookup miss. In Draft 0.1 a missing value
  is tolerated and means `0.1` (pre-cycle-4 peers); it becomes
  required in the next minor version, which is exactly the kind of
  tightening §4 reserves for a breaking-unit bump. Moving `signed_at`
  into the signed body is the same class of change and rides the same
  bump.

### 4.2 Capability semantics are hash-bound

Capability semantics (approval requirement, pricing, data required,
input/output schemas) were unsigned and unbound: the capabilities
endpoint is not signed and discovery named only capability ids, so
semantics could change between discovery and quote with nothing to
check against. Therefore:

- `capability_hash` is the SHA-256 of the canonical JSON
  (CANONICALIZATION.md) of the capability **semantic projection**:
  `capability_id`, `version`, `action_type`, `business`,
  `input_schema`, `output_schema`, `pricing`, `commitment`,
  `approval_requirement`, `data_required`, `idempotency`, `scopes`,
  `vertical_profiles`, `error_codes`, `deprecated`,
  `deprecation_date`. Descriptive/volatile fields (`title`,
  `description`, `tags`, `examples`, `rate_limits`, `sla`,
  `extensions`) are excluded; non-canonical numbers in the projection
  are invalid (integer minor units / basis points / strings).
- Signed discovery lists `capabilities: [{capability_id, version,
  capability_hash}]`; each served capability carries its
  `capability_hash`; each quote carries `capability_version` and
  `capability_hash` inside the signed body, so the approval's
  `commitment_hash` binds the exact semantics approved.
- Agents MUST refuse to transact when a served capability or a quote
  does not match the signed discovery hash/version for that
  capability. A semantic change without a version bump (hash changes,
  version does not) is non-conformant; the hash makes it detectable,
  §4 makes it a breaking change.

## 5. Lifecycle and deprecation (mirroring MCP)

Following the MCP specification lifecycle pattern:

1. **Draft**: changes land in the repo, marked draft, breaking
   changes allowed with changelog entry. 0.1 is here.
2. **Release candidate**: feature-frozen; only clarifications and
   bug fixes; conformance suite pinned to the candidate.
3. **Stable**: semver guarantees above apply; schemas immutable at
   their versioned `$id`.
4. **Deprecated**: a version/feature is marked deprecated with a
   published sunset at least max(12 months, two minor releases) out
   from 1.0, max(6 months, one minor release) pre-1.0 — one window,
   stated here only — discovery keeps advertising it until sunset,
   and the validator warns rather than fails during the window.
5. **Removed**: after sunset, servers may refuse the version with
   `unsupported_version`; archival verification of old signed
   documents MUST keep working indefinitely (keys retained per
   TRUST-AND-IDENTITY.md).

Governance of transitions: GOVERNANCE.md proposal tiers. Every
release ships a changelog mapping added/changed/deprecated/removed,
and the conformance validator states which version it tests.

## 6. Conformance

Validators check: unknown optional field/extension/event tolerated;
client version negotiation from signed discovery (highest mutual
version selected and sent, no-mutual-version refused before any
further request, never a silent downgrade — cycle 21);
unknown required extension refused; safety-critical unknown in a
signed quote refused by SDK approval paths; version header echoed;
discovery declares `extensions_supported`. Cycle 4 adds: signed
instances carry `protocol_version` and unsupported values are refused;
discovery/capabilities/quote capability hashes agree; the generated
OpenAPI binding covers the core lifecycle and every capability with
approval semantics intact. See `conformance/fundamentals.mjs` and
`conformance/cycle4-wire-versioning.mjs`.
