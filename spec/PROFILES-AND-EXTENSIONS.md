# Profiles and Extensions — Holding the Core Standard

Status: Draft 0.1, normative. Companion to [CORE.md](CORE.md) §13 and
[../GOVERNANCE.md](../GOVERNANCE.md).

The general core protocol is the standard. Vertical profiles and extensions
exist to make the core useful in a domain — never to replace, fork, or
quietly renegotiate it. This document defines what profiles and extensions
may add, what they must never touch, how they are named and claimed, and how
a profile feature earns promotion into core.

Key words MUST, MUST NOT, SHOULD, MAY are RFC 2119.

## 1. Definitions

- **Core**: [CORE.md](CORE.md) and its normative companions (canonicalization,
  trust/identity, payments/liability, approval UX, events/lifecycle,
  multi-party/failure, discovery/verification), the schemas in `schemas/`,
  and the conformance levels L1–L4.
- **Vertical profile**: a named, versioned bundle of capability schemas,
  policies, and conformance additions for a domain (e.g.
  `profiles/appointments/`). A profile is *core plus domain semantics*.
- **Extension**: an additive, namespaced addition to a core object or
  interaction, carried in the `extensions` object or as an additional
  capability, defined by a profile, a platform, or a single business.
- **Fork**: any implementation or specification that changes core semantics
  while presenting itself as Merchant Agent Protocol. Forking the code/spec is a right
  (Apache-2.0, see GOVERNANCE.md); claiming Merchant Agent Protocol conformance for a fork is not.

## 2. The invariant core

The following are core invariants. No profile, extension, adapter, registry,
or business policy may weaken, bypass, or redefine them. A profile that
needs different behavior here does not have a profile problem — it has a
core proposal to make (§8).

1. **Identity and trust** — domain-anchored business identity, signed
   discovery, key rotation/revocation, pairwise pseudonymous user IDs.
   Businesses never receive raw user identity by default.
2. **Consent and approval** — scoped, revocable grants; approval bound to
   the exact `commitment_hash`, single-use, rendered from the signed
   commitment; conversation never expands consent; no auto-approval.
3. **Quote and receipt** — quotes are signed and binding until expiry;
   execution is idempotent; receipts are signed, reference the commitment,
   and carry terms snapshot + dispute route.
4. **Canonicalization and signatures** — one canonical form
   ([CANONICALIZATION.md](CANONICALIZATION.md)), integers only in signed
   objects, one commitment-hash definition. Profiles MUST NOT introduce
   alternate signing, hashing, or money representations.
5. **Error taxonomy** — `merchant-agent-protocol.<category>.<name>` over the core categories.
   Profiles MAY add names within core categories (§4); they MUST NOT add
   categories or return unstructured errors.
6. **Data minimization** — every data field declared with purpose and
   retention, released only under grant + approval. Profiles may require
   *less* data or justify domain-required fields; they MUST NOT normalize
   collecting extra identity "because the vertical usually does."
7. **Payments binding** — payment authorization separate from approval but
   bound to the same commitment hash and amount cap; token references only,
   never raw credentials.
8. **Lifecycle and disputes** — signed lifecycle events, evidence bundle
   (discovery version, quote, approval, receipt), liability defaults.

Profiles and extensions MAY strengthen any of these (e.g. require strong
approval where core allows user approval, shorter quote expiry, stricter
data retention). Strengthening is always conformant; weakening never is.

## 3. What profiles may add

- Capability definitions: IDs, input/output schemas, pricing model,
  commitment/cancellation semantics within core rules (e.g. appointments:
  deposit, no-show fee, late-cancel window — all stated in the signed quote).
- Domain policies: hold durations, proof-of-intent levels, service areas,
  eligibility rules — declared in discovery/capability, enforced via core
  error taxonomy.
- Lifecycle event types under the profile namespace (§4), with required
  `data` fields, following core event envelope/ordering rules.
- Approval-rendering additions: domain facts the user must see before
  approving (e.g. no-show fee), added to — never replacing — the core
  mandatory rendering set.
- Conformance additions: extra validator checks, clearly labeled as profile
  checks, layered on a core level (§5).

Profiles MUST NOT: introduce a parallel lifecycle (e.g. "profile checkout"
skipping quote/approve), redefine core object fields, make core-optional
safety behavior mandatory-to-skip, or require a proprietary client.

## 4. Namespacing

- **Core action types** (`search`, `quote`, `reserve`, `order`, `pay`,
  `modify`, `cancel`, …) are owned by core. Any capability ID not carrying
  a profile or extension namespace is core's to define; implementations
  MUST NOT squat core-looking IDs for proprietary behavior.
- **Profile capability IDs**: `<profile>.<action>` where `<profile>` is the
  registered profile name, e.g. `appointment.reserve`,
  `appointment.search_availability`. Profile names are lowercase,
  singular-domain nouns, registered via the additive proposal process
  (GOVERNANCE.md) to prevent collisions.
- **Extension keys** in `extensions` objects: reverse-domain names owned by
  the definer, e.g. `io.github.jingyao1991.merchant-agent-protocol.reference`,
  `com.example.loyalty`. Unnamespaced or another party's namespace keys are
  non-conformant.
- **Extension capability IDs**: `<reverse-domain>.<action>` or a registered
  profile ID; never a bare core-style name.
- **Error names**: `merchant-agent-protocol.<core-category>.<profile-or-extension>_<name>`,
  e.g. `merchant-agent-protocol.capacity.appointment_slot_taken`. Category set is closed.
- **Event types**: core types unprefixed; profile types
  `<profile>.<event>`, extension types reverse-domain prefixed.
- Receivers MUST ignore unknown extension keys/event types they don't
  understand (forward compatibility), and MUST NOT fail a core flow because
  an extension is absent. Extensions that are *required* for a transaction
  to be safe must instead be modeled as core/profile semantics — safety may
  not hide in an ignorable field. If ignoring an extension would change
  price, terms, data released, or consent scope, it is not an extension;
  it belongs in the signed quote/capability proper.

## 5. Conformance claims

- A claim is always **core level + profile(s) + versions**, e.g.
  "Merchant Agent Protocol 0.1 L3 + appointments 0.1". There is no profile-only conformance:
  claiming a profile without its core level is non-conformant marketing.
- Profile conformance requires passing the core validator at the claimed
  level *and* the profile's additional checks. Profile checks MUST NOT
  substitute for, waive, or reorder core checks.
- Discovery advertises `vertical_profiles` with name + version; agents
  negotiate core version first, then profile version, and MUST NOT assume
  unadvertised profile features.
- Badges/registry listings name core version, level, and each profile +
  version tested (§7). A badge for one profile says nothing about another.

## 6. Versioning and compatibility

- Profiles version independently of core (GOVERNANCE.md: capability-level
  versioning), semantic versioning, `MAJOR.MINOR` on the wire.
- A profile version declares the core version range it is compatible with.
  A business MUST NOT advertise a profile version against an incompatible
  core version; agents MUST treat such a pairing as not offered.
- Breaking vs additive, where breaking changes may land, and deprecation
  windows follow the single regime in MUST-IGNORE-AND-VERSIONING.md §4 —
  the same definition as core, applied to the profile's own version
  (pre-1.0 the profile minor is its breaking unit). Removing/renaming
  capabilities, tightening required inputs, or changing policy semantics
  is breaking by that definition.
- Core evolution must not silently break profiles: core breaking changes
  follow MUST-IGNORE-AND-VERSIONING.md §4 (new protocol version, migration
  path, deprecation window). Profile maintainers get the same deprecation
  window as any implementer.
- Extension evolution: unknown-key tolerance (§4) is the compatibility
  mechanism; an extension that changes meaning must change its key.

## 7. Registry listing rules

- Listings are verified, not declared: core level from the public validator,
  profile claims from profile checks, both with expiry and re-verification
  (see DISCOVERY-AND-VERIFICATION.md and `registry/`).
- A listing MUST display core level/version alongside profiles; search/
  ranking MUST NOT let profile richness or payment mask a lower core level.
  No pay-to-rank, for profiles or anything else.
- Self-declared profile support without passing checks may be shown only as
  "claimed, unverified", visually and programmatically distinct from
  verified claims.
- Suspension for core failure suspends all profile claims with it. A
  profile failure suspends that profile claim only.

## 8. Promoting profile features into core

Profiles are the protocol's laboratory; core is its constitution. Promotion
path:

1. **Prove it in a profile** — at least two independent implementations
   interoperate, conformance checks exist (GOVERNANCE.md principle 3).
2. **Show generality** — the feature is needed by ≥2 unrelated verticals,
   or it protects a core invariant better than the current rule.
3. **Propose** — additive or breaking/normative process per GOVERNANCE.md,
   with security/privacy analysis and migration path. Invariant changes
   (§2) are always breaking/normative.
4. **Absorb cleanly** — core adopts the semantics under core naming;
   the profile version that depends on the old form gets a deprecation
   window; validators test both during transition.
5. **Retire the profile form** — profile docs point to core; duplicate
   definitions are removed, not left to drift.

Until promotion completes, the feature remains profile-scoped and MUST NOT
be described as core Merchant Agent Protocol behavior.

## 9. What counts as a fork / non-conformant

Non-conformant, and must not claim Merchant Agent Protocol levels, profiles, or badges:

- Weakening any §2 invariant (unsigned quotes, reusable approvals,
  approval not bound to commitment hash, raw credentials, unstructured
  errors, alternate canonicalization, identity over-collection).
- A parallel transaction path that skips quote → approve → execute →
  receipt for commitments, however it's branded ("express", "trusted
  partner", "profile checkout").
- Squatting core/profile namespaces, or redefining core field semantics
  inside extensions.
- Claiming a profile without its core level, or a level/profile version
  not actually passed in validation.
- Requiring proprietary clients, private spec access, or registry payment
  as a condition of core interoperability.
- Silent degradation through adapters (PAP/MCP/UCP): if a channel cannot
  carry hash-bound approval or signed receipts, it must say so, not fake it
  (see `adapters/pap/` never-degrade-silently rules).

Forks are legitimate experiments and governance pressure (GOVERNANCE.md);
the line is honesty of claims. A fork that wants back in follows §8.

## 10. Worked example: appointments

`profiles/appointments/` is the reference case: capability IDs
`appointment.search_availability|reserve|reschedule|cancel|status`, deposit/
no-show/late-cancel terms inside the signed quote, data fields minimized to
what booking requires. It adds domain semantics only — identity, approval,
receipt, errors, canonicalization, and lifecycle are core's, unchanged.
A salon platform implementing it claims "Merchant Agent Protocol 0.1 L3 + appointments 0.1"
only after passing core L3 and the profile checks, and lists in the
registry under exactly that claim.
