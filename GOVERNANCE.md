# Governance

BAP aims to become a neutral standard, not a platform feature. This document
states how decisions are made today and the commitments intended to keep it
that way as it grows. It is itself versioned in this repo; changes to
governance follow the same public process as changes to the protocol.

## Principles

1. **Open by default.** The spec, schemas, reference implementations,
   conformance suite, and design rationale live in public. If it isn't in
   this repo, it isn't BAP. No private spec drops to favored partners.
2. **Interoperate, don't absorb.** BAP composes with PAP, MCP, AP2, UCP,
   OAuth/OIDC. Where an existing format fits, reuse it rather than minting
   a competing one.
3. **Implementations over declarations.** A feature is real when at least
   two independent implementations interoperate and the conformance suite
   can test it. Partner counts and logos are not adoption.
4. **Neutrality is a feature.** No single company — including the project's
   founders — gets privileged access, veto-by-ownership, or a head start
   that isn't available to everyone in public.

## Roles (today)

The project is young: maintainers are the repository owners and anyone they
add based on sustained, quality contributions (spec, code, conformance,
review). Maintainers merge PRs, triage issues, cut releases, and enforce the
[Code of Conduct](CODE_OF_CONDUCT.md). As design partners and independent
implementers arrive, maintainership is expected to broaden beyond the
founders — that broadening is a goal, not a concession.

## Proposal process

Changes fall into three buckets:

- **Editorial** — typos, clarifications that don't change semantics,
  examples. Direct pull request; one maintainer approval.
- **Additive** — new optional fields, new capability types, new vertical
  profiles, new conformance cases. Open an issue or proposal PR describing
  motivation, design, compatibility impact, and alternatives considered.
  Merged after public discussion and maintainer consensus, ideally with an
  implementation or test demonstrating it.
- **Breaking / normative** — changes to the lifecycle, consent or approval
  semantics, identity/trust rules, receipt/dispute evidence, liability
  defaults, or anything that invalidates existing implementations.
  Requires a written proposal (issue or `proposals/` document) with:
  problem statement, design, security/privacy analysis, migration path,
  and reference-implementation + conformance updates. Breaking changes land
  only in a new protocol version (below), never silently in place.

Decisions are by maintainer consensus after public discussion. If consensus
fails, maintainers decide and record the reasoning in the issue/PR so the
trade-off stays auditable. Dissenters may fork — Apache-2.0/CC-BY licensing
makes that a right, and the threat of a credible fork is a governance
mechanism, not a failure.

## Versioning

- **Protocol versions** use semantic versioning (`MAJOR.MINOR` on the wire,
  e.g. `0.1`). Pre-1.0, minor versions may break; that instability is the
  point of the draft phase and is stated plainly wherever versions appear.
  From 1.0: breaking changes require a major bump; additive changes a minor
  bump.
- **Capability-level versioning:** individual capabilities and vertical
  profiles version independently of the core, so a restaurant profile can
  evolve without revving the whole protocol.
- **Discovery advertises versions:** a business lists supported
  `bap_versions` in its discovery document; agents negotiate the highest
  mutually supported version and must not assume unadvertised features.
- **Deprecation windows:** once 1.0 ships, deprecated features remain
  supported for at least two minor releases or twelve months, whichever is
  longer, with migration guidance in the changelog.
- **Conformance levels** (L1–L4) are defined per protocol version; a badge
  or claim must name the version and level it was tested against.

## Foundation intent

If BAP gains real adoption, the intent is to transfer governance to a
neutral foundation (the path MCP, A2A, and AP2 took), with a public charter,
balanced representation across agent platforms, businesses/platforms, and
independent implementers, and a patent policy appropriate for a standard.
Triggers for starting that process: multiple unaffiliated production
implementations, or neutrality becoming the stated blocker for adopters —
whichever comes first. Stating this now, while the project is small, is
deliberate: it is a commitment adopters can hold the founders to.

Until then: no pay-to-play, no verified-registry listings for sale, and any
future registry must re-test conformance periodically with expiring badges
(see README, "Governance and neutrality").
