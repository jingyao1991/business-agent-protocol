> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial + adoption review — cycle 7 (loop 7)

Date: 2026-12-20. Inputs: `docs/ITERATION-BASIS.md`,
`docs/reviews/cycle-6.md` (MCP adoption comparison), brief.
Cycle 6 verdict: top-of-funnel exists (inspector + quickstart), still
no distribution. This loop attacks the three fixable-in-repo items
cycle 6 ranked next: spec minimalism (#9), appointments server (#10),
unpublished SDKs (#2, readiness only — publishing needs Jing).

## Fixed this cycle

1. **Named Core Profile** — `spec/CORE-PROFILE.md`: smallest
   implementable subset (signed discovery, capabilities,
   quote→approve→execute→receipt, canonicalization/signing, errors,
   must-ignore) as a *selection, not a dialect*; 15-row extension-tier
   table (grants, mandates, subscriptions/events, multiparty,
   payment rails, …) each with Core behavior instead and adoption
   trigger. Claim rules: Core is what you build, L1–L4 is what you may
   claim after validator pass; no invented `"core"` conformance value.
   Honest estimate 19–37h for a developer with an existing HTTPS
   service (long weekend), explicitly unvalidated.
2. **Appointments reference server** — `examples/appointments/`
   (Northwind Studio, zero-dep Node): all 8 profile capabilities,
   signed binding quotes, slot holds (300s, no double-book),
   deposit plan with `amount_cap` = worst case ($45; deposit $20,
   late/no-show $22.50 alternatives within cap), atomic reschedule,
   exact-refund cancel, handoff with AI disclosure. Test 54/54,
   conformance validator **31/31 L4**, live schema 40/40, CI step.
   Second runnable vertical; profile is no longer spec-only.
3. **SDK dist readiness (not published)** — TS: compiled `dist/`
   JS+d.ts, Node ≥18, package exports/files/publishConfig, build +
   dist-smoke + prepack; strict tsc found/fixed 3 hidden type errors;
   `npm pack --dry-run` 13 files/27.7kB. Python: dynamic version,
   PEP 639 license, py.typed; sdist+wheel build, `twine check` pass.
   `docs/PUBLISHING.md`: gates, Jing account/org steps, trusted
   publishing, lockstep versioning, dry-run + rollback. Names
   unclaimed as of 2026-12-20 (npm scoped name needs org creation).

## Adversarial findings (remaining, ranked)

### P0 — distribution still absent
1. **No host, no adopters, SDKs still unpublished.** Readiness ≠
   distribution. Publishing is now a Jing-account action, not an
   engineering one; every loop without it re-proves cycle 6's point.
2. **Core Profile is 830 lines** — the longest spec file. A minimal
   subset described maximally risks the optics (and reality) of
   non-minimalism; §§5.2/13 trimmable. Mitigation: checklist §11 is
   the implementer's path; but an independent implementer timing
   themselves is the only real test, and none exists.
3. **Appointments server is same-author, in-memory, simulated
   payments, ephemeral key by default.** L4 self-validated is not
   external proof; no-show determination external; grants/
   subscriptions are graceful gaps. It proves implementability of
   the profile by its author — necessary, not sufficient.

### P1
4. Node ≥18 dist support is API-audit + Node 24 import, not run on
   actual Node 18. CI should add a Node 18 dist-smoke job before
   publish claims.
5. No lockfile (repo convention) + exact-pinned devDeps: build
   reproducibility depends on registry availability of pinned
   versions; provenance requires CI-only publish (documented).
6. Core Profile has no wire advertisement field (Draft 0.1 claim is
   out-of-band) and no post-approval data-release payload (hence
   data restriction) — stated gaps, 0.2 candidates.
7. Registry still empty of honest seeded listings (cycle 6 #8,
   not done this loop).

## Verification (relevant sweep, re-run by coordinator)

- Appointments test 54/54; validator `--require L4` 31/31.
- TS SDK 76/76; Python SDK 78/78; site build tests 6/6
  (23 pages, 982 links resolve per track A).
- TS dist build + plain-Node import + pack dry-run (track C);
  Python build + twine check (track C).

## Gates / verdict

Gate A–D unchanged: NOT passed. Loop 7 removes three *excuses* for
non-adoption (no minimal target, no second vertical, SDKs not
publishable) without removing the cause (no distribution). Next
progress unit remains: Jing publishes SDKs (accounts/org) and/or
design-partner sandbox after hygiene decision; then registry seeding
and an independent Core Profile implementation timed against the
19–37h estimate. More same-author surface is the failure mode.
