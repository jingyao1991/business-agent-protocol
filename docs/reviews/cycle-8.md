> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial + adoption review — cycle 8 (loop 8)

Date: 2026-12-20. Inputs: `docs/ITERATION-BASIS.md`,
`docs/reviews/cycle-6.md` (MCP adoption), `docs/reviews/cycle-7.md`.
Cycle 7 verdict: excuses removed, cause (no distribution) untouched.
This loop attacks the next fixable items: empty registry (cycle 6 #8),
design-partner sandbox, and Gate A blockers (ES256/RS256, canonical
vectors, known-issues).

## Fixed this cycle

1. **Honest registry seeding** — `registry/seed.json` + server support:
   4 reference entries (reference, Maren & Oak seller, appointments,
   gateway) served only as `status:"reference"` with
   `verified/adopter/real_business:false` and null level/badge/dates.
   Structurally excluded from verified/default/`all`/capability/level
   search; badge SVG says "reference only", no badge ever issued;
   fail-closed loader rejects seeds claiming verified/adopter/badge,
   real domains, or non-localhost URLs — seeding cannot become a back
   door around validator-earned listing. Honest counts everywhere:
   `known_adopters:0` as of 2026-12-20 (dated, hand-maintained, never
   derived from seeds/listings); seeding off → count not stated (null).
   Submission path documented; businesses must not PR into seed.json.
   Registry tests **85/85** (36 new).
2. **One-command design-partner sandbox** — `node tools/sandbox.mjs`
   starts reference + seller + appointments (documented ports,
   `--ephemeral`/`--port-base`/`--only`/`--json`), prints inspector /
   quickstart / validator commands, scrubs inherited key/state env so
   a partner shell can't load a real key into a throwaway business,
   all-or-nothing shutdown, no orphans. `docs/SANDBOX.md` partner
   guide with honest limits. Verify **35/35 in ~2.3s**, CI-wired:
   inspector dry-run vs seller + appointments (hash matches, nothing
   approved), quickstart lifecycle, full SDK lifecycle vs both
   verticals incl. idempotent re-execute, SIGINT clean exit.
3. **Gate A: ES256/RS256 implemented + vectored** — key encoding
   defined (DER SubjectPublicKeyInfo, strict unpadded base64url;
   CANONICALIZATION §2.1), JOSE signature encodings (raw R||S,
   PKCS1-v1_5; DER/PSS/P-384/RSA-1024 rejected), schema conditional
   length patterns, TS SDK sign+verify, Python SDK verify (stdlib
   only), conformance validator verifies all three live.
   **17 signature vectors** (TS+Python).
4. **Gate A: canonical vector artifact** —
   `conformance/vectors/canonical.json`, **73 cases (56 valid /
   17 reject)**: UTF-16 astral sorting, no normalization, escapes,
   safe-integer bounds, float/unsafe/lone-surrogate rejection,
   duplicate-key behavior pinned with warning. Runner checks TS SDK +
   reference + Python SDK, CI-wired.
5. **Gate A: known-issues published** — `docs/KNOWN-ISSUES.md`,
   20 ranked issues with gates blocked; "if this list and any
   marketing copy disagree, this list wins."

## Adversarial findings (remaining, ranked)

### P0 — distribution still absent
1. **No host, no adopters, SDKs unpublished.** Seeded registry and
   sandbox make the *absence* legible and the first session cheap;
   they do not create a single adopter. Publishing SDKs remains a
   Jing-account action; design-partner outreach remains gated on the
   hygiene decision. Nobody contacted.
2. **Gate A still NOT passed**: claims audit, security-review pass,
   hygiene decision, and CI-on-final-head remain. Two of five Gate A
   items closed this loop (vectors, ES256/RS256); known-issues
   published but its parent item (security review) unclaimed.
3. **ES256/RS256 verification uneven** (KNOWN-ISSUES #8): registry,
   adapters, gateway, servers still Ed25519-only — an ES256-only
   business cannot list or transact through adapters yet. Schema
   permitting what half the stack refuses is exactly the cycle-5
   trap, now documented and bounded rather than hidden.

### P1
4. Sandbox businesses are fictional, in-memory, loopback HTTP,
   simulated payments — a partner learns the contract, not their
   integration. SDK `execute()` fresh idempotency key per call is a
   partner trip-wire (documented in SANDBOX.md; consider SDK warning).
5. `known_adopters` is hand-maintained in seed.json — honest today,
   stale the day the first adopter lands unless updated with date.
6. Duplicate JSON keys pinned (last-wins), not rejected (KNOWN-ISSUES
   #9); strict-base64url tightening rejects previously schema-valid
   padded placeholders (intended, examples updated).

## Verification

Registry 85/85; sandbox 35/35 (~2.3s); canonical vectors 73/73
(3 implementations); signature vectors 17/17 (TS+Python); TS SDK
93/93; Python SDK 170/170; schemas 22/22; profiles 26/26; compiler
24/24; validator L4 31/31 vs reference + ES256/RS256 stub signature
checks pass. Full CI sweep re-run by coordinator (see parent report).

## Gates / verdict

Gate A–D unchanged: NOT passed. Loop 8 makes zero-adopters
*inspectable* (seeded-but-labelled registry, dated known-issues,
vector artifacts a stranger can run) and the partner first session
one command — MCP-funnel mechanics, honestly labelled. The cause
remains distribution: publish SDKs (Jing), hygiene decision, then
design partners / independent implementation. More same-author
surface without those is the failure mode.
