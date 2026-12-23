# Verified Registry — prototype

A registry where **listings are earned, never declared**. Submitting a
domain makes the registry fetch the business's signed discovery document,
verify domain control and signature, and run the *public* conformance
validator ([`conformance/validate.mjs`](../conformance/validate.mjs))
against the live endpoint. Only businesses currently passing are listed as
verified, at the level the validator actually achieved — a business's
self-declared `conformance_level` is recorded (`claimed_level`) but never
trusted.

This implements the registry design in
[spec/DISCOVERY-AND-VERIFICATION.md](../spec/DISCOVERY-AND-VERIFICATION.md)
§§2, 5, 8 and the registry rules in
[spec/TRUST-AND-IDENTITY.md](../spec/TRUST-AND-IDENTITY.md) §3. Draft 0.1,
**zero known adopters**, prototype — see "Honest limits" below. So the
registry is not a blank page, it is seeded with the authors' own
reference/demo implementations, labelled as exactly that and nothing more:
see "Seeded reference entries" below.

Zero dependencies: Node.js ≥ 18 builtins only.

## Run it

```bash
node server.mjs            # PORT=8790 by default
node test.mjs              # end-to-end test vs the reference business
```

Register a business and search:

```bash
curl -X POST localhost:8790/listings -d '{"domain":"business.example.com"}'
curl 'localhost:8790/listings?capability=appointment.reserve&level=L3'
curl localhost:8790/listings/business.example.com
curl localhost:8790/badge/business.example.com.svg
curl -X POST localhost:8790/reverify/business.example.com
curl localhost:8790/registry.json     # identity, signing key, honest counts
curl localhost:8790/reference         # seeded reference/demo entries (not listings)
curl 'localhost:8790/listings?status=reference&capability=product.order'
```

Configuration (environment): `PORT`, `HOST` (bind address, default
`127.0.0.1` loopback; `HOST=0.0.0.0` opts into network exposure),
`REGISTRY_ENVIRONMENT` (`test|production`; default `production` when
`NODE_ENV=production`, else `test` — production requires
`REGISTRY_STATE_FILE` + a persistent badge key and refuses
`REGISTRY_ALLOW_LOCAL`, failing startup naming whatever is missing),
`REGISTRY_STATE_FILE` (JSON listings store, atomic rewrite `0600`;
listings/badges survive restart; corrupt state fails startup; cycle 18:
single-writer exclusive lock file `<state>.lock` — a second process on
the same state file fails closed at startup, a dead owner's lock is
reclaimed, a live owner's lock is never stolen, and writes re-check
lock ownership),
`REGISTRY_TRUSTED_PROXIES` (comma-separated exact IPs/CIDRs; cycle 18:
only when the socket peer is a configured trusted proxy is
`X-Forwarded-For` honored for per-IP submit/reverify buckets, and only
its last entry; default none — XFF ignored, socket IP is the bucket;
cycle 20: per-IP buckets key IPv6 by /64 prefix, IPv4 exact, so
rotating host addresses inside one /64 cannot mint fresh verification
budgets — `/registry.json` limits declare `rate_limit_ip_bucket`),
`REGISTRY_DOMAIN`, `REGISTRY_KEY_ID`,
`REGISTRY_KEY_FILE` (persistent badge key, generated once `0600`; rotate
with `tools/rotate_key.mjs` — `/registry.json` publishes retiring+active),
`REGISTRY_PRIVATE_KEY_PEM` (KMS injection, overrides file),
`REGISTRY_TTL_MS` (badge validity, default 90 days),
`REGISTRY_ALLOW_LOCAL=1` (accept `http://127.0.0.1` `base_url` overrides —
**local development and tests only**; a production registry must leave
this off, see "Anti-spam" below),
`REGISTRY_SEED_FILE` (seed file path; default is the bundled
[`seed.json`](seed.json) beside `server.mjs`, `none` disables seeding),
`REGISTRY_ALLOW_PRODUCTION_PROBES` (comma-separated exact hosts the
operator allows mutating validator probes against despite a non-test
discovery declaration; default none — see "Test mode" below).
Programmatically, `createRegistry({ seedFile })` takes the same values
(`null` disables) or `createRegistry({ seedEntries })` injects entries
directly; both go through the same fail-closed validation.

## API

| Endpoint | Behaviour |
|----------|-----------|
| `POST /listings` `{domain}` | Verify + list. `201` new, `200` re-verified existing, `422` unverifiable (not listed), `400` malformed, `413` body over 16 KiB, `429` rate-limited / verification busy |
| `GET /listings?capability=&action_type=&level=&status=` | Search listings. Default `status=verified` only; `status=all` is all *listings* (seeds never mixed in); `status=reference` searches seeded reference entries instead (a `level` filter matches none — they have no verified level); unknown status → `400`. `level` is cumulative (L2 matches L2–L4). Alphabetical, always. Response `meta` carries the honest counts |
| `GET /listings/:domain` | Full listing record, or `404` (with a `reference_entries` hint if the domain exists only as a seed) |
| `GET /reference` | Seeded reference/demo entries + counts meta. Never verified listings |
| `GET /reference/:id` | One seeded entry, or `404` |
| `GET /badge/:domain.svg` | Dynamic badge: `Merchant Agent Protocol L4 verified` / `lapsed` / `suspended` / `reference only` (seeded domain, no badge issued) / `not listed` |
| `POST /reverify/:domain` | Re-run verification now; renews on pass, suspends on material failure; same rate limit + concurrency cap as submit (`429` changes no state) |
| `GET /registry.json` | Registry domain, validator version, badge TTL, signing keys, `counts` (verified/lapsed/suspended/reference/known adopters), `seeding` and `submission` info |

A listing record carries: domain, business names, discovery URL + hash,
signing key IDs, `claimed_level` vs validator-achieved `level`,
capabilities (id / action type / title) indexed for search, validator
version + passed/total + report hash + failing checks, `verified_at`,
`expires_at`, derived `status`, the signed `badge` statement, and a
`history` of listed / reverified / suspended events.

## Seeded reference entries (honest seeding)

An empty registry signals a dead ecosystem; a registry padded with fake
"verified" listings would spend the exact trust the badge exists to
certify. So [`seed.json`](seed.json) seeds the authors' own in-repo
implementations as **reference entries** — discoverable, runnable, and
explicitly *not* listings, adopters, or badge holders:

| Entry id | Kind | What it is |
|----------|------|------------|
| `reference-northwind` | `reference_business` | Northwind Studio, the TypeScript reference implementation (`reference/typescript`) |
| `maren-and-oak-seller` | `example_business` | Maren & Oak, the independent-seller example (`examples/independent-seller`) |
| `northwind-appointments` | `reference_business` | Northwind Studio appointments-profile server (`examples/appointments`); shares the fictional name/example domain with `reference-northwind` — a separate implementation, neither is listed |
| `hosted-gateway` | `gateway` | The multi-tenant hosted gateway prototype (`gateway`); infrastructure, not a business, so no domain/capabilities of its own, and its demo tenants are fictional |

The separation is structural, not a label someone can forget:

- Seeds live **outside the listings map**, keyed by entry `id`. Every entry
  is served with `status: "reference"`, `verified: false`,
  `adopter: false`, `real_business: false`, and `level` / `badge` /
  `verified_at` / `expires_at` / `badge_url` / `listing_url` all `null`.
  Local validator results (these implementations pass at L4 when run
  locally, per their READMEs) are recorded as a prose
  `local_conformance_note`, never encoded as a registry level.
- They appear **only** under `GET /reference[/:id]` and
  `GET /listings?status=reference`. Default search, `status=verified` and
  `status=all` exclude them; capability/level search over listings never
  returns them; `GET /listings/<seed-domain>` is `404 not_listed` with a
  hint pointing at the reference entry; the badge SVG for a seed-only
  domain says `reference only` in grey, with no level — **no badge is
  issued for a seed entry, ever**.
- Counts stay honest everywhere (`/registry.json`, search `meta`,
  `/reference` `meta`): `verified_listings` / `lapsed_listings` /
  `suspended_listings` are live listing states, `reference_entries` counts
  seeds, and `known_adopters: 0` with `known_adopters_as_of` is a **dated
  statement from the seed file**, never derived by counting listings or
  seeds. Submitting an example domain locally and earning a listing does
  not change it, and does not retro-verify the seed entry. When a first
  real adopter exists, update the count *and* its date in `seed.json`
  (or disable seeding) — a stale zero would be its own kind of lie.
- The loader is **fail-closed**: a seed entry claiming
  `status: "verified"`, `verified`/`adopter`/`real_business: true`, any
  `badge`/`level`/verification field, a real (non-`*.example.com`) domain,
  or a non-localhost URL is rejected at startup, as are duplicate ids and
  a missing explicitly-configured seed file. Seeding cannot become a back
  door around verification. `REGISTRY_SEED_FILE=none` (or
  `createRegistry({ seedFile: null })`) turns seeding off entirely; then
  `known_adopters` is `null` (not stated) rather than a borrowed claim.

### Submission path (how a real business gets listed)

Seeding is **not** a submission path: businesses must not be added to
`seed.json` by pull request — that file lists only the protocol authors'
in-repo reference/demo implementations. A real business earns a listing
the same way regardless of seeding:

1. Implement Merchant Agent Protocol (the [Core Profile](../spec/CORE-PROFILE.md) is the
   weekend-sized subset), or onboard to a hosted gateway, and serve a
   signed discovery document at
   `https://<your-domain>/.well-known/merchant-agent-protocol.json` whose
   `business.domain` is your domain.
2. Self-test with the public validator:
   `node conformance/validate.mjs https://<your-domain> --require L1`
   (the registry runs the same validator; the level you get is the level
   it achieves, never your self-declared `conformance_level`).
   **Test mode:** transactable levels (L3/L4) are earned only against a
   sandbox endpoint whose signed discovery declares
   `environment: "test"` — the validator refuses quote/approve/execute/
   cancel/dispute probes against production or undeclared endpoints (a
   quote may hold capacity/inventory, R4; only read-only
   discovery/capabilities checks run, capping the listing at L1), on
   submit and on every re-verification. A test endpoint must create no
   real bookings/charges and accept sandbox tokens
   (`tok_test_`/`tok_sandbox_`). Listings and signed badges record
   `environment`, `mutating_probes`, and `quote_probes`
   (`"ran"`/`"refused"`) so a badge never implies transactability that
   was not exercised. The badge SVG surfaces the environment in the
   image itself (`L4 verified (test)`), and the signed badge binds the
   semantic discovery hash (canonical discovery minus
   `signature`/`updated_at`), `merchant_agent_protocol_version`,
   `protocol_versions`, and the validator's `abuse_policy` summary —
   absent/invalid/unsupported abuse tiers cap the level at L3. The
   registry cross-checks the validator report's discovery hash/version
   against the discovery it fetched; a mismatch is refused, never
   badged. The only override is operator configuration
   (`REGISTRY_ALLOW_PRODUCTION_PROBES=<exact-host>[,...]`, loudly
   logged); submitters cannot supply it via the API.
3. Submit: `curl -X POST <registry>/listings -d '{"domain":"<your-domain>"}'`
   — `201` with the listing and signed badge on pass, `422` with the
   reason and no listing on failure.
4. Re-prove before the badge expires (`POST /reverify/<your-domain>`, or
   resubmit); past expiry the listing lapses out of verified search, and a
   material re-test failure suspends it with the reason on record.

The same path is machine-readable in `/registry.json` under `submission`.

## Design

**Verified-only listings.** There is no way to be listed without a live
endpoint passing the validator from the registry's vantage point (seeded
reference entries are not listings — see above). An
unverifiable submission is rejected with the reason
(`identity.domain_mismatch`, `discovery_signature_invalid`,
`conformance_failed`, `discovery_unreachable`) and leaves no listing.
Search defaults to currently-verified businesses; lapsed/suspended records
remain visible under `?status=` for transparency, never mixed into
verified results.

**Anti-spam is structural, not editorial** (the MCP registry's spam
problem is the cautionary tale): listing requires domain control (signed
discovery document whose `business.domain` matches the submitted domain),
a live conforming endpoint, and periodic re-test. Submit and reverify
share one verification budget (10 attempts/hour per IP+domain pair,
30/hour per IP across all domains, and 30/hour per domain across all
IPs — rotating domains or addresses does not multiply the allowance;
at most 4 verifications in flight registry-wide and 1 per domain;
rate-limit state expires with its window). Request bodies are capped at 16 KiB, business
responses at 256 KiB, validator output at 1 MiB, and listing fields
(names, profiles, action types, signing-key IDs, capability index,
history) are count/length-bounded. Redirects are never followed — by the
registry or by the validator it spawns — so a submitted domain cannot
bounce verification to another origin. `base_url` overrides must be
`https://<domain>` — anything else would let a submitter list someone
else's domain or point the registry at internal services (SSRF); the
localhost exception exists only behind `REGISTRY_ALLOW_LOCAL=1` for
development against the reference server. **SSRF guard (R2):**
discovery/capabilities fetches resolve DNS in the registry, refuse if
any answer is non-public (private/loopback/link-local/metadata/mixed
rebinding answers are never connected to), and pin the connection to
the validated addresses with SNI/certificate verification against the
submitted domain, re-validating per fetch (`identity/guarded-fetch.mjs`;
the validator subprocess applies the same guard independently).
`base_url` must be a bare `https://<domain>` origin on port 443. The
loopback development mode still requires loopback-only DNS answers.

**Badges expire; claims decay unless re-proven.** A badge is a signed
statement `{registry, domain, level, environment, mutating_probes,
quote_probes, profiles, discovery_hash,
merchant_agent_protocol_version, protocol_versions, abuse_policy,
validator_version, verified_at, expires_at, report_hash}` (Ed25519,
canonical JSON per
[spec/CANONICALIZATION.md](../spec/CANONICALIZATION.md)), valid **90 days**
by default. Past `expires_at` the listing is automatically `lapsed`: the
badge statement is withdrawn from the record, the SVG stops claiming
verification, and verified search excludes it. A static badge image proves
nothing — personal agents must check the live record and the badge
signature against the key published at `/registry.json`.

**Re-verification and suspension.** `POST /reverify/:domain` re-runs the
full pipeline (discovery signature + validator). Pass → renewed
`verified_at`/`expires_at`, history appended, any transient-failure
streak cleared. **Transient failures do not suspend** (cycle 20):
`discovery_unreachable`, `validator_error`, and `conformance_failed`
mark the listing degraded (`reverification` streak, grace deadline,
exponential backoff — default 24h grace, 15m→6h backoff;
`REGISTRY_REVERIFY_TRANSIENT_GRACE_MS` /
`REGISTRY_REVERIFY_BACKOFF_BASE_MS`), the badge stands until its own
expiry (expiry is never extended by a failure), the SVG shows
`reverify degraded`, and reverify inside backoff returns
`429 reverify_backoff` without running the validator or counting
toward suspension. Only a transient failure still present past the
grace window suspends. Material signed-document failures (domain
mismatch, broken discovery signature, oversized identity fields,
validator/discovery mismatch) still suspend immediately with the
reason recorded in the listing history as a public incident note, per
DISCOVERY-AND-VERIFICATION §8. This is what makes unauthenticated
reverify safe to expose: anyone may trigger re-proof, but timing it
into a brief outage cannot suspend a listing. A production registry additionally
re-runs automatically before expiry and spot-checks on key rotation,
complaint, or random sampling; this prototype exposes the mechanism and
leaves scheduling to the operator.

**No pay-to-rank.** Search order is deterministic alphabetical by domain.
There is no paid placement, and nothing a business pays (in a future
funded registry) may alter `level`, `status`, or ordering in any surface
labelled trust or conformance (TRUST-AND-IDENTITY §3).

**Plural registries.** This is *a* registry, not *the* registry. Anyone
can run one; personal agents choose which registries to trust, and must
always support direct discovery (`/.well-known/merchant-agent-protocol.json`)
without any registry — no registry may be the only path to being
transactable. Registry identity is a domain + signing key published at
`/registry.json`, the same trust shape as a business, so badge statements
verify offline and a registry that quietly rewrites history can be caught
against archived signed badges. Cross-registry federation (signed,
timestamped index snapshots; ARD/AI Catalog entry export) is designed for
in the spec and deliberately not built here.

**What verification does not claim.** Conformance proves protocol
behaviour — signed quotes honoured, approvals bound, idempotent execute,
signed receipts — not business quality, solvency, or honesty outside the
protocol surface. The registry says so in its own `/registry.json`.

## Honest limits (prototype)

- **Listings store.** In-memory by default (test/dev); with
  `REGISTRY_STATE_FILE` listings persist to a JSON file (atomic rewrite,
  `0600`, corrupt state fails startup, single-writer lock file) and
  production refuses to start without it. Multi-process scale-out still
  needs a real database; the lock makes the single-process limit
  fail-closed instead of last-writer-wins. Still no database, signed snapshot export, or transparency
  log — production at scale needs durable storage plus the append-only
  claim log TRUST-AND-IDENTITY §7 recommends.
- **Registry key.** Ephemeral per process unless `REGISTRY_KEY_FILE` /
  `REGISTRY_PRIVATE_KEY_PEM` (or an injected keypair) is configured;
  production refuses an ephemeral badge key. Rotation history is
  published at `/registry.json` when a key file carries it.
- **Validator runs against the live endpoint**, which books and cancels a
  real (test) transaction — businesses need the declared test mode /
  sandbox capability DISCOVERY-AND-VERIFICATION §7 requires. The registry
  spawns `conformance/validate.mjs` as a subprocess with a timeout; it
  shares no code with the business being checked.
- **No attestation tiers beyond conformance.** Legal-entity / licence /
  insurance attestation (tiers T2/T3, TRUST-AND-IDENTITY.md §2) and
  reputation aggregates are spec'd but not implemented; this registry
  issues conformance claims only (the evidence for tier T4). Listing
  `level` is the validator-achieved conformance level L1–L4, never a tier.
- **No auth on submit/reverify** beyond rate limiting — acceptable because
  both operations only ever *re-prove* a public claim and transient
  reverify failures cannot suspend inside the grace window (cycle 20),
  but a production registry should authenticate operators for
  suspension appeals.
- Capability endpoint paths are mapped onto the submitted origin (the same
  rule the validator uses), so a discovery document cannot redirect the
  registry's fetches to arbitrary hosts.
- **Seeds are authors' examples, not evidence of adoption.** Their
  `local_conformance_note`s repeat the implementations' own local
  validator results; this registry has not verified a live deployment of
  any of them, their example domains are not hosted businesses to transact
  with, and `known_adopters` is only as current as its `as_of` date in
  `seed.json` — it is maintained by hand, not measured.
