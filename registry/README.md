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
zero adopters, prototype — see "Honest limits" below.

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
curl localhost:8790/registry.json     # registry identity + signing key
```

Configuration (environment): `PORT`, `REGISTRY_DOMAIN`, `REGISTRY_KEY_ID`,
`REGISTRY_KEY_FILE` (persistent badge key, generated once `0600`; rotate
with `tools/rotate_key.mjs` — `/registry.json` publishes retiring+active),
`REGISTRY_PRIVATE_KEY_PEM` (KMS injection, overrides file),
`REGISTRY_TTL_MS` (badge validity, default 90 days),
`REGISTRY_ALLOW_LOCAL=1` (accept `http://127.0.0.1` `base_url` overrides —
**local development and tests only**; a production registry must leave
this off, see "Anti-spam" below).

## API

| Endpoint | Behaviour |
|----------|-----------|
| `POST /listings` `{domain}` | Verify + list. `201` new, `200` re-verified existing, `422` unverifiable (not listed), `400` malformed, `413` body over 16 KiB, `429` rate-limited / verification busy |
| `GET /listings?capability=&action_type=&level=&status=` | Search. Default `status=verified` only; `level` is cumulative (L2 matches L2–L4). Alphabetical by domain, always |
| `GET /listings/:domain` | Full listing record, or `404` |
| `GET /badge/:domain.svg` | Dynamic badge: `BAP L4 verified` / `lapsed` / `suspended` / `not listed` |
| `POST /reverify/:domain` | Re-run verification now; renews on pass, suspends on material failure; same rate limit + concurrency cap as submit (`429` changes no state) |
| `GET /registry.json` | Registry domain, validator version, badge TTL, signing keys |

A listing record carries: domain, business names, discovery URL + hash,
signing key IDs, `claimed_level` vs validator-achieved `level`,
capabilities (id / action type / title) indexed for search, validator
version + passed/total + report hash + failing checks, `verified_at`,
`expires_at`, derived `status`, the signed `badge` statement, and a
`history` of listed / reverified / suspended events.

## Design

**Verified-only listings.** There is no way to be listed without a live
endpoint passing the validator from the registry's vantage point. An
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
share one verification budget (10 attempts/hour/IP/domain, at most 4
verifications in flight registry-wide and 1 per domain; rate-limit state
expires with its window). Request bodies are capped at 16 KiB, business
responses at 256 KiB, validator output at 1 MiB, and listing fields
(names, profiles, action types, signing-key IDs, capability index,
history) are count/length-bounded. Redirects are never followed — by the
registry or by the validator it spawns — so a submitted domain cannot
bounce verification to another origin. `base_url` overrides must be
`https://<domain>` — anything else would let a submitter list someone
else's domain or point the registry at internal services (SSRF); the
localhost exception exists only behind `REGISTRY_ALLOW_LOCAL=1` for
development against the reference server.

**Badges expire; claims decay unless re-proven.** A badge is a signed
statement `{registry, domain, level, profiles, validator_version,
verified_at, expires_at, report_hash}` (Ed25519, canonical JSON per
[spec/CANONICALIZATION.md](../spec/CANONICALIZATION.md)), valid **90 days**
by default. Past `expires_at` the listing is automatically `lapsed`: the
badge statement is withdrawn from the record, the SVG stops claiming
verification, and verified search excludes it. A static badge image proves
nothing — personal agents must check the live record and the badge
signature against the key published at `/registry.json`.

**Re-verification and suspension.** `POST /reverify/:domain` re-runs the
full pipeline (discovery signature + validator). Pass → renewed
`verified_at`/`expires_at`, history appended. Material failure (endpoint
gone, signature broken, conformance lost) → immediate `suspended` status
with the reason recorded in the listing history as a public incident note,
per DISCOVERY-AND-VERIFICATION §8. A production registry additionally
re-runs automatically before expiry and spot-checks on key rotation,
complaint, or random sampling; this prototype exposes the mechanism and
leaves scheduling to the operator.

**No pay-to-rank.** Search order is deterministic alphabetical by domain.
There is no paid placement, and nothing a business pays (in a future
funded registry) may alter `level`, `status`, or ordering in any surface
labelled trust or conformance (TRUST-AND-IDENTITY §3).

**Plural registries.** This is *a* registry, not *the* registry. Anyone
can run one; personal agents choose which registries to trust, and must
always support direct discovery (`/.well-known/business-agent.json`)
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

- **In-memory store.** Listings vanish on restart; there is no database,
  no signed snapshot export, no transparency log. Production needs
  durable storage plus the append-only claim log TRUST-AND-IDENTITY §7
  recommends.
- **Ephemeral registry key.** A fresh Ed25519 keypair per process unless
  injected (`createRegistry({ keyPair })`). Production must persist and
  rotate keys like a business does, publishing history.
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
  both operations only ever *re-prove* a public claim, but a production
  registry should authenticate operators for suspension appeals.
- Capability endpoint paths are mapped onto the submitted origin (the same
  rule the validator uses), so a discovery document cannot redirect the
  registry's fetches to arbitrary hosts.
