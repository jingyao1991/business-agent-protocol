> **Rename note (2026-12-20):** this historical review predates the
> rename to **Merchant Agent Protocol** (briefly "Counterbound", 2026-12-20/21) and uses the former name "Business Agent
> Protocol (BAP)" as written at the time. See `docs/RENAME.md`.

# Adversarial review — cycle 13 (loop 13: live identity + verifier parity)

Date: 2026-12-20. No push/contact/publish (parent handles push).
Scope per basis v2 loop 13: live CIMD/Web Bot Auth, ES256/RS256
parity, error-code registry. Duplicate-key rejection and validator
test-mode from the same basis line were **not** done this loop and
remain open (KNOWN-ISSUES #9, #7).

## Shipped

**Live identity resolver** (`identity/resolver.mjs`, zero-dep):
CIMD fetch (client_id exact-match, `jwks_uri` same-host https) and
Web Bot Auth directory (`/.well-known/http-message-signatures-directory`)
+ RFC 9421 request verification (covered `@method` + authority/target,
created/expires ≤5 min, keyid = kid or RFC 7638 thumbprint,
content-digest enforced when body present, unknown components/params
refused). SSRF containment: https only, no credentials/fragment,
DNS-all-records rejection of private/reserved/loopback/link-local/
CGNAT/documentation/IPv4-mapped ranges, validated-IP pinning via
custom lookup with SNI + certificate validation (closes the
DNS-rebinding TOCTOU loop 11 flagged for the PAP fetch), no redirects,
64 KiB / timeout caps, JSON content-type required. Cache: TTL clamped
60s–24h from Cache-Control, negative cache, single-flight, bounded.
Continuity pinning: first-seen fingerprints pinned (memory or 0600
file), rotation requires overlap with a pinned key, total replacement
fails closed (`continuity_broken`, no stale fallback), fetch failure
falls back to pins ≤24h marked `pin-stale`, operator `forceRepin`
only after out-of-band verification. JWK→BAP key conversion for
Ed25519/ES256/RS256 (RSA ≥2048). **34/34** tests, faked DNS/transport.
Snapshot bridge `tools/refresh_trusted_platforms.mjs` refreshes the
pinned `BAP_TRUSTED_PLATFORMS_FILE` the synchronous reference/gateway
signer-authority check consumes; any failure aborts without touching
the old snapshot.

**Verifier parity** (`identity/verify.mjs`): one strict verifier
(CANONICALIZATION §2.1: strict unpadded base64url, ES256 SPKI P-256
JOSE R||S with DER rejected, RS256 SPKI RSA ≥2048 PKCS1v15 with PSS
rejected, exactly-one key_id, live/archival status policy) wired into
registry, gateway, MCP adapter, A2A adapter, replacing four
Ed25519-only copies. Gateway signer-authority now accepts
Ed25519/ES256/RS256 signer+resolved keys (must match each other and
the signature); agent-key schema gating unchanged (Ed25519-only 0.1).
**73/73** parity tests incl. registry integration: ES256 and RS256
discovery documents earn verified listings; algorithm-mismatched and
missing-status signers refused. Existing suites green: registry
85/85, gateway 43+44+84, MCP 35+57, A2A 58.

**Error-code registry**: `spec/error-registry.json` (197 active codes,
category/http/retryable/meaning/sources) + normative
`spec/ERROR-REGISTRY.md` (registration process, never reuse,
unknown-code client behavior by category, vendor codes must not use
`bap.*`) + CI checker `tools/check_error_registry.mjs` scanning
code+spec (1,282 occurrences, 225 files, 0 errors) with 23/23 checker
tests. `dispute` added as ninth error category conforming the
pre-existing `bap.dispute.evidence_incomplete` wire code (schema,
registry, checker, payments mock); transient
payment-category construction of that code removed;
payment-hardening 25/25. KNOWN-ISSUES #12 closed; #4/#8 narrowed.

CI wired: resolver, verifier parity, error-registry steps added.

## Adversarial findings / limits (ranked)

- P0 unchanged: zero adopters/unaffiliated implementations, no host,
  SDKs unpublished, payments simulated, nobody contacted. Loop 13
  closes Gate B *technical* items; it does not move proof tier.
- P1: resolver has **zero live evidence** — no real CIMD or Web Bot
  Auth document has ever been fetched with it; interop with real
  platform documents (key encodings, Cache-Control practice, directory
  shape variance) is asserted from specs, not observed. First real
  fetch is a deployment event, not a code event.
- P1: reference/example servers + PAP adapter still verify Ed25519
  only; agent/principal keys Ed25519-only by schema. Parity is
  registry/gateway/MCP/A2A, not universal (KNOWN-ISSUES #8 residual).
- P1: stale-pin fallback trades revocation freshness for availability
  (≤24h): a key revoked at the platform can verify from pins during
  an outage window. Documented, bounded, but a policy choice a design
  partner must consciously accept; `maxStaleMs: 0` disables it.
- P1: error alias clusters (cross-origin ×3, malformed-JSON ×2,
  too-large ×3, approval-reuse ×4, slot ×5…) are now *registered as
  emitted*, not converged. Registry makes the mess machine-visible;
  convergence is a 0.2 breaking-change decision. Pre-taxonomy
  `approval.*`/`identity.*` shorthand and registry bare `{error}`
  strings remain legacy-nonconforming.
- P2: components now import `identity/verify.mjs` across directories;
  standalone copying must include it (documented trade-off, same as
  gateway's existing `tools/` dependency).
- Not done from basis loop-13 line: duplicate-JSON-key rejection
  (#9), validator test-mode mandate (#7). Both carried forward.

## Gates / verdict

Gates A–D still NOT passed. Gate B technical blockers narrowed to:
external proof, reference/PAP parity residual, duplicate-key
rejection, live-fetch evidence. Next unit remains human: SDK publish
(Jing accounts) or Jing-approved reviewer/partner outreach (loop 14);
another in-repo loop should target the carried-forward items only if
distribution stays blocked.
