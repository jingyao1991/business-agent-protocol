# identity/ — live identity resolution (CIMD + Web Bot Auth)

`resolver.mjs` is a zero-dependency Node ≥ 20 module that resolves a
platform/agent identity to its current signing keys, live, from one of two
discovery documents:

1. **CIMD** (Client ID Metadata Document) — the `client_id` *is* an https
   URL; the document there names a `jwks_uri` on the same host.
2. **Web Bot Auth** — a JWKS published at
   `https://<domain>/.well-known/http-message-signatures-directory`, plus
   verification of RFC 9421 HTTP Message Signatures against it.

Both return keys in this protocol's signing-key shape:
`{key_id, algorithm, public_key, status, valid_from?, valid_until?}` with
`algorithm ∈ {Ed25519, ES256, RS256}` and `public_key` strict unpadded
base64url (Ed25519: 32 raw bytes; ES256/RS256: DER SubjectPublicKeyInfo).

There is **no live deployment evidence** behind this module yet: it is
implemented and unit-tested against faked DNS/transport only. No real CIMD
document or Web Bot Auth directory has been fetched with it, and no adopter
depends on it. Treat interoperability claims accordingly.

## Usage

```js
import {
  createIdentityResolver,
  resolveCimd,
  resolveWebBotAuthDirectory,
  verifyWebBotAuthRequest,
} from './identity/resolver.mjs';

// Module-level functions share one process-wide cache + in-memory pins.
// Prefer an explicit instance in multi-tenant or test code so cache and
// pins cannot leak between trust contexts.
const resolver = createIdentityResolver({
  pinFile: '/var/lib/my-agent/identity-pins.json', // or pinStore, see below
});

const platform = await resolver.resolveCimd('https://platform.example/client.json');
// {
//   platform_domain: 'platform.example',
//   client_id: 'https://platform.example/client.json',
//   keys: [{ key_id, algorithm, public_key, status, ... }],
//   source: 'live' | 'cache' | 'pin-stale',
//   fetched_at: '2026-12-20T12:00:00.000Z',
// }

const directory = await resolver.resolveWebBotAuthDirectory('bot.example');
// { platform_domain: 'bot.example', client_id: '<directory URL>',
//   directory_url, keys, source, fetched_at }

const result = await verifyWebBotAuthRequest(
  { method, url, headers, body },   // headers: object | Map | [name, value][]
  resolver,                          // or resolver.verifyWebBotAuthRequest(req, opts)
);
// { valid: true, domain, key_id, algorithm, created, expires, nonce,
//   covered_components, directory_source }  — or throws with .code

// Operator re-pin after a continuity_broken (out-of-band verified):
await resolver.repin('cimd:https://platform.example/client.json');
await resolver.repin('wba:bot.example'); // or repinCimd(url) / repinWebBotAuth(domain)
```

All failures throw `ResolverError` (an `Error`) with a stable string
`.code`: `invalid_url`, `invalid_domain`, `ssrf_blocked`,
`dns_resolution_failed`, `fetch_timeout`, `fetch_failed`,
`redirect_rejected`, `http_error` (with `.status`), `response_too_large`,
`invalid_content_type`, `invalid_content_encoding`, `invalid_json`,
`duplicate_keys` (duplicate JSON object keys in a fetched identity
document, rejected before any signature/continuity check),
`invalid_cimd`, `client_id_mismatch`, `jwks_uri_host_mismatch`,
`invalid_jwks`, `duplicate_kid`, `no_usable_keys`, `private_key_material`,
`continuity_broken`, `pin_store_error`, `invalid_options`,
`invalid_request`, `invalid_headers`, `duplicate_header`,
`missing_signature`, `invalid_signature_input`, `unsupported_algorithm`,
`unsupported_component`, `missing_component`, `expired_signature`,
`signature_not_yet_valid`, `content_digest_required`,
`invalid_content_digest`, `content_digest_mismatch`, `unknown_key`,
`key_algorithm_mismatch`, `key_not_valid`, `signature_invalid`,
`signature_replay`.

### Options (per instance and/or per call)

| Option | Default | Meaning |
|---|---|---|
| `pinStore` | — | `{load(id), save(id, pin)}`, sync or async. Operator-owned storage. |
| `pinFile` | — | JSON pin file, written atomically (temp + rename), mode `0600`. |
| `pin` | `true` | `false` disables continuity pinning and stale fallback. |
| `forceRepin` | `false` | Per call: bypass the continuity overlap check once (operator re-pin after out-of-band verification). Also bypasses cache/negative-cache reads. |
| `maxStaleMs` | 24h | Max pin age for `pin-stale` fallback; `0` disables it. |
| `timeoutMs` | 5000 | Per-fetch timeout (each document). |
| `maxBytes` | 65536 | Response body cap (clamped to ≤ 1 MiB). |
| `cache` | instance cache | `false` disables cache reads/writes; a `Map` supplies a shared cache store. |
| `maxCacheEntries` | 256 | LRU bound (positive + negative entries). |
| `negativeCacheMs` | 60000 | How long a failure is answered from cache. |
| `clockSkewSeconds` | 60 | WBA verify: allowed `created` futurity / expiry skew. |
| `domain` / `agentDomain` | — | WBA verify: expected signer domain. |
| `dnsLookup` | system | Injectable: `async (hostname) => [{address, family}]` (all records). |
| `transport` | pinned https | Injectable, see contract below. |
| `now` | `Date.now` | Injectable clock returning ms or a `Date`. |

Injectable transport contract (tests, proxies):

```js
transport(urlString, { addresses, timeoutMs, maxBytes, headers })
  => Promise<{ status, headers, body /* string | Buffer | Uint8Array */ }>
```

An injected transport **must** connect only to the supplied validated
`addresses` and verify TLS against the URL hostname, or the SSRF
guarantees below lapse. Production code should use the default transport.

## Security model

### Guarded fetch (both mechanisms)

- https only, port 443 only; no embedded credentials; no fragment;
  hostname must be a
  fully-qualified DNS name (CIMD also accepts a *public* IP literal;
  private/loopback/etc. literals are refused before any network I/O).
- DNS is resolved up front (all A/AAAA records). **Every** answer must be
  globally routable unicast; one private, loopback, link-local, CGNAT,
  multicast, reserved, documentation, benchmarking, ULA, or
  IPv4-mapped/NAT64-embedded-private answer poisons the whole set.
- The default transport pins the TCP connection to exactly those validated
  addresses via a custom `lookup`, with `agent: false` (no pooled
  connection reuse), while SNI (`servername`) and certificate validation
  still use the hostname, TLS ≥ 1.2. There is therefore **no
  check-then-connect TOCTOU window** for DNS rebinding to exploit: the
  address checked is the address connected to, and the certificate must
  still be valid for the name.
- Redirects are never followed (any 3xx is `redirect_rejected`), so a
  document cannot bounce the fetcher to an internal or third-party URL.
- 5s timeout, 64 KiB body cap (enforced while streaming and on the final
  body), JSON content-type required (`application/json` or `*+json`),
  non-identity content-encoding refused.
- CIMD: the document's `client_id` must equal the requested URL **exactly**
  (byte for byte), and `jwks_uri` must be https on the **same hostname**.
- JWKS: `kid` optional (absent ⇒ `key_id` is the RFC 7638 thumbprint)
  and unique when present (duplicates reject the document);
  `use` must be `sig` and `key_ops` must include `verify` when present;
  OKP Ed25519, EC P-256, and RSA ≥ 2048-bit keys are converted, other
  types/curves are skipped, and a set with no usable key is rejected.
  Private-key parameters (`d`, `p`, `q`, …) anywhere in the set reject the
  whole document. `exp`/`nbf` become `valid_until`/`valid_from` and drive
  `status` (`pending` / `active` / `retired`); the Merchant Agent Protocol extensions
  `status: "revoked"` / `revoked: true` / `revoked_at` mark a key
  `revoked`.

### Caching

Positive TTL comes from `Cache-Control: max-age`, clamped to **[5m, 24h]**
(default 1h when absent; CIMD takes the min of the two documents).
`no-store`/`no-cache` are honoured with TTL 0 despite the 5m floor.
Failures are negative-cached for 60s. Concurrent resolves of one identity
are single-flighted. The cache is LRU-bounded (256 entries).

### Continuity pinning (TOFU) and stale fallback

The first successful key set for an identity is pinned by fingerprint
(`sha256("algorithm:public_key")`, hex). A later **live** fetch must
overlap the pin by at least one fingerprint — the normal rotation pattern
`A → A+B → B` — or it fails with `continuity_broken`, the pin is left
untouched, and there is **no** stale fallback for that error. Wholesale
key replacement (compromise, hostile takeover of the document, or a
botched rotation) is thus a loud failure, not a silent trust change. An
operator who has verified a legitimate wholesale rotation out of band
re-pins once with `resolver.repin('cimd:<url>')` / `repin('wba:<domain>')`
(equivalently a per-call `{forceRepin: true}`), which fetches fresh —
bypassing cache and negative cache — and pins as served.

On a **transient** fetch failure only (DNS failure, timeout, transport
error, HTTP 429/5xx), if a pin exists and is younger than `maxStaleMs`
(default 24h), the pinned keys are returned with `source: 'pin-stale'`
and the original `fetched_at`, so callers can see and log the staleness.
Authoritative-looking failures — redirect, private DNS, identity
mismatch, invalid document, other 4xx — never fall back: serving the pin
would mask a takeover signal. **Revoked keys are stripped from the stale
set** (never resurrected); if that empties it, the fetch error stands.
Stale results are not cached; the next call retries live.

Pin storage is the operator's responsibility:

- Default: in-memory per resolver instance (process lifetime only —
  continuity resets on restart).
- `pinFile`: JSON `{version: 1, pins: {...}}`, atomic replace, `0600`,
  parent directory created `0700`. A corrupt or unrecognised pin file
  fails closed (`pin_store_error`) rather than silently resetting pins.
  In-process writes are serialised; **cross-process** writers to the same
  file can still race (last writer wins) — use `pinStore` with a
  transactional backend if multiple processes share pins.
- `pinStore`: your `load`/`save`; make `save` durable and atomic if
  continuity must survive crashes. Pins contain only public keys and
  fingerprints, but treat the store as integrity-critical: whoever can
  rewrite pins can redefine trust.

### Revocation caveat (read this)

Caching, negative caching, and stale fallback all **delay revocation**.
A key removed or revoked at the source may remain acceptable here until
the cache TTL expires (up to 24h if the source asks for it), and during an
outage a `pin-stale` result may serve a key revoked at the source after
the last good fetch, for up to `maxStaleMs` (a key already known revoked
at pin time is stripped, never served stale). Continuity pinning detects
*replacement*, not revocation: a set that keeps one old key and drops a
compromised one passes the overlap check (correctly — that is rotation),
so revocation is only as fresh as the last live fetch. If your threat
model needs faster revocation, cap exposure operationally: set
`maxStaleMs: 0`, treat `source: 'pin-stale'` as reject-or-step-up, and
note the resolver deliberately does not let a source extend its own TTL
beyond 24h or shrink it below 5m.

### Web Bot Auth verification profile

- Single signature label in `Signature-Input`/`Signature`; labels must
  match. Covered components must include `@method` and `@authority` or
  `@target-uri`; duplicates are rejected.
- Parameters `created`, `expires`, `keyid`, `alg` are required; `tag`
  (must be `web-bot-auth` when present) and `nonce` are recognised;
  unknown or duplicate parameters are rejected. `alg` must be `ed25519`
  or `es256-p256-sha256`. Lifetime `expires - created` ≤ 5 minutes;
  `created` may not be more than `clockSkewSeconds` (60s) in the future.
  A `nonce`, when present, is single-use per (domain, keyid) on the
  resolver instance: replays are rejected with `signature_replay`.
- Supported covered components: `@method`, `@authority`, `@target-uri`,
  `@scheme`, `@request-target`, `@path`, `@query`,
  `@query-param;name="..."`, and plain header field names (lowercase).
  Component parameters other than `@query-param`'s `name` (e.g. `;req`,
  `;sf`, `;bs`) are rejected rather than approximated. Duplicate headers
  are rejected. Header values are canonicalised by trimming OWS and
  collapsing internal whitespace runs.
- **Content-Digest is enforced**: a request with a non-empty body must
  cover `content-digest`, and the header must carry a `sha-256` entry
  matching the body (verified whenever the header is present and a body
  was supplied). Unsigned bodies are not accepted.
- Signer domain resolution order: `opts.domain`/`agentDomain`, then the
  `Signature-Agent` header (quoted https URL; must match `opts.domain`
  when both are given, and must be a covered component when present),
  then the request authority (same-domain deployments). Prefer setting `domain` explicitly or requiring
  `Signature-Agent` in your own layer if same-domain fallback is not
  intended.
- `keyid` matches either the directory key's `kid` or its RFC 7638 JWK
  thumbprint. The key's algorithm must match `alg`, its status must be
  `active`, and `created` must fall inside its validity window.
- ES256 signatures are JOSE raw `R||S` (64 bytes, `ieee-p1363`); DER
  signatures are rejected, never transcoded. RSA directory keys are
  returned by directory resolution but cannot verify WBA signatures
  (`alg` allowlist).

## Limits

- No live deployment evidence (see top). Interop with real CIMD issuers
  and Web Bot Auth signers — header serialisation quirks, directory
  shapes, `Signature-Agent` forms — is unproven.
- The signature-base reconstruction assumes the signer used canonical
  structured-fields serialisation (parameter order is preserved from the
  header; whitespace is normalised). Exotic-but-legal serialisations
  (e.g. component parameters, dictionary-member components, `@status`,
  trailer components) are rejected, not verified.
- `@query-param` uses `URLSearchParams` decoding and rejects repeated
  parameters; percent-encoding edge cases may differ from a signer's
  RFC 9421 implementation.
- DNS validation uses the system resolver's answers; a hostile or
  split-horizon resolver can still deny service (answers judged
  non-public are refused), and DNSSEC is neither required nor checked.
  TLS certificate validation is the authenticity anchor.
- Cache and in-memory pins are per-process; a fleet of resolvers can
  briefly disagree during rotation, and each process TOFU-pins
  independently unless pins are shared via `pinStore`/`pinFile`.
- `fetched_at`/`source` are the only freshness signals returned; callers
  that need a hard freshness bound must enforce it themselves.

## Tests

```
node identity/resolver.test.mjs
```

No network: DNS and transport are faked, and cache/negative-cache/
single-flight behaviour is asserted by transport call counts. Covers CIMD
happy path (Ed25519+ES256+RS256), `client_id` mismatch, cross-host
`jwks_uri`, private/mixed/mapped-private DNS, redirect, oversize,
content-type, duplicate `kid`, cache hit/TTL clamp, negative cache,
single-flight, continuity break, rotation overlap, stale fallback
(incl. revoked-key stripping and no fallback on authoritative failure),
`forceRepin`/`repin()`, pin-file persistence/permissions, kid-less keys,
and Web Bot Auth directory + verify (Ed25519 and ES256/thumbprint),
tampered method, expiry/lifetime/future-`created`, wrong `keyid`,
content-digest mismatch/omission, and nonce replay.

## `guarded-fetch.mjs` — shared SSRF-guarded fetch (R2)

`guardedFetch(url, opts)` is the reusable form of the resolver's guarded
fetch for counterparty-chosen URLs (today: the registry's
discovery/capabilities fetches for submitted domains). Same pattern as
above and `gateway/outbound.mjs`: resolve DNS ourselves, every answer
must be acceptable (one private answer poisons the set), pin the
connection to the validated addresses (custom `lookup`, `agent: false`,
SNI/certificate against the hostname), re-validate on every call so
rebinding between calls is refused, never follow redirects, byte-cap
the body (decompressed size included), one deadline. Modes: `"public"`
(default; https:443, FQDN/public literal, all answers globally
routable per `resolver.mjs` `isPublicIp`), `"loopback"` (local dev;
host and every answer must be loopback), `"private-operator"` (explicit
operator opt-in for staging/LAN targets they named — never for
submitter-chosen URLs). Injectable `dnsLookup`/`transport` for tests
(same must-connect-only-to-`addresses` contract as the resolver).
The conformance validator carries an independent copy of this policy so
it stays a single self-contained file. Tests:
`node identity/guarded-fetch.test.mjs` (mock-DNS private/mixed/
rebinding, pinned-transport proof).
