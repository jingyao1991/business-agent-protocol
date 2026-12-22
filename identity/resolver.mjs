// identity/resolver.mjs — zero-dependency Node (>=20) identity resolver.
//
// Two discovery mechanisms, one guarded fetch pipeline:
//
//   1. CIMD (Client ID Metadata Document): resolveCimd(clientIdUrl, opts)
//      Fetches the https URL that *is* the client_id, requires the document's
//      client_id to match the requested URL exactly, then fetches its
//      jwks_uri (same hostname only) and converts the JWKS to this protocol's
//      signing-key shape {key_id, algorithm, public_key, status, ...} where
//      algorithm is Ed25519 | ES256 | RS256 and public_key is strict
//      unpadded base64url (Ed25519: 32 raw bytes; ES256/RS256: DER SPKI).
//
//   2. Web Bot Auth: resolveWebBotAuthDirectory(domain, opts) fetches
//      https://<domain>/.well-known/http-message-signatures-directory as a
//      JWKS; verifyWebBotAuthRequest(request, opts) verifies an RFC 9421
//      HTTP Message Signature (ed25519 / es256-p256-sha256) against it.
//
// Every outbound fetch goes through the same SSRF guard: https only, no
// credentials/fragment, DNS answers validated as globally routable, and the
// default transport pins the TCP connection to the validated addresses while
// keeping SNI + certificate validation against the hostname (no TOCTOU /
// DNS-rebinding window between validation and connect). Redirects are never
// followed. Responses are size-capped and must be JSON.
//
// Results are cached (TTL from Cache-Control, clamped to [5m, 24h]),
// negative-cached for 60s, single-flighted per identity, bounded to 256
// entries, and continuity-pinned: the first successful key set for an
// identity is pinned by fingerprint; a later live fetch with zero overlap
// against the pin fails with code "continuity_broken" instead of silently
// accepting a wholesale key replacement. On fetch/parse failure a pin no
// younger than maxStaleMs (default 24h) may be served as source
// "pin-stale" on transient fetch failure only, revoked keys stripped;
// continuity_broken never falls back. See README.md for the security model,
// its limits, and the revocation caveats of caching / stale fallback.
//
// All failures throw ResolverError (an Error) with a stable string `.code`.

import { createHash, createPublicKey, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { promises as dnsPromises } from 'node:dns';
import { promises as fsPromises } from 'node:fs';
import https from 'node:https';
import { isIP } from 'node:net';
import path from 'node:path';
import { domainToASCII } from 'node:url';
import { isDuplicateJsonKeyError, parseJsonStrict } from './strict-json.mjs';

export class ResolverError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'ResolverError';
    this.code = code;
    Object.assign(this, extra);
  }
}
// Alias matching the naming used elsewhere in identity/.
export const IdentityResolverError = ResolverError;

function fail(code, message, extra) {
  throw new ResolverError(code, message, extra);
}

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_BYTES = 64 * 1024; // 64 KiB
const MAX_MAX_BYTES = 1024 * 1024;
const DEFAULT_TTL_MS = 60 * 60 * 1000; // 1h when no Cache-Control max-age
const MIN_TTL_MS = 5 * 60 * 1000;
const MAX_TTL_MS = 24 * 60 * 60 * 1000;
const NEGATIVE_TTL_MS = 60 * 1000;
const DEFAULT_MAX_STALE_MS = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_CACHE_ENTRIES = 256;
const MAX_KEYS = 32;
const WBA_PATH = '/.well-known/http-message-signatures-directory';

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function nowMs(opts) {
  const n = typeof opts.now === 'function' ? opts.now() : Date.now();
  const ms = n instanceof Date ? n.getTime() : Number(n);
  if (!Number.isFinite(ms)) fail('invalid_options', 'opts.now() must return ms since epoch or a Date');
  return ms;
}

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

// Strict unpadded base64url: canonical encoding only (re-encode must match),
// so padded / whitespace / non-canonical-trailing-bit forms are rejected.
function b64urlDecodeStrict(value, what) {
  if (typeof value !== 'string' || !B64URL_RE.test(value) || value.length % 4 === 1) {
    fail('invalid_jwks', `${what} is not strict unpadded base64url`);
  }
  const buf = Buffer.from(value, 'base64url');
  if (buf.toString('base64url') !== value) {
    fail('invalid_jwks', `${what} is not canonical base64url`);
  }
  return buf;
}

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

// Continuity fingerprint: sha256 hex over "algorithm:public_key".
export function keyFingerprint(key) {
  return sha256Hex(`${key.algorithm}:${key.public_key}`);
}

// ---------------------------------------------------------------------------
// IP classification — only globally routable unicast is fetchable.
// ---------------------------------------------------------------------------

const IPV4_BLOCKED = [
  ['0.0.0.0', 8], // "this network" / unspecified
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // CGNAT shared address space
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1 documentation
  ['192.31.196.0', 24], // AS112 (special-purpose)
  ['192.52.193.0', 24], // AMT (special-purpose)
  ['192.88.99.0', 24], // 6to4 relay anycast (deprecated)
  ['192.168.0.0', 16], // private
  ['192.175.48.0', 24], // direct delegation AS112 (special-purpose)
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2 documentation
  ['203.0.113.0', 24], // TEST-NET-3 documentation
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved (incl. 255.255.255.255 broadcast)
];

function ipv4ToInt(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

function isPublicIpv4(s) {
  const n = ipv4ToInt(s);
  if (n === null) return false;
  for (const [base, prefix] of IPV4_BLOCKED) {
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    if ((n & mask) === (ipv4ToInt(base) & mask)) return false;
  }
  return true;
}

// Parse IPv6 into 8 groups, or null. Zone ids are rejected.
function parseIpv6(s) {
  if (typeof s !== 'string' || s.includes('%')) return null;
  let rest = s;
  const lastColon = rest.lastIndexOf(':');
  if (lastColon !== -1 && rest.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToInt(rest.slice(lastColon + 1));
    if (v4 === null) return null;
    rest = `${rest.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = rest.split('::');
  if (halves.length > 2) return null;
  const parseHalf = (h) => {
    if (h === '') return [];
    const out = [];
    for (const g of h.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const left = parseHalf(halves[0]);
  if (left === null) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parseHalf(halves[1]);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array(missing).fill(0), ...right];
}

function isPublicIpv6(s) {
  const g = parseIpv6(s);
  if (!g) return false;
  const embeddedV4 = () => `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  // IPv4-mapped ::ffff:0:0/96 and NAT64 64:ff9b::/96, 64:ff9b:1::/48 are
  // judged by the embedded IPv4 address (mapped-private is blocked).
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    return isPublicIpv4(embeddedV4());
  }
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return isPublicIpv4(embeddedV4());
  }
  // Local-use NAT64 64:ff9b:1::/48 (RFC 8215) is not globally
  // routable and embeds the IPv4 at bits 48+ (not in the last 32
  // bits), so judging the tail would wave through e.g.
  // 64:ff9b:1:a9fe:a9fe::808:808 -> 169.254.169.254. Refuse outright.
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0x1) return false;
  // Everything else must be global unicast 2000::/3. This excludes
  // unspecified/loopback (::, ::1), ULA fc00::/7, link-local fe80::/10,
  // multicast ff00::/8, discard 100::/64, SRv6 5f00::/16, etc.
  if ((g[0] & 0xe000) !== 0x2000) return false;
  if (g[0] === 0x2001) {
    if (g[1] === 0x0000) return false; // Teredo 2001::/32
    if (g[1] === 0x0001) return false; // protocol assignments 2001:1::/48
    if (g[1] === 0x0002) return false; // benchmarking 2001:2::/48
    if (g[1] === 0x0db8) return false; // documentation 2001:db8::/32
    if (g[1] >= 0x0010 && g[1] <= 0x002f) return false; // ORCHID / ORCHIDv2
  }
  if (g[0] === 0x2002) return false; // 6to4 (embeds an IPv4 we do not vet)
  if (g[0] === 0x3fff && g[1] < 0x1000) return false; // documentation 3fff::/20
  return true;
}

export function isPublicIp(address) {
  const fam = isIP(address);
  if (fam === 4) return isPublicIpv4(address);
  if (fam === 6) return isPublicIpv6(address);
  return false;
}

// ---------------------------------------------------------------------------
// URL / domain validation
// ---------------------------------------------------------------------------

function validateDnsName(hostname, code) {
  // hostname is already lowercased / punycoded by URL or domainToASCII.
  if (!hostname || hostname.length > 253 || hostname.endsWith('.')) {
    fail(code, `invalid hostname ${JSON.stringify(hostname)}`);
  }
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    fail('ssrf_blocked', `hostname ${hostname} is loopback`);
  }
  const labels = hostname.split('.');
  if (labels.length < 2) fail(code, `hostname ${hostname} must be a fully-qualified domain name`);
  for (const label of labels) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      fail(code, `invalid hostname label in ${hostname}`);
    }
  }
  if (/^\d+$/.test(labels[labels.length - 1])) {
    fail(code, `hostname ${hostname} has a numeric TLD`);
  }
  return hostname;
}

// Validate an identity URL. Returns {url, hostname, isIpLiteral} where
// hostname has IPv6 brackets stripped. Public IP literals are allowed for
// CIMD; private/loopback/etc. literals are ssrf_blocked.
function validateHttpsUrl(raw, label) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048 ||
      /[\s\u0000-\u001f\u007f]/.test(raw)) {
    fail('invalid_url', `${label} must be a URL string without whitespace/control characters`);
  }
  if (raw.includes('#')) fail('invalid_url', `${label} must not contain a fragment`);
  let url;
  try {
    url = new URL(raw);
  } catch {
    fail('invalid_url', `${label} is not a valid URL: ${raw}`);
  }
  if (url.protocol !== 'https:') fail('invalid_url', `${label} must use https:`);
  if (url.username || url.password) fail('invalid_url', `${label} must not contain credentials`);
  if (url.port && url.port !== '443') {
    // A non-standard port is a port-scan primitive against whatever the
    // hostname resolves to; identity documents live on 443.
    fail('invalid_url', `${label} must use port 443`);
  }
  if (url.hash) fail('invalid_url', `${label} must not contain a fragment`);
  let hostname = url.hostname.toLowerCase();
  const bracketed = hostname.startsWith('[') && hostname.endsWith(']');
  if (bracketed) hostname = hostname.slice(1, -1);
  if (isIP(hostname)) {
    if (!isPublicIp(hostname)) {
      fail('ssrf_blocked', `${label} host ${hostname} is not a public address`);
    }
    return { url, hostname, isIpLiteral: true };
  }
  validateDnsName(hostname, 'invalid_url');
  return { url, hostname, isIpLiteral: false };
}

function validateDomain(raw) {
  if (typeof raw !== 'string') fail('invalid_domain', 'domain must be a string');
  let domain = raw.trim().toLowerCase();
  if (domain.endsWith('.')) domain = domain.slice(0, -1);
  if (!domain || /[\s/:@#?[\]_]/.test(domain)) {
    fail('invalid_domain', `invalid domain ${JSON.stringify(raw)} (bare hostname expected, no scheme/port/path)`);
  }
  if (isIP(domain)) fail('invalid_domain', 'Web Bot Auth directory domain must be a DNS name, not an IP literal');
  const ascii = domainToASCII(domain);
  if (!ascii) fail('invalid_domain', `invalid domain ${JSON.stringify(raw)}`);
  return validateDnsName(ascii, 'invalid_domain');
}

// ---------------------------------------------------------------------------
// Guarded fetch
// ---------------------------------------------------------------------------

function normalizeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  const entries = headers instanceof Map ? [...headers.entries()]
    : Array.isArray(headers) ? headers
    : Object.entries(headers);
  for (const [name, value] of entries) {
    const key = String(name).toLowerCase();
    const val = Array.isArray(value) ? value.join(', ') : String(value);
    out[key] = key in out ? `${out[key]}, ${val}` : val;
  }
  return out;
}

// Cache-Control max-age -> TTL clamped to [5m, 24h]; absent -> 1h.
// no-store / no-cache are honoured with TTL 0 (never positively cached),
// which deliberately overrides the 5m floor.
function cacheTtlMs(headers) {
  const cc = headers['cache-control'];
  if (!cc) return DEFAULT_TTL_MS;
  const directives = cc.split(',').map((d) => d.trim().toLowerCase());
  if (directives.includes('no-store') || directives.includes('no-cache')) return 0;
  for (const d of directives) {
    const m = /^max-age\s*=\s*"?(\d+)"?$/.exec(d);
    if (m) {
      const ms = Number(m[1]) * 1000;
      return Math.min(MAX_TTL_MS, Math.max(MIN_TTL_MS, ms));
    }
  }
  return DEFAULT_TTL_MS;
}

async function resolveAddresses(hostname, isIpLiteral, opts) {
  if (isIpLiteral) return [{ address: hostname, family: isIP(hostname) }];
  const dnsLookup = opts.dnsLookup ??
    ((host) => dnsPromises.lookup(host, { all: true, verbatim: true }));
  let records;
  try {
    records = await dnsLookup(hostname);
  } catch (err) {
    fail('dns_resolution_failed', `DNS lookup failed for ${hostname}: ${err?.code ?? err?.message ?? err}`);
  }
  const list = (Array.isArray(records) ? records : [records]).map((r) =>
    typeof r === 'string' ? { address: r, family: isIP(r) }
      : { address: String(r?.address ?? ''), family: isIP(String(r?.address ?? '')) });
  const seen = new Set();
  const addresses = [];
  for (const a of list) {
    if (!a.family) fail('dns_resolution_failed', `DNS for ${hostname} returned a non-IP record`);
    if (seen.has(a.address)) continue;
    seen.add(a.address);
    addresses.push(a);
  }
  if (addresses.length === 0) fail('dns_resolution_failed', `DNS for ${hostname} returned no records`);
  if (addresses.length > 32) fail('dns_resolution_failed', `DNS for ${hostname} returned too many records`);
  // Any non-public answer poisons the whole set: a mixed answer is treated
  // as a rebinding attempt, not a partially usable endpoint.
  for (const a of addresses) {
    if (!isPublicIp(a.address)) {
      fail('ssrf_blocked', `${hostname} resolves to non-public address ${a.address}; refusing to fetch`);
    }
  }
  return addresses;
}

// Default transport: https.request pinned to the validated addresses.
// The custom lookup answers ONLY from `addresses`, so the address checked
// is the address connected to (no rebinding TOCTOU). SNI (servername) and
// certificate validation still use the hostname. agent:false prevents a
// pooled connection to some other address from being reused.
function defaultTransport(urlString, { addresses, timeoutMs, maxBytes }) {
  const url = new URL(urlString);
  let hostname = url.hostname.toLowerCase();
  if (hostname.startsWith('[')) hostname = hostname.slice(1, -1);
  return new Promise((resolve, reject) => {
    const req = https.request({
      protocol: 'https:',
      hostname,
      port: url.port ? Number(url.port) : 443,
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      agent: false,
      servername: isIP(hostname) ? undefined : hostname,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      ALPNProtocols: ['http/1.1'],
      autoSelectFamily: true,
      lookup: (host, options, callback) => {
        if (typeof options === 'function') { callback = options; options = {}; }
        if (host.toLowerCase() !== hostname) {
          callback(new Error(`lookup for unexpected host ${host}`));
          return;
        }
        const pool = options?.family
          ? addresses.filter((a) => a.family === options.family)
          : addresses;
        if (pool.length === 0) {
          callback(Object.assign(new Error(`no validated address for ${host}`), { code: 'ENOTFOUND' }));
          return;
        }
        if (options?.all) callback(null, pool.map((a) => ({ ...a })));
        else callback(null, pool[0].address, pool[0].family);
      },
      headers: {
        accept: 'application/json',
        'accept-encoding': 'identity',
        'user-agent': 'merchant-agent-protocol-identity/0.1',
        connection: 'close',
      },
    }, (res) => {
      const chunks = [];
      let total = 0;
      res.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          req.destroy(new ResolverError('response_too_large', `response exceeds ${maxBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks),
      }));
      res.on('error', reject);
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new ResolverError('fetch_timeout', `fetch timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.end();
  });
}

// Fetch + parse a JSON object under the SSRF guard. Returns {doc, headers, ttlMs}.
async function fetchJson(rawUrl, label, opts) {
  const { url, hostname, isIpLiteral } = validateHttpsUrl(rawUrl, label);
  const addresses = await resolveAddresses(hostname, isIpLiteral, opts);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = Math.min(MAX_MAX_BYTES, opts.maxBytes ?? DEFAULT_MAX_BYTES);
  const transport = opts.transport ?? defaultTransport;
  let timer;
  let response;
  try {
    response = await Promise.race([
      // Injectable transport contract:
      //   transport(urlString, {addresses, timeoutMs, maxBytes, headers})
      //     => Promise<{status, headers, body: string|Buffer|Uint8Array}>
      // An injected transport MUST connect only to `addresses` with TLS
      // verified against the URL hostname, or the SSRF guarantees lapse.
      Promise.resolve().then(() => transport(url.href, {
        addresses, timeoutMs, maxBytes,
        headers: { accept: 'application/json' },
      })),
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new ResolverError('fetch_timeout', `${label} fetch timed out after ${timeoutMs}ms`)),
          timeoutMs);
        timer.unref?.();
      }),
    ]);
  } catch (err) {
    if (err instanceof ResolverError) throw err;
    fail('fetch_failed', `${label} fetch failed: ${err?.code ?? err?.message ?? err}`);
  } finally {
    clearTimeout(timer);
  }
  const status = response?.status;
  if (typeof status !== 'number') fail('fetch_failed', `${label} transport returned no status`);
  if (status >= 300 && status < 400) {
    fail('redirect_rejected', `${label} returned HTTP ${status}; redirects are never followed for identity documents`, { status });
  }
  if (status !== 200) fail('http_error', `${label} fetch returned HTTP ${status}`, { status });
  const headers = normalizeHeaders(response.headers);
  const contentType = (headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/json' && !contentType.endsWith('+json')) {
    fail('invalid_content_type', `${label} content-type ${JSON.stringify(contentType || '(none)')} is not JSON`);
  }
  const encoding = (headers['content-encoding'] ?? 'identity').trim().toLowerCase();
  if (encoding !== 'identity') {
    fail('invalid_content_encoding', `${label} content-encoding ${JSON.stringify(encoding)} is not accepted`);
  }
  const declared = Number(headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) {
    fail('response_too_large', `${label} exceeds ${maxBytes} bytes`);
  }
  let body = response.body ?? '';
  if (typeof body === 'string') body = Buffer.from(body, 'utf8');
  else if (body instanceof Uint8Array) body = Buffer.from(body);
  else fail('fetch_failed', `${label} transport returned a body that is not string|Buffer`);
  if (body.length > maxBytes) fail('response_too_large', `${label} exceeds ${maxBytes} bytes`);
  let doc;
  try {
    // Duplicate keys at any depth reject before any signature or
    // continuity check reads the document (KNOWN-ISSUES #9).
    doc = parseJsonStrict(body.toString('utf8'));
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) {
      fail('duplicate_keys', `${label} contains duplicate JSON object key ${JSON.stringify(err.key)}`);
    }
    fail('invalid_json', `${label} is not valid JSON`);
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    fail('invalid_json', `${label} must be a JSON object`);
  }
  return { doc, headers, ttlMs: cacheTtlMs(headers) };
}

// ---------------------------------------------------------------------------
// JWKS -> protocol signing keys
// ---------------------------------------------------------------------------

const PRIVATE_JWK_PARAMS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

// Convert one JWK to {key_id, algorithm, public_key, status, valid_from?,
// valid_until?}, or return null if the key is of an unsupported type/curve
// or otherwise unusable (the caller fails only if *no* key is usable).
// Private-key material anywhere in the set rejects the whole document.
function convertJwk(jwk, now) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return null;
  for (const p of PRIVATE_JWK_PARAMS) {
    if (p in jwk) fail('private_key_material', `JWKS key ${JSON.stringify(jwk.kid)} contains private parameter "${p}"`);
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') return null;
  if (jwk.key_ops !== undefined &&
      (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify'))) return null;

  let algorithm;
  let publicKey;
  try {
    if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
      if (jwk.alg !== undefined && jwk.alg !== 'EdDSA') return null;
      const x = b64urlDecodeStrict(jwk.x, 'OKP x');
      if (x.length !== 32) return null;
      algorithm = 'Ed25519';
      publicKey = x.toString('base64url');
    } else if (jwk.kty === 'EC' && jwk.crv === 'P-256') {
      if (jwk.alg !== undefined && jwk.alg !== 'ES256') return null;
      const x = b64urlDecodeStrict(jwk.x, 'EC x');
      const y = b64urlDecodeStrict(jwk.y, 'EC y');
      if (x.length !== 32 || y.length !== 32) return null;
      const keyObject = createPublicKey({
        key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
        format: 'jwk',
      });
      algorithm = 'ES256';
      publicKey = keyObject.export({ type: 'spki', format: 'der' }).toString('base64url');
    } else if (jwk.kty === 'RSA') {
      if (jwk.alg !== undefined && jwk.alg !== 'RS256') return null;
      const n = b64urlDecodeStrict(jwk.n, 'RSA n');
      const e = b64urlDecodeStrict(jwk.e, 'RSA e');
      // Modulus bit length, ignoring a leading zero byte.
      let first = 0;
      while (first < n.length - 1 && n[first] === 0) first++;
      const modulusBits = (n.length - first - 1) * 8 +
        (32 - Math.clz32(n[first]));
      if (modulusBits < 2048) return null;
      if (e.length === 0 || e.length > 8 || (e[e.length - 1] & 1) === 0) return null;
      const eValue = e.reduce((acc, b) => acc * 256n + BigInt(b), 0n);
      if (eValue < 3n) return null;
      const keyObject = createPublicKey({
        key: { kty: 'RSA', n: jwk.n, e: jwk.e },
        format: 'jwk',
      });
      algorithm = 'RS256';
      publicKey = keyObject.export({ type: 'spki', format: 'der' }).toString('base64url');
    } else {
      return null; // unsupported kty/crv: not usable here
    }
  } catch (err) {
    if (err instanceof ResolverError && err.code === 'private_key_material') throw err;
    return null; // malformed supported key: skip it, others may be usable
  }

  const key = { key_id: jwk.kid, algorithm, public_key: publicKey, status: 'active' };
  let validFromMs;
  let validUntilMs;
  if (jwk.nbf !== undefined) {
    if (typeof jwk.nbf !== 'number' || !Number.isFinite(jwk.nbf)) return null;
    validFromMs = jwk.nbf * 1000;
    key.valid_from = new Date(validFromMs).toISOString();
  }
  if (jwk.exp !== undefined) {
    if (typeof jwk.exp !== 'number' || !Number.isFinite(jwk.exp)) return null;
    validUntilMs = jwk.exp * 1000;
    key.valid_until = new Date(validUntilMs).toISOString();
  }
  if (validFromMs !== undefined && validUntilMs !== undefined && validUntilMs <= validFromMs) {
    return null;
  }
  if (validUntilMs !== undefined && now >= validUntilMs) key.status = 'retired';
  else if (validFromMs !== undefined && now < validFromMs) key.status = 'pending';
  // Standard JWK has no status/revocation; honour the Merchant Agent Protocol extensions
  // status:"revoked" | revoked:true | revoked_at so a publisher can
  // revoke explicitly. A revoked key is never served from a stale pin.
  if (jwk.revoked === true || jwk.status === 'revoked' ||
      typeof jwk.revoked_at === 'string') {
    key.status = 'revoked';
    if (typeof jwk.revoked_at === 'string') key.revoked_at = jwk.revoked_at;
  } else if (jwk.status !== undefined) {
    if (!['pending', 'active', 'retiring', 'retired'].includes(jwk.status)) return null;
    key.status = jwk.status;
  }
  if (key.key_id === undefined) key.key_id = keyThumbprint(key);
  return key;
}

function convertJwks(doc, label, now) {
  if (!Array.isArray(doc.keys) || doc.keys.length === 0) {
    fail('invalid_jwks', `${label} must contain a non-empty "keys" array`);
  }
  if (doc.keys.length > MAX_KEYS) fail('invalid_jwks', `${label} contains more than ${MAX_KEYS} keys`);
  const seenKids = new Set();
  for (const jwk of doc.keys) {
    const kid = jwk && typeof jwk === 'object' ? jwk.kid : undefined;
    if (kid === undefined) continue; // kid is optional; key_id = thumbprint
    if (typeof kid !== 'string' || kid.length === 0 || kid.length > 256 ||
        /[\u0000-\u001f\u007f]/.test(kid)) {
      fail('invalid_jwks', `${label} contains a key with an invalid kid`);
    }
    if (seenKids.has(kid)) fail('duplicate_kid', `${label} contains duplicate kid ${JSON.stringify(kid)}`);
    seenKids.add(kid);
  }
  const keys = [];
  const seenMaterial = new Set();
  for (const jwk of doc.keys) {
    const key = convertJwk(jwk, now);
    if (!key) continue;
    const material = `${key.algorithm}:${key.public_key}`;
    if (seenMaterial.has(material)) continue; // same key republished
    seenMaterial.add(material);
    keys.push(key);
  }
  if (keys.length === 0) fail('no_usable_keys', `${label} contains no usable Ed25519/ES256/RS256 signing keys`);
  return keys;
}

// RFC 7638 JWK thumbprint of a converted key (Web Bot Auth keyid may be
// either the kid or this thumbprint).
export function keyThumbprint(key) {
  let jwk;
  if (key.algorithm === 'Ed25519') {
    jwk = { crv: 'Ed25519', kty: 'OKP', x: key.public_key };
  } else {
    const exported = createPublicKey({
      key: Buffer.from(key.public_key, 'base64url'),
      format: 'der',
      type: 'spki',
    }).export({ format: 'jwk' });
    jwk = key.algorithm === 'ES256'
      ? { crv: exported.crv, kty: 'EC', x: exported.x, y: exported.y }
      : { e: exported.e, kty: 'RSA', n: exported.n };
  }
  const canonical = JSON.stringify(
    Object.fromEntries(Object.entries(jwk).sort(([a], [b]) => (a < b ? -1 : 1))));
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

// ---------------------------------------------------------------------------
// Continuity pins
//
// A pin is {version:1, id, fingerprints:[hex...], value:{...result fields},
// fetched_at}. Storage options, in order of authority:
//   opts.pinStore {load(id), save(id, pin)}  (sync or async; operator-owned)
//   opts.pinFile  path to a JSON file {version:1, pins:{id:pin}}, written
//                 atomically (temp file + rename) with mode 0600
//   otherwise an in-memory pin per resolver instance (process lifetime)
// opts.pin === false disables pinning entirely (no continuity, no stale).
// ---------------------------------------------------------------------------

const pinFileLocks = new Map(); // resolved path -> promise chain

function withPinFileLock(file, fn) {
  const key = path.resolve(file);
  const prev = pinFileLocks.get(key) ?? Promise.resolve();
  const run = prev.then(fn, fn);
  pinFileLocks.set(key, run.catch(() => {}));
  return run;
}

async function readPinFile(file) {
  let text;
  try {
    text = await fsPromises.readFile(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return { version: 1, pins: {} };
    fail('pin_store_error', `cannot read pin file ${file}: ${err.message}`);
  }
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    // Fail closed: a corrupt pin file must not silently reset continuity.
    fail('pin_store_error', `pin file ${file} is not valid JSON; refusing to reset pins`);
  }
  if (!doc || typeof doc !== 'object' || doc.version !== 1 ||
      !doc.pins || typeof doc.pins !== 'object' || Array.isArray(doc.pins)) {
    fail('pin_store_error', `pin file ${file} has an unrecognised shape; refusing to reset pins`);
  }
  return doc;
}

async function writePinFile(file, doc) {
  const dir = path.dirname(path.resolve(file));
  await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir,
    `.${path.basename(file)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    const handle = await fsPromises.open(tmp, 'wx', 0o600);
    try {
      await handle.writeFile(`${JSON.stringify(doc, null, 2)}\n`, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fsPromises.rename(tmp, file);
    await fsPromises.chmod(file, 0o600);
  } catch (err) {
    await fsPromises.unlink(tmp).catch(() => {});
    fail('pin_store_error', `cannot write pin file ${file}: ${err.message}`);
  }
}

function validatePin(pin, id) {
  if (pin === null || pin === undefined) return null;
  const ok = typeof pin === 'object' && !Array.isArray(pin) &&
    Array.isArray(pin.fingerprints) && pin.fingerprints.length > 0 &&
    pin.fingerprints.every((f) => typeof f === 'string') &&
    pin.value && typeof pin.value === 'object' &&
    Array.isArray(pin.value.keys) && pin.value.keys.length > 0 &&
    typeof pin.fetched_at === 'string' && Number.isFinite(Date.parse(pin.fetched_at));
  if (!ok) fail('pin_store_error', `stored pin for ${id} is malformed; refusing to ignore it`);
  return pin;
}

// ---------------------------------------------------------------------------
// Resolver core: cache + negative cache + single-flight + pinning + stale
// ---------------------------------------------------------------------------

function validateOpts(opts) {
  if (opts.pinStore && opts.pinFile) {
    fail('invalid_options', 'pass only one of opts.pinStore and opts.pinFile');
  }
  if (opts.pinStore &&
      (typeof opts.pinStore.load !== 'function' || typeof opts.pinStore.save !== 'function')) {
    fail('invalid_options', 'opts.pinStore must expose load(id) and save(id, pin)');
  }
  for (const name of ['timeoutMs', 'maxBytes', 'maxStaleMs', 'negativeCacheMs', 'maxCacheEntries']) {
    if (opts[name] !== undefined &&
        (typeof opts[name] !== 'number' || !Number.isFinite(opts[name]) || opts[name] < 0)) {
      fail('invalid_options', `opts.${name} must be a non-negative number`);
    }
  }
  if (opts.timeoutMs !== undefined && opts.timeoutMs === 0) {
    fail('invalid_options', 'opts.timeoutMs must be > 0');
  }
}

class IdentityResolver {
  constructor(defaults = {}) {
    this.defaults = defaults;
    this.cache = new Map(); // cacheKey -> {value|error, expiresAt}
    this.inflight = new Map(); // cacheKey(+force) -> Promise
    this.memoryPins = new Map(); // pinId -> pin
    this.seenNonces = new Map(); // domain\nkeyid\nnonce -> expiresAtMs
  }

  _opts(perCall = {}) {
    const opts = { ...this.defaults, ...perCall };
    validateOpts(opts);
    return opts;
  }

  clearCache() {
    this.cache.clear();
  }

  async _loadPin(id, opts) {
    if (opts.pin === false) return null;
    let pin = null;
    if (opts.pinStore) {
      try {
        pin = validatePin(await opts.pinStore.load(id), id);
      } catch (err) {
        if (err instanceof ResolverError) throw err;
        fail('pin_store_error', `pinStore.load failed for ${id}: ${err?.message ?? err}`);
      }
    } else if (opts.pinFile) {
      const doc = await readPinFile(opts.pinFile);
      pin = validatePin(doc.pins[id] ?? null, id);
    }
    // An external store that has no pin yet does not erase continuity this
    // process already observed in memory.
    if (!pin && this.memoryPins.has(id)) pin = this.memoryPins.get(id);
    if (pin) this.memoryPins.set(id, structuredClone(pin));
    return pin ? structuredClone(pin) : null;
  }

  async _savePin(id, pin, opts) {
    if (opts.pin === false) return;
    this.memoryPins.set(id, structuredClone(pin));
    if (opts.pinStore) {
      try {
        await opts.pinStore.save(id, structuredClone(pin));
      } catch (err) {
        fail('pin_store_error', `pinStore.save failed for ${id}: ${err?.message ?? err}`);
      }
    } else if (opts.pinFile) {
      await withPinFileLock(opts.pinFile, async () => {
        const doc = await readPinFile(opts.pinFile);
        doc.pins[id] = pin;
        await writePinFile(opts.pinFile, doc);
      });
    }
  }

  // loader: async () => {value, ttlMs}; value carries platform_domain,
  // client_id, keys, fetched_at (source is added here).
  async _resolve(cacheKey, pinId, loader, opts) {
    const now = nowMs(opts);
    const cacheStore = opts.cache instanceof Map ? opts.cache : this.cache;
    const cacheEnabled = opts.cache !== false;
    const bypassRead = !cacheEnabled || opts.forceRepin === true;
    const maxEntries = opts.maxCacheEntries ?? DEFAULT_MAX_CACHE_ENTRIES;

    if (!bypassRead) {
      const entry = cacheStore.get(cacheKey);
      if (entry && now < entry.expiresAt) {
        cacheStore.delete(cacheKey); // LRU touch
        cacheStore.set(cacheKey, entry);
        if (entry.error) {
          throw new ResolverError(entry.error.code, entry.error.message,
            entry.error.status !== undefined ? { status: entry.error.status } : {});
        }
        return { ...structuredClone(entry.value), source: 'cache' };
      }
      if (entry) cacheStore.delete(cacheKey);
    }

    const flightKey = opts.forceRepin ? `${cacheKey}\0force` : cacheKey;
    if (this.inflight.has(flightKey)) {
      return structuredClone(await this.inflight.get(flightKey));
    }

    const work = (async () => {
      const pin = await this._loadPin(pinId, opts);
      let loaded;
      try {
        loaded = await loader();
      } catch (err) {
        // Stale fallback: serve the pinned key set only on a transient
        // fetch failure (DNS failure, timeout, transport error, HTTP
        // 429/5xx) while the pin is younger than maxStaleMs.
        // Authoritative-looking failures — redirect, private DNS
        // (ssrf_blocked), identity mismatch, invalid document, 4xx —
        // never fall back: serving the pin would mask a takeover
        // signal. Revoked keys are stripped from the stale set; if
        // that empties it, the fetch error stands.
        const maxStaleMs = opts.maxStaleMs ?? DEFAULT_MAX_STALE_MS;
        const transient = err instanceof ResolverError && (
          err.code === 'dns_resolution_failed' ||
          err.code === 'fetch_timeout' ||
          err.code === 'fetch_failed' ||
          (err.code === 'http_error' && (err.status === 429 || err.status >= 500)));
        if (pin && maxStaleMs > 0 && transient) {
          const ageMs = nowMs(opts) - Date.parse(pin.fetched_at);
          if (ageMs >= 0 && ageMs < maxStaleMs) {
            const value = structuredClone(pin.value);
            value.keys = value.keys.filter((k) => k.status !== 'revoked');
            if (value.keys.length > 0) return { ...value, source: 'pin-stale' };
          }
        }
        throw err;
      }

      const { value, ttlMs } = loaded;
      const fingerprints = value.keys.map(keyFingerprint);
      if (pin && opts.pin !== false && !opts.forceRepin) {
        const overlap = fingerprints.some((f) => pin.fingerprints.includes(f));
        if (!overlap) {
          // Wholesale key replacement: fail, do not update the pin, do
          // not stale-fallback. An operator who has verified the rotation
          // out of band re-pins with {forceRepin: true}.
          fail('continuity_broken',
            `live keys for ${pinId} have no overlap with the pinned key set; ` +
            'refusing wholesale replacement (operator may forceRepin after out-of-band verification)');
        }
      }
      if (opts.pin !== false) {
        await this._savePin(pinId, {
          version: 1,
          id: pinId,
          fingerprints,
          value: structuredClone(value),
          fetched_at: value.fetched_at,
        }, opts);
      }
      if (cacheEnabled && ttlMs > 0) {
        cacheStore.delete(cacheKey);
        cacheStore.set(cacheKey, {
          value: structuredClone(value),
          expiresAt: nowMs(opts) + ttlMs,
        });
        while (cacheStore.size > maxEntries) {
          cacheStore.delete(cacheStore.keys().next().value); // evict LRU
        }
      }
      return { ...structuredClone(value), source: 'live' };
    })();

    this.inflight.set(flightKey, work);
    try {
      return structuredClone(await work);
    } catch (err) {
      // Negative cache (60s default): repeat failures are answered locally.
      // Not applied to pin-store/config errors (operator fixes should take
      // effect immediately) nor to forceRepin attempts.
      if (cacheEnabled && !opts.forceRepin && err instanceof ResolverError &&
          err.code !== 'pin_store_error' && err.code !== 'invalid_options') {
        cacheStore.delete(cacheKey);
        cacheStore.set(cacheKey, {
          error: { code: err.code, message: err.message, status: err.status },
          expiresAt: nowMs(opts) + (opts.negativeCacheMs ?? NEGATIVE_TTL_MS),
        });
        while (cacheStore.size > maxEntries) {
          cacheStore.delete(cacheStore.keys().next().value);
        }
      }
      throw err;
    } finally {
      this.inflight.delete(flightKey);
    }
  }

  // resolveCimd(clientIdUrl, opts) ->
  //   {platform_domain, client_id, keys, source, fetched_at}
  async resolveCimd(clientIdUrl, perCallOpts = {}) {
    const opts = this._opts(perCallOpts);
    const { hostname } = validateHttpsUrl(clientIdUrl, 'CIMD client_id');
    return this._resolve(`cimd:${clientIdUrl}`, clientIdUrl, async () => {
      const cimd = await fetchJson(clientIdUrl, 'CIMD document', opts);
      // The document must name itself exactly as requested, byte for byte.
      if (cimd.doc.client_id !== clientIdUrl) {
        fail('client_id_mismatch',
          `CIMD client_id ${JSON.stringify(cimd.doc.client_id)} does not equal requested ${clientIdUrl}`);
      }
      if (typeof cimd.doc.jwks_uri !== 'string' || !cimd.doc.jwks_uri) {
        fail('invalid_cimd', 'CIMD document has no jwks_uri');
      }
      const jwksTarget = validateHttpsUrl(cimd.doc.jwks_uri, 'CIMD jwks_uri');
      if (jwksTarget.hostname !== hostname) {
        fail('jwks_uri_host_mismatch',
          `jwks_uri host ${jwksTarget.hostname} differs from client_id host ${hostname}`);
      }
      const jwks = await fetchJson(cimd.doc.jwks_uri, 'CIMD JWKS', opts);
      const fetchedAtMs = nowMs(opts);
      const keys = convertJwks(jwks.doc, 'CIMD JWKS', fetchedAtMs);
      return {
        ttlMs: Math.min(cimd.ttlMs, jwks.ttlMs),
        value: {
          platform_domain: hostname,
          client_id: clientIdUrl,
          keys,
          fetched_at: new Date(fetchedAtMs).toISOString(),
        },
      };
    }, opts);
  }

  // resolveWebBotAuthDirectory(domain, opts) ->
  //   {platform_domain, client_id: <directory URL>, directory_url, keys,
  //    source, fetched_at}
  async resolveWebBotAuthDirectory(domain, perCallOpts = {}) {
    const opts = this._opts(perCallOpts);
    const host = validateDomain(domain);
    const directoryUrl = `https://${host}${WBA_PATH}`;
    return this._resolve(`wba:${host}`, `wba:${host}`, async () => {
      const jwks = await fetchJson(directoryUrl, 'Web Bot Auth directory', opts);
      const fetchedAtMs = nowMs(opts);
      const keys = convertJwks(jwks.doc, 'Web Bot Auth directory', fetchedAtMs);
      return {
        ttlMs: jwks.ttlMs,
        value: {
          platform_domain: host,
          client_id: directoryUrl,
          directory_url: directoryUrl,
          keys,
          fetched_at: new Date(fetchedAtMs).toISOString(),
        },
      };
    }, opts);
  }

  async verifyWebBotAuthRequest(request, perCallOpts = {}) {
    return verifyWebBotAuth(this, request, perCallOpts);
  }
}

// Create an isolated resolver (own cache, single-flight map, and in-memory
// pins). Prefer this over the module-level functions in multi-tenant or
// test code so pins/cache cannot leak between trust contexts.
export function createIdentityResolver(defaults = {}) {
  validateOpts(defaults);
  const resolver = new IdentityResolver(defaults);
  return {
    resolveCimd: (url, opts) => resolver.resolveCimd(url, opts),
    resolveWebBotAuthDirectory: (domain, opts) => resolver.resolveWebBotAuthDirectory(domain, opts),
    // Short alias matching earlier naming.
    resolveWebBotAuth: (domain, opts) => resolver.resolveWebBotAuthDirectory(domain, opts),
    verifyWebBotAuthRequest: (request, opts) => resolver.verifyWebBotAuthRequest(request, opts),
    // Operator re-pin: the only way past continuity_broken, after
    // out-of-band verification of the rotation. Fetches fresh
    // (bypassing cache/negative cache) and pins as served.
    repinCimd: (url, opts) => resolver.resolveCimd(url, { ...opts, forceRepin: true }),
    repinWebBotAuth: (domain, opts) =>
      resolver.resolveWebBotAuthDirectory(domain, { ...opts, forceRepin: true }),
    repin: (identity, opts) => {
      const text = String(identity);
      if (text.startsWith('cimd:')) {
        return resolver.resolveCimd(text.slice(5), { ...opts, forceRepin: true });
      }
      if (text.startsWith('wba:')) {
        return resolver.resolveWebBotAuthDirectory(
          text.slice(4), { ...opts, forceRepin: true });
      }
      fail('invalid_identity', 'identity must be "cimd:<client_id URL>" or "wba:<domain>"');
    },
    clearCache: () => resolver.clearCache(),
  };
}

const sharedResolver = new IdentityResolver();

export function resolveCimd(clientIdUrl, opts = {}) {
  return sharedResolver.resolveCimd(clientIdUrl, opts);
}

export function resolveWebBotAuthDirectory(domain, opts = {}) {
  return sharedResolver.resolveWebBotAuthDirectory(domain, opts);
}

// verifyWebBotAuthRequest({method, url, headers, body}, resolver?, opts?)
// With a resolver from createIdentityResolver, verification uses that
// resolver's cache/pins/nonce-replay state; without one, the shared
// module-level resolver is used and the second argument is opts.
export function verifyWebBotAuthRequest(request, resolverOrOpts = {}, opts = {}) {
  if (resolverOrOpts &&
      typeof resolverOrOpts.verifyWebBotAuthRequest === 'function') {
    return resolverOrOpts.verifyWebBotAuthRequest(request, opts);
  }
  return sharedResolver.verifyWebBotAuthRequest(request, resolverOrOpts);
}

// ---------------------------------------------------------------------------
// Web Bot Auth request verification (RFC 9421 HTTP Message Signatures)
// ---------------------------------------------------------------------------

const SF_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

// Normalise caller headers (object | Map | [name, value] pairs) to a
// lowercase-name map. Duplicate fields are rejected outright: with two
// values there is no unambiguous component value to verify against.
function normalizeRequestHeaders(headers) {
  const out = new Map();
  const put = (name, value) => {
    const key = String(name).toLowerCase();
    if (!SF_TOKEN_RE.test(key)) fail('invalid_headers', `invalid header name ${JSON.stringify(name)}`);
    if (Array.isArray(value)) {
      if (value.length !== 1) fail('duplicate_header', `header ${key} has ${value.length} values`);
      value = value[0];
    }
    if (typeof value !== 'string') fail('invalid_headers', `header ${key} value must be a string`);
    if (out.has(key)) fail('duplicate_header', `duplicate header ${key}`);
    out.set(key, value);
  };
  if (!headers) return out;
  if (headers instanceof Map) for (const [k, v] of headers) put(k, v);
  else if (Array.isArray(headers)) for (const pair of headers) put(pair?.[0], pair?.[1]);
  else if (typeof headers === 'object') for (const [k, v] of Object.entries(headers)) put(k, v);
  else fail('invalid_headers', 'headers must be an object, Map, or [name, value] pairs');
  return out;
}

// Minimal structured-fields scanner for the two headers we must parse
// exactly. Anything outside the supported grammar is rejected, never
// best-effort interpreted.
class SfScanner {
  constructor(text, what) {
    this.s = text;
    this.i = 0;
    this.what = what;
  }
  error(msg) {
    fail('invalid_signature_input', `${this.what}: ${msg} at offset ${this.i}`);
  }
  skipWs() { while (this.s[this.i] === ' ' || this.s[this.i] === '\t') this.i++; }
  peek() { return this.s[this.i]; }
  expect(ch) {
    if (this.s[this.i] !== ch) this.error(`expected ${JSON.stringify(ch)}`);
    this.i++;
  }
  token() {
    const start = this.i;
    while (this.i < this.s.length && SF_TOKEN_RE.test(this.s[this.i])) this.i++;
    if (this.i === start) this.error('expected token');
    return this.s.slice(start, this.i);
  }
  string() {
    this.expect('"');
    let out = '';
    while (true) {
      const ch = this.s[this.i];
      if (ch === undefined) this.error('unterminated string');
      if (ch === '"') { this.i++; return out; }
      if (ch === '\\') {
        const next = this.s[this.i + 1];
        if (next !== '"' && next !== '\\') this.error('invalid string escape');
        out += next;
        this.i += 2;
      } else {
        if (ch < ' ' || ch === '\x7f') this.error('control character in string');
        out += ch;
        this.i++;
      }
    }
  }
  integer() {
    const m = /^-?\d{1,15}/.exec(this.s.slice(this.i));
    if (!m) this.error('expected integer');
    this.i += m[0].length;
    return Number(m[0]);
  }
  byteSequence() {
    this.expect(':');
    const end = this.s.indexOf(':', this.i);
    if (end === -1) this.error('unterminated byte sequence');
    const b64 = this.s.slice(this.i, end);
    this.i = end + 1;
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
      this.error('invalid base64 in byte sequence');
    }
    const buf = Buffer.from(b64, 'base64');
    if (buf.toString('base64') !== b64) this.error('non-canonical base64 in byte sequence');
    return buf;
  }
  atEnd() {
    this.skipWs();
    return this.i >= this.s.length;
  }
}

function sfSerializeString(value) {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

// Parse `label=("@method" "@authority" ...);created=..;expires=..;keyid="..";alg=".."`
// Single label only. Returns {label, components:[{name, params}], params}
// with params as an ordered [name, value] list (order is signed).
function parseSignatureInput(text) {
  const sc = new SfScanner(text, 'Signature-Input');
  sc.skipWs();
  const label = sc.token();
  sc.skipWs();
  sc.expect('=');
  sc.skipWs();
  sc.expect('(');
  const components = [];
  while (true) {
    sc.skipWs();
    if (sc.peek() === ')') { sc.i++; break; }
    if (components.length > 0 && sc.s[sc.i - 1] !== ' ' && sc.s[sc.i - 1] !== '\t' &&
        sc.s[sc.i - 1] !== '(') {
      sc.error('components must be space-separated');
    }
    const name = sc.string();
    const compParams = [];
    while (sc.peek() === ';') {
      sc.i++;
      sc.skipWs();
      const pname = sc.token();
      let pvalue = true; // boolean parameter, e.g. ;req
      if (sc.peek() === '=') {
        sc.i++;
        pvalue = sc.peek() === '"' ? sc.string() : sc.token();
      }
      compParams.push([pname, pvalue]);
    }
    components.push({ name, params: compParams });
    if (components.length > 32) sc.error('too many covered components');
  }
  const params = [];
  while (true) {
    sc.skipWs();
    if (sc.peek() !== ';') break;
    sc.i++;
    sc.skipWs();
    const name = sc.token();
    sc.expect('=');
    const value = sc.peek() === '"' ? sc.string() : sc.integer();
    params.push([name, value]);
  }
  if (!sc.atEnd()) {
    // A comma here means a second signature label: not accepted.
    sc.error('expected end of header (single signature label only)');
  }
  return { label, components, params };
}

function parseSignature(text, expectedLabel) {
  const sc = new SfScanner(text, 'Signature');
  sc.skipWs();
  const label = sc.token();
  sc.skipWs();
  sc.expect('=');
  sc.skipWs();
  const signature = sc.byteSequence();
  if (!sc.atEnd()) sc.error('expected end of header (single signature label only)');
  if (label !== expectedLabel) {
    fail('invalid_signature_input',
      `Signature label ${JSON.stringify(label)} does not match Signature-Input label ${JSON.stringify(expectedLabel)}`);
  }
  return signature;
}

function canonicalSignatureParams(components, params) {
  const inner = components.map((c) => {
    let s = sfSerializeString(c.name);
    for (const [name, value] of c.params) {
      s += `;${name}`;
      if (value !== true) s += `=${sfSerializeString(String(value))}`;
    }
    return s;
  }).join(' ');
  let out = `(${inner})`;
  for (const [name, value] of params) {
    out += `;${name}=${typeof value === 'number' ? String(value) : sfSerializeString(value)}`;
  }
  return out;
}

const DERIVED_COMPONENTS = new Set([
  '@method', '@authority', '@target-uri', '@scheme', '@request-target',
  '@path', '@query', '@query-param',
]);

function componentValue(component, ctx) {
  const { name, params } = component;
  if (name.startsWith('@')) {
    if (!DERIVED_COMPONENTS.has(name)) {
      fail('unsupported_component', `covered component ${name} is not supported`);
    }
    if (name === '@query-param') {
      if (params.length !== 1 || params[0][0] !== 'name' || typeof params[0][1] !== 'string') {
        fail('unsupported_component', '@query-param requires exactly one ;name="..." parameter');
      }
      const values = ctx.url.searchParams.getAll(params[0][1]);
      if (values.length === 0) fail('missing_component', `query parameter ${params[0][1]} is absent`);
      if (values.length > 1) fail('missing_component', `query parameter ${params[0][1]} is ambiguous (repeated)`);
      return values[0];
    }
    if (params.length > 0) {
      fail('unsupported_component', `component parameters on ${name} are not supported`);
    }
    switch (name) {
      case '@method': return ctx.method;
      case '@authority': return ctx.url.host.toLowerCase();
      case '@target-uri': return ctx.url.href;
      case '@scheme': return ctx.url.protocol.replace(/:$/, '');
      case '@request-target': return `${ctx.url.pathname}${ctx.url.search}`;
      case '@path': return ctx.url.pathname || '/';
      case '@query': return ctx.url.search || '?';
      default: fail('unsupported_component', name);
    }
  }
  if (params.length > 0) {
    fail('unsupported_component', `component parameters on ${name} are not supported`);
  }
  if (!SF_TOKEN_RE.test(name) || name !== name.toLowerCase()) {
    fail('unsupported_component', `covered component ${JSON.stringify(name)} is not a lowercase field name`);
  }
  if (name === 'signature' || name === 'signature-input') {
    fail('unsupported_component', `covered component ${name} is not allowed`);
  }
  let value = ctx.headers.get(name);
  if (value === undefined && name === 'host') value = ctx.url.host;
  if (value === undefined) fail('missing_component', `covered header ${name} is absent`);
  // RFC 9421 field canonicalisation (subset): strip leading/trailing OWS,
  // collapse internal SP/HTAB runs to a single SP.
  return value.trim().replace(/[ \t]+/g, ' ');
}

// Verify a Content-Digest header value against the body. Requires a
// sha-256 entry; other algorithms present alongside are ignored.
function verifyContentDigest(headerValue, body) {
  const entries = headerValue.split(',');
  let expected = null;
  for (const entry of entries) {
    const m = /^\s*([A-Za-z0-9!#$%&'*+\-.^_`|~]+)\s*=\s*:([A-Za-z0-9+/=]*):\s*(;.*)?$/.exec(entry);
    if (!m) fail('invalid_content_digest', `malformed Content-Digest entry ${JSON.stringify(entry.trim())}`);
    if (m[1].toLowerCase() === 'sha-256') {
      if (expected !== null) fail('invalid_content_digest', 'duplicate sha-256 Content-Digest entry');
      expected = m[2];
    }
  }
  if (expected === null) fail('invalid_content_digest', 'Content-Digest has no sha-256 entry');
  const actual = createHash('sha256').update(body).digest();
  const claimed = Buffer.from(expected, 'base64');
  if (claimed.length !== actual.length || claimed.toString('base64') !== expected ||
      !claimed.equals(actual)) {
    fail('content_digest_mismatch', 'Content-Digest sha-256 does not match the request body');
  }
}

async function verifyWebBotAuth(resolver, request, perCallOpts = {}) {
  const opts = resolver._opts(perCallOpts);
  if (!request || typeof request !== 'object') {
    fail('invalid_request', 'request must be {method, url, headers, body}');
  }
  const method = String(request.method ?? '').toUpperCase();
  if (!SF_TOKEN_RE.test(method)) fail('invalid_request', 'request.method is missing or invalid');
  let url;
  try {
    url = new URL(String(request.url ?? ''));
  } catch {
    fail('invalid_request', 'request.url is not a valid URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    fail('invalid_request', 'request.url must be http(s)');
  }
  const headers = normalizeRequestHeaders(request.headers);
  const bodyProvided = request.body !== undefined && request.body !== null;
  const body = !bodyProvided ? Buffer.alloc(0)
    : typeof request.body === 'string' ? Buffer.from(request.body, 'utf8')
    : request.body instanceof Uint8Array ? Buffer.from(request.body)
    : fail('invalid_request', 'request.body must be string|Buffer|Uint8Array');

  const signatureInput = headers.get('signature-input');
  const signatureHeader = headers.get('signature');
  if (!signatureInput || !signatureHeader) {
    fail('missing_signature', 'Signature-Input and Signature headers are both required');
  }
  const { label, components, params } = parseSignatureInput(signatureInput);
  const signature = parseSignature(signatureHeader, label);

  // Covered components: required set, no duplicates, known only.
  const names = components.map((c) => c.name);
  if (new Set(names).size !== names.length) {
    fail('invalid_signature_input', 'duplicate covered component');
  }
  if (!names.includes('@method')) {
    fail('invalid_signature_input', 'covered components must include @method');
  }
  if (!names.includes('@authority') && !names.includes('@target-uri')) {
    fail('invalid_signature_input', 'covered components must include @authority or @target-uri');
  }

  // Signature parameters: created/expires/keyid/alg required; tag/nonce
  // recognised; anything else (or a duplicate) is rejected.
  const paramMap = new Map();
  for (const [name, value] of params) {
    if (paramMap.has(name)) fail('invalid_signature_input', `duplicate signature parameter ${name}`);
    if (!['created', 'expires', 'keyid', 'alg', 'tag', 'nonce'].includes(name)) {
      fail('invalid_signature_input', `unknown signature parameter ${name}`);
    }
    paramMap.set(name, value);
  }
  const { created, expires, keyid, alg, tag } = Object.fromEntries(paramMap);
  if (!Number.isInteger(created) || !Number.isInteger(expires)) {
    fail('invalid_signature_input', 'created and expires integer parameters are required');
  }
  if (typeof keyid !== 'string' || keyid.length === 0) {
    fail('invalid_signature_input', 'keyid string parameter is required');
  }
  if (alg !== 'ed25519' && alg !== 'es256-p256-sha256') {
    fail('unsupported_algorithm', `alg ${JSON.stringify(alg)} is not supported (ed25519 | es256-p256-sha256)`);
  }
  if (tag !== undefined && tag !== 'web-bot-auth') {
    fail('invalid_signature_input', `tag ${JSON.stringify(tag)} is not "web-bot-auth"`);
  }
  const nowSec = Math.floor(nowMs(opts) / 1000);
  const skewSec = opts.clockSkewSeconds ?? 60;
  if (expires <= created) fail('invalid_signature_input', 'expires must be after created');
  if (expires - created > 300) {
    fail('invalid_signature_input', 'signature lifetime (expires - created) exceeds 5 minutes');
  }
  if (created > nowSec + skewSec) {
    fail('signature_not_yet_valid', 'signature created is in the future');
  }
  if (nowSec - skewSec > expires) fail('expired_signature', 'signature has expired');

  // Content-Digest: required to be covered whenever a body is present, so
  // the body is bound to the signature; verified whenever present.
  const digestHeader = headers.get('content-digest');
  const digestCovered = names.includes('content-digest');
  if (body.length > 0 && !digestCovered) {
    fail('content_digest_required',
      'requests with a body must cover content-digest (sha-256) in the signature');
  }
  if (digestCovered && !digestHeader) {
    fail('missing_component', 'content-digest is covered but the header is absent');
  }
  if (digestHeader && (digestCovered || bodyProvided)) {
    verifyContentDigest(digestHeader, body);
  }

  // Signer domain: explicit opts.domain/agentDomain wins, then the
  // Signature-Agent header (https URL of the agent), then — for
  // same-domain deployments — the request authority.
  let domain = opts.domain ?? opts.agentDomain ?? null;
  const signatureAgent = headers.get('signature-agent');
  if (signatureAgent !== undefined && !names.includes('signature-agent')) {
    fail('invalid_signature_input',
      'Signature-Agent is present but not covered by the signature');
  }
  if (signatureAgent !== undefined) {
    const sc = new SfScanner(signatureAgent, 'Signature-Agent');
    sc.skipWs();
    let agentHost;
    try {
      const agentUrl = new URL(sc.string());
      if (!sc.atEnd() || agentUrl.protocol !== 'https:') throw new Error('bad');
      agentHost = validateDomain(agentUrl.hostname);
    } catch (err) {
      if (err instanceof ResolverError && err.code === 'invalid_domain') throw err;
      fail('invalid_signature_input', 'Signature-Agent must be a quoted https URL');
    }
    if (domain && validateDomain(domain) !== agentHost) {
      fail('invalid_signature_input', 'Signature-Agent host does not match the expected domain');
    }
    domain = domain ?? agentHost;
  }
  domain = domain ? validateDomain(domain) : validateDomain(url.hostname);

  const directory = await resolver.resolveWebBotAuthDirectory(domain, opts);
  const wantedAlgorithm = alg === 'ed25519' ? 'Ed25519' : 'ES256';
  const matches = directory.keys.filter(
    (k) => k.key_id === keyid || keyThumbprint(k) === keyid);
  if (matches.length === 0) {
    fail('unknown_key', `no key in the ${domain} directory matches keyid ${JSON.stringify(keyid)}`);
  }
  if (matches.length > 1) fail('unknown_key', `keyid ${JSON.stringify(keyid)} is ambiguous in the ${domain} directory`);
  const key = matches[0];
  if (key.algorithm !== wantedAlgorithm) {
    fail('key_algorithm_mismatch',
      `key ${key.key_id} is ${key.algorithm} but alg parameter is ${alg}`);
  }
  if (key.status !== 'active') {
    fail('key_not_valid', `key ${key.key_id} status is ${key.status}`);
  }
  if (key.valid_from && created < Date.parse(key.valid_from) / 1000) {
    fail('key_not_valid', `key ${key.key_id} was not yet valid at signature creation`);
  }
  if (key.valid_until && created >= Date.parse(key.valid_until) / 1000) {
    fail('key_not_valid', `key ${key.key_id} was no longer valid at signature creation`);
  }

  // RFC 9421 signature base.
  const ctx = { method, url, headers };
  const lines = components.map(
    (c) => `${sfSerializeString(c.name)}: ${componentValue(c, ctx)}`);
  lines.push(`"@signature-params": ${canonicalSignatureParams(components, params)}`);
  const signatureBase = Buffer.from(lines.join('\n'), 'utf8');

  let valid = false;
  if (alg === 'ed25519') {
    if (signature.length !== 64) fail('signature_invalid', 'Ed25519 signature must be 64 bytes');
    const keyObject = createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: key.public_key },
      format: 'jwk',
    });
    valid = cryptoVerify(null, signatureBase, keyObject, signature);
  } else {
    if (signature.length !== 64) fail('signature_invalid', 'ES256 signature must be 64 bytes (JOSE raw R||S)');
    const keyObject = createPublicKey({
      key: Buffer.from(key.public_key, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    valid = cryptoVerify('sha256', signatureBase,
      { key: keyObject, dsaEncoding: 'ieee-p1363' }, signature);
  }
  if (!valid) fail('signature_invalid', 'signature verification failed');

  const nonce = paramMap.get('nonce');
  if (typeof nonce === 'string' && nonce) {
    const now = nowMs(opts);
    for (const [k, exp] of resolver.seenNonces) {
      if (exp < now) resolver.seenNonces.delete(k);
    }
    const nonceKey = `${domain}\n${keyid}\n${nonce}`;
    if (resolver.seenNonces.has(nonceKey)) {
      fail('signature_replay', 'nonce has already been used for this key');
    }
    if (resolver.seenNonces.size >= 10_000) {
      fail('signature_replay', 'nonce replay cache is full; refusing');
    }
    resolver.seenNonces.set(nonceKey, expires * 1000 + skewSec * 1000);
  }

  return {
    valid: true,
    domain,
    key_id: key.key_id,
    algorithm: key.algorithm,
    created,
    expires,
    covered_components: names,
    nonce: typeof nonce === 'string' ? nonce : null,
    directory_source: directory.source,
  };
}
