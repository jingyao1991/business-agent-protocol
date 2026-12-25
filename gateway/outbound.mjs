// Outbound callback safety for the hosted gateway: SSRF guard + fairness.
//
// Every URL the gateway POSTs to on someone else's say-so — today the
// brand order webhook (`webhook_url` at onboarding), tomorrow PA event
// subscription endpoints (spec/EVENTS-AND-LIFECYCLE.md §4) — goes through
// this module. Callback URLs are attacker-controlled input: without a
// guard, "deliver my order webhook" is "POST signed JSON to
// http://169.254.169.254/… or http://10.0.0.5/admin" from inside the
// gateway's network, with retries as an amplifier.
//
// Policy (production):
//   * HTTPS only, port 443 only, no embedded credentials, no fragment.
//   * Hostname must be a public DNS name (no localhost / .local /
//     single-label) or a public IP literal. Obfuscated IPv4 forms
//     (0x7f000001, 2130706433, 0177.0.0.1, 127.1) are normalized by the
//     URL parser before classification, so they cannot sneak past.
//   * DNS is resolved at registration AND again before every delivery
//     attempt; every A/AAAA answer must be a public address — one
//     private/link-local/metadata answer poisons the whole set.
//   * The connection is pinned to the validated addresses (custom
//     `lookup`, no connection pooling), with TLS SNI + certificate
//     verification against the original hostname. There is no
//     check-then-fetch window for DNS rebinding to exploit.
//   * Redirects are never followed: a 3xx is a delivery failure, not a
//     new destination. (A callback that moved must be re-registered,
//     where it is validated again.)
//   * Per-endpoint rate limiting (token bucket + concurrency cap) is
//     applied by the caller via createEndpointRateLimiter(); deferral
//     is not a failed attempt and must not consume retry budget.
//
// Explicit dev mode (GATEWAY_DEV_MODE=1, refused under
// NODE_ENV=production by the server) relaxes scheme/port/address rules
// so local fixtures can receive webhooks on http://127.0.0.1:<port>.
// Redirect refusal and rate limiting still apply in dev mode.
//
// Zero dependencies: Node.js builtins only.
import { lookup } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";

export class OutboundUrlError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "OutboundUrlError";
    this.code = code; // stable machine-readable reason, safe to surface
  }
}
const reject = (code, message) => {
  throw new OutboundUrlError(code, message);
};

// ------------------------------------------------------------ IP policy
// Public = globally routable unicast. Everything else — private,
// loopback, link-local (incl. the 169.254.169.254 cloud-metadata
// address), CGNAT, documentation/benchmarking ranges, multicast,
// reserved, and IPv6 transition mechanisms that embed an IPv4 address
// (v4-mapped, NAT64, 6to4, Teredo) — is refused rather than decoded.
export function isPublicIp(ip) {
  const version = isIP(String(ip));
  if (version === 4) {
    const [a, b, c] = String(ip).split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return false; // this-net, private, loopback
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT 100.64/10
    if (a === 169 && b === 254) return false; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false; // private 172.16/12
    if (a === 192 && b === 0 && c === 0) return false; // 192.0.0/24 special-purpose
    if (a === 192 && b === 0 && c === 2) return false; // TEST-NET-1
    if (a === 192 && b === 88 && c === 99) return false; // 6to4 relay (deprecated)
    if (a === 192 && b === 168) return false; // private
    if (a === 198 && (b === 18 || b === 19)) return false; // benchmarking 198.18/15
    if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return false; // TEST-NET-3
    if (a >= 224) return false; // multicast 224/4 + reserved 240/4 + broadcast
    return true;
  }
  if (version === 6) {
    const groups = expandIpv6(String(ip));
    if (!groups) return false;
    // Global unicast is 2000::/3. That alone excludes loopback (::1),
    // unspecified (::), v4-mapped (::ffff:0/96), NAT64 (64:ff9b::/96),
    // discard (100::/64), unique-local (fc00::/7), link-local
    // (fe80::/10) and multicast (ff00::/8).
    if ((groups[0] & 0xe000) !== 0x2000) return false;
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return false; // documentation
    if (groups[0] === 0x2001 && groups[1] === 0x0002 && groups[2] === 0) return false; // benchmarking 2001:2::/48
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return false; // Teredo 2001::/32
    if (groups[0] === 0x2001 && (groups[1] & 0xfff0) === 0x0020) return false; // ORCHIDv2 2001:20::/28
    if (groups[0] === 0x2002) return false; // 6to4 embeds an IPv4 address
    if (groups[0] === 0x3fff && (groups[1] & 0xf000) === 0) return false; // documentation 3fff::/20
    if (groups[0] === 0x5f00) return false; // SRv6 SIDs 5f00::/16
    return true;
  }
  return false; // unparseable resolver output is never public
}

function expandIpv6(ip) {
  let text = ip.toLowerCase().split("%")[0]; // drop zone id if present
  // Embedded dotted-quad tail (e.g. ::ffff:127.0.0.1 before URL
  // normalization) becomes two hex groups.
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    if (isIP(v4[1]) !== 4) return null;
    const [a, b, c, d] = v4[1].split(".").map(Number);
    text = text.slice(0, -v4[1].length) +
      ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parse = (s) => (s === "" ? [] : s.split(":").map((g) => parseInt(g, 16)));
  let groups;
  if (halves.length === 2) {
    const left = parse(halves[0]);
    const right = parse(halves[1]);
    if (left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    groups = parse(text);
  }
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) {
    return null;
  }
  return groups;
}

// ------------------------------------------------------------ URL policy
const MAX_URL_LENGTH = 2048;
const NON_PUBLIC_SUFFIXES = [".localhost", ".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];

// Synchronous shape checks. Returns a normalized URL (lowercase host,
// trailing dot stripped) or throws OutboundUrlError. DNS is checked
// separately in validateOutboundUrl(), and again at delivery time.
export function parseOutboundUrl(raw, {
  allowInsecureHttp = false, // dev mode only
  allowPrivateAddresses = false, // dev mode only
  label = "callback URL",
} = {}) {
  const text = String(raw ?? "");
  if (!text || text.length > MAX_URL_LENGTH) {
    reject("invalid_url", `${label} must be a URL of at most ${MAX_URL_LENGTH} characters`);
  }
  let url;
  try {
    url = new URL(text);
  } catch {
    reject("invalid_url", `${label} must be a valid URL`);
  }
  if (url.username || url.password) {
    reject("url_credentials_forbidden", `${label} must not embed credentials`);
  }
  if (url.hash) reject("url_fragment_forbidden", `${label} must not contain a fragment`);
  const dev = allowInsecureHttp || allowPrivateAddresses;
  if (url.protocol !== "https:" && !(allowInsecureHttp && url.protocol === "http:")) {
    reject("https_required", `${label} must use https${allowInsecureHttp ? " (http allowed in dev mode)" : ""}`);
  }
  if (!dev && url.port && url.port !== "443") {
    // A callback on a non-standard port is a port-scan primitive against
    // whatever the hostname resolves to; production callbacks are 443.
    reject("port_forbidden", `${label} must use port 443 in production`);
  }
  let host = url.hostname.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1); // FQDN root dot
  if (!host) reject("invalid_url", `${label} must contain a host`);
  const literal = host.startsWith("[") ? host.slice(1, -1) : host;
  if (isIP(literal)) {
    if (!allowPrivateAddresses && !isPublicIp(literal)) {
      reject("non_public_address", `${label} host ${literal} is not a public address`);
    }
  } else {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host)) {
      reject("invalid_host", `${label} host ${host} is not a valid DNS name`);
    }
    if (!allowPrivateAddresses) {
      if (host === "localhost" || NON_PUBLIC_SUFFIXES.some((s) => host.endsWith(s))) {
        reject("non_public_host", `${label} host ${host} is not a public DNS name`);
      }
      if (!host.includes(".")) {
        reject("non_public_host", `${label} host ${host} must be a fully-qualified public DNS name`);
      }
    }
  }
  url.hostname = host;
  return url;
}

// Default resolver: all A/AAAA answers, verbatim order. Tests inject a
// mock resolver (function or via the gateway's mock-file env) so SSRF
// cases never touch real DNS.
export async function defaultResolver(hostname) {
  return lookup(hostname, { all: true, verbatim: true });
}

function normalizeAddresses(raw, hostname) {
  const list = (Array.isArray(raw) ? raw : [raw]).map((entry) =>
    typeof entry === "string" ? { address: entry, family: isIP(entry) } : entry);
  const addresses = list.filter((e) => e && isIP(String(e.address)));
  if (!addresses.length) {
    reject("dns_no_records", `no A/AAAA records resolved for ${hostname}`);
  }
  if (addresses.length > 32) {
    reject("dns_too_many_records", `too many A/AAAA records for ${hostname}`);
  }
  return addresses.map((e) => ({ address: String(e.address), family: isIP(String(e.address)) }));
}

// Full validation: shape + DNS. Every resolved address must be public
// (unless dev mode) — a mixed answer set is a rebinding attempt, not a
// partially usable endpoint. Returns {url, addresses}; delivery pins
// the connection to exactly these addresses. DNS is time-bounded
// (timeoutMs, cycle 22): a hanging resolver must not hold a delivery
// attempt — and its rate-limiter concurrency slot — forever.
export async function validateOutboundUrl(raw, {
  resolver = defaultResolver,
  label = "callback URL",
  timeoutMs = 10_000,
  ...shapeOptions
} = {}) {
  const url = parseOutboundUrl(raw, { label, ...shapeOptions });
  const host = url.hostname.startsWith("[") ? url.hostname.slice(1, -1) : url.hostname;
  if (isIP(host)) return { url, addresses: [{ address: host, family: isIP(host) }] };
  let resolved;
  let timer;
  try {
    resolved = await Promise.race([
      Promise.resolve().then(() => resolver(host)),
      new Promise((_, rejectPromise) => {
        timer = setTimeout(() => rejectPromise(new OutboundUrlError(
          "dns_resolution_failed",
          `${label} host ${host} DNS lookup timed out after ${timeoutMs}ms`)), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } catch (err) {
    if (err instanceof OutboundUrlError) throw err;
    reject("dns_resolution_failed", `${label} host ${host} did not resolve (${err.code ?? err.message})`);
  } finally {
    clearTimeout(timer);
  }
  const addresses = normalizeAddresses(resolved, host);
  if (!shapeOptions.allowPrivateAddresses) {
    const bad = addresses.find((e) => !isPublicIp(e.address));
    if (bad) {
      reject("non_public_address",
        `${label} host ${host} resolves to non-public address ${bad.address}; refusing`);
    }
  }
  return { url, addresses };
}

// ------------------------------------------------------------ delivery
// POST JSON to a validated callback URL. Re-validates (including DNS)
// on every call, pins the socket to the validated addresses, verifies
// the TLS certificate against the original hostname, never follows
// redirects, caps the response body it will drain, and enforces one
// overall deadline. Returns {status, headers, redirect} — any 3xx has
// redirect:true and is the caller's delivery failure, never a hop.
export async function postOutboundJson(raw, {
  headers = {},
  body = "",
  timeoutMs = 10_000,
  maxResponseBytes = 64 * 1024,
  userAgent = "merchant-agent-protocol-gateway/0.1",
  ...validateOptions
} = {}) {
  // One overall deadline: DNS consumes part of the budget and the
  // transport gets only what remains (cycle 22).
  const startedAt = Date.now();
  const { url, addresses } = await validateOutboundUrl(raw, { ...validateOptions, timeoutMs });
  const host = url.hostname.startsWith("[") ? url.hostname.slice(1, -1) : url.hostname;
  const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
  const transport = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn(value);
    };
    const req = transport(url, {
      method: "POST",
      agent: false, // no pooling: a reused socket would skip re-validation
      // Pin to the addresses validated above. Node still sends the
      // original Host header and (for https) uses servername for SNI +
      // certificate verification against the hostname, not the IP.
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      ...(url.protocol === "https:" && !isIP(host) ? { servername: host } : {}),
      headers: {
        "user-agent": userAgent,
        ...headers,
        "content-length": String(payload.length),
        connection: "close",
      },
    }, (res) => {
      let drained = 0;
      res.on("data", (chunk) => {
        drained += chunk.length;
        if (drained > maxResponseBytes) res.destroy(); // body is ignored; stop reading it
      });
      const done = () => settle(resolvePromise, {
        status: res.statusCode,
        headers: res.headers,
        redirect: res.statusCode >= 300 && res.statusCode < 400,
      });
      res.on("end", done);
      res.on("close", done);
      res.on("error", done); // status already known; body errors don't change it
    });
    const deadline = setTimeout(() => {
      req.destroy(new Error(`callback delivery timed out after ${timeoutMs}ms`));
    }, Math.max(1, timeoutMs - (Date.now() - startedAt)));
    deadline.unref?.();
    req.on("error", (err) => settle(rejectPromise, err));
    req.end(payload);
  });
}

// ------------------------------------------------------------ rate limiting
// Per-endpoint fairness: token bucket (sustained rate + burst) plus a
// concurrency cap, keyed by endpoint. acquire() never queues internally
// — it reports retryAfterMs so the delivery engine can defer the entry
// without consuming a retry attempt. Buckets are process-local (like
// the delivery timers); the durable retry state is the webhook log.
// The bucket map itself is bounded (maxBuckets, cycle 4): keys are
// attacker-chosen (endpoint URLs, source IPs, agent keys), so a rotating
// key flood must not grow memory without bound. A bucket that has
// refilled to capacity with nothing in flight is indistinguishable from
// an absent bucket and is evicted first; if every bucket is still
// actively limiting, a new key is refused with reason "capacity"
// (fail closed) rather than allocated.
export function endpointRateLimitKey(raw) {
  try {
    const url = new URL(String(raw));
    return `${url.origin}${url.pathname}`;
  } catch {
    return String(raw);
  }
}

export function createEndpointRateLimiter({
  limit = 60, // sustained deliveries per window, per endpoint
  windowMs = 60_000,
  burst = null, // bucket capacity; defaults to limit
  maxConcurrent = 4,
  maxBuckets = 10_000, // hard bound on distinct keys held in memory
  now = Date.now,
} = {}) {
  const capacity = Math.max(1, burst ?? limit);
  const refillPerMs = limit / windowMs;
  const bucketCap = Math.max(1, Math.floor(maxBuckets) || 10_000);
  const buckets = new Map(); // key -> {tokens, updatedAt, inFlight}
  function refill(b) {
    const elapsed = Math.max(0, now() - b.updatedAt);
    b.tokens = Math.min(capacity, b.tokens + elapsed * refillPerMs);
    b.updatedAt = now();
    return b;
  }
  // Evict every bucket that no longer limits anyone (full + idle). Safe
  // at any time: recreating it later starts from the same full state.
  function prune() {
    let evicted = 0;
    for (const [k, v] of buckets) {
      if (v.inFlight === 0 && refill(v).tokens >= capacity) {
        buckets.delete(k);
        evicted++;
      }
    }
    return evicted;
  }
  function bucket(key) {
    let b = buckets.get(key);
    if (!b) {
      if (buckets.size >= bucketCap) prune();
      if (buckets.size >= bucketCap) return null; // all buckets active: fail closed
      b = { tokens: capacity, updatedAt: now(), inFlight: 0 };
      buckets.set(key, b);
    }
    return refill(b);
  }
  return {
    acquire(key) {
      const b = bucket(key);
      if (!b) {
        return { allowed: false, reason: "capacity", retryAfterMs: Math.min(windowMs, 1000) };
      }
      if (b.inFlight >= maxConcurrent) {
        return { allowed: false, reason: "concurrency", retryAfterMs: 250 };
      }
      if (b.tokens < 1) {
        return {
          allowed: false, reason: "rate",
          retryAfterMs: Math.max(1, Math.ceil((1 - b.tokens) / refillPerMs)),
        };
      }
      b.tokens -= 1;
      b.inFlight += 1;
      let released = false;
      return {
        allowed: true,
        release() {
          if (released) return;
          released = true;
          b.inFlight = Math.max(0, b.inFlight - 1);
        },
      };
    },
    prune,
    // Introspection for tests/admin: current bucket state for a key.
    snapshot(key) {
      const b = bucket(key);
      if (!b) return { tokens: 0, inFlight: 0, capacity, limit, windowMs, maxConcurrent, buckets: buckets.size, maxBuckets: bucketCap };
      return { tokens: Math.floor(b.tokens), inFlight: b.inFlight, capacity, limit, windowMs, maxConcurrent, buckets: buckets.size, maxBuckets: bucketCap };
    },
  };
}
