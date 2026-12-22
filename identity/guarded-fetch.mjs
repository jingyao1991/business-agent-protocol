// identity/guarded-fetch.mjs — SSRF-guarded outbound fetch, shared by the
// registry (submitted-domain discovery/capabilities fetches) and available
// to any in-repo caller that fetches a counterparty-chosen URL. The
// conformance validator carries an independent copy of this policy
// (conformance/validate.mjs) so it stays a single self-contained file
// sharing no code with the servers it checks; the two implementations are
// pinned to the same behaviour by their test suites.
//
// Pattern reused from identity/resolver.mjs (guarded identity fetch) and
// gateway/outbound.mjs (callback delivery): resolve DNS ourselves,
// require EVERY answer to be acceptable (one private answer poisons the
// set — a mixed answer is a rebinding attempt, not a partially usable
// endpoint), then pin the TCP connection to exactly the validated
// addresses via a custom `lookup`, with TLS SNI + certificate
// verification against the original hostname and no connection pooling.
// There is no check-then-fetch window: the address checked is the
// address connected to, on every call (DNS is re-resolved and
// re-validated per call, so a name that rebinds between calls is refused
// on the next call, never connected to).
//
// Modes:
//   "public"           (default) https only, port 443 only, public DNS
//                      name or public IP literal, every A/AAAA answer
//                      globally routable (identity/resolver.mjs
//                      isPublicIp: private/loopback/link-local/CGNAT/
//                      documentation/transition-embedded-private all
//                      refused).
//   "loopback"         local development only: host must be localhost,
//                      *.localhost, or a loopback literal, and every DNS
//                      answer must be loopback (a "localhost" that
//                      resolves outward is refused, not followed).
//                      http/https, any port.
//   "private-operator" explicit operator opt-in for staging/LAN targets
//                      the operator themselves named: http/https, any
//                      port, private answers allowed — pinning, caps,
//                      and redirect refusal still apply. Never enable
//                      this for submitter-chosen URLs.
//
// Always: no embedded credentials, no fragment, redirects are returned
// (never followed), response body byte-capped (decompressed size capped
// too), one overall deadline covering DNS + connect + body.
// Zero dependencies: Node.js builtins only.
import { lookup as dnsLookupDefault } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { brotliDecompress, gunzip, inflate } from "node:zlib";
import { isPublicIp } from "./resolver.mjs";

export { isPublicIp };

export class GuardedFetchError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "GuardedFetchError";
    this.code = code; // stable machine-readable reason, safe to surface
  }
}
const reject = (code, message) => { throw new GuardedFetchError(code, message); };

const MAX_URL_LENGTH = 2048;
const NON_PUBLIC_SUFFIXES = [".localhost", ".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];

export const isLoopbackIp = (ip) =>
  ip === "::1" || (isIP(ip) === 4 && ip.split(".")[0] === "127");
export const isLoopbackHost = (hostname) => {
  const h = String(hostname ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return h === "localhost" || h.endsWith(".localhost") || isLoopbackIp(h);
};

const bareHost = (url) => {
  let host = url.hostname.toLowerCase();
  if (host.startsWith("[")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1); // FQDN root dot
  return host;
};

/** Synchronous URL-shape policy for a mode. Returns {url, host} or throws. */
export function parseGuardedUrl(raw, { mode = "public", label = "URL" } = {}) {
  const text = String(raw ?? "");
  if (!text || text.length > MAX_URL_LENGTH || /[\s\u0000-\u001f\u007f]/.test(text)) {
    reject("invalid_url", `${label} must be a URL of at most ${MAX_URL_LENGTH} characters without whitespace/control characters`);
  }
  let url;
  try { url = new URL(text); } catch { reject("invalid_url", `${label} must be a valid URL`); }
  if (url.username || url.password) reject("url_credentials_forbidden", `${label} must not embed credentials`);
  if (url.hash) reject("url_fragment_forbidden", `${label} must not contain a fragment`);
  const host = bareHost(url);
  if (!host) reject("invalid_url", `${label} must contain a host`);
  if (mode === "public") {
    if (url.protocol !== "https:") reject("https_required", `${label} must use https`);
    if (url.port && url.port !== "443") {
      // A non-standard port is a port-scan primitive against whatever the
      // hostname resolves to; public endpoints live on 443.
      reject("port_forbidden", `${label} must use port 443`);
    }
    if (isIP(host)) {
      if (!isPublicIp(host)) reject("non_public_address", `${label} host ${host} is not a public address`);
    } else {
      // URL parser has already normalized obfuscated IPv4 forms
      // (0x7f000001, 2130706433, 0177.0.0.1, 127.1) to dotted quad, so
      // they are caught by the isIP branch above, never reach here.
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host) ||
          /^\d+$/.test(host.split(".").at(-1))) {
        reject("invalid_host", `${label} host ${host} is not a fully-qualified public DNS name`);
      }
      if (NON_PUBLIC_SUFFIXES.some((s) => host.endsWith(s))) {
        reject("non_public_host", `${label} host ${host} is not a public DNS name`);
      }
    }
  } else if (mode === "loopback") {
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      reject("https_required", `${label} must use http or https`);
    }
    if (!isLoopbackHost(host)) {
      reject("non_loopback_host", `${label} host ${host} is not a loopback host`);
    }
  } else if (mode === "private-operator") {
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      reject("https_required", `${label} must use http or https`);
    }
  } else {
    reject("invalid_options", `unknown guarded-fetch mode ${JSON.stringify(mode)}`);
  }
  url.hostname = isIP(host) === 6 ? `[${host}]` : host;
  return { url, host };
}

async function resolveValidated(host, { mode, dnsLookup, timeoutMs, label }) {
  if (isIP(host)) return [{ address: host, family: isIP(host) }];
  const lookup = dnsLookup ?? ((h) => dnsLookupDefault(h, { all: true, verbatim: true }));
  let records;
  let timer;
  try {
    records = await Promise.race([
      Promise.resolve().then(() => lookup(host)),
      new Promise((_, rej) => {
        timer = setTimeout(() => rej(new GuardedFetchError(
          "dns_resolution_failed", `${label} host ${host} DNS lookup timed out after ${timeoutMs}ms`)), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } catch (err) {
    if (err instanceof GuardedFetchError) throw err;
    reject("dns_resolution_failed", `${label} host ${host} did not resolve (${err?.code ?? err?.message ?? err})`);
  } finally { clearTimeout(timer); }
  const seen = new Set();
  const addresses = [];
  for (const entry of Array.isArray(records) ? records : [records]) {
    const address = typeof entry === "string" ? entry : String(entry?.address ?? "");
    if (!isIP(address) || address.includes("%")) {
      reject("dns_resolution_failed", `DNS for ${host} returned a non-IP record`);
    }
    if (seen.has(address)) continue;
    seen.add(address);
    addresses.push({ address, family: isIP(address) });
  }
  if (!addresses.length) reject("dns_no_records", `no A/AAAA records resolved for ${host}`);
  if (addresses.length > 32) reject("dns_too_many_records", `too many A/AAAA records for ${host}`);
  if (mode === "public") {
    const bad = addresses.find((a) => !isPublicIp(a.address));
    if (bad) {
      reject("non_public_address",
        `${label} host ${host} resolves to non-public address ${bad.address}; refusing to connect`);
    }
  } else if (mode === "loopback") {
    const bad = addresses.find((a) => !isLoopbackIp(a.address));
    if (bad) {
      reject("non_loopback_address",
        `${label} host ${host} resolves to non-loopback address ${bad.address}; refusing to connect`);
    }
  }
  return addresses;
}

// Default transport: pinned to `addresses`, SNI/cert against hostname,
// agent:false (a pooled socket would skip re-validation), body capped.
function defaultTransport(url, { method, headers, body, addresses, timeoutMs, maxBytes }) {
  const host = bareHost(url);
  const transport = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settle = (fn, v) => { if (!settled) { settled = true; clearTimeout(deadline); fn(v); } };
    const req = transport(url, {
      method,
      agent: false,
      lookup: (hostname, options, callback) => {
        if (typeof options === "function") { callback = options; options = {}; }
        if (hostname.toLowerCase().replace(/\.$/, "") !== host) {
          callback(new Error(`lookup for unexpected host ${hostname}`));
          return;
        }
        const pool = options?.family ? addresses.filter((a) => a.family === options.family) : addresses;
        if (!pool.length) {
          callback(Object.assign(new Error(`no validated address for ${host}`), { code: "ENOTFOUND" }));
          return;
        }
        if (options?.all) callback(null, pool.map((a) => ({ ...a })));
        else callback(null, pool[0].address, pool[0].family);
      },
      ...(url.protocol === "https:" && !isIP(host)
        ? { servername: host, rejectUnauthorized: true, minVersion: "TLSv1.2" } : {}),
      headers: { ...headers, connection: "close" },
    }, (res) => {
      const chunks = [];
      let total = 0;
      // Compressed bodies may expand; cap the wire bytes generously and
      // the decompressed bytes exactly (in guardedFetch).
      const wireCap = maxBytes * 4 + 64 * 1024;
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total > wireCap) {
          req.destroy(new GuardedFetchError("response_too_large", `response exceeded ${maxBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => settle(resolvePromise, {
        status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks),
      }));
      res.on("error", (err) => settle(rejectPromise, err));
    });
    const deadline = setTimeout(() => {
      req.destroy(new GuardedFetchError("fetch_timeout", `fetch timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    deadline.unref?.();
    req.on("error", (err) => settle(rejectPromise, err));
    req.end(body);
  });
}

async function decompress(body, encoding, maxBytes) {
  const enc = String(encoding ?? "identity").trim().toLowerCase();
  if (enc === "identity" || enc === "") return body;
  const fn = enc === "gzip" || enc === "x-gzip" ? gunzip
    : enc === "deflate" ? inflate
    : enc === "br" ? brotliDecompress : null;
  if (!fn) reject("invalid_content_encoding", `content-encoding ${JSON.stringify(enc)} is not accepted`);
  return new Promise((resolvePromise, rejectPromise) => {
    fn(body, { maxOutputLength: maxBytes + 1 }, (err, out) => {
      if (err) {
        rejectPromise(err.code === "ERR_BUFFER_TOO_LARGE"
          ? new GuardedFetchError("response_too_large", `response exceeded ${maxBytes} bytes`)
          : new GuardedFetchError("invalid_content_encoding", `response body is not valid ${enc}`));
      } else resolvePromise(out);
    });
  });
}

/**
 * Fetch `rawUrl` under the SSRF guard. Returns
 * {status, ok, headers, body:Buffer, redirect, addresses} — a 3xx is
 * returned with redirect:true, never followed. Throws GuardedFetchError
 * (with .code) on policy refusal, DNS failure, timeout, or over-cap body.
 *
 * Injectable for tests: dnsLookup(host) => [{address,family}|string],
 * transport(url, {method,headers,body,addresses,timeoutMs,maxBytes}) =>
 * {status,headers,body}. An injected transport MUST connect only to
 * `addresses` with TLS verified against the URL hostname, or the SSRF
 * guarantees lapse (same contract as identity/resolver.mjs).
 */
export async function guardedFetch(rawUrl, {
  method = "GET",
  headers = {},
  body = undefined,
  mode = "public",
  label = "URL",
  timeoutMs = 15_000,
  maxBytes = 1024 * 1024,
  userAgent = "merchant-agent-protocol/0.1",
  dnsLookup = undefined,
  transport = undefined,
} = {}) {
  const { url, host } = parseGuardedUrl(rawUrl, { mode, label });
  // One overall deadline: DNS consumes part of the budget and the
  // transport gets only what remains (not a second full timeoutMs).
  const startedAt = Date.now();
  const addresses = await resolveValidated(host, { mode, dnsLookup, timeoutMs, label });
  const remainingMs = timeoutMs - (Date.now() - startedAt);
  if (remainingMs <= 0) reject("fetch_timeout", `${label} fetch timed out after ${timeoutMs}ms`);
  const payload = body === undefined || body === null ? undefined
    : Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
  const sendHeaders = {
    "user-agent": userAgent,
    "accept-encoding": "gzip, deflate, br",
    ...headers,
    ...(payload ? { "content-length": String(payload.length) } : {}),
  };
  let response;
  try {
    response = await (transport ?? defaultTransport)(url, {
      method, headers: sendHeaders, body: payload, addresses,
      timeoutMs: remainingMs, maxBytes,
    });
  } catch (err) {
    if (err instanceof GuardedFetchError) throw err;
    reject("fetch_failed", `${label} fetch failed: ${err?.code ?? err?.message ?? err}`);
  }
  const status = response?.status;
  if (typeof status !== "number") reject("fetch_failed", `${label} transport returned no status`);
  const resHeaders = {};
  for (const [k, v] of Object.entries(response.headers ?? {})) {
    resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  let resBody = response.body ?? Buffer.alloc(0);
  if (typeof resBody === "string") resBody = Buffer.from(resBody, "utf8");
  else if (resBody instanceof Uint8Array) resBody = Buffer.from(resBody);
  else reject("fetch_failed", `${label} transport returned a body that is not string|Buffer`);
  const declared = Number(resHeaders["content-length"]);
  if (Number.isFinite(declared) && declared > maxBytes * 4 + 64 * 1024) {
    reject("response_too_large", `response exceeded ${maxBytes} bytes`);
  }
  resBody = await decompress(resBody, resHeaders["content-encoding"], maxBytes);
  if (resBody.length > maxBytes) reject("response_too_large", `response exceeded ${maxBytes} bytes`);
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: resHeaders,
    body: resBody,
    redirect: status >= 300 && status < 400,
    addresses,
  };
}
