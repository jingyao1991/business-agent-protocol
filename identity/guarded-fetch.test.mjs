#!/usr/bin/env node
// SSRF guard tests for identity/guarded-fetch.mjs (security-review R2):
// mock DNS private/mixed/rebinding answers are refused before any
// transport call, validated addresses are the pinned addresses handed to
// the transport, and the default transport really connects only to the
// pinned address (a hostname that does not exist in real DNS resolves
// via the mock to a local server and is fetched).
//
//   node guarded-fetch.test.mjs
import { createServer } from "node:http";
import { gzipSync } from "node:zlib";
import { guardedFetch, GuardedFetchError, isPublicIp, parseGuardedUrl } from "./guarded-fetch.mjs";

let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  ok ? passed++ : failed++;
}
const PUBLIC = "93.184.216.34";
const okTransport = (capture) => async (url, opts) => {
  capture.push({ url: url.href, addresses: opts.addresses, method: opts.method });
  return { status: 200, headers: { "content-type": "application/json" }, body: '{"ok":true}' };
};
async function expectBlock(name, promise, code, capture) {
  try {
    await promise;
    check(name, false, "fetch unexpectedly succeeded");
  } catch (err) {
    check(name, err instanceof GuardedFetchError && err.code === code && capture.length === 0,
      `code=${err.code} transportCalls=${capture.length}`);
  }
}

console.log("URL shape policy (public mode)");
for (const [name, url, code] of [
  ["http refused", "http://shop.example.com/", "https_required"],
  ["non-443 port refused (port-scan primitive)", "https://shop.example.com:2379/", "port_forbidden"],
  ["embedded credentials refused", "https://user:pass@shop.example.com/", "url_credentials_forbidden"],
  ["fragment refused", "https://shop.example.com/#x", "url_fragment_forbidden"],
  ["single-label host refused", "https://intranet/", "invalid_host"],
  ["internal-looking subdomain of public name", "https://db.internal.example.com/", null], // shape passes; DNS guard decides
  ["localhost refused", "https://localhost/", "invalid_host"],
  ["*.localhost refused", "https://dev.localhost/", "non_public_host"],
  ["private IP literal refused", "https://10.0.0.5/", "non_public_address"],
  ["metadata IP literal refused", "https://169.254.169.254/latest/meta-data/", "non_public_address"],
  ["obfuscated loopback literal refused (URL-normalized)", "https://0x7f000001/", "non_public_address"],
  ["IPv6 loopback literal refused", "https://[::1]/", "non_public_address"],
  ["IPv4-mapped private literal refused", "https://[::ffff:127.0.0.1]/", "non_public_address"],
  // Local-use NAT64 embeds the IPv4 at bits 48+: this literal's tail
  // looks public (8.8.8.8) but it translates to 169.254.169.254.
  ["local-use NAT64 metadata literal refused", "https://[64:ff9b:1:a9fe:a9fe::808:808]/", "non_public_address"],
]) {
  if (code === null) {
    check(`${name} (shape passes; DNS guard decides)`,
      parseGuardedUrl(url).host === "db.internal.example.com");
    continue;
  }
  let got = null;
  try { parseGuardedUrl(url); } catch (err) { got = err.code; }
  check(name, got === code, `code=${got}`);
}
check("public IP literal + FQDN pass shape",
  parseGuardedUrl(`https://${PUBLIC}/`).host === PUBLIC &&
  parseGuardedUrl("https://Shop.Example.COM./").host === "shop.example.com");
check("isPublicIp classification spot checks",
  isPublicIp(PUBLIC) && !isPublicIp("192.168.1.1") && !isPublicIp("100.64.0.1") &&
  !isPublicIp("::ffff:10.0.0.1") && !isPublicIp("fe80::1") && isPublicIp("2606:4700:4700::1111") &&
  !isPublicIp("64:ff9b:1:a9fe:a9fe::808:808") && !isPublicIp("64:ff9b::a9fe:a9fe"));

console.log("Mock DNS: private / mixed / rebinding answers never reach transport");
for (const [name, answers] of [
  ["private A answer", ["10.0.0.5"]],
  ["loopback A answer", ["127.0.0.1"]],
  ["metadata A answer", ["169.254.169.254"]],
  ["mixed public+private answers poison the set", [PUBLIC, "192.168.0.9"]],
  ["mixed public+loopback-AAAA answers poison the set", [PUBLIC, "::1"]],
  ["IPv4-mapped private answer", ["::ffff:127.0.0.1"]],
  ["CGNAT answer", ["100.64.1.2"]],
  ["local-use NAT64 loopback-embedding answer", ["64:ff9b:1:7f00:1::808:808"]],
]) {
  const capture = [];
  await expectBlock(name,
    guardedFetch("https://shop.example.com/.well-known/merchant-agent-protocol.json", {
      dnsLookup: async () => answers.map((address) => ({ address })),
      transport: okTransport(capture),
    }), "non_public_address", capture);
}
{
  const capture = [];
  await expectBlock("empty DNS answer refused",
    guardedFetch("https://shop.example.com/", {
      dnsLookup: async () => [], transport: okTransport(capture),
    }), "dns_no_records", capture);
  await expectBlock("DNS failure refused",
    guardedFetch("https://shop.example.com/", {
      dnsLookup: async () => { throw Object.assign(new Error("nope"), { code: "ENOTFOUND" }); },
      transport: okTransport(capture),
    }), "dns_resolution_failed", capture);
}
{
  // Rebinding: first call resolves public (fetched, pinned to that
  // answer); the name then rebinds private — the next call must refuse
  // before connecting, not reuse the earlier validation.
  const capture = [];
  let call = 0;
  const dnsLookup = async () => [{ address: call++ === 0 ? PUBLIC : "10.0.0.5" }];
  const first = await guardedFetch("https://shop.example.com/", {
    dnsLookup, transport: okTransport(capture),
  });
  check("rebinding: first (public) answer fetched, pinned to validated address",
    first.ok && capture.length === 1 && capture[0].addresses[0].address === PUBLIC);
  let code = null;
  try {
    await guardedFetch("https://shop.example.com/", { dnsLookup, transport: okTransport(capture) });
  } catch (err) { code = err.code; }
  check("rebinding: second (private) answer refused, no second connection",
    code === "non_public_address" && capture.length === 1, `code=${code} calls=${capture.length}`);
}
{
  const capture = [];
  const res = await guardedFetch("https://shop.example.com/actions/quote", {
    method: "POST", body: "{}",
    dnsLookup: async () => [{ address: PUBLIC }, { address: "2606:4700:4700::1111" }],
    transport: okTransport(capture),
  });
  check("all-public dual-stack answers pass; transport receives exactly the validated set",
    res.ok && capture[0].addresses.length === 2 &&
    capture[0].addresses.every((a) => isPublicIp(a.address)));
}

console.log("Redirects, caps, encoding");
{
  const dnsLookup = async () => [{ address: PUBLIC }];
  const redir = await guardedFetch("https://shop.example.com/", {
    dnsLookup,
    transport: async () => ({ status: 302, headers: { location: "https://169.254.169.254/" }, body: "" }),
  });
  check("redirect returned, never followed", redir.redirect && redir.status === 302 && !redir.ok);
  let code = null;
  try {
    await guardedFetch("https://shop.example.com/", {
      dnsLookup, maxBytes: 16,
      transport: async () => ({ status: 200, headers: {}, body: "x".repeat(100) }),
    });
  } catch (err) { code = err.code; }
  check("over-cap body refused", code === "response_too_large", `code=${code}`);
  const gz = await guardedFetch("https://shop.example.com/", {
    dnsLookup,
    transport: async () => ({ status: 200, headers: { "content-encoding": "gzip" },
      body: gzipSync('{"ok":true}') }),
  });
  check("gzip body decompressed under the cap", gz.body.toString() === '{"ok":true}');
  code = null;
  try {
    await guardedFetch("https://shop.example.com/", {
      dnsLookup, maxBytes: 1024,
      transport: async () => ({ status: 200, headers: { "content-encoding": "gzip" },
        body: gzipSync("x".repeat(100_000)) }),
    });
  } catch (err) { code = err.code; }
  check("gzip bomb refused at decompressed cap", code === "response_too_large", `code=${code}`);
}

console.log("Loopback / private-operator modes + real pinned transport");
{
  const server = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ host: req.headers.host, path: req.url }));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    // pinned.example.test does not exist in real DNS: success here proves
    // the default transport connected to the mock-validated address via
    // its custom lookup, with the original Host header preserved.
    const res = await guardedFetch(`http://pinned.example.test:${port}/discovery`, {
      mode: "private-operator",
      dnsLookup: async () => [{ address: "127.0.0.1" }],
    });
    const doc = JSON.parse(res.body.toString());
    check("default transport pins to validated address (unresolvable name, Host preserved)",
      res.ok && doc.host === `pinned.example.test:${port}` && doc.path === "/discovery",
      JSON.stringify(doc));
    const loop = await guardedFetch(`http://localhost:${port}/`, {
      mode: "loopback", dnsLookup: async () => [{ address: "127.0.0.1" }],
    });
    check("loopback mode: localhost resolving to loopback fetched", loop.ok);
    const capture = [];
    await expectBlock("loopback mode: localhost resolving outward refused",
      guardedFetch(`http://localhost:${port}/`, {
        mode: "loopback", dnsLookup: async () => [{ address: PUBLIC }],
        transport: okTransport(capture),
      }), "non_loopback_address", capture);
    await expectBlock("loopback mode: non-loopback host refused at shape",
      guardedFetch("http://shop.example.com/", {
        mode: "loopback", transport: okTransport(capture),
      }), "non_loopback_host", capture);
  } finally {
    await new Promise((r) => { server.closeAllConnections?.(); server.close(r); });
  }
}

console.log("One overall deadline across DNS + transport");
{
  let transportBudget = null;
  const res = await guardedFetch("https://shop.example.com/", {
    timeoutMs: 200,
    dnsLookup: async () => { await new Promise((r) => setTimeout(r, 120)); return [{ address: PUBLIC }]; },
    transport: async (url, opts) => { transportBudget = opts.timeoutMs;
      return { status: 200, headers: {}, body: "{}" }; },
  });
  check("slow DNS consumes the budget; transport gets only the remainder",
    res.ok && transportBudget !== null && transportBudget <= 100,
    `transportBudget=${transportBudget}ms of 200ms`);
}

console.log(`\n${passed}/${passed + failed} checks passed`);
process.exit(failed ? 1 : 0);
