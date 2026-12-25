#!/usr/bin/env node
// Test-mode gate + SSRF guard tests for conformance/validate.mjs
// (KNOWN-ISSUES #7, security-review R2/R4).
//
// The validator's quote/approve/execute/cancel/dispute probes are
// mutating (a quote may hold capacity/inventory; the rest create and
// cancel a real transaction), so they must run only against loopback
// endpoints, endpoints whose *signed* discovery declares
// environment:"test", or an exact host named by
// --allow-production-probes=<host>. Everything else (production,
// undeclared, invalid, unsigned "test") gets read-only checks
// (discovery/capabilities) only, with mutating checks reported SKIPPED
// and zero quote requests sent. Separately, the SSRF guard must refuse
// private/mixed/rebinding DNS answers before connecting (mock DNS
// below), pin connections to validated addresses, and refuse
// non-https/non-443/private-literal bases unless the operator passes
// --allow-private-addresses for a target they named.
//
//   node validate.test.mjs
import { spawn } from "node:child_process";
import { createServer, get as httpGet } from "node:http";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { hostname, networkInterfaces } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validatorProbeGate, validatorParseArgs, validatorIsLoopbackHost, validatorGuardedCaller, validatorIsPublicIp } from "./validate.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const VALIDATOR = join(HERE, "validate.mjs");
let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  ok ? passed++ : failed++;
}

// --- unit: probe gate matrix -------------------------------------------------
console.log("Probe gate (unit)");
const gate = (baseUrl, environment, sig = true, allow = []) =>
  validatorProbeGate({ baseUrl, discovery: environment === undefined ? {} : { environment },
    discoverySignatureValid: sig, allowProductionProbes: allow });
check("exact loopback production-declared refused without override (cycle 23)",
  !gate("http://127.0.0.1:8787", "production").allowed &&
  gate("http://127.0.0.1:8787", "production", true, ["127.0.0.1"]).allowed &&
  gate("http://127.0.0.1:8787", "test").allowed);
check("non-exact 127.0.0.0/8 refused (cycle 23)", !gate("http://127.5.0.9:8787", undefined).allowed);
check("localhost allowed, *.localhost refused (cycle 23)",
  gate("http://localhost:8787", undefined).allowed && !gate("http://dev.localhost:8787", undefined).allowed);
check("IPv6 loopback allowed", gate("http://[::1]:8787", undefined).allowed);
check("obfuscated IPv4 loopback normalized by URL parser, allowed",
  gate("http://0x7f000001:8787", undefined).allowed && validatorIsLoopbackHost("127.0.0.1"));
check("remote signed environment:test allowed",
  gate("https://shop.example.com", "test").allowed);
check("remote environment:production refused",
  !gate("https://shop.example.com", "production").allowed);
check("remote undeclared environment refused (fail-safe)",
  !gate("https://shop.example.com", undefined).allowed);
check("remote invalid environment value refused, recorded null",
  (() => { const g = gate("https://shop.example.com", "staging"); return !g.allowed && g.environment === null; })());
check("remote environment:test with invalid discovery signature refused (untrusted declaration)",
  !gate("https://shop.example.com", "test", false).allowed);
check("exact-host override allows production probes and is recorded",
  (() => { const g = gate("https://shop.example.com", "production", true, ["shop.example.com"]);
    return g.allowed && g.override === "shop.example.com" && /OVERRIDE/.test(g.reason); })());
check("override for a different host does not allow",
  !gate("https://shop.example.com", "production", true, ["other.example.com"]).allowed);
check("override does not cover subdomains",
  !gate("https://api.shop.example.com", "production", true, ["shop.example.com"]).allowed);
check("override matching is case/trailing-dot insensitive, host still exact",
  gate("https://SHOP.example.com.", "production", true, ["shop.example.com"]).allowed);
check("unparseable base URL refused", !gate("not a url", "test").allowed);
check("remote environment:test over plain HTTP refused (self-signed doc is MITM-substitutable)",
  !gate("http://shop.example.com", "test").allowed);

console.log("Argument parsing (unit)");
check("--require before base URL parses (flag value is not taken as base)",
  validatorParseArgs(["--require", "L3", "http://127.0.0.1:8787"]).base === "http://127.0.0.1:8787");
check("invalid --require is a usage error (was: silently exit 0)",
  Boolean(validatorParseArgs(["http://x.example", "--require", "L9"]).error));
check("unknown flag is a usage error",
  Boolean(validatorParseArgs(["http://x.example", "--force"]).error));
check("override with scheme/port/wildcard is a usage error",
  ["--allow-production-probes=https://shop.example.com",
   "--allow-production-probes=shop.example.com:443",
   "--allow-production-probes=*.example.com",
   "--allow-production-probes="].every((a) => validatorParseArgs(["http://x.example", a]).error));
check("exact-host override parses",
  validatorParseArgs(["https://shop.example.com", "--allow-production-probes=shop.example.com"])
    .allowProductionProbes[0] === "shop.example.com");
check("--allow-private-addresses parses; unknown flags and credential/query bases are usage errors",
  validatorParseArgs(["http://192.168.1.5:8787", "--allow-private-addresses"]).allowPrivateAddresses === true &&
  Boolean(validatorParseArgs(["https://shop.example.com", "--allow-private"]).error) &&
  Boolean(validatorParseArgs(["https://user:pass@shop.example.com"]).error) &&
  Boolean(validatorParseArgs(["https://shop.example.com/?x=1"]).error) &&
  Boolean(validatorParseArgs(["ftp://shop.example.com"]).error));

// --- unit: SSRF guard with mock DNS (R2) -------------------------------------
console.log("SSRF guard (mock DNS)");
{
  const PUBLIC = "93.184.216.34";
  const captureTransport = (capture) => async (url, opts) => {
    capture.push({ url: url.href, addresses: opts.addresses });
    return { status: 200, headers: { "content-type": "application/json" }, body: '{"ok":true}' };
  };
  check("isPublicIp classification matches identity/resolver policy",
    validatorIsPublicIp(PUBLIC) && !validatorIsPublicIp("10.0.0.5") &&
    !validatorIsPublicIp("169.254.169.254") && !validatorIsPublicIp("::ffff:127.0.0.1") &&
    !validatorIsPublicIp("100.64.0.1") && validatorIsPublicIp("2606:4700:4700::1111") &&
    !validatorIsPublicIp("64:ff9b:1:a9fe:a9fe::808:808"));
  for (const [name, answers] of [
    ["private DNS answer refused before connecting", ["10.0.0.5"]],
    ["mixed public+private answers poison the set", [PUBLIC, "192.168.0.9"]],
    ["metadata DNS answer refused", ["169.254.169.254"]],
    ["IPv4-mapped private DNS answer refused", ["::ffff:127.0.0.1"]],
    ["local-use NAT64 metadata-embedding DNS answer refused", ["64:ff9b:1:a9fe:a9fe::808:808"]],
  ]) {
    const capture = [];
    const caller = validatorGuardedCaller({
      baseUrl: "https://shop.example.com",
      dnsLookup: async () => answers.map((address) => ({ address })),
      transport: captureTransport(capture),
    });
    const res = await caller.call("GET", "/.well-known/merchant-agent-protocol.json");
    check(name, caller.mode === "public" && res.status === 0 &&
      res.error === "non_public_address" && capture.length === 0,
      `error=${res.error} transportCalls=${capture.length}`);
  }
  {
    // Rebinding across calls: public first (pinned), private second
    // (refused; earlier validation never reused).
    const capture = [];
    let n = 0;
    const caller = validatorGuardedCaller({
      baseUrl: "https://shop.example.com",
      dnsLookup: async () => [{ address: n++ === 0 ? PUBLIC : "127.0.0.1" }],
      transport: captureTransport(capture),
    });
    const first = await caller.call("GET", "/.well-known/merchant-agent-protocol.json");
    const second = await caller.call("POST", "/merchant-agent-protocol/actions/quote", {});
    check("rebinding: public answer pinned, rebound private answer refused",
      first.ok && capture.length === 1 && capture[0].addresses[0].address === PUBLIC &&
      second.status === 0 && second.error === "non_public_address",
      `calls=${capture.length} second=${second.error}`);
  }
  for (const [name, baseUrl, error] of [
    ["http non-loopback base refused", "http://shop.example.com", "https_required"],
    ["non-443 port refused", "https://shop.example.com:2379", "port_forbidden"],
    ["private IP literal refused", "https://10.0.0.5", "non_public_address"],
    ["obfuscated private literal refused (URL-normalized)", "https://0x0a000005", "non_public_address"],
    ["single-label host refused", "https://intranet", "non_public_host"],
  ]) {
    const capture = [];
    const caller = validatorGuardedCaller({
      baseUrl, dnsLookup: async () => [{ address: PUBLIC }],
      transport: captureTransport(capture),
    });
    const res = await caller.call("GET", "/.well-known/merchant-agent-protocol.json");
    check(name, res.status === 0 && res.error === error && capture.length === 0,
      `error=${res.error}`);
  }
  {
    const capture = [];
    const caller = validatorGuardedCaller({
      baseUrl: "http://192.168.1.5:8787", allowPrivateAddresses: true,
      dnsLookup: async () => [{ address: "192.168.1.5" }],
      transport: captureTransport(capture),
    });
    const res = await caller.call("GET", "/.well-known/merchant-agent-protocol.json");
    check("--allow-private-addresses: operator-named LAN target reachable, still pinned",
      caller.mode === "private-operator" && res.ok &&
      capture[0].addresses[0].address === "192.168.1.5");
    const loopCapture = [];
    const loop = validatorGuardedCaller({
      baseUrl: "http://localhost:8787",
      dnsLookup: async () => [{ address: PUBLIC }],
      transport: captureTransport(loopCapture),
    });
    const loopRes = await loop.call("GET", "/");
    check("loopback base resolving outward refused",
      loop.mode === "loopback" && loopRes.error === "non_loopback_address" && loopCapture.length === 0);
  }
}

// --- end-to-end: fake business on a non-loopback address ---------------------
// Binding the machine's LAN address makes the base URL genuinely
// non-loopback while staying local: the gate must refuse mutating probes
// there unless the signed discovery declares test (or override names it).
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.entries(value).filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
}
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");

function fakeBusiness({ environment, tamperSignature = false } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" }).x;
  const signDoc = (doc) => ({ ...doc, signature: { algorithm: "Ed25519", key_id: "fake-1",
    signed_at: new Date().toISOString(),
    value: sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") } });
  const hits = { discovery: 0, capabilities: 0, quote: 0, approve: 0, execute: 0, cancel: 0, dispute: 0 };
  const discovery = signDoc({
    merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
    ...(environment === undefined ? {} : { environment }),
    business: { legal_name: "Fake Co", display_name: "Fake", domain: "shop.example.com" },
    signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active", public_key: pub }],
    endpoints: { capabilities: "https://shop.example.com/merchant-agent-protocol/capabilities",
      actions: "https://shop.example.com/merchant-agent-protocol/actions" },
    supported_action_types: ["reserve"], conformance_level: "L4",
    policies: { data_use_url: "https://shop.example.com/privacy" },
    human_fallback: { url: "https://shop.example.com/support" },
    graceful_gaps: { unsupported: [{ action: "x", alternative: "https://shop.example.com/support" }],
      feedback_email: "feedback@shop.example.com" },
    scopes_supported: [{ id: "bookings.create", change: "write",
      reversibility: "reversible_with_fee", personal_data: "pseudonymous" }],
    conversation_policy: { ai_disclosure_required: true, human_handoff_available: true },
    updated_at: new Date().toISOString(),
  });
  if (tamperSignature) discovery.business = { ...discovery.business, legal_name: "Tampered Co" };
  const capability = {
    capability_id: "appointment.reserve", action_type: "reserve", title: "Reserve",
    business: { domain: "shop.example.com" },
    input_schema: { type: "object" }, output_schema: { type: "object" },
    pricing: { model: "fixed" }, commitment: { binding_quote: true },
    approval_requirement: "user_approval", data_required: [], idempotency: { required: true },
    extensions: { "org.example.fake": { example_input: { service_id: "haircut", party_size: 1 } } },
  };
  const error = (res, status, category, code) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify({ code: `merchant-agent-protocol.${category}.${code}`, category, message: code,
      retryable: false, occurred_at: new Date().toISOString() }));
  };
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://fake.local").pathname;
    const json = (obj) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (path === "/.well-known/merchant-agent-protocol.json") { hits.discovery++; return json(discovery); }
    if (path === "/merchant-agent-protocol/capabilities") { hits.capabilities++; return json({ capabilities: [capability] }); }
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      let parsed = {};
      try { parsed = JSON.parse(body || "{}"); } catch { /* keep {} */ }
      if (path === "/merchant-agent-protocol/actions/quote") {
        hits.quote++;
        if (parsed.capability_id === "does.not_exist") return error(res, 404, "validation", "unknown_capability");
        const quote = {
          quote_id: randomUUID(), capability_id: parsed.capability_id,
          business: { domain: "shop.example.com" }, parameters: parsed.parameters ?? {},
          price: { amount_minor: 4500, currency: "USD" },
          line_items: [{ label: "Haircut", amount_minor: 4500, currency: "USD" }],
          terms: { summary: "Haircut", cancellation_policy: "Free until start" },
          data_required: [],
          payment: { required: true, amount_cap: { amount_minor: 4500, currency: "USD" } },
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        };
        quote.commitment_hash = { algorithm: "sha-256", value: sha256Hex(quote) };
        return json(signDoc(quote));
      }
      for (const action of ["approve", "execute", "cancel", "dispute"]) {
        if (path === `/merchant-agent-protocol/actions/${action}`) { hits[action]++; return error(res, 400, "validation", "fake_refusal"); }
      }
      return error(res, 404, "validation", "unknown_route");
    });
  });
  return { server, hits };
}

function runValidator(args) {
  return new Promise((resolve) => {
    // Hermetic: strip proxy configuration so the fake business on the
    // LAN address is reached directly, never via an egress proxy.
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (/proxy/i.test(k)) delete env[k];
    const child = spawn(process.execPath, [VALIDATOR, ...args], { stdio: ["ignore", "pipe", "pipe"], env });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => {
      let report = null;
      try { report = JSON.parse(stdout); } catch { /* text mode / usage error */ }
      resolve({ code, stdout, stderr, report });
    });
  });
}
const listen = (server, host) => new Promise((r) => server.listen(0, host, () => r(server.address().port)));
const close = (server) => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); });

const lanIp = Object.values(networkInterfaces()).flat()
  .find((i) => i && i.family === "IPv4" && !i.internal)?.address;
// Candidate non-loopback names/addresses that reach a local server: the
// LAN address, or the machine hostname (often mapped to a loopback
// address in /etc/hosts -- the *name* is what the gate judges). Some
// sandboxes intercept own-IP traffic, so probe before trusting one.
async function reachableRemoteHost() {
  for (const host of [...new Set([lanIp, hostname()].filter(Boolean))]) {
    if (validatorIsLoopbackHost(host)) continue;
    const { server } = fakeBusiness({});
    const port = await listen(server, "0.0.0.0");
    const ok = await new Promise((resolve) => {
      const req = httpGet(`http://${host}:${port}/.well-known/merchant-agent-protocol.json`,
        { timeout: 3000 }, (res) => { res.resume(); resolve(res.statusCode === 200); });
      req.on("error", () => resolve(false));
      req.on("timeout", () => { req.destroy(); resolve(false); });
    });
    await close(server);
    if (ok) return host;
  }
  return null;
}

async function e2e() {
  const remoteHost = await reachableRemoteHost();
  if (!remoteHost) {
    console.log("End-to-end remote gate: SKIPPED (no reachable non-loopback host in this environment; unit matrix above still covers the gate)");
  } else {
  console.log(`End-to-end remote gate (fake business at http://${remoteHost}:<port>)`);
  const cases = [
    { name: "production declaration", opts: { environment: "production" }, extra: [],
      expectProbes: false, expectEnv: "production" },
    { name: "undeclared environment", opts: {}, extra: [],
      expectProbes: false, expectEnv: null },
    // Tampering breaks the L1 discovery-signature check itself, so this
    // case earns no level at all (achieved "none", --require L1 exits 1)
    // -- unlike the other refused cases, whose signed discovery is valid
    // and which therefore still earn L1 on read-only evidence. Granting
    // L1 here would mean trusting an unverifiable discovery document.
    { name: "test declaration, tampered signature", opts: { environment: "test", tamperSignature: true }, extra: [],
      expectProbes: false, expectEnv: "test", expectAchieved: "none", expectExit: 1 },
    { name: "signed test declaration over plain HTTP (untrusted transport)",
      opts: { environment: "test" }, extra: [], expectProbes: false, expectEnv: "test" },
    { name: "production + exact-host override", opts: { environment: "production" },
      extra: [`--allow-production-probes=${remoteHost}`], expectProbes: true, expectEnv: "production",
      expectOverride: remoteHost, expectStderr: /WARNING: --allow-production-probes=/ },
    { name: "production + wrong-host override", opts: { environment: "production" },
      extra: ["--allow-production-probes=other.example.com"], expectProbes: false, expectEnv: "production" },
  ];
  for (const c of cases) {
    const { server, hits } = fakeBusiness(c.opts);
    const port = await listen(server, "0.0.0.0");
    try {
      // The fake business sits on a LAN address over http: reaching it
      // at all requires the explicit operator opt-in (SSRF guard);
      // without it the guard refuses before discovery (tested below).
      const { code, stderr, report } = await runValidator(
        [`http://${remoteHost}:${port}`, "--require", "L1", "--json",
         "--allow-private-addresses", ...c.extra]);
      const mutatingHits = hits.approve + hits.execute + hits.cancel + hits.dispute;
      check(`${c.name}: mutating probes ${c.expectProbes ? "ran" : "never sent"}`,
        c.expectProbes ? mutatingHits > 0 : mutatingHits === 0,
        `approve=${hits.approve} execute=${hits.execute} cancel=${hits.cancel} dispute=${hits.dispute}`);
      check(`${c.name}: read-only checks ran (discovery/capabilities); quote probes ${c.expectProbes ? "ran" : "never sent (R4)"}`,
        hits.discovery > 0 && hits.capabilities > 0 &&
        (c.expectProbes ? hits.quote > 0 : hits.quote === 0),
        `quote=${hits.quote}`);
      check(`${c.name}: report records environment + gate outcome`,
        report?.environment === c.expectEnv &&
        report?.mutating_probes === (c.expectProbes ? "ran" : "refused") &&
        report?.quote_probes === (c.expectProbes ? "ran" : "refused") &&
        report?.ssrf_guard === "private-operator" &&
        (report?.production_probe_override ?? null) === (c.expectOverride ?? null),
        `environment=${report?.environment} mutating=${report?.mutating_probes} override=${report?.production_probe_override}`);
      if (!c.expectProbes) {
        const expectAchieved = c.expectAchieved ?? "L1";
        const expectExit = c.expectExit ?? 0;
        check(`${c.name}: refused checks are SKIPPED (19 incl. quote), level capped at ${expectAchieved}, gate loudly logged`,
          report?.skipped === 19 && report?.achieved === expectAchieved &&
          report.results.filter((r) => r.skipped).every((r) => r.pass === false) &&
          /TEST-MODE GATE/.test(stderr),
          `skipped=${report?.skipped} achieved=${report?.achieved} passed=${report?.passed}/${report?.total}`);
        check(`${c.name}: --require L1 exits ${expectExit} on read-only evidence`, code === expectExit, `exit=${code}`);
        if (c.opts.tamperSignature) {
          check(`${c.name}: discovery-signature L1 check itself failed (no level on unverifiable discovery)`,
            report?.results.some((r) => r.level === "L1" && /discovery signature verifies/.test(r.name) && r.pass === false));
        }
        check(`${c.name}: report records business_domain vs host mismatch (fake domain != remote host)`,
          report?.business_domain === "shop.example.com" && report?.domain_matches_host === false &&
          /does not match the validated host/.test(stderr));
      } else {
        check(`${c.name}: no skipped checks`, report?.skipped === 0, `skipped=${report?.skipped}`);
        if (c.expectStderr) check(`${c.name}: override loudly logged on stderr`, c.expectStderr.test(stderr));
      }
    } finally { await close(server); }
  }

  }
  console.log("End-to-end loopback + usage errors");
  {
    const { server, hits } = fakeBusiness({ environment: "production" });
    const port = await listen(server, "127.0.0.1");
    try {
      const { report } = await runValidator([`http://127.0.0.1:${port}`, "--require", "L1", "--json"]);
      check("loopback production-declared endpoint gets NO mutating probes (cycle 23)",
        hits.approve === 0 && hits.quote === 0 && report?.mutating_probes === "refused" &&
        report?.quote_probes === "refused" && report?.ssrf_guard === "loopback");
    } finally { await close(server); }
  }
  const badRequire = await runValidator(["http://127.0.0.1:1", "--require", "L9"]);
  check("CLI --require L9 exits 2 with usage (not silent pass)",
    badRequire.code === 2 && /usage:/.test(badRequire.stderr), `exit=${badRequire.code}`);
  // SSRF guard at the CLI: private literal / http remote bases are
  // refused before any connection (discovery check fails with the
  // guard code in its detail; no level earned).
  for (const [name, url, code] of [
    ["private IP literal base", "https://10.0.0.5", "non_public_address"],
    ["metadata IP literal base", "https://169.254.169.254", "non_public_address"],
    ["http remote base", "http://shop.example.com", "https_required"],
    ["non-443 remote base", "https://shop.example.com:2379", "port_forbidden"],
  ]) {
    const r = await runValidator([url, "--require", "L1", "--json"]);
    check(`SSRF guard refuses ${name} (${code})`,
      r.code === 1 && r.report?.achieved === "none" && r.report?.ssrf_guard === "public" &&
      r.report?.quote_probes === "refused" && r.report?.skipped === 19 &&
      r.report.results[0].detail.includes(code),
      `exit=${r.code} detail=${r.report?.results[0].detail}`);
  }
  const badOverride = await runValidator(["https://shop.example.com", "--allow-production-probes=*.example.com"]);
  check("CLI wildcard override exits 2 with usage",
    badOverride.code === 2 && /exact bare host/.test(badOverride.stderr), `exit=${badOverride.code}`);
}

await e2e();
console.log(`\n${passed}/${passed + failed} checks passed`);
process.exit(failed ? 1 : 0);
