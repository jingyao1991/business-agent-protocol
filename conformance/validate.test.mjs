#!/usr/bin/env node
// Test-mode gate tests for conformance/validate.mjs (KNOWN-ISSUES #7).
//
// The validator's approve/execute/cancel/dispute probes create and cancel
// a real transaction, so they must run only against loopback endpoints,
// endpoints whose *signed* discovery declares environment:"test", or an
// exact host named by --allow-production-probes=<host>. Everything else
// (production, undeclared, invalid, unsigned "test") gets read-only
// checks only, with mutating checks reported SKIPPED.
//
//   node validate.test.mjs
import { spawn } from "node:child_process";
import { createServer, get as httpGet } from "node:http";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { hostname, networkInterfaces } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validatorProbeGate, validatorParseArgs, validatorIsLoopbackHost } from "./validate.mjs";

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
check("loopback 127.0.0.1 allowed regardless of declaration",
  gate("http://127.0.0.1:8787", "production").allowed);
check("loopback 127.0.0.0/8 allowed", gate("http://127.5.0.9:8787", undefined).allowed);
check("localhost + *.localhost allowed",
  gate("http://localhost:8787", undefined).allowed && gate("http://dev.localhost:8787", undefined).allowed);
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
    bap_version: "0.1", protocol_versions: ["0.1"],
    ...(environment === undefined ? {} : { environment }),
    business: { legal_name: "Fake Co", display_name: "Fake", domain: "shop.example.com" },
    signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active", public_key: pub }],
    endpoints: { capabilities: "https://shop.example.com/bap/capabilities",
      actions: "https://shop.example.com/bap/actions" },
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
    res.end(JSON.stringify({ code: `bap.${category}.${code}`, category, message: code,
      retryable: false, occurred_at: new Date().toISOString() }));
  };
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://fake.local").pathname;
    const json = (obj) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (path === "/.well-known/business-agent.json") { hits.discovery++; return json(discovery); }
    if (path === "/bap/capabilities") { hits.capabilities++; return json({ capabilities: [capability] }); }
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      let parsed = {};
      try { parsed = JSON.parse(body || "{}"); } catch { /* keep {} */ }
      if (path === "/bap/actions/quote") {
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
        if (path === `/bap/actions/${action}`) { hits[action]++; return error(res, 400, "validation", "fake_refusal"); }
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
      const req = httpGet(`http://${host}:${port}/.well-known/business-agent.json`,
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
      const { code, stderr, report } = await runValidator(
        [`http://${remoteHost}:${port}`, "--require", "L1", "--json", ...c.extra]);
      const mutatingHits = hits.approve + hits.execute + hits.cancel + hits.dispute;
      check(`${c.name}: mutating probes ${c.expectProbes ? "ran" : "never sent"}`,
        c.expectProbes ? mutatingHits > 0 : mutatingHits === 0,
        `approve=${hits.approve} execute=${hits.execute} cancel=${hits.cancel} dispute=${hits.dispute}`);
      check(`${c.name}: read-only checks still ran (discovery/capabilities/quote)`,
        hits.discovery > 0 && hits.capabilities > 0 && hits.quote > 0);
      check(`${c.name}: report records environment + gate outcome`,
        report?.environment === c.expectEnv &&
        report?.mutating_probes === (c.expectProbes ? "ran" : "refused") &&
        (report?.production_probe_override ?? null) === (c.expectOverride ?? null),
        `environment=${report?.environment} mutating=${report?.mutating_probes} override=${report?.production_probe_override}`);
      if (!c.expectProbes) {
        const expectAchieved = c.expectAchieved ?? "L1";
        const expectExit = c.expectExit ?? 0;
        check(`${c.name}: refused checks are SKIPPED (14), level capped at ${expectAchieved}, gate loudly logged`,
          report?.skipped === 14 && report?.achieved === expectAchieved &&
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
      check("loopback production-declared endpoint still gets mutating probes (local dev)",
        hits.approve > 0 && report?.mutating_probes === "ran");
    } finally { await close(server); }
  }
  const badRequire = await runValidator(["http://127.0.0.1:1", "--require", "L9"]);
  check("CLI --require L9 exits 2 with usage (not silent pass)",
    badRequire.code === 2 && /usage:/.test(badRequire.stderr), `exit=${badRequire.code}`);
  const badOverride = await runValidator(["https://shop.example.com", "--allow-production-probes=*.example.com"]);
  check("CLI wildcard override exits 2 with usage",
    badOverride.code === 2 && /exact bare host/.test(badOverride.stderr), `exit=${badOverride.code}`);
}

await e2e();
console.log(`\n${passed}/${passed + failed} checks passed`);
process.exit(failed ? 1 : 0);
