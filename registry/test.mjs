#!/usr/bin/env node
// End-to-end test for the verified registry prototype.
// Starts the reference business server + registry (injected clock, short
// TTL), registers the business, and asserts: L4 listing earned via the
// public validator, signed badge, search, badge SVG, expiry -> lapsed ->
// excluded from verified search, reverify renews, unverifiable domains
// rejected and never listed. Seeding tests assert the bundled reference/
// demo entries are served separately, never as verified listings or
// adopters, and never issued a badge.
//
//   node test.mjs
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createRegistry } from "./server.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REFERENCE_SERVER = join(HERE, "..", "reference", "typescript", "src", "server.ts");
const DOMAIN = "northwind-studio.example.com"; // reference server's BUSINESS_DOMAIN

let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  ok ? passed++ : failed++;
}
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
async function call(base, method, path, body) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* svg etc. */ }
  return { status: res.status, ok: res.ok, json, text, contentType: res.headers.get("content-type") ?? "" };
}
// Independent badge verification (canonical JSON per spec/CANONICALIZATION.md)
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer or unsafe number in signed/hashed object");
    return String(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("lone surrogate in signed/hashed object");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate in signed/hashed object");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}
function verifyBadge(badge, publicKeyB64Url) {
  if (!badge?.signature?.value) return false;
  const { signature, ...unsigned } = badge;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key, Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}

// --- hardening fixtures -------------------------------------------------------
// A signed discovery document + a fake validator let the hardening cases run
// fast and deterministically (the real validator path is covered above).
const fixtureDir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-registry-test-"));
const fakeValidator = join(fixtureDir, "validator.mjs");
writeFileSync(fakeValidator,
  `console.log(JSON.stringify({ achieved: "L1", passed: 1, total: 1, results: [{ level: "L1", name: "fake", pass: true }] }));\n`);
// Records argv + whether registry secrets leaked into its environment,
// and mimics the real validator's test-mode report fields.
const validatorCallsFile = join(fixtureDir, "validator-calls.jsonl");
const recordingValidator = join(fixtureDir, "recording-validator.mjs");
writeFileSync(recordingValidator, `
import { appendFileSync } from "node:fs";
const override = process.argv.find((a) => a.startsWith("--allow-production-probes="));
appendFileSync(${JSON.stringify(validatorCallsFile)}, JSON.stringify({
  argv: process.argv.slice(2),
  secretInEnv: Boolean(process.env.REGISTRY_PRIVATE_KEY_PEM),
}) + "\\n");
console.log(JSON.stringify({ achieved: "L1", passed: 12, total: 31, skipped: override ? 0 : 19,
  mutating_probes: override ? "ran" : "refused",
  quote_probes: override ? "ran" : "refused", ssrf_guard: "loopback",
  production_probe_override: override ? override.split("=")[1] : null,
  results: [{ level: "L1", name: "fake", pass: true }] }));
`);
const floodingValidator = join(fixtureDir, "flooding-validator.mjs");
writeFileSync(floodingValidator, `process.stdout.write("x".repeat(200000));\n`);
const registryKeyPair = generateKeyPairSync("ed25519");

function signedDiscovery(domain, mutate) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const doc = {
    merchant_agent_protocol_version: "0.1",
    business: { legal_name: "Fake Co", display_name: "Fake", domain },
    signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active",
      public_key: publicKey.export({ format: "jwk" }).x }],
    endpoints: { capabilities: `https://${domain}/merchant-agent-protocol/capabilities`, actions: `https://${domain}/merchant-agent-protocol/actions` },
    conformance_level: "L1",
    vertical_profiles: ["appointments"],
    supported_action_types: ["reserve"],
  };
  mutate?.(doc);
  doc.signature = { algorithm: "Ed25519", key_id: "fake-1", signed_at: new Date().toISOString(),
    value: sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") };
  return doc;
}
const closeServer = (server) => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); });
async function fakeBusiness(domain, opts = {}) {
  const state = { hits: { discovery: 0, caps: 0 }, hang: false, releases: [],
    doc: opts.doc ?? signedDiscovery(domain, opts.mutate),
    caps: opts.caps ?? { capabilities: [{ capability_id: "appointment.reserve", action_type: "reserve", title: "Reserve" }] } };
  const server = createServer(async (req, res) => {
    const path = new URL(req.url, "http://fake.local").pathname;
    if (path === "/.well-known/merchant-agent-protocol.json") {
      state.hits.discovery++;
      if (state.hang) await new Promise((r) => state.releases.push(r));
      if (opts.redirectDiscoveryTo) { res.writeHead(302, { location: opts.redirectDiscoveryTo }); return res.end(); }
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(opts.bigDiscovery ? JSON.stringify({ pad: "x".repeat(5000) }) : JSON.stringify(state.doc));
    }
    if (path === "/merchant-agent-protocol/capabilities") {
      state.hits.caps++;
      if (opts.redirectCapsTo) { res.writeHead(302, { location: opts.redirectCapsTo }); return res.end(); }
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify(state.caps));
    }
    res.writeHead(404); res.end();
  });
  const port = await listen(server);
  return { server, state, base: `http://127.0.0.1:${port}`,
    release: () => { state.hang = false; state.releases.splice(0).forEach((r) => r()); },
    close: () => closeServer(server) };
}
async function startRegistry(opts = {}) {
  const registry = createRegistry({ registryDomain: "registry.test", allowLocalBaseUrls: true,
    validatorPath: fakeValidator, keyPair: registryKeyPair, ...opts });
  const port = await listen(registry.server);
  return { registry, base: `http://127.0.0.1:${port}`, close: () => closeServer(registry.server) };
}
async function waitFor(fn, label) {
  for (let i = 0; i < 200; i++) { if (fn()) return; await new Promise((r) => setTimeout(r, 10)); }
  throw new Error(`timed out waiting for ${label}`);
}

async function hardeningTests() {
  const closers = [];
  const track = (x) => { closers.push(x.close); return x; };
  try {
    console.log("Hardening: redirects are refused, never followed");
    let targetHits = 0;
    const target = createServer((req, res) => { targetHits++; res.writeHead(200); res.end("{}"); });
    const targetPort = await listen(target);
    closers.push(() => closeServer(target));
    const targetUrl = `http://127.0.0.1:${targetPort}/internal`;
    {
      const reg = track(await startRegistry());
      const biz = track(await fakeBusiness("redirect.example.com", { redirectDiscoveryTo: targetUrl }));
      const r = await call(reg.base, "POST", "/listings", { domain: "redirect.example.com", base_url: biz.base });
      check("discovery 302 -> 422, redirect target never fetched, not listed",
        r.status === 422 && r.json.error === "discovery_unreachable" && /redirect/.test(r.json.detail) &&
        targetHits === 0 && (await call(reg.base, "GET", "/listings/redirect.example.com")).status === 404,
        `${r.status} ${r.json.detail}`);
      const dupRes = await fetch(reg.base + "/listings", {
        method: "POST", headers: { "content-type": "application/json" },
        body: '{"domain":"dup.example.com","domain":"dup2.example.com"}',
      });
      const dupJson = await dupRes.json();
      check("duplicate keys -> 400 duplicate_keys (merchant-agent-protocol.validation.duplicate_keys)",
        dupRes.status === 400 && dupJson.error === "duplicate_keys" &&
        /merchant-agent-protocol\.validation\.duplicate_keys/.test(dupJson.detail), `${dupRes.status} ${dupJson.error}`);
      const biz2 = track(await fakeBusiness("caps-redirect.example.com", { redirectCapsTo: targetUrl }));
      const r2 = await call(reg.base, "POST", "/listings", { domain: "caps-redirect.example.com", base_url: biz2.base });
      check("capabilities 302 -> listed with empty index, target never fetched",
        r2.status === 201 && r2.json.capabilities.length === 0 && targetHits === 0);
    }

    console.log("Hardening: byte caps on response, request, validator output");
    {
      const reg = track(await startRegistry({ maxResponseBytes: 1024, maxRequestBytes: 1024 }));
      const big = track(await fakeBusiness("big.example.com", { bigDiscovery: true }));
      const r = await call(reg.base, "POST", "/listings", { domain: "big.example.com", base_url: big.base });
      check("oversized discovery response -> 422 (byte cap), not buffered/listed",
        r.status === 422 && /exceeded 1024 bytes/.test(r.json.detail), r.json.detail);
      const bigCaps = track(await fakeBusiness("bigcaps.example.com",
        { caps: { capabilities: [{ capability_id: "x.y", action_type: "reserve", title: "t" }], pad: "x".repeat(5000) } }));
      const r2 = await call(reg.base, "POST", "/listings", { domain: "bigcaps.example.com", base_url: bigCaps.base });
      check("oversized capabilities response -> index dropped, listing still earned",
        r2.status === 201 && r2.json.capabilities.length === 0);
      const r3 = await call(reg.base, "POST", "/listings", { domain: "bigcaps.example.com", pad: "x".repeat(5000) });
      check("oversized request body -> 413 request_too_large",
        r3.status === 413 && r3.json.error === "request_too_large", `${r3.status}`);
      const r4 = await call(reg.base, "POST", "/reverify/bigcaps.example.com", { pad: "x".repeat(5000) });
      const still = await call(reg.base, "GET", "/listings/bigcaps.example.com");
      check("oversized reverify body -> 413, listing untouched (not suspended)",
        r4.status === 413 && still.json.status === "verified");
    }
    {
      const reg = track(await startRegistry({ validatorPath: floodingValidator, maxValidatorOutputBytes: 4096 }));
      const biz = track(await fakeBusiness("flood.example.com"));
      const r = await call(reg.base, "POST", "/listings", { domain: "flood.example.com", base_url: biz.base });
      check("validator flooding stdout -> killed at cap, 422 validator_error",
        r.status === 422 && r.json.error === "validator_error" && /exceeded 4096 bytes/.test(r.json.detail), r.json.detail);
    }

    console.log("Hardening: listing fields are bounded");
    {
      const reg = track(await startRegistry());
      const longName = track(await fakeBusiness("longname.example.com",
        { mutate: (d) => { d.business.legal_name = "x".repeat(201); } }));
      const r = await call(reg.base, "POST", "/listings", { domain: "longname.example.com", base_url: longName.base });
      check("legal_name over bound -> 422 discovery_fields_too_large, not truncated/listed",
        r.status === 422 && r.json.error === "discovery_fields_too_large");
      const manyProfiles = track(await fakeBusiness("profiles.example.com",
        { mutate: (d) => { d.vertical_profiles = Array.from({ length: 17 }, (_, i) => `p${i}`); } }));
      const r2 = await call(reg.base, "POST", "/listings", { domain: "profiles.example.com", base_url: manyProfiles.base });
      check("vertical_profiles over count bound -> 422", r2.status === 422 && r2.json.error === "discovery_fields_too_large");
      const manyCaps = track(await fakeBusiness("manycaps.example.com", {
        mutate: (d) => { d.conformance_level = `L9${"x".repeat(500)}`; },
        caps: { capabilities: [
          { capability_id: "bad.title", action_type: "reserve", title: "x".repeat(500) },
          ...Array.from({ length: 200 }, (_, i) => ({ capability_id: `cap.${i}`, action_type: "reserve", title: `Cap ${i}` })),
        ] },
      }));
      const r3 = await call(reg.base, "POST", "/listings", { domain: "manycaps.example.com", base_url: manyCaps.base });
      check("capability index capped at 128, oversized entries dropped, bogus claimed_level dropped",
        r3.status === 201 && r3.json.capabilities.length === 128 &&
        !r3.json.capabilities.some((c) => c.capability_id === "bad.title") && r3.json.claimed_level === null,
        `caps=${r3.json.capabilities?.length} claimed=${r3.json.claimed_level}`);
    }

    console.log("Hardening: reverify rate limit (shared with submit)");
    {
      const reg = track(await startRegistry({ verificationRateLimit: 2 }));
      const biz = track(await fakeBusiness("ratelimit.example.com"));
      const s = await call(reg.base, "POST", "/listings", { domain: "ratelimit.example.com", base_url: biz.base });
      const v1 = await call(reg.base, "POST", "/reverify/ratelimit.example.com");
      const v2 = await call(reg.base, "POST", "/reverify/ratelimit.example.com");
      const still = await call(reg.base, "GET", "/listings/ratelimit.example.com");
      check("submit + reverify consume one bucket; next reverify -> 429, listing stays verified",
        s.status === 201 && v1.status === 200 && v2.status === 429 && v2.json.error === "rate_limited" &&
        still.json.status === "verified", `${s.status}/${v1.status}/${v2.status}`);
      const s2 = await call(reg.base, "POST", "/listings", { domain: "ratelimit.example.com", base_url: biz.base });
      check("alternating submit does not bypass the bucket -> 429", s2.status === 429);
      const bad = await call(reg.base, "POST", "/reverify/not%20a%20domain");
      check("reverify with malformed domain -> 400", bad.status === 400);
    }

    console.log("Hardening: verification concurrency cap (global + per-domain)");
    {
      const reg = track(await startRegistry({ maxConcurrentVerifications: 2 }));
      const a = track(await fakeBusiness("conc-a.example.com"));
      const b = track(await fakeBusiness("conc-b.example.com"));
      const c = track(await fakeBusiness("conc-c.example.com"));
      const listed = await call(reg.base, "POST", "/listings", { domain: "conc-a.example.com", base_url: a.base });
      a.state.hang = true; b.state.hang = true;
      const reverifyA = call(reg.base, "POST", "/reverify/conc-a.example.com");
      const submitB = call(reg.base, "POST", "/listings", { domain: "conc-b.example.com", base_url: b.base });
      await waitFor(() => a.state.hits.discovery >= 2 && b.state.hits.discovery >= 1, "both verifications in flight");
      const dupA = await call(reg.base, "POST", "/reverify/conc-a.example.com");
      const submitC = await call(reg.base, "POST", "/listings", { domain: "conc-c.example.com", base_url: c.base });
      check("same-domain reverify + over-cap submit -> 429 verification_busy while 2 in flight",
        listed.status === 201 && dupA.status === 429 && dupA.json.error === "verification_busy" &&
        submitC.status === 429 && submitC.json.error === "verification_busy" &&
        reg.registry.inFlightVerifications() === 2,
        `${dupA.status}/${submitC.status} inFlight=${reg.registry.inFlightVerifications()}`);
      a.release(); b.release();
      const [ra, rb] = await Promise.all([reverifyA, submitB]);
      check("in-flight verifications complete once released; slots freed",
        ra.status === 200 && rb.status === 201 && reg.registry.inFlightVerifications() === 0);
    }

    console.log("Hardening: rate-limit state expires");
    {
      let clock = Date.now();
      const reg = track(await startRegistry({ now: () => clock }));
      const a = track(await fakeBusiness("expire-a.example.com"));
      const b = track(await fakeBusiness("expire-b.example.com"));
      await call(reg.base, "POST", "/listings", { domain: "expire-a.example.com", base_url: a.base });
      const sizeBefore = reg.registry.rateLimitStateSize();
      clock += 61 * 60 * 1000; // past the 1h window
      await call(reg.base, "POST", "/listings", { domain: "expire-b.example.com", base_url: b.base });
      check("expired IP:domain bucket is pruned, not retained forever",
        sizeBefore === 1 && reg.registry.rateLimitStateSize() === 1,
        `before=${sizeBefore} after=${reg.registry.rateLimitStateSize()}`);
      const again = await call(reg.base, "POST", "/listings", { domain: "expire-a.example.com", base_url: a.base });
      check("domain can verify again after its window expires", again.status === 200);
    }

    console.log("Cycle-17 R7: aggregate verification buckets (per-IP, per-domain)");
    {
      const reg = track(await startRegistry({
        verificationRateLimit: 100, verificationRateLimitPerIp: 2,
        verificationRateLimitPerDomain: 100 }));
      const results = [];
      for (const domain of ["agg-a.example.com", "agg-b.example.com", "agg-c.example.com"]) {
        const biz = track(await fakeBusiness(domain));
        results.push(await call(reg.base, "POST", "/listings", { domain, base_url: biz.base }));
      }
      check("rotating domains from one IP capped by per-IP aggregate bucket",
        results[0].status === 201 && results[1].status === 201 &&
        results[2].status === 429 && results[2].json.error === "rate_limited",
        results.map((r) => r.status).join(","));
      const sizes = reg.registry.rateLimitBucketSizes();
      check("pair/IP/domain buckets all tracked", sizes.pair === 2 && sizes.ip === 1 && sizes.domain === 2,
        JSON.stringify(sizes));
    }
    {
      const reg = track(await startRegistry({
        verificationRateLimit: 100, verificationRateLimitPerIp: 100,
        verificationRateLimitPerDomain: 2 }));
      const biz = track(await fakeBusiness("agg-domain.example.com"));
      const s1 = await call(reg.base, "POST", "/listings",
        { domain: "agg-domain.example.com", base_url: biz.base });
      const v1 = await call(reg.base, "POST", "/reverify/agg-domain.example.com");
      const v2 = await call(reg.base, "POST", "/reverify/agg-domain.example.com");
      check("per-domain aggregate bucket caps verification across endpoints",
        s1.status === 201 && v1.status === 200 && v2.status === 429,
        `${s1.status}/${v1.status}/${v2.status}`);
    }

    console.log("Cycle-17 R8: persistent listings state + production posture");
    {
      const stateFile = join(fixtureDir, "registry-state.json");
      const reg1 = track(await startRegistry({ stateFile }));
      const biz = track(await fakeBusiness("persist.example.com"));
      const submitted = await call(reg1.base, "POST", "/listings",
        { domain: "persist.example.com", base_url: biz.base });
      check("listing persisted to state file (0600)",
        submitted.status === 201 && existsSync(stateFile) &&
        (statSync(stateFile).mode & 0o777) === 0o600);
      await reg1.close();
      const reg2 = track(await startRegistry({ stateFile }));
      const restored = await call(reg2.base, "GET", "/listings/persist.example.com");
      check("listing + badge survive registry restart via state file",
        restored.status === 200 && restored.json.status === "verified" &&
        Boolean(restored.json.badge?.signature?.value));
      const info = await call(reg2.base, "GET", "/registry.json");
      check("registry.json declares environment/state/key posture + aggregate limits",
        info.json.limits.environment === "test" &&
        info.json.limits.state_persistence === "file" &&
        info.json.limits.verification_rate_limit_per_hour_per_ip > 0 &&
        info.json.limits.verification_rate_limit_per_hour_per_domain > 0);
    }
    {
      const throwsWith = (opts, pattern) => {
        try { createRegistry({ validatorPath: fakeValidator, ...opts }); return false; }
        catch (err) { return pattern.test(err.message); }
      };
      const prodState = join(fixtureDir, "registry-prod-state.json");
      check("production without state file refuses startup",
        throwsWith({ environment: "production", keyPair: registryKeyPair,
          allowLocalBaseUrls: false }, /REGISTRY_STATE_FILE/));
      check("production with ephemeral badge key refuses startup",
        throwsWith({ environment: "production", stateFile: prodState,
          allowLocalBaseUrls: false }, /persistent badge-signing key/));
      check("production with loopback base_url relaxation refuses startup",
        throwsWith({ environment: "production", stateFile: prodState,
          keyPair: registryKeyPair, allowLocalBaseUrls: true }, /REGISTRY_ALLOW_LOCAL unset/));
      const prod = createRegistry({ environment: "production", stateFile: prodState,
        keyPair: registryKeyPair, allowLocalBaseUrls: false, validatorPath: fakeValidator });
      check("production with persistent key + state starts",
        prod.environment === "production" && prod.stateFile === prodState);
      prod.server.close();
      const corrupt = join(fixtureDir, "registry-corrupt-state.json");
      writeFileSync(corrupt, "{not json");
      check("corrupt state file fails closed at startup",
        throwsWith({ stateFile: corrupt, keyPair: registryKeyPair,
          allowLocalBaseUrls: true }, /corrupt JSON/));
      // A listing missing expires_at/level/badge must not load as
      // verified-forever (Date.parse(undefined) is NaN; now > NaN is
      // false). Corrupt listing entries fail closed like corrupt JSON.
      const corruptListing = join(fixtureDir, "registry-corrupt-listing.json");
      writeFileSync(corruptListing, JSON.stringify({ version: 1, listings: [
        { domain: "ghost.example.com", history: [] }] }));
      check("state listing without level/expiry/badge fails closed at startup",
        throwsWith({ stateFile: corruptListing, keyPair: registryKeyPair,
          allowLocalBaseUrls: true }, /malformed or duplicate listing/));
    }
  } finally {
    for (const close of closers.reverse()) await close().catch(() => {});
  }
}

// --- honest seeding -----------------------------------------------------------
// The bundled seed.json lists the authors' reference/demo implementations.
// These checks pin the honesty contract: seeds are discoverable as
// reference entries, and can never surface as verified listings, adopters,
// or badge holders — including via a hostile seed file.
async function seedTests() {
  const closers = [];
  const track = (x) => { closers.push(x.close); return x; };
  try {
    console.log("Seeding: bundled reference entries, zero adopters, no fake verification");
    const seedDoc = JSON.parse(readFileSync(join(HERE, "seed.json"), "utf8"));
    check("seed.json states zero known adopters with a date",
      seedDoc.known_adopters === 0 && /^\d{4}-\d{2}-\d{2}$/.test(seedDoc.known_adopters_as_of),
      `${seedDoc.known_adopters} as of ${seedDoc.known_adopters_as_of}`);
    check("every seed entry on disk is reference-only (not verified/adopter/real, no badge/level)",
      seedDoc.entries.length === 4 && seedDoc.entries.every((e) =>
        e.status === "reference" && e.verified === false && e.adopter === false &&
        e.real_business === false && !("badge" in e) && !("level" in e)));
    check("seed source_path values point at real in-repo implementations",
      seedDoc.entries.every((e) => existsSync(join(HERE, "..", e.source_path))),
      seedDoc.entries.map((e) => e.source_path).join(", "));

    const reg = track(await startRegistry()); // default: bundled seed.json
    const info = await call(reg.base, "GET", "/registry.json");
    check("/registry.json counts are honest (0 verified, 4 reference, 0 known adopters)",
      info.json.counts?.verified_listings === 0 && info.json.counts?.total_listings === 0 &&
      info.json.counts?.reference_entries === 4 && info.json.counts?.known_adopters === 0 &&
      info.json.counts?.known_adopters_as_of === seedDoc.known_adopters_as_of &&
      info.json.seeding?.reference_entries_are_verified_listings === false &&
      info.json.seeding?.badges_issued_for_reference_entries === false,
      JSON.stringify(info.json.counts));
    check("/registry.json documents the submission path (seeding is not one)",
      /POST \/listings/.test(info.json.submission?.submit ?? "") &&
      info.json.submission?.requirements?.length >= 3 &&
      /not.*submission|earned via POST/.test(info.json.submission?.seeding_is_not_a_submission_path ?? ""));

    const reference = await call(reg.base, "GET", "/reference");
    const seedIds = (reference.json.entries ?? []).map((e) => e.id).sort();
    check("GET /reference serves exactly the four reference implementations",
      reference.ok && reference.json.count === 4 &&
      seedIds.join(",") === "hosted-gateway,maren-and-oak-seller,northwind-appointments,reference-northwind",
      seedIds.join(","));
    check("every served seed entry is status=reference with badge/level/timestamps null",
      reference.json.entries.every((e) => e.status === "reference" && e.verified === false &&
        e.adopter === false && e.real_business === false && e.badge === null && e.level === null &&
        e.verified_at === null && e.expires_at === null && e.badge_url === null && e.listing_url === null));
    const gateway = await call(reg.base, "GET", "/reference/hosted-gateway");
    check("gateway seed is infrastructure, not a business (no domain/capabilities/badge)",
      gateway.ok && gateway.json.kind === "gateway" && gateway.json.domain === null &&
      gateway.json.capabilities.length === 0 && gateway.json.badge === null);
    const unknownRef = await call(reg.base, "GET", "/reference/nope");
    check("unknown reference id -> 404", unknownRef.status === 404);

    for (const [name, path] of [
      ["default (verified)", "/listings"],
      ["status=verified", "/listings?status=verified"],
      ["status=all (all listings, seeds never mixed in)", "/listings?status=all"],
      ["capability search", "/listings?capability=product.order"],
      ["level search", "/listings?level=L1"],
    ]) {
      const r = await call(reg.base, "GET", path);
      check(`seeds excluded from ${name} search`, r.ok && r.json.count === 0 &&
        r.json.meta?.reference_entries === 4 && r.json.meta?.known_adopters === 0,
        `${path} count=${r.json.count}`);
    }
    const refSearch = await call(reg.base, "GET", "/listings?status=reference");
    check("status=reference is the explicit seed search (4, all labelled reference)",
      refSearch.ok && refSearch.json.count === 4 &&
      refSearch.json.listings.every((e) => e.status === "reference" && e.badge === null));
    const refCap = await call(reg.base, "GET", "/listings?status=reference&capability=product.order");
    check("status=reference + capability finds the seller example only",
      refCap.json.count === 1 && refCap.json.listings[0].id === "maren-and-oak-seller");
    const refLevel = await call(reg.base, "GET", "/listings?status=reference&level=L1");
    check("seeds have no registry-verified level (level filter matches none)",
      refLevel.ok && refLevel.json.count === 0);
    const badStatus = await call(reg.base, "GET", "/listings?status=verified-ish");
    check("unknown status filter -> 400 invalid_status", badStatus.status === 400 && badStatus.json.error === "invalid_status");

    const seedListing = await call(reg.base, "GET", "/listings/marenandoak.example.com");
    check("seed domain is not a listing (404 + reference hint, no fake record)",
      seedListing.status === 404 && seedListing.json.error === "not_listed" &&
      seedListing.json.reference_entries?.[0]?.id === "maren-and-oak-seller");
    const sharedDomain = await call(reg.base, "GET", "/listings/northwind-studio.example.com");
    check("both Northwind implementations share one fictional domain, neither listed",
      sharedDomain.status === 404 && sharedDomain.json.reference_entries?.length === 2);
    const seedBadge = await call(reg.base, "GET", "/badge/marenandoak.example.com.svg");
    check("no badge issued for a seed entry (SVG value is reference only, no level claim)",
      seedBadge.ok && seedBadge.text.includes(">reference only</text>") &&
      seedBadge.text.includes("no badge issued") && !/L[1-4] verified/.test(seedBadge.text),
      seedBadge.text.slice(0, 120));
    const seedReverify = await call(reg.base, "POST", "/reverify/marenandoak.example.com");
    check("reverify of a seed-only domain -> 404 (nothing to re-prove)",
      seedReverify.status === 404 && seedReverify.json.reference_entries?.length === 1);

    console.log("Seeding: a seed domain can still earn a real listing, separately");
    const seller = track(await fakeBusiness("marenandoak.example.com"));
    const earned = await call(reg.base, "POST", "/listings",
      { domain: "marenandoak.example.com", base_url: seller.base });
    check("submitting a seed domain earns a verified listing via the validator",
      earned.status === 201 && earned.json.kind === "listing" && earned.json.status === "verified" &&
      earned.json.badge?.domain === "marenandoak.example.com");
    const refAfter = await call(reg.base, "GET", "/reference/maren-and-oak-seller");
    const infoAfter = await call(reg.base, "GET", "/registry.json");
    check("earned listing does not retro-verify the seed entry or invent an adopter",
      refAfter.json.status === "reference" && refAfter.json.badge === null &&
      infoAfter.json.counts.verified_listings === 1 &&
      infoAfter.json.counts.reference_entries === 4 &&
      infoAfter.json.counts.known_adopters === 0);
    const earnedBadge = await call(reg.base, "GET", "/badge/marenandoak.example.com.svg");
    check("badge SVG reflects the earned listing, not the seed entry",
      earnedBadge.text.includes("L1 verified") && !earnedBadge.text.includes("reference only"));

    console.log("Seeding: hostile or malformed seed data fails closed at startup");
    const baseEntry = { id: "x-demo", kind: "example_business", display_name: "X",
      domain: "x.example.com", description: "demo" };
    const expectSeedThrow = (name, opts) => {
      try {
        const r = createRegistry({ registryDomain: "registry.test", keyPair: registryKeyPair, ...opts });
        r.server.close();
        check(name, false, "registry started");
      } catch (err) {
        check(name, /registry seed:/.test(err.message), err.message.slice(0, 110));
      }
    };
    expectSeedThrow("seed claiming status=verified is rejected",
      { seedEntries: [{ ...baseEntry, status: "verified" }] });
    expectSeedThrow("seed claiming verified/adopter/real_business is rejected",
      { seedEntries: [{ ...baseEntry, verified: true }] });
    expectSeedThrow("seed carrying a badge or level field is rejected",
      { seedEntries: [{ ...baseEntry, badge: { level: "L4" } }] });
    expectSeedThrow("seed with a real (non-example) domain is rejected",
      { seedEntries: [{ ...baseEntry, domain: "real-shop.com" }] });
    expectSeedThrow("seed pointing at a live deployment URL is rejected",
      { seedEntries: [{ ...baseEntry, local_base_url: "https://x.example.com" }] });
    expectSeedThrow("duplicate seed ids are rejected",
      { seedEntries: [baseEntry, { ...baseEntry, domain: "y.example.com" }] });
    expectSeedThrow("explicit seed file that does not exist is rejected",
      { seedFile: join(fixtureDir, "no-such-seed.json") });
    expectSeedThrow("seedEntries + seedFile together are rejected",
      { seedEntries: [baseEntry], seedFile: join(HERE, "seed.json") });

    console.log("Seeding: injected entries and operator opt-out");
    const injected = track(await startRegistry({ seedEntries: [baseEntry] }));
    const injectedRef = await call(injected.base, "GET", "/reference");
    check("injected seed entry is served as reference with honest meta",
      injectedRef.json.count === 1 && injectedRef.json.entries[0].status === "reference" &&
      injectedRef.json.meta.known_adopters === null && injectedRef.json.meta.seed_source === "injected");
    const disabled = track(await startRegistry({ seedFile: null }));
    const disabledRef = await call(disabled.base, "GET", "/reference");
    const disabledInfo = await call(disabled.base, "GET", "/registry.json");
    const disabledBadge = await call(disabled.base, "GET", "/badge/marenandoak.example.com.svg");
    check("seedFile:null disables seeding (no entries, adopter count not stated)",
      disabledRef.json.count === 0 && disabledInfo.json.counts.reference_entries === 0 &&
      disabledInfo.json.counts.known_adopters === null &&
      disabledInfo.json.seeding.seeding_enabled === false &&
      disabledBadge.text.includes("not listed"));

    console.log("Test-mode gate: environment recorded, override is operator-only");
    {
      const calls = () => existsSync(validatorCallsFile)
        ? readFileSync(validatorCallsFile, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
      process.env.REGISTRY_PRIVATE_KEY_PEM = "must-not-leak-to-validator-child";
      try {
        // Production declaration + submitter-supplied override attempt:
        // the API field must be ignored; only operator config counts.
        const reg = track(await startRegistry({ validatorPath: recordingValidator }));
        const prod = track(await fakeBusiness("prod.example.com",
          { mutate: (d) => { d.environment = "production"; } }));
        const before = calls().length;
        const r = await call(reg.base, "POST", "/listings",
          { domain: "prod.example.com", base_url: prod.base,
            allow_production_probes: "prod.example.com" });
        const argv = calls()[before]?.argv ?? [];
        check("production discovery: submitter override field ignored, validator got no override flag",
          r.status === 201 && !argv.some((a) => a.startsWith("--allow-production-probes")),
          argv.join(" "));
        check("production discovery: listing + signed badge record environment and refused probes",
          r.json.environment === "production" &&
          r.json.validator.mutating_probes === "refused" &&
          r.json.validator.quote_probes === "refused" &&
          r.json.validator.production_probe_override === null &&
          r.json.validator.skipped === 19 &&
          r.json.badge.environment === "production" &&
          r.json.badge.mutating_probes === "refused" &&
          r.json.badge.quote_probes === "refused");
        check("validator child does not inherit registry secrets via env",
          calls()[before]?.secretInEnv === false);

        // Operator-configured exact-host override is plumbed through.
        const reg2 = track(await startRegistry({ validatorPath: recordingValidator,
          allowProductionProbeHosts: ["prod2.example.com"] }));
        const prod2 = track(await fakeBusiness("prod2.example.com",
          { mutate: (d) => { d.environment = "production"; } }));
        const before2 = calls().length;
        const r2 = await call(reg2.base, "POST", "/listings",
          { domain: "prod2.example.com", base_url: prod2.base });
        check("operator override host: exact flag passed to validator, recorded in listing",
          r2.status === 201 &&
          (calls()[before2]?.argv ?? []).includes("--allow-production-probes=prod2.example.com") &&
          r2.json.validator.mutating_probes === "ran" &&
          r2.json.validator.quote_probes === "ran" &&
          r2.json.validator.production_probe_override === "prod2.example.com" &&
          r2.json.badge.mutating_probes === "ran" &&
          r2.json.badge.quote_probes === "ran");
        // ...but does not leak to a different domain on the same registry.
        const prod3 = track(await fakeBusiness("prod3.example.com",
          { mutate: (d) => { d.environment = "production"; } }));
        const before3 = calls().length;
        const r3 = await call(reg2.base, "POST", "/listings",
          { domain: "prod3.example.com", base_url: prod3.base });
        check("operator override does not apply to other domains",
          r3.status === 201 &&
          !(calls()[before3]?.argv ?? []).some((a) => a.startsWith("--allow-production-probes")) &&
          r3.json.validator.mutating_probes === "refused");

        // Test declaration is recorded as-is.
        const testBiz = track(await fakeBusiness("sandbox.example.com",
          { mutate: (d) => { d.environment = "test"; } }));
        const r4 = await call(reg.base, "POST", "/listings",
          { domain: "sandbox.example.com", base_url: testBiz.base });
        check("test discovery: environment recorded in listing + badge",
          r4.status === 201 && r4.json.environment === "test" && r4.json.badge.environment === "test");

        // Content flip between registry discovery fetch and validator
        // fetch: report describes a different environment/business
        // than the listing would claim. Refused, never badged.
        const flipValidator = join(fixtureDir, "flip-validator.mjs");
        writeFileSync(flipValidator,
          `console.log(JSON.stringify({ achieved: "L4", passed: 31, total: 31, skipped: 0,` +
          ` business_domain: "other.example.com", environment: "test",` +
          ` mutating_probes: "ran", quote_probes: "ran", ssrf_guard: "loopback",` +
          ` results: [{ level: "L1", name: "fake", pass: true }] }));\n`);
        const regFlip = track(await startRegistry({ validatorPath: flipValidator }));
        const flipBiz = track(await fakeBusiness("flip.example.com",
          { mutate: (d) => { d.environment = "production"; } }));
        const rFlip = await call(regFlip.base, "POST", "/listings",
          { domain: "flip.example.com", base_url: flipBiz.base });
        check("validator report mismatching registry discovery -> 422, not listed/badged",
          rFlip.status === 422 && rFlip.json.error === "validator_report_mismatch",
          `${rFlip.status} ${rFlip.json.error ?? ""}`);

        const badPath = await call(reg.base, "GET", "/listings/%E0%A4%A");
        check("malformed percent-encoding -> 400 invalid_path, not 500",
          badPath.status === 400 && badPath.json.error === "invalid_path", `${badPath.status}`);
      } finally {
        delete process.env.REGISTRY_PRIVATE_KEY_PEM;
      }
      let threw = false;
      try { createRegistry({ allowProductionProbeHosts: ["*.example.com"], keyPair: registryKeyPair }); }
      catch { threw = true; }
      check("wildcard operator override host fails closed at startup", threw);
    }

    console.log("SSRF guard: mock DNS private/mixed/rebinding, pinned public fetch (R2)");
    {
      const PUBLIC = "93.184.216.34";
      const mockTransport = (domain, capture) => async (url, opts) => {
        capture.push({ url: url.href, addresses: opts.addresses });
        if (url.pathname === "/.well-known/merchant-agent-protocol.json") {
          return { status: 200, headers: { "content-type": "application/json" },
            body: JSON.stringify(signedDiscovery(domain)) };
        }
        return { status: 200, headers: { "content-type": "application/json" },
          body: JSON.stringify({ capabilities: [
            { capability_id: "appointment.reserve", action_type: "reserve", title: "Reserve" }] }) };
      };
      const ssrfRegistry = (domain, dnsLookup, capture) => startRegistry({
        allowLocalBaseUrls: false, outboundDnsLookup: dnsLookup,
        outboundTransport: mockTransport(domain, capture),
      });
      for (const [name, domain, answers] of [
        ["private DNS answer", "ssrf-private.example.com", ["10.0.0.5"]],
        ["mixed public+private answers", "ssrf-mixed.example.com", [PUBLIC, "192.168.0.9"]],
        ["metadata DNS answer", "ssrf-metadata.example.com", ["169.254.169.254"]],
      ]) {
        const capture = [];
        const reg = track(await ssrfRegistry(domain,
          async () => answers.map((address) => ({ address })), capture));
        const r = await call(reg.base, "POST", "/listings", { domain });
        check(`${name}: submit refused 422 non_public_address, transport never called, not listed`,
          r.status === 422 && r.json.error === "discovery_unreachable" &&
          /non_public_address/.test(r.json.detail) && capture.length === 0 &&
          (await call(reg.base, "GET", `/listings/${domain}`)).status === 404,
          `${r.status} ${r.json.detail} transport=${capture.length}`);
      }
      {
        // Public answer: discovery + capabilities fetched pinned to the
        // validated address; listing earned via the (fake) validator.
        const capture = [];
        const domain = "ssrf-public.example.com";
        const reg = track(await ssrfRegistry(domain,
          async () => [{ address: PUBLIC }], capture));
        const r = await call(reg.base, "POST", "/listings", { domain });
        check("public DNS: pinned fetch lists business, transport saw only validated address",
          r.status === 201 && r.json.capabilities.length === 1 &&
          capture.length === 2 &&
          capture.every((c) => c.addresses.length === 1 && c.addresses[0].address === PUBLIC),
          `${r.status} transport=${capture.length}`);
      }
      {
        // Rebinding between discovery and capabilities fetches: the
        // second resolution turns private and must be refused; the
        // capability index is dropped, never fetched from inward.
        const capture = [];
        const domain = "ssrf-rebind.example.com";
        let n = 0;
        const reg = track(await ssrfRegistry(domain,
          async () => [{ address: n++ === 0 ? PUBLIC : "127.0.0.1" }], capture));
        const r = await call(reg.base, "POST", "/listings", { domain });
        check("rebinding on capabilities fetch: refused, index empty, only discovery connected",
          r.status === 201 && r.json.capabilities.length === 0 && capture.length === 1,
          `${r.status} caps=${r.json.capabilities?.length} transport=${capture.length}`);
      }
      {
        const capture = [];
        const reg = track(await ssrfRegistry("ssrf-port.example.com",
          async () => [{ address: PUBLIC }], capture));
        const portScan = await call(reg.base, "POST", "/listings",
          { domain: "ssrf-port.example.com", base_url: "https://ssrf-port.example.com:2379" });
        const withPath = await call(reg.base, "POST", "/listings",
          { domain: "ssrf-port.example.com", base_url: "https://ssrf-port.example.com/admin" });
        check("base_url non-443 port / path refused 400 before any fetch",
          portScan.status === 400 && withPath.status === 400 && capture.length === 0,
          `${portScan.status}/${withPath.status}`);
      }
    }
  } finally {
    for (const close of closers.reverse()) await close().catch(() => {});
  }
}


async function main() {
  // Reference business on a free port (probe, then hand the port over).
  const probe = createServer();
  const businessPort = await listen(probe);
  await new Promise((r) => probe.close(r));
  const biz = spawn(process.execPath, [REFERENCE_SERVER], {
    env: { ...process.env, PORT: String(businessPort) }, stdio: ["ignore", "pipe", "pipe"],
  });
  const bizBase = `http://127.0.0.1:${businessPort}`;
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${bizBase}/.well-known/merchant-agent-protocol.json`)).ok) break; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }

  // Registry with injected clock + 60s TTL so expiry is testable.
  let clock = Date.now();
  const registry = createRegistry({
    now: () => clock,
    ttlMs: 60_000,
    // Short transient grace/backoff so suspension-after-grace is testable
    // with the injected clock (cycle 20; defaults are 24h/15m).
    reverifyTransientGraceMs: 120_000,
    reverifyBackoffBaseMs: 1_000,
    registryDomain: "registry.test",
    allowLocalBaseUrls: true, // test-only: reference business is on localhost
  });
  const registryPort = await listen(registry.server);
  const reg = `http://127.0.0.1:${registryPort}`;

  try {
    console.log("Registry identity");
    const info = await call(reg, "GET", "/registry.json");
    check("registry publishes signing key + 90d-equivalent TTL policy fields",
      info.ok && info.json.signing_keys?.[0]?.public_key && info.json.validator_version);
    check("registry publishes hardening limits (caps, rate limit, no redirects)",
      info.json.limits?.redirects_followed === false && info.json.limits?.max_request_bytes > 0 &&
      info.json.limits?.max_response_bytes > 0 && info.json.limits?.max_validator_output_bytes > 0 &&
      info.json.limits?.verification_rate_limit_per_hour_per_ip_domain > 0 &&
      info.json.limits?.max_concurrent_verifications > 0);
    const registryKey = info.json.signing_keys[0].public_key;

    console.log("Registration earns the listing");
    const submit = await call(reg, "POST", "/listings", { domain: DOMAIN, base_url: bizBase });
    check("POST /listings -> 201", submit.status === 201, `status ${submit.status} ${JSON.stringify(submit.json).slice(0, 160)}`);
    const listing = submit.json ?? {};
    check("level is validator-achieved L4 (not self-declared)", listing.level === "L4" && listing.claimed_level === "L4");
    check("status verified with verified_at/expires_at = TTL apart",
      listing.status === "verified" &&
      Date.parse(listing.expires_at) - Date.parse(listing.verified_at) === 60_000,
      `${listing.verified_at} -> ${listing.expires_at}`);
    check("validator report recorded (passed/total/report_hash)",
      listing.validator?.passed === listing.validator?.total && listing.validator?.total > 0 &&
      /^[0-9a-f]{64}$/.test(listing.validator?.report_hash?.value ?? ""),
      `${listing.validator?.passed}/${listing.validator?.total}`);
    check("capabilities indexed for search",
      listing.capabilities?.some((c) => c.capability_id === "appointment.reserve" && c.action_type === "reserve"));
    check("badge signed by registry key and verifies independently",
      listing.badge?.domain === DOMAIN && listing.badge?.level === "L4" &&
      listing.badge?.expires_at === listing.expires_at && verifyBadge(listing.badge, registryKey));
    const tampered = { ...listing.badge, level: "L4", domain: "evil.example.com" };
    check("tampered badge does not verify", !verifyBadge(tampered, registryKey));

    console.log("Search + fetch + badge SVG");
    for (const [name, path] of [
      ["capability", "/listings?capability=appointment.reserve"],
      ["action_type", "/listings?action_type=reserve"],
      ["level=L4", "/listings?level=L4"],
      ["level=L2 (cumulative)", "/listings?level=L2"],
    ]) {
      const r = await call(reg, "GET", path);
      check(`search by ${name} finds the listing`, r.ok && r.json.count === 1 && r.json.listings[0].domain === DOMAIN);
    }
    const noMatch = await call(reg, "GET", "/listings?capability=does.not_exist");
    check("search with no match returns empty, not unverified filler", noMatch.ok && noMatch.json.count === 0);
    const fetched = await call(reg, "GET", `/listings/${DOMAIN}`);
    check("GET /listings/:domain", fetched.ok && fetched.json.level === "L4" && fetched.json.status === "verified");
    const svg = await call(reg, "GET", `/badge/${DOMAIN}.svg`);
    check("GET /badge/:domain.svg shows L4 verified",
      svg.ok && svg.contentType.includes("image/svg+xml") && svg.text.includes("L4 verified"));

    console.log("Expiry: claims decay unless re-proven");
    clock += 61_000; // past expires_at
    const lapsed = await call(reg, "GET", `/listings/${DOMAIN}`);
    check("past expiry -> status lapsed, badge withdrawn",
      lapsed.json.status === "lapsed" && lapsed.json.badge === null);
    const verifiedSearch = await call(reg, "GET", "/listings?capability=appointment.reserve");
    check("lapsed listing excluded from default (verified-only) search", verifiedSearch.json.count === 0);
    const lapsedSearch = await call(reg, "GET", "/listings?status=lapsed");
    check("lapsed listing visible under status=lapsed (transparency)", lapsedSearch.json.count === 1);
    const lapsedSvg = await call(reg, "GET", `/badge/${DOMAIN}.svg`);
    check("badge SVG shows lapsed", lapsedSvg.text.includes("lapsed") && !lapsedSvg.text.includes("L4 verified"));

    console.log("Re-verification renews");
    const reverify = await call(reg, "POST", `/reverify/${DOMAIN}`);
    check("POST /reverify/:domain re-runs validator and renews",
      reverify.ok && reverify.json.status === "verified" && reverify.json.level === "L4" &&
      Date.parse(reverify.json.expires_at) > clock);
    check("history records listed -> reverified",
      reverify.json.history?.map((h) => h.event).join(",") === "listed,reverified");
    const again = await call(reg, "GET", "/listings?level=L4");
    check("renewed listing back in verified search", again.json.count === 1);

    console.log("Unverifiable businesses are rejected, never listed");
    // Fake business: unsigned discovery document.
    const fake = createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        merchant_agent_protocol_version: "0.1",
        business: { legal_name: "Fake Co", domain: "fake.example.com" },
        signing_keys: [], endpoints: {}, conformance_level: "L4",
      }));
    });
    const fakePort = await listen(fake);
    const fakeSubmit = await call(reg, "POST", "/listings",
      { domain: "fake.example.com", base_url: `http://127.0.0.1:${fakePort}` });
    check("unsigned discovery -> 422 discovery_signature_invalid",
      fakeSubmit.status === 422 && fakeSubmit.json.error === "discovery_signature_invalid",
      JSON.stringify(fakeSubmit.json).slice(0, 140));
    const fakeFetch = await call(reg, "GET", "/listings/fake.example.com");
    check("rejected business is not listed", fakeFetch.status === 404);
    await new Promise((r) => fake.close(r));

    const mismatch = await call(reg, "POST", "/listings",
      { domain: "someone-else.example.com", base_url: bizBase });
    check("domain mismatch -> 422 identity.domain_mismatch",
      mismatch.status === 422 && mismatch.json.error === "identity.domain_mismatch");
    const dead = await call(reg, "POST", "/listings",
      { domain: "dead.example.com", base_url: "http://127.0.0.1:1" });
    check("unreachable discovery -> 422, not listed",
      dead.status === 422 && (await call(reg, "GET", "/listings/dead.example.com")).status === 404);
    const badDomain = await call(reg, "POST", "/listings", { domain: "not a domain" });
    check("malformed domain -> 400", badDomain.status === 400);
    const unknownReverify = await call(reg, "POST", "/reverify/never-listed.example.com");
    check("reverify unknown domain -> 404", unknownReverify.status === 404);
    const unknownBadge = await call(reg, "GET", "/badge/never-listed.example.com.svg");
    check("badge for unlisted domain says not listed", unknownBadge.text.includes("not listed"));

    console.log("Transient reverify failure: grace first, suspension after grace (cycle 20)");
    biz.kill();
    await new Promise((r) => setTimeout(r, 300));
    const degraded = await call(reg, "POST", `/reverify/${DOMAIN}`);
    check("endpoint gone at reverify -> degraded inside grace, NOT suspended, badge stands",
      degraded.ok && degraded.json.status === "verified" && degraded.json.badge !== null &&
      degraded.json.reverification?.consecutive_transient_failures === 1 &&
      degraded.json.reverification?.last_error === "discovery_unreachable" &&
      degraded.json.history?.at(-1)?.event === "reverify_transient_failure");
    clock += 121_000; // past the 120s grace (and past badge expiry)
    const suspended = await call(reg, "POST", `/reverify/${DOMAIN}`);
    check("endpoint still gone past grace -> suspended, badge withdrawn, reason recorded",
      suspended.ok && suspended.json.status === "suspended" && suspended.json.badge === null &&
      suspended.json.suspended?.reason === "discovery_unreachable" &&
      suspended.json.history?.at(-1)?.event === "suspended");
    const suspendedSearch = await call(reg, "GET", "/listings?level=L1");
    check("suspended listing excluded from verified search", suspendedSearch.json.count === 0);
    const suspendedSvg = await call(reg, "GET", `/badge/${DOMAIN}.svg`);
    check("badge SVG shows suspended", suspendedSvg.text.includes("suspended"));

    await hardeningTests();
    await seedTests();
  } finally {
    registry.server.close();
    biz.kill();
  }

  console.log(`\n${passed}/${passed + failed} checks passed — verified registry prototype ${failed ? "FAILED" : "green"}.`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => { console.error(`test error: ${err.stack}`); process.exit(1); });
