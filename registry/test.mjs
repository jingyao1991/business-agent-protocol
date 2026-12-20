#!/usr/bin/env node
// End-to-end test for the verified registry prototype.
// Starts the reference business server + registry (injected clock, short
// TTL), registers the business, and asserts: L4 listing earned via the
// public validator, signed badge, search, badge SVG, expiry -> lapsed ->
// excluded from verified search, reverify renews, unverifiable domains
// rejected and never listed.
//
//   node test.mjs
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createPublicKey, verify } from "node:crypto";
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
    try { if ((await fetch(`${bizBase}/.well-known/business-agent.json`)).ok) break; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }

  // Registry with injected clock + 60s TTL so expiry is testable.
  let clock = Date.now();
  const registry = createRegistry({
    now: () => clock,
    ttlMs: 60_000,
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
        bap_version: "0.1",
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

    console.log("Suspension on material re-test failure");
    biz.kill();
    await new Promise((r) => setTimeout(r, 300));
    const suspended = await call(reg, "POST", `/reverify/${DOMAIN}`);
    check("endpoint gone at reverify -> suspended, badge withdrawn, reason recorded",
      suspended.ok && suspended.json.status === "suspended" && suspended.json.badge === null &&
      suspended.json.suspended?.reason === "discovery_unreachable" &&
      suspended.json.history?.at(-1)?.event === "suspended");
    const suspendedSearch = await call(reg, "GET", "/listings?level=L1");
    check("suspended listing excluded from verified search", suspendedSearch.json.count === 0);
    const suspendedSvg = await call(reg, "GET", `/badge/${DOMAIN}.svg`);
    check("badge SVG shows suspended", suspendedSvg.text.includes("suspended"));
  } finally {
    registry.server.close();
    biz.kill();
  }

  console.log(`\n${passed}/${passed + failed} checks passed — verified registry prototype ${failed ? "FAILED" : "green"}.`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => { console.error(`test error: ${err.stack}`); process.exit(1); });
