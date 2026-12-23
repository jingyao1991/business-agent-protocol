#!/usr/bin/env node
// Cycle-20 track C (validator + registry): the cycle-19 residuals
// "validator checks none of cycle 18 (L4 without abuse tiers)",
// "unauthenticated reverify suspends on transient failure", and
// "badge surfaces hide environment:test; badge doesn't bind discovery
// hash/version". Same-author evidence only: Draft 0.1, zero adopters,
// payments simulated, Gates A-D unchanged, nothing published/contacted.
//
// Validator: abuse_policy declaration + signed/unsigned hold-tier probes
// gate L4 (absent/invalid/unsupported caps at L3, Core Profile L3
// unchanged); tier probes run only under the existing test-mode gate,
// at most one extra live hold, never a flood to declared caps.
// Registry: transient reverify failures (unreachable / validator error
// / conformance lost) mark degraded + exponential backoff inside a
// grace window instead of suspending; material signed-document
// failures still suspend immediately; signed badge binds discovery
// hash + protocol version + abuse summary, and the SVG surfaces
// environment (test/production/undeclared) in the image itself.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validatorAssessAbusePolicy } from "./validate.mjs";
import { createRegistry } from "../registry/server.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object"
    ? `{${Object.keys(v).sort().filter((k) => v[k] !== undefined)
        .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
    : JSON.stringify(v);
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");
// Semantic discovery hash (validator/registry projection): minus
// signature + updated_at, which servers regenerate per fetch.
const discoveryHashOf = (doc) => {
  const { signature, updated_at, ...semantic } = doc;
  return sha256Hex(semantic);
};
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
const close = (server) => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); });
async function call(base, method, path, body) {
  const res = await fetch(base + path, { method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* svg */ }
  return { status: res.status, ok: res.ok, json, text };
}
const children = [];
function startServer(script, env, readyRe) {
  const proc = spawn("node", [script], { cwd: root,
    env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  return new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error(`start timeout: ${buf}`)), 15000);
    proc.stdout.on("data", (d) => { buf += d;
      const m = buf.match(readyRe);
      if (m) { clearTimeout(t); resolve({ proc, base: m[1] }); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
}
function runValidator(base, requireLevel) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath,
      [join(root, "conformance/validate.mjs"), base, "--require", requireLevel, "--json"],
      { stdio: ["ignore", "pipe", "pipe"], env: {} });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("close", (code) => {
      let report = null;
      try { report = JSON.parse(out); } catch { /* keep null */ }
      resolve({ code, report, err });
    });
  });
}

// ---------------------------------------------------------------- unit
console.log("Abuse-policy assessment (unit)");
const validOptional = { signed_quote_requests: "optional",
  unsigned_live_holds_per_ip: 8, signed_live_holds_per_agent: 64,
  unsigned_hold_ttl_seconds: 300, signed_hold_ttl_seconds: 900,
  unsigned_global_hold_percent: 80, contention_adaptive: true };
{
  const absent = validatorAssessAbusePolicy({ policies: {} }, {});
  check("absent abuse_policy: declared=false, valid=false (caps L3)",
    !absent.declared && !absent.valid && absent.source === null);
  const ok = validatorAssessAbusePolicy({ policies: { abuse_policy: validOptional } }, {});
  check("valid optional tiers from discovery",
    ok.valid && ok.source === "discovery" && ok.policy.signed_quote_requests === "optional");
  const override = validatorAssessAbusePolicy(
    { policies: { abuse_policy: { signed_quote_requests: "bogus" } } },
    { abuse_policy: validOptional });
  check("capability abuse_policy overrides discovery declaration",
    override.valid && override.source === "capability");
  const future = validatorAssessAbusePolicy(
    { policies: { abuse_policy: { ...validOptional, hold_weighting: "resource" } } }, {});
  check("unknown future tier field must-ignored, not invalidating",
    future.valid && !("hold_weighting" in future.policy));
  const ttlInverted = validatorAssessAbusePolicy({ policies: { abuse_policy:
    { ...validOptional, unsigned_hold_ttl_seconds: 901 } } }, {});
  check("unsigned TTL exceeding signed TTL is invalid", !ttlInverted.valid);
  const noSubBudget = { ...validOptional }; delete noSubBudget.unsigned_global_hold_percent;
  check("optional tier without unsigned sub-budget is invalid",
    !validatorAssessAbusePolicy({ policies: { abuse_policy: noSubBudget } }, {}).valid);
  const required = validatorAssessAbusePolicy({ policies: { abuse_policy: {
    signed_quote_requests: "required", signed_live_holds_per_agent: 16,
    signed_hold_ttl_seconds: 900 } } }, {});
  check("required tier needs no unsigned fields", required.valid);
  const unsupported = validatorAssessAbusePolicy({ policies: { abuse_policy: {
    signed_quote_requests: "unsupported", unsigned_live_holds_per_ip: 4,
    unsigned_hold_ttl_seconds: 120 } } }, {});
  check("unsupported is a valid declaration (tier checks still cap L4)",
    unsupported.valid && unsupported.policy.signed_quote_requests === "unsupported");
  check("non-object / mistyped abuse_policy invalid",
    !validatorAssessAbusePolicy({ policies: { abuse_policy: "yes" } }, {}).valid &&
    !validatorAssessAbusePolicy({ policies: { abuse_policy:
      { ...validOptional, unsigned_live_holds_per_ip: 0 } } }, {}).valid);
}

// ------------------------------------------------- validator end-to-end
console.log("Validator abuse tiers (reference L4 / core-independent capped L3)");
{
  const ref = await startServer("reference/typescript/src/server.ts", { PORT: "0" },
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  const discovery = (await call(ref.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  const { code, report } = await runValidator(ref.base, "L4");
  check("reference (declared optional tiers) earns L4, tier probes ran",
    code === 0 && report?.achieved === "L4" &&
    report.abuse_policy?.valid === true && report.abuse_policy?.probes === "ran" &&
    report.results.filter((r) => /abuse_policy|signed quote request honoured|unsigned hold tier/.test(r.name))
      .every((r) => r.pass),
    `${report?.achieved} ${report?.passed}/${report?.total}`);
  check("validator report binds discovery hash + protocol version",
    report.discovery_hash?.value === discoveryHashOf(discovery) &&
    report.merchant_agent_protocol_version === "0.1" &&
    report.protocol_versions?.includes("0.1") &&
    report.environment === "test");
  ref.proc.kill();
}
{
  const port = 18794;
  const core = await startServer("examples/core-independent/server.mjs",
    { PORT: String(port) }, /(http:\/\/127\.0\.0\.1:\d+)/);
  const { code, report } = await runValidator(`http://127.0.0.1:${port}`, "L3");
  check("core-independent (no abuse_policy) capped at L3, L3 still passes",
    code === 0 && report?.achieved === "L3" &&
    report.abuse_policy?.declared === false &&
    report.abuse_policy?.probes === "not_applicable_absent_invalid_or_unsupported",
    `${report?.achieved} ${report?.passed}/${report?.total}`);
  core.proc.kill();
}

// Fake business that declares optional tiers but ignores signed fields
// (forged claimed-signed request issued a hold = silent downgrade).
console.log("Forged signed tier / required-mode unsigned (fake business)");
function fakeBusiness(abusePolicy) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" }).x;
  const signDoc = (doc) => ({ ...doc, signature: { algorithm: "Ed25519", key_id: "fake-1",
    signed_at: new Date().toISOString(),
    value: sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") } });
  const hits = { quote: 0, signedQuote: 0 };
  const discovery = signDoc({
    merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"], environment: "test",
    business: { legal_name: "Fake Co", domain: "shop.example.com" },
    signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active", public_key: pub }],
    endpoints: { capabilities: "https://shop.example.com/merchant-agent-protocol/capabilities",
      actions: "https://shop.example.com/merchant-agent-protocol/actions" },
    policies: { data_use_url: "https://shop.example.com/privacy", abuse_policy: abusePolicy },
    human_fallback: { url: "https://shop.example.com/support" },
    graceful_gaps: { unsupported: [{ action: "x", alternative: "https://shop.example.com/support" }],
      feedback_email: "feedback@shop.example.com" },
    scopes_supported: [{ id: "bookings.create", change: "write",
      reversibility: "reversible_with_fee", personal_data: "pseudonymous" }],
    conversation_policy: { ai_disclosure_required: true, human_handoff_available: true },
    updated_at: new Date().toISOString(),
  });
  const capability = { capability_id: "appointment.reserve", action_type: "reserve",
    title: "Reserve", business: { domain: "shop.example.com" },
    input_schema: { type: "object" }, output_schema: { type: "object" },
    pricing: { model: "fixed" }, commitment: { binding_quote: true },
    approval_requirement: "user_approval", data_required: [],
    idempotency: { required: true },
    extensions: { "org.example.fake": { example_input: { service_id: "haircut", party_size: 1 } } } };
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://fake.local").pathname;
    const json = (obj, status = 200) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    if (path === "/.well-known/merchant-agent-protocol.json") return json(discovery);
    if (path === "/merchant-agent-protocol/capabilities") return json({ capabilities: [capability] });
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      let parsed = {};
      try { parsed = JSON.parse(body || "{}"); } catch { /* keep */ }
      if (path !== "/merchant-agent-protocol/actions/quote") {
        return json({ code: "merchant-agent-protocol.validation.unknown_route",
          category: "validation", message: "no", retryable: false,
          occurred_at: new Date().toISOString() }, 404);
      }
      hits.quote++;
      if (parsed.quote_request) hits.signedQuote++;
      if (parsed.capability_id === "does.not_exist") {
        return json({ code: "merchant-agent-protocol.validation.unknown_capability",
          category: "validation", message: "no", retryable: false,
          occurred_at: new Date().toISOString() }, 404);
      }
      const quote = { quote_id: randomUUID(), capability_id: parsed.capability_id,
        business: { domain: "shop.example.com" }, parameters: parsed.parameters ?? {},
        price: { amount_minor: 4500, currency: "USD" },
        line_items: [{ label: "Haircut", amount_minor: 4500, currency: "USD" }],
        terms: { summary: "Haircut", cancellation_policy: "Free until start" },
        data_required: [], issued_at: new Date().toISOString(),
        payment: { required: true, amount_cap: { amount_minor: 4500, currency: "USD" } },
        expires_at: new Date(Date.now() + 300_000).toISOString() };
      quote.commitment_hash = { algorithm: "sha-256", value: sha256Hex(quote) };
      return json(signDoc(quote));
    });
  });
  return { server, hits };
}
{
  const fake = fakeBusiness(validOptional);
  const port = await listen(fake.server);
  const { report } = await runValidator(`http://127.0.0.1:${port}`, "L1");
  const signedCheck = report.results.find((r) => /signed quote request honoured/.test(r.name));
  check("declared tiers but forged signed request downgraded -> signed-tier check fails",
    report.abuse_policy?.valid === true && signedCheck?.pass === false &&
    fake.hits.signedQuote >= 2, // main signed quote + forged probe
    signedCheck?.detail);
  await close(fake.server);
}
{
  const fake = fakeBusiness({ signed_quote_requests: "required",
    signed_live_holds_per_agent: 16, signed_hold_ttl_seconds: 900 });
  const port = await listen(fake.server);
  const { report } = await runValidator(`http://127.0.0.1:${port}`, "L1");
  const unsignedCheck = report.results.find((r) => /unsigned hold tier honoured/.test(r.name));
  check("declared required but unsigned quote issued -> unsigned-tier check fails",
    unsignedCheck?.pass === false, unsignedCheck?.detail);
  await close(fake.server);
}

// ---------------------------------------------------------------- registry
console.log("Registry transient reverify grace/backoff + badge binding");
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle20-"));
const modeFile = join(tmp, "validator-mode");
writeFileSync(modeFile, "pass");
const fakeValidator = join(tmp, "validator.mjs");
writeFileSync(fakeValidator, `
import { readFileSync } from "node:fs";
const mode = readFileSync(${JSON.stringify(modeFile)}, "utf8").trim();
if (mode === "fail") {
  console.log(JSON.stringify({ achieved: "none", passed: 0, total: 1,
    results: [{ level: "L1", name: "fake", pass: false }] }));
} else {
  console.log(JSON.stringify({ achieved: "L1", passed: 1, total: 1,
    environment: "test", mutating_probes: "refused", quote_probes: "refused",
    abuse_policy: { declared: false, valid: false, source: null,
      probes: "not_applicable_absent_invalid_or_unsupported" },
    results: [{ level: "L1", name: "fake", pass: true }] }));
}
`);
function signedDiscovery(domain, mutate) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const doc = { merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
    environment: "test",
    business: { legal_name: "Fake Co", display_name: "Fake", domain },
    signing_keys: [{ key_id: "fake-1", algorithm: "Ed25519", status: "active",
      public_key: publicKey.export({ format: "jwk" }).x }],
    endpoints: { capabilities: `https://${domain}/merchant-agent-protocol/capabilities`,
      actions: `https://${domain}/merchant-agent-protocol/actions` },
    conformance_level: "L1", vertical_profiles: ["appointments"],
    supported_action_types: ["reserve"] };
  mutate?.(doc);
  doc.signature = { algorithm: "Ed25519", key_id: "fake-1",
    signed_at: new Date().toISOString(),
    value: sign(null, Buffer.from(canonical(doc), "utf8"), privateKey).toString("base64url") };
  return doc;
}
function verifyBadge(badge, publicKeyB64Url) {
  if (!badge?.signature?.value) return false;
  const { signature, ...unsigned } = badge;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64Url },
      format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key,
      Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
{
  let clock = Date.now();
  const state = { down: false, doc: signedDiscovery("grace.example.com"), discoveryHits: 0 };
  const biz = createServer((req, res) => {
    const path = new URL(req.url, "http://fake.local").pathname;
    res.writeHead(state.down ? 503 : 200, { "content-type": "application/json" });
    if (path === "/.well-known/merchant-agent-protocol.json") {
      state.discoveryHits++;
      return res.end(JSON.stringify(state.down ? { error: "down" } : state.doc));
    }
    return res.end(JSON.stringify({ capabilities: [] }));
  });
  const bizPort = await listen(biz);
  const bizBase = `http://127.0.0.1:${bizPort}`;
  const registry = createRegistry({ now: () => clock, ttlMs: 7 * 24 * 3600_000,
    registryDomain: "registry.test", allowLocalBaseUrls: true,
    validatorPath: fakeValidator, keyPair: generateKeyPairSync("ed25519"),
    seedFile: "none", reverifyTransientGraceMs: 60_000, reverifyBackoffBaseMs: 10_000 });
  const reg = `http://127.0.0.1:${await listen(registry.server)}`;
  try {
    const info = await call(reg, "GET", "/registry.json");
    check("registry.json publishes reverify grace/backoff policy",
      info.json.limits?.reverify_transient_grace_ms === 60_000 &&
      info.json.limits?.reverify_backoff_base_ms === 10_000 &&
      info.json.limits?.reverify_transient_errors?.includes("discovery_unreachable"));
    const registryKey = info.json.signing_keys[0].public_key;
    const submit = await call(reg, "POST", "/listings",
      { domain: "grace.example.com", base_url: bizBase });
    check("submit earns listing; badge binds discovery hash + version + abuse summary",
      submit.status === 201 && submit.json.status === "verified" &&
      submit.json.badge?.discovery_hash?.value === discoveryHashOf(state.doc) &&
      submit.json.badge?.merchant_agent_protocol_version === "0.1" &&
      submit.json.badge?.protocol_versions?.includes("0.1") &&
      submit.json.badge?.environment === "test" &&
      submit.json.badge?.abuse_policy?.declared === false &&
      submit.json.discovery_hash?.value === submit.json.badge?.discovery_hash?.value &&
      verifyBadge(submit.json.badge, registryKey),
      `status=${submit.status}`);
    check("tampering badge discovery_hash breaks badge signature",
      !verifyBadge({ ...submit.json.badge,
        discovery_hash: { algorithm: "sha-256", value: "0".repeat(64) } }, registryKey));
    const svg = await call(reg, "GET", "/badge/grace.example.com.svg");
    check("badge SVG surfaces environment:test + discovery hash + protocol",
      svg.text.includes("L1 verified (test)") &&
      svg.text.includes("environment test") &&
      svg.text.includes(`discovery sha256:${discoveryHashOf(state.doc).slice(0, 16)}`) &&
      svg.text.includes("protocol 0.1"), svg.text.slice(0, 160));

    // Transient failure #1: degraded, NOT suspended, badge stands.
    state.down = true;
    const t1 = await call(reg, "POST", "/reverify/grace.example.com");
    check("unauthenticated reverify during outage: degraded, not suspended",
      t1.ok && t1.json.status === "verified" && t1.json.badge !== null &&
      t1.json.reverification?.consecutive_transient_failures === 1 &&
      t1.json.reverification?.last_error === "discovery_unreachable" &&
      t1.json.history?.at(-1)?.event === "reverify_transient_failure",
      JSON.stringify(t1.json.reverification));
    const degradedSvg = await call(reg, "GET", "/badge/grace.example.com.svg");
    check("degraded state surfaced on badge SVG, still environment:test",
      degradedSvg.text.includes("L1 verified (test, reverify degraded)"));
    // Inside backoff: no validator/business spend, no counting.
    const hitsBefore = state.discoveryHits;
    const t2 = await call(reg, "POST", "/reverify/grace.example.com");
    check("reverify inside backoff -> 429, no fetch, listing unchanged",
      t2.status === 429 && t2.json.error === "reverify_backoff" &&
      t2.json.retry_after_seconds > 0 && state.discoveryHits === hitsBefore);
    // Past backoff, inside grace: second failure, still verified.
    clock += 11_000;
    const t3 = await call(reg, "POST", "/reverify/grace.example.com");
    check("second transient failure inside grace still not suspended",
      t3.ok && t3.json.status === "verified" &&
      t3.json.reverification?.consecutive_transient_failures === 2);
    // Recovery clears the streak.
    state.down = false;
    clock += 21_000; // past doubled backoff
    const t4 = await call(reg, "POST", "/reverify/grace.example.com");
    check("successful reverify clears transient streak",
      t4.ok && t4.json.status === "verified" && t4.json.reverification === null);
    // Conformance lost is transient-class too (deploy/outage timing).
    writeFileSync(modeFile, "fail");
    const t5 = await call(reg, "POST", "/reverify/grace.example.com");
    check("conformance_failed inside grace: degraded, not suspended",
      t5.ok && t5.json.status === "verified" &&
      t5.json.reverification?.last_error === "conformance_failed");
    writeFileSync(modeFile, "pass");
    clock += 11_000;
    await call(reg, "POST", "/reverify/grace.example.com"); // clears streak
    // Sustained past grace: suspends.
    state.down = true;
    const t6 = await call(reg, "POST", "/reverify/grace.example.com");
    check("fresh transient streak starts in grace", t6.json.status === "verified");
    clock += 61_000; // past grace (60s) and backoff
    const t7 = await call(reg, "POST", "/reverify/grace.example.com");
    check("transient failure persisting past grace suspends, badge withdrawn",
      t7.ok && t7.json.status === "suspended" && t7.json.badge === null &&
      t7.json.suspended?.reason === "discovery_unreachable" &&
      /persisted past/.test(t7.json.suspended?.detail ?? ""),
      t7.json.suspended?.detail);
    // Material failure suspends immediately, no grace.
    state.down = false;
    const resubmit = await call(reg, "POST", "/listings",
      { domain: "grace.example.com", base_url: bizBase });
    check("resubmit after suspension re-earns listing", resubmit.json.status === "verified");
    state.doc = signedDiscovery("grace.example.com", (d) => { d.business.legal_name = "Tampered"; });
    // signedDiscovery signs after mutate, so break it post-signing:
    state.doc = { ...state.doc, business: { ...state.doc.business, legal_name: "Forged Co" } };
    const t8 = await call(reg, "POST", "/reverify/grace.example.com");
    check("material failure (broken discovery signature) suspends immediately",
      t8.ok && t8.json.status === "suspended" &&
      t8.json.suspended?.reason === "discovery_signature_invalid",
      t8.json.suspended?.reason);
  } finally {
    await close(registry.server);
    await close(biz);
  }
}
rmSync(tmp, { recursive: true, force: true });
for (const proc of children) proc.kill();
console.log(`\n${pass}/${pass + fail} checks passed — cycle-20 validator/registry ${fail ? "FAILED" : "green"}.`);
process.exit(fail ? 1 : 0);
