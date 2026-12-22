// Domain-control proof tests for the hosted gateway.
// Production mode is the default: a tenant cannot claim a domain until a
// single-use challenge token is observed via DNS TXT or the HTTPS
// well-known file. A mock resolver file stands in for public DNS/HTTPS;
// the test "publishes" evidence by rewriting it after issuance.
// Also covers explicit dev mode, persistence/restart, consumed-challenge
// replay, attempt limits, expiry, and attaching proof to a legacy tenant.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ADMIN = "domain-control-test-admin";
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-domain-control-"));
const mockFile = join(tmp, "mock-resolver.json");
const stateFile = join(tmp, "state.jsonl");
const writeMock = (mock) => writeFileSync(mockFile, JSON.stringify(mock));
writeMock({ dns_txt: {}, well_known: {} });

const children = [];
function gatewayEnv(env = {}) {
  const merged = { ...process.env, PORT: "0", ...env };
  // Mode assertions must not depend on the caller's environment.
  for (const name of ["NODE_ENV", "GATEWAY_DEV_MODE", "GATEWAY_DOMAIN_VERIFICATION_MOCK",
    "GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE", "MERCHANT_AGENT_PROTOCOL_STATE_FILE", "GATEWAY_KEY_FILE"]) {
    if (!(name in env)) delete merged[name];
  }
  return merged;
}
async function startGateway(env = {}) {
  const child = spawn(process.execPath, [join(here, "server.mjs")], {
    env: gatewayEnv(env),
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d; });
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error(`gateway did not start: ${buf} ${stderr}`)), 10000);
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`gateway exited early (${code}): ${buf} ${stderr}`));
    });
  });
  return { base, child, stderr: () => stderr };
}
async function stopGateway(gw) {
  if (!gw || gw.child.exitCode !== null) return;
  gw.child.kill("SIGKILL");
  await new Promise((resolve) => gw.child.once("exit", resolve));
}
async function expectStartupFailure(env, pattern, label) {
  const child = spawn(process.execPath, [join(here, "server.mjs")], {
    env: gatewayEnv(env),
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { out += d; });
  const code = await new Promise((resolve) => {
    const timer = setTimeout(() => { child.kill("SIGKILL"); resolve("timeout"); }, 5000);
    child.once("exit", (exitCode) => { clearTimeout(timer); resolve(exitCode); });
  });
  check(label, code !== 0 && code !== "timeout" && pattern.test(out), `exit=${code}`);
}

function client(base) {
  return async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: res.ok, status: res.status, json, text };
  };
}
const admin = { "x-admin-token": ADMIN };
const brandBody = (domain, extra = {}) => ({
  domain,
  name: `Brand ${domain}`,
  catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 10 }],
  ...extra,
});

try {
  console.log("Production mode (default) + mock resolver + persistence");
  let gw = await startGateway({
    GATEWAY_ADMIN_TOKEN: ADMIN,
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
    GATEWAY_DOMAIN_CHALLENGE_MAX_ATTEMPTS: "3",
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
  });
  let call = client(gw.base);

  const health = await call("GET", "/health");
  check("production is the default mode", health.json.mode === "production");
  const root = await call("GET", "/");
  check("root advertises domain-control requirement",
    root.json.domain_control_required === true && root.json.endpoints.domain_challenge.includes("domain-challenges"));

  const unauth = await call("POST", "/admin/domain-challenges", { domain: "dns-brand.example.com" });
  check("challenge issuance requires admin token", unauth.status === 401, unauth.json.code);
  const badDomain = await call("POST", "/admin/domain-challenges", { domain: "not a domain" }, admin);
  check("invalid challenge domain rejected", badDomain.status === 400, badDomain.json.code);
  const badMethod = await call("POST", "/admin/domain-challenges",
    { domain: "dns-brand.example.com", method: "carrier_pigeon" }, admin);
  check("invalid challenge method rejected", badMethod.status === 400, badMethod.json.code);

  const noProof = await call("POST", "/admin/brands", brandBody("dns-brand.example.com"), admin);
  check("production onboarding without proof rejected",
    noProof.status === 403 && noProof.json.code === "merchant-agent-protocol.consent.domain_control_required", noProof.json.code);
  check("rejection explains both proof methods",
    noProof.json.details.methods.join() === "dns_txt,well_known" &&
    noProof.json.details.dns_record_name === "_merchant-agent-protocol-challenge.dns-brand.example.com");
  const discoverEmpty = await call("GET", "/discover?capability=product.order");
  check("unproven domain is not discoverable", discoverEmpty.json.count === 0);

  console.log("DNS TXT challenge");
  const dnsChallenge = await call("POST", "/admin/domain-challenges",
    { domain: "dns-brand.example.com", method: "dns_txt" }, admin);
  check("DNS challenge issued with instructions",
    dnsChallenge.status === 201 &&
    dnsChallenge.json.instructions.record_name === "_merchant-agent-protocol-challenge.dns-brand.example.com" &&
    dnsChallenge.json.instructions.record_value.endsWith(dnsChallenge.json.token));
  check("challenge token is high-entropy and shown once",
    /^merchant_agent_protocol_dcv_[A-Za-z0-9_-]{43}$/.test(dnsChallenge.json.token));
  check("raw token is not persisted (hash only)",
    !readFileSync(stateFile, "utf8").includes(dnsChallenge.json.token));

  const pendingOnboard = await call("POST", "/admin/brands",
    brandBody("dns-brand.example.com", { domain_challenge_id: dnsChallenge.json.challenge_id }), admin);
  check("pending (unverified) challenge cannot onboard",
    pendingOnboard.status === 403 && pendingOnboard.json.code === "merchant-agent-protocol.consent.domain_control_not_proven");

  const verifyMissing = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("verify before publishing fails with attempts remaining",
    verifyMissing.status === 422 && verifyMissing.json.details.challenge.attempts_remaining === 2);
  writeMock({
    dns_txt: { "_merchant-agent-protocol-challenge.dns-brand.example.com": [["merchant-agent-protocol-domain-verification=merchant_agent_protocol_dcv_wrong"]] },
    well_known: {},
  });
  const verifyWrong = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("wrong DNS token rejected", verifyWrong.status === 422);
  // Split into TXT chunks the way a real resolver returns long values.
  const value = dnsChallenge.json.instructions.record_value;
  writeMock({
    dns_txt: { "_merchant-agent-protocol-challenge.dns-brand.example.com": [[value.slice(0, 30), value.slice(30)]] },
    well_known: {},
  });
  const verifyDns = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("correct DNS TXT (chunked) verifies",
    verifyDns.ok && verifyDns.json.status === "verified" &&
    verifyDns.json.domain_control.method === "dns_txt" && verifyDns.json.domain_control.reverify_by);
  const verifyAgain = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("re-verify before consumption is idempotent", verifyAgain.ok && verifyAgain.json.status === "verified");

  const mismatch = await call("POST", "/admin/brands",
    brandBody("other-brand.example.com", { domain_challenge_id: dnsChallenge.json.challenge_id }), admin);
  check("challenge cannot claim a different domain",
    mismatch.status === 403 && mismatch.json.code === "merchant-agent-protocol.consent.domain_challenge_domain_mismatch");

  const onboardDns = await call("POST", "/admin/brands",
    brandBody("dns-brand.example.com", { domain_challenge_id: dnsChallenge.json.challenge_id }), admin);
  check("verified DNS challenge onboards tenant",
    onboardDns.status === 201 && onboardDns.json.domain_control.status === "verified" &&
    onboardDns.json.domain_control.method === "dns_txt");
  const discDns = await call("GET", "/brands/dns-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("discovery carries domain_control claim with expiry",
    discDns.json.verification_claims.length === 1 &&
    discDns.json.verification_claims[0].claim === "domain_control" &&
    Boolean(discDns.json.verification_claims[0].expires_at));
  const replay = await call("POST", "/admin/brands",
    brandBody("replay-brand.example.com", { domain_challenge_id: dnsChallenge.json.challenge_id }), admin);
  check("consumed challenge cannot be replayed",
    replay.status === 409 || replay.status === 403, replay.json.code);
  const verifyConsumed = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("consumed challenge cannot verify again", verifyConsumed.status === 409);
  const alreadyVerified = await call("POST", "/admin/domain-challenges",
    { domain: "dns-brand.example.com" }, admin);
  check("fresh proof blocks redundant challenge", alreadyVerified.status === 409);

  console.log("Well-known challenge");
  const wkChallenge = await call("POST", "/admin/domain-challenges",
    { domain: "wk-brand.example.com", method: "well_known" }, admin);
  check("well-known challenge issued with URL instructions",
    wkChallenge.status === 201 &&
    wkChallenge.json.instructions.url === "https://wk-brand.example.com/.well-known/merchant-agent-protocol-challenge.txt");
  writeMock({ dns_txt: {}, well_known: { "wk-brand.example.com": { status: 302, body: wkChallenge.json.token } } });
  const verifyRedirect = await call("POST",
    `/admin/domain-challenges/${wkChallenge.json.challenge_id}/verify`, {}, admin);
  check("well-known redirect is not proof", verifyRedirect.status === 422);
  writeMock({ dns_txt: {}, well_known: { "wk-brand.example.com": `${wkChallenge.json.token}\n` } });
  const verifyWk = await call("POST",
    `/admin/domain-challenges/${wkChallenge.json.challenge_id}/verify`, {}, admin);
  check("well-known bare token verifies", verifyWk.ok && verifyWk.json.domain_control.method === "well_known");
  const onboardWk = await call("POST", "/admin/brands",
    brandBody("wk-brand.example.com", { domain_challenge_id: wkChallenge.json.challenge_id }), admin);
  check("verified well-known challenge onboards tenant", onboardWk.status === 201);
  const discWk = await call("GET", "/brands/wk-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("well-known proof publishes evidence_url",
    discWk.json.verification_claims[0].evidence_url ===
      "https://wk-brand.example.com/.well-known/merchant-agent-protocol-challenge.txt");

  console.log("Attempt limit");
  const limited = await call("POST", "/admin/domain-challenges",
    { domain: "limited.example.com", method: "dns_txt" }, admin);
  writeMock({ dns_txt: {}, well_known: {} });
  for (let i = 0; i < 3; i++) {
    await call("POST", `/admin/domain-challenges/${limited.json.challenge_id}/verify`, {}, admin);
  }
  writeMock({
    dns_txt: { "_merchant-agent-protocol-challenge.limited.example.com": [[limited.json.instructions.record_value]] },
    well_known: {},
  });
  const exhausted = await call("POST",
    `/admin/domain-challenges/${limited.json.challenge_id}/verify`, {}, admin);
  check("attempt limit locks challenge even after publishing",
    exhausted.status === 429 && exhausted.json.code === "merchant-agent-protocol.capacity.domain_challenge_attempts_exhausted");

  console.log("Restart: proof + pending challenge survive, consumption sticks");
  const restartChallenge = await call("POST", "/admin/domain-challenges",
    { domain: "restart-brand.example.com", method: "dns_txt" }, admin);
  await stopGateway(gw);
  gw = await startGateway({
    GATEWAY_ADMIN_TOKEN: ADMIN,
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
  });
  call = client(gw.base);
  const discAfterRestart = await call("GET", "/brands/dns-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("verified tenant still served after restart",
    discAfterRestart.ok && discAfterRestart.json.verification_claims.length === 1);
  const consumedAfterRestart = await call("POST",
    `/admin/domain-challenges/${dnsChallenge.json.challenge_id}/verify`, {}, admin);
  check("consumed challenge stays consumed after restart", consumedAfterRestart.status === 409);
  writeMock({
    dns_txt: { "_merchant-agent-protocol-challenge.restart-brand.example.com": [[restartChallenge.json.instructions.record_value]] },
    well_known: {},
  });
  const verifyRestart = await call("POST",
    `/admin/domain-challenges/${restartChallenge.json.challenge_id}/verify`, {}, admin);
  check("pending challenge verifies after restart", verifyRestart.ok);
  const onboardRestart = await call("POST", "/admin/brands",
    brandBody("restart-brand.example.com", { domain_challenge_id: restartChallenge.json.challenge_id }), admin);
  check("restart-verified challenge onboards", onboardRestart.status === 201);
  await stopGateway(gw);

  console.log("Expiry");
  gw = await startGateway({
    GATEWAY_ADMIN_TOKEN: ADMIN,
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
    GATEWAY_DOMAIN_CHALLENGE_TTL_MS: "1000",
  });
  call = client(gw.base);
  const expiring = await call("POST", "/admin/domain-challenges",
    { domain: "expiring.example.com", method: "dns_txt" }, admin);
  writeMock({
    dns_txt: { "_merchant-agent-protocol-challenge.expiring.example.com": [[expiring.json.instructions.record_value]] },
    well_known: {},
  });
  await sleep(1100);
  const verifyExpired = await call("POST",
    `/admin/domain-challenges/${expiring.json.challenge_id}/verify`, {}, admin);
  check("expired challenge cannot verify", verifyExpired.status === 410);
  await stopGateway(gw);

  console.log("Explicit dev mode + legacy tenant migration");
  const legacyState = join(tmp, "legacy-state.jsonl");
  gw = await startGateway({ GATEWAY_DEV_MODE: "1", MERCHANT_AGENT_PROTOCOL_STATE_FILE: legacyState });
  call = client(gw.base);
  const devHealth = await call("GET", "/health");
  check("dev mode is explicit and visible", devHealth.json.mode === "development");
  const devOnboard = await call("POST", "/admin/brands", brandBody("legacy-brand.example.com"));
  check("dev mode onboards without proof, marked unverified",
    devOnboard.status === 201 && devOnboard.json.domain_control.status === "unverified" &&
    devOnboard.json.domain_control.method === "dev_mode");
  const devDisc = await call("GET", "/brands/legacy-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("dev tenant carries no verification claim", devDisc.json.verification_claims.length === 0);
  await stopGateway(gw);

  gw = await startGateway({
    GATEWAY_ADMIN_TOKEN: ADMIN,
    GATEWAY_DOMAIN_VERIFICATION_MOCK: "1",
    GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
    MERCHANT_AGENT_PROTOCOL_STATE_FILE: legacyState,
  });
  call = client(gw.base);
  const legacyDisc = await call("GET", "/brands/legacy-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("production refuses to serve unverified legacy tenant",
    legacyDisc.status === 403 && legacyDisc.json.code === "merchant-agent-protocol.consent.domain_control_unverified");
  const legacyDiscover = await call("GET", "/discover?capability=product.order");
  check("production discovery hides unverified legacy tenant", legacyDiscover.json.count === 0);
  const legacyChallenge = await call("POST", "/admin/domain-challenges",
    { domain: "legacy-brand.example.com", method: "well_known" }, admin);
  check("challenge can be issued for existing unverified tenant", legacyChallenge.status === 201);
  writeMock({ dns_txt: {}, well_known: { "legacy-brand.example.com": legacyChallenge.json.instructions.body } });
  const legacyVerify = await call("POST",
    `/admin/domain-challenges/${legacyChallenge.json.challenge_id}/verify`, {}, admin);
  check("verification attaches proof to existing tenant and consumes challenge",
    legacyVerify.ok && legacyVerify.json.tenant_attached === true && legacyVerify.json.status === "consumed");
  const legacyDiscAfter = await call("GET", "/brands/legacy-brand.example.com/.well-known/merchant-agent-protocol.json");
  check("migrated tenant served with claim in production",
    legacyDiscAfter.ok && legacyDiscAfter.json.verification_claims.length === 1);
  await stopGateway(gw);

  console.log("Unsafe mode combinations refuse to start");
  await expectStartupFailure(
    { NODE_ENV: "production", GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: ADMIN },
    /GATEWAY_DEV_MODE must not be enabled/,
    "dev mode refused under NODE_ENV=production");
  await expectStartupFailure(
    {
      NODE_ENV: "production", GATEWAY_ADMIN_TOKEN: ADMIN,
      GATEWAY_DOMAIN_VERIFICATION_MOCK: "1", GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE: mockFile,
    },
    /MOCK must not be enabled/,
    "mock resolver refused under NODE_ENV=production");
  await expectStartupFailure(
    {},
    /GATEWAY_ADMIN_TOKEN is required/,
    "production without admin token refused");

  console.log(`\nAll ${passed} domain-control checks passed.`);
} finally {
  for (const child of children) {
    if (child.exitCode === null) child.kill("SIGKILL");
  }
  rmSync(tmp, { recursive: true, force: true });
}
