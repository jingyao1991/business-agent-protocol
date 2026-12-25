#!/usr/bin/env node
// Cycle 21: subscription-registration + grant-issuance freshness is the
// SIGNED body requested_at (required, ±5 minutes), never unauthenticated
// signature.signed_at (KNOWN-ISSUES #5 residual from cycles 19-20).
// A captured request cannot be resurrected by rewriting signed_at;
// conversely a stale signed_at must not reject a fresh signed request.
// Management calls (list/renew/delete/revoke/audit) are management-token
// bearer, not signed requests, and carry no requested_at.
// Proves the matrix against reference + seller + gateway tenant, plus
// TS SDK builders / kit helper emit+check the signed field.
// Usage: node conformance/cycle21-freshness.mjs (exit 0 = green; CI runs this)
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildGrantRequest, buildSubscriptionRequest, generateKeyPair, verify }
  from "../sdk/typescript/src/index.ts";
import { signedRequestFreshnessIssue } from "../kit/core.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
let passed = 0;
function check(label, name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL [${label}] ${name} ${detail}`);
  passed++;
  console.log(`  PASS  [${label}] ${name}${detail ? `  (${detail})` : ""}`);
}
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
const iso = (ms) => new Date(ms).toISOString();
const FRESH = () => iso(Date.now());
const STALE = () => iso(Date.now() - 3600_000);
const FUTURE = () => iso(Date.now() + 3600_000);

// --- unit: SDK builders emit, kit helper judges signed field only --------
{
  const key = generateKeyPair("cycle21-sdk-1");
  const sub = buildSubscriptionRequest({
    endpoint: "https://agent.example/events", event_types: ["receipt.*"],
    subscriber: { pseudonymous_id: "u1", platform: "cycle21" } }, key);
  check("sdk", "buildSubscriptionRequest stamps fresh signed requested_at",
    Math.abs(Date.now() - Date.parse(sub.requested_at)) < 60_000 && verify(sub, key.public_key));
  const grant = buildGrantRequest({
    grantor: { pseudonymous_id: "u1", platform: "cycle21" },
    business: { domain: "shop.example" }, scopes: ["events.read"],
    purpose: "cycle21", expires_at: iso(Date.now() + 86400_000) }, key);
  check("sdk", "buildGrantRequest stamps fresh signed requested_at + consent",
    grant.requested_at === grant.consent.consented_at && verify(grant, key.public_key));
  check("kit", "signedRequestFreshnessIssue ignores fresh signed_at when requested_at stale/missing",
    signedRequestFreshnessIssue({ requested_at: STALE(), signature: { signed_at: FRESH() } }) !== null &&
    signedRequestFreshnessIssue({ signature: { signed_at: FRESH() } }) !== null &&
    signedRequestFreshnessIssue({ requested_at: FRESH(), signature: { signed_at: STALE() } }) === null);
}

// --- identity -------------------------------------------------------------
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const alice = {
  pseudonymous_id: "user_cycle21", platform: "cycle21-harness", privateKey,
  agentKey: { key_id: "cycle21-key-1", algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x, status: "active" },
};
const ext = { "io.github.jingyao1991.merchant-agent-protocol.reference":
  { agent_signing_key: alice.agentKey } };
function signWith(unsigned, signedAt = FRESH()) {
  return { ...unsigned, signature: {
    algorithm: "Ed25519", key_id: alice.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
    signed_at: signedAt } };
}
function subBody(endpoint, requestedAt, signedAt) {
  const body = {
    endpoint, scopes: ["events.read"], event_types: ["cancellation.*"],
    subscriber: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
    nonce: `subnonce-${randomUUID()}`, extensions: ext,
    ...(requestedAt === undefined ? {} : { requested_at: requestedAt }),
  };
  return signWith(body, signedAt);
}
function grantBody(business, requestedAt, signedAt) {
  const grantor = { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform };
  const terms = { business, grantor, scopes: ["events.read"], capability_ids: [],
    data_fields: [], spending_cap: null, purpose: "cycle21 freshness",
    expires_at: iso(Date.now() + 30 * 86400_000) };
  const { capability_ids: _omit, ...bodyTerms } = terms;
  return signWith({ ...bodyTerms,
    consent: { method: "explicit_confirmation", consented_at: FRESH(),
      terms_hash: sha256Hash(terms) },
    nonce: `grantnonce-${randomUUID()}`,
    ...(requestedAt === undefined ? {} : { requested_at: requestedAt }),
    extensions: ext }, signedAt);
}

// --- servers ---------------------------------------------------------------
function spawnServer(label, script, env) {
  const child = spawn(process.execPath, [script], {
    env: { ...process.env, PORT: "0",
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
  const ready = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    child.on("exit", (code) => reject(new Error(`${label} exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error(`${label} did not start in time`)), 10000).unref();
  });
  return { child, ready };
}
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-cycle21-"));
const children = [];
const receiver = createHttpServer(async (req, res) => {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  let body = null;
  try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(body?.event_type === "business.subscription_challenge"
    ? { challenge_nonce: body.payload.challenge_nonce } : {}));
});
const recvBase = await new Promise((r) =>
  receiver.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${receiver.address().port}`)));

async function runSuite(cfg) {
  const { label } = cfg;
  console.log(`\n== ${label} ==`);
  const srv = spawnServer(label, cfg.script,
    { MERCHANT_AGENT_PROTOCOL_STATE_FILE: join(tmp, `${label}.jsonl`), ...cfg.env });
  children.push(srv.child);
  const base = await srv.ready;
  const prefix = cfg.prefix ?? "";
  async function call(method, path, body) {
    const res = await fetch(base + prefix + path, {
      method, headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null;
    try { json = await res.json(); } catch { /* non-JSON */ }
    return { ok: res.ok, status: res.status, json };
  }
  if (cfg.onboard) await cfg.onboard(base);
  const discovery = (await call("GET", "/.well-known/merchant-agent-protocol.json")).json;
  const business = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
  const endpoint = `${recvBase}/good`;
  const sub = (body) => call("POST", "/merchant-agent-protocol/events/subscriptions", body);
  const grant = (body) => call("POST", "/merchant-agent-protocol/grants", body);
  const SUB_CODE = "merchant-agent-protocol.consent.invalid_subscription_signature";
  const GRANT_CODE = "merchant-agent-protocol.consent.invalid_grant_signature";

  // Subscription matrix.
  let r = await sub(subBody(endpoint, FRESH(), STALE()));
  check(label, "sub: fresh requested_at + stale signed_at accepted (signed_at not consulted)",
    r.status === 201, JSON.stringify(r.json));
  r = await sub(subBody(endpoint, iso(Date.now() - 4 * 60_000), FRESH()));
  check(label, "sub: requested_at inside skew (-4m) accepted", r.status === 201, JSON.stringify(r.json));
  const captured = subBody(endpoint, STALE(), STALE());
  r = await sub(captured);
  check(label, "sub: stale requested_at rejected", r.status === 403 && r.json?.code === SUB_CODE,
    JSON.stringify(r.json));
  captured.signature.signed_at = FRESH(); // tamper unauthenticated field
  r = await sub(captured);
  check(label, "sub: tampering signed_at fresh does not resurrect stale request",
    r.status === 403 && r.json?.code === SUB_CODE, JSON.stringify(r.json));
  r = await sub(subBody(endpoint, iso(Date.now() - 6 * 60_000), FRESH()));
  check(label, "sub: requested_at beyond skew (-6m) rejected despite fresh signed_at",
    r.status === 403 && r.json?.code === SUB_CODE);
  r = await sub(subBody(endpoint, FUTURE(), FRESH()));
  check(label, "sub: future requested_at beyond skew rejected",
    r.status === 403 && r.json?.code === SUB_CODE);
  r = await sub(subBody(endpoint, undefined, FRESH()));
  check(label, "sub: missing requested_at rejected (legacy body, fresh signed_at cannot substitute)",
    r.status === 403 && r.json?.code === SUB_CODE, JSON.stringify(r.json));
  const tampered = subBody(endpoint, STALE(), FRESH());
  tampered.requested_at = FRESH(); // rewrite signed field after signing
  r = await sub(tampered);
  check(label, "sub: rewriting requested_at after signing breaks signature",
    r.status === 403 && r.json?.code === SUB_CODE);

  // Grant matrix (consent always fresh, so only requested_at decides).
  r = await grant(grantBody(business, FRESH(), STALE()));
  check(label, "grant: fresh requested_at + stale signed_at accepted",
    r.status === 201, JSON.stringify(r.json));
  const capturedGrant = grantBody(business, STALE(), STALE());
  r = await grant(capturedGrant);
  check(label, "grant: stale requested_at rejected despite fresh consent",
    r.status === 403 && r.json?.code === GRANT_CODE, JSON.stringify(r.json));
  capturedGrant.signature.signed_at = FRESH();
  r = await grant(capturedGrant);
  check(label, "grant: tampering signed_at fresh does not resurrect stale request",
    r.status === 403 && r.json?.code === GRANT_CODE);
  r = await grant(grantBody(business, FUTURE(), FRESH()));
  check(label, "grant: future requested_at beyond skew rejected",
    r.status === 403 && r.json?.code === GRANT_CODE);
  r = await grant(grantBody(business, undefined, FRESH()));
  check(label, "grant: missing requested_at rejected (fresh signed_at/consent cannot substitute)",
    r.status === 403 && r.json?.code === GRANT_CODE, JSON.stringify(r.json));
  const tamperedGrant = grantBody(business, STALE(), FRESH());
  tamperedGrant.requested_at = FRESH();
  r = await grant(tamperedGrant);
  check(label, "grant: rewriting requested_at after signing breaks signature",
    r.status === 403 && r.json?.code === GRANT_CODE);
  srv.child.kill("SIGKILL");
}

try {
  await runSuite({ label: "reference",
    script: join(HERE, "..", "reference", "typescript", "src", "server.ts"), env: {} });
  await runSuite({ label: "seller",
    script: join(HERE, "..", "examples", "independent-seller", "server.mjs"), env: {} });
  await runSuite({ label: "gateway",
    script: join(HERE, "..", "gateway", "server.mjs"),
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle21-admin" },
    prefix: "/brands/freshness.example.com",
    onboard: async (base) => {
      const res = await fetch(`${base}/admin/brands`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-admin-token": "cycle21-admin" },
        body: JSON.stringify({ domain: "freshness.example.com", name: "Freshness Example",
          catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800,
            inventory: 50, tags: ["serum"] }] }) });
      if (!res.ok) throw new Error(`gateway onboard failed: ${res.status} ${await res.text()}`);
    } });
  console.log(`\nAll ${passed} cycle-21 freshness checks passed — reference + seller + gateway.`);
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch { /* already dead */ }
  receiver.close();
  rmSync(tmp, { recursive: true, force: true });
}
