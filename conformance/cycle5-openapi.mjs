#!/usr/bin/env node
// Cycle-5 track A: serve openapi.json from all three servers.
// Cycle 4 generated the OpenAPI 3.1 binding in the manifest compiler and
// discovery learned to advertise endpoints.openapi, but the reference /
// seller / gateway servers neither served nor advertised it — an agent
// following a compiler-generated discovery document to a live server hit
// a dead URL. Now each server generates the document live from its actual
// capabilities() (shared buildOpenApi import, so the served document
// cannot drift from the compiler binding) and advertises it in signed
// discovery. This harness spawns all three and proves, per server:
// discovery advertises it (inside the signature), the document serves
// 200 as OpenAPI 3.1 with the core lifecycle + one operation per
// capability, every x-merchant-agent-protocol capability_hash equals the signed-discovery
// hash, approval semantics survive, the base URL is the public/brand
// origin, and the route sits in the read rate-limit bucket. Gateway:
// tenant isolation (no cross-tenant name/domain/hash leakage), unknown
// tenant 404, suspended tenant 410.
import { spawn } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
  : JSON.stringify(v);
const hashesEqual = (a, b) => a?.algorithm === "sha-256" && b?.algorithm === "sha-256" && a.value === b.value;

function discoverySignatureVerifies(disc) {
  const key = (disc.signing_keys ?? []).find((k) => k.key_id === disc.signature?.key_id);
  if (!key) return false;
  const { signature, ...unsigned } = disc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub,
      Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}

const children = [];
async function start(args, env = {}) {
  const proc = spawn("node", args, { cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let buf = "";
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, ok: res.ok, json, contentType: res.headers.get("content-type") ?? "" };
}

const CORE_PATHS = [
  "/.well-known/merchant-agent-protocol.json", "/merchant-agent-protocol/capabilities",
  "/merchant-agent-protocol/actions/quote", "/merchant-agent-protocol/actions/approve", "/merchant-agent-protocol/actions/execute",
  "/merchant-agent-protocol/actions/receipts/{receipt_id}", "/merchant-agent-protocol/actions/status/{receipt_id}",
  "/merchant-agent-protocol/actions/cancel", "/merchant-agent-protocol/actions/dispute",
  "/merchant-agent-protocol/events", "/merchant-agent-protocol/events/subscriptions",
  "/merchant-agent-protocol/events/subscriptions/{subscription_id}",
  "/merchant-agent-protocol/events/subscriptions/{subscription_id}/renew",
  "/merchant-agent-protocol/grants", "/merchant-agent-protocol/grants/{grant_id}",
  "/merchant-agent-protocol/grants/{grant_id}/revoke", "/merchant-agent-protocol/grants/{grant_id}/audit",
];

/** Full per-business assertions; returns { disc, api } for isolation checks. */
async function exercise(label, base, prefix) {
  const disc = (await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  const origin = `https://${disc.business.domain}`;
  check(`${label}: signed discovery advertises endpoints.openapi on the public/brand origin`,
    disc.endpoints?.openapi === `${origin}/merchant-agent-protocol/openapi.json` && discoverySignatureVerifies(disc),
    disc.endpoints?.openapi ?? "missing");

  const res = await call(base, "GET", `${prefix}/merchant-agent-protocol/openapi.json`);
  const api = res.json;
  check(`${label}: GET openapi.json serves 200 JSON`, res.status === 200 &&
    res.contentType.includes("application/json") && !!api, `status ${res.status}`);
  if (!api) return { disc, api: null };

  check(`${label}: OpenAPI 3.1 with base URL = public/brand origin`,
    api.openapi === "3.1.0" && api.servers?.[0]?.url === origin &&
    api.info?.title?.includes(disc.business.display_name) &&
    api.externalDocs?.url === `${origin}/.well-known/merchant-agent-protocol.json`,
    api.servers?.[0]?.url ?? "no servers[0]");

  check(`${label}: core lifecycle paths present`,
    CORE_PATHS.every((p) => api.paths?.[p] && Object.keys(api.paths[p]).length >= 1),
    CORE_PATHS.filter((p) => !api.paths?.[p]).join(","));

  const caps = (await call(base, "GET", `${prefix}/merchant-agent-protocol/capabilities`)).json?.capabilities ?? [];
  const capOpIds = Object.keys(api.paths ?? {})
    .filter((p) => p.startsWith("/merchant-agent-protocol/capabilities/"))
    .map((p) => p.slice("/merchant-agent-protocol/capabilities/".length)).sort();
  check(`${label}: exactly one operation per discovery capability, no extras`,
    JSON.stringify(capOpIds) ===
      JSON.stringify((disc.capabilities ?? []).map((c) => c.capability_id).sort()),
    capOpIds.join(","));

  check(`${label}: per-capability x-merchant-agent-protocol hash equals signed-discovery hash`,
    (disc.capabilities ?? []).every((listed) => {
      const op = api.paths[`/merchant-agent-protocol/capabilities/${listed.capability_id}`]?.post;
      const meta = (api.info["x-merchant-agent-protocol-capabilities"] ?? [])
        .find((c) => c.capability_id === listed.capability_id);
      return op && hashesEqual(op["x-merchant-agent-protocol"]?.capability_hash, listed.capability_hash) &&
        meta && hashesEqual(meta.capability_hash, listed.capability_hash);
    }));

  check(`${label}: approval semantics preserved (requirement, binding, quote-not-execution note)`,
    caps.every((cap) => {
      const op = api.paths[`/merchant-agent-protocol/capabilities/${cap.capability_id}`]?.post;
      if (!op) return false;
      const note = cap.approval_requirement === "none"
        ? /cannot commit/.test(op.description)
        : /NOT an execution/.test(op.description) && /commitment_hash/.test(op.description);
      return op["x-merchant-agent-protocol"]?.approval_requirement === cap.approval_requirement &&
        op["x-merchant-agent-protocol"]?.binding_quote === cap.commitment.binding_quote &&
        op["x-merchant-agent-protocol"]?.approval_binding === "commitment_hash" && note;
    }) && api.info["x-merchant-agent-protocol-approval-semantics"]?.execute_without_approval === false);

  check(`${label}: error taxonomy + canonical schema refs`,
    api.info["x-merchant-agent-protocol-error-taxonomy"]?.categories?.length === 8 &&
    api.components?.schemas?.Quote?.$ref?.endsWith("/quote.schema.json") &&
    api.components?.schemas?.Error?.$ref?.endsWith("/error.schema.json") &&
    api.components?.schemas?.Discovery?.$ref?.endsWith("/discovery.schema.json"));

  return { disc, api };
}

/** Read-bucket proof: burst 1 at 1/minute, second immediate GET is 429. */
async function rateLimitCheck(label, args, env, prefix, prepare) {
  const base = await start(args, { ...env,
    MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_PER_MINUTE: "1", MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_READ_BURST: "1" });
  if (prepare) await prepare(base);
  const first = await call(base, "GET", `${prefix}/merchant-agent-protocol/openapi.json`);
  const second = await call(base, "GET", `${prefix}/merchant-agent-protocol/openapi.json`);
  check(`${label}: openapi.json is in the read rate-limit bucket`,
    first.status === 200 && second.status === 429 &&
    second.json?.code === "merchant-agent-protocol.policy.rate_limited",
    `${first.status} then ${second.status} ${second.json?.code ?? ""}`);
}

async function onboard(base, domain, name, sku) {
  const res = await call(base, "POST", "/admin/brands",
    { domain, name, catalog: [{ sku, name: sku, description: "d", price_minor: 100, inventory: 5, tags: [] }] },
    { "x-admin-token": "cycle5-admin" });
  if (!res.ok) throw new Error(`gateway onboard ${domain} failed: ${res.status} ${JSON.stringify(res.json)}`);
  return res;
}

try {
  const refBase = await start(["reference/typescript/src/server.ts"]);
  await exercise("reference", refBase, "");

  const sellerBase = await start(["examples/independent-seller/server.mjs"]);
  await exercise("seller", sellerBase, "");

  const gwEnv = { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle5-admin" };
  const gwBase = await start(["gateway/server.mjs"], gwEnv);
  await onboard(gwBase, "alpha.example.com", "Alpha Shop", "serum");
  await onboard(gwBase, "beta.example.com", "Beta Shop", "balm");
  const alpha = await exercise("gateway alpha", gwBase, "/brands/alpha.example.com");
  const beta = await exercise("gateway beta", gwBase, "/brands/beta.example.com");

  const alphaJson = JSON.stringify(alpha.api), betaJson = JSON.stringify(beta.api);
  const alphaHashes = new Set((alpha.disc.capabilities ?? []).map((c) => c.capability_hash.value));
  check("gateway: tenant isolation — no cross-tenant name/domain/hash leakage",
    !betaJson.includes("Alpha Shop") && !betaJson.includes("alpha.example.com") &&
    !alphaJson.includes("Beta Shop") && !alphaJson.includes("beta.example.com") &&
    (beta.api.info["x-merchant-agent-protocol-capabilities"] ?? [])
      .every((c) => !alphaHashes.has(c.capability_hash.value)));

  const unknown = await call(gwBase, "GET", "/brands/nope.example.com/merchant-agent-protocol/openapi.json");
  check("gateway: unknown tenant openapi is 404 unknown_brand",
    unknown.status === 404 && unknown.json?.code === "merchant-agent-protocol.validation.unknown_brand",
    `${unknown.status} ${unknown.json?.code ?? ""}`);

  await onboard(gwBase, "gamma.example.com", "Gamma Shop", "soap");
  await call(gwBase, "POST", "/admin/brands/gamma.example.com/suspend", {},
    { "x-admin-token": "cycle5-admin" });
  const suspended = await call(gwBase, "GET", "/brands/gamma.example.com/merchant-agent-protocol/openapi.json");
  check("gateway: suspended tenant openapi is 410 brand_suspended",
    suspended.status === 410 && suspended.json?.code === "merchant-agent-protocol.business_fault.brand_suspended",
    `${suspended.status} ${suspended.json?.code ?? ""}`);

  const gwIndex = (await call(gwBase, "GET", "/")).json;
  check("gateway: root index advertises the tenant openapi route",
    gwIndex.endpoints?.brand_openapi === "GET /brands/:domain/merchant-agent-protocol/openapi.json");

  await rateLimitCheck("reference", ["reference/typescript/src/server.ts"], {}, "");
  await rateLimitCheck("seller", ["examples/independent-seller/server.mjs"], {}, "");
  await rateLimitCheck("gateway", ["gateway/server.mjs"], gwEnv,
    "/brands/alpha.example.com",
    (base) => onboard(base, "alpha.example.com", "Alpha Shop", "serum"));
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch {}
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
