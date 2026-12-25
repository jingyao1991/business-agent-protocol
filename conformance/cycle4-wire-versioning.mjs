#!/usr/bin/env node
// Cycle-4 track C (docs/reviews/cycle-4-track-c.md): wire API definitions
// and versioning holes.
//  - OpenAPI 3.1 binding generated from the manifest: core lifecycle
//    endpoints + one operation per capability, schema refs, error
//    taxonomy, approval semantics never dropped.
//  - Signed instances carry protocol_version; unsupported values refused.
//  - Capability semantics hash-bound in signed discovery, on served
//    capabilities, and inside the signed quote.
// Spawns reference + seller + gateway (default profile).
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { capabilityHash, compileManifest } from "../tools/compile_manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
  : JSON.stringify(v);
const sha256Hash = (v) => ({ algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
const hashesEqual = (a, b) => a?.algorithm === "sha-256" && b?.algorithm === "sha-256" && a.value === b.value;

// --- OpenAPI binding (compiler, both example manifests) --------------------
for (const name of ["maren-and-oak", "northwind-appointments"]) {
  const manifest = JSON.parse(readFileSync(join(root, `examples/manifest/${name}.manifest.json`), "utf8"));
  const out = compileManifest(manifest);
  const api = out["openapi.json"];
  check(`${name}: compiler emits openapi.json (6 bindings)`,
    Object.keys(out).length === 6 && api.openapi === "3.1.0");
  const core = ["/merchant-agent-protocol/actions/quote", "/merchant-agent-protocol/actions/approve", "/merchant-agent-protocol/actions/execute",
    "/merchant-agent-protocol/actions/receipts/{receipt_id}", "/merchant-agent-protocol/actions/status/{receipt_id}",
    "/merchant-agent-protocol/actions/cancel", "/merchant-agent-protocol/events", "/merchant-agent-protocol/events/subscriptions",
    "/merchant-agent-protocol/events/subscriptions/{subscription_id}/renew", "/merchant-agent-protocol/grants",
    "/merchant-agent-protocol/grants/{grant_id}/revoke", "/merchant-agent-protocol/grants/{grant_id}/audit"];
  check(`${name}: OpenAPI covers core lifecycle endpoints`,
    core.every((p) => api.paths[p] && Object.keys(api.paths[p]).length >= 1),
    core.filter((p) => !api.paths[p]).join(","));
  check(`${name}: OpenAPI capability operations carry approval semantics + hash`,
    manifest.capabilities.every((cap) => {
      const op = api.paths[`/merchant-agent-protocol/capabilities/${cap.capability_id}`]?.post;
      return op && op["x-merchant-agent-protocol"].approval_requirement === cap.approval_requirement &&
        op["x-merchant-agent-protocol"].binding_quote === cap.commitment.binding_quote &&
        hashesEqual(op["x-merchant-agent-protocol"].capability_hash,
          out["merchant-agent-protocol.json"].capabilities.find((c) => c.capability_id === cap.capability_id).capability_hash) &&
        (cap.approval_requirement === "none" || /NOT an execution/.test(op.description));
    }));
  check(`${name}: OpenAPI error taxonomy + schema refs`,
    api.info["x-merchant-agent-protocol-error-taxonomy"].categories.length === 8 &&
    api.components.schemas.Quote.$ref.endsWith("/quote.schema.json") &&
    api.components.schemas.Error.$ref.endsWith("/error.schema.json") &&
    api.info["x-merchant-agent-protocol-approval-semantics"].execute_without_approval === false);
  check(`${name}: discovery advertises the emitted openapi endpoint`,
    out["merchant-agent-protocol.json"].endpoints.openapi.endsWith("/merchant-agent-protocol/openapi.json"));
}

// --- Live servers -----------------------------------------------------------
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const signDoc = (doc) => {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  };
  return { key, signDoc };
}
const children = [];
async function start(args, env, ready) {
  const proc = spawn("node", args, { cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let buf = "";
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(ready); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
}
async function call(base, method, path, body) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, ok: res.ok, json };
}
const ext = (agent) => ({ "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } });

function buildApproval(agent, approver, quote, capabilityId, mutate) {
  const cap = quote.payment.amount_cap;
  const approval = {
    protocol_version: "0.1",
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap, data_fields_consented: (quote.data_required ?? []).map((d) => d.field), purpose: "cycle4" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle4-wallet",
      token_reference: "tok_test_cycle4_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: ext(agent),
  };
  if (mutate) mutate(approval);
  return agent.signDoc(approval);
}

async function exercise(label, base, prefix, capabilityId, parameters, grantScope) {
  const agent = makeAgent(`cycle4-${label}`);
  const approver = { type: "user", pseudonymous_id: `user_cycle4_${label}`, platform: "cycle4-harness" };
  const discovery = (await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  const caps = (await call(base, "GET", `${prefix}/merchant-agent-protocol/capabilities`)).json?.capabilities ?? [];
  check(`${label}: signed discovery binds capability hashes`,
    Array.isArray(discovery.capabilities) && discovery.capabilities.length === caps.length &&
    discovery.capabilities.every((listed) => {
      const served = caps.find((c) => c.capability_id === listed.capability_id);
      return served && served.version === listed.version &&
        hashesEqual(served.capability_hash, listed.capability_hash) &&
        hashesEqual(capabilityHash(served), listed.capability_hash);
    }));
  const servedCap = caps.find((c) => c.capability_id === capabilityId);
  const tampered = { ...structuredClone(servedCap), approval_requirement: "none" };
  check(`${label}: tampered capability semantics do not match discovery hash`,
    !hashesEqual(capabilityHash(tampered), servedCap.capability_hash));

  let seq = 0;
  const newQuote = async (extra = {}) => {
    const params = parameters.starts_at
      ? { ...parameters, starts_at: new Date(Date.parse(parameters.starts_at) + (seq++) * 86400_000).toISOString() }
      : parameters;
    return call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`,
      { capability_id: capabilityId, parameters: params, protocol_version: "0.1", ...extra });
  };
  const quoteRes = await newQuote();
  const quote = quoteRes.json;
  check(`${label}: quote carries protocol_version + capability version/hash bound to discovery`,
    quoteRes.ok && quote.protocol_version === "0.1" &&
    quote.capability_version === servedCap.version &&
    hashesEqual(quote.capability_hash, servedCap.capability_hash),
    quote?.code ?? "");
  if (!quote?.quote_id) return;

  const badVersionQuote = await newQuote({ protocol_version: "9.9" });
  check(`${label}: quote request with unsupported protocol_version refused`,
    badVersionQuote.json?.code === "merchant-agent-protocol.validation.unsupported_version", badVersionQuote.json?.code ?? "");

  const badApproval = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`,
    buildApproval(agent, approver, quote, capabilityId, (a) => { a.protocol_version = "9.9"; }));
  check(`${label}: approval with unsupported protocol_version refused, no state change`,
    badApproval.json?.code === "merchant-agent-protocol.validation.unsupported_version", badApproval.json?.code ?? "");

  const approval = buildApproval(agent, approver, quote, capabilityId);
  const approved = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval);
  check(`${label}: approval with protocol_version 0.1 accepted (quote not burned by refusal)`,
    approved.ok, approved.json?.code ?? "");
  const exec = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `cycle4_${randomUUID()}` });
  check(`${label}: receipt carries protocol_version`,
    exec.ok && exec.json?.protocol_version === "0.1", exec.json?.code ?? "");
  const status = await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${exec.json.receipt_id}`);
  check(`${label}: lifecycle events carry protocol_version`,
    status.ok && (status.json.lifecycle_events ?? []).length > 0 &&
    status.json.lifecycle_events.every((e) => e.protocol_version === "0.1"));

  // Grant issuance: versioned request, versioned signed grant, bad version refused.
  const business = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
  const grantor = { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform };
  const grantBody = (version) => {
    const terms = { business, grantor, scopes: [grantScope], capability_ids: [],
      data_fields: ["user.pseudonymous_id"], spending_cap: null, purpose: "cycle4 grant",
      expires_at: new Date(Date.now() + 30 * 86400_000).toISOString() };
    const { capability_ids: _omit, ...bodyTerms } = terms;
    return agent.signDoc({ ...bodyTerms, protocol_version: version,
      consent: { method: "explicit_confirmation", consented_at: new Date().toISOString(),
        terms_hash: sha256Hash(terms) },
      nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(), extensions: ext(agent) });
  };
  const badGrant = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`, grantBody("9.9"));
  check(`${label}: grant with unsupported protocol_version refused`,
    badGrant.json?.code === "merchant-agent-protocol.validation.unsupported_version", badGrant.json?.code ?? "");
  const grant = await call(base, "POST", `${prefix}/merchant-agent-protocol/grants`, grantBody("0.1"));
  check(`${label}: issued grant carries protocol_version`,
    grant.ok && grant.json?.grant?.protocol_version === "0.1", grant.json?.code ?? "");
}

try {
  const refBase = await start(["reference/typescript/src/server.ts"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("reference", refBase, "", "appointment.reserve",
    { service_id: "haircut", starts_at: new Date(Date.UTC(2032, 1, 2, 10)).toISOString(), party_size: 1 },
    "bookings.create");
  const sellerBase = await start(["examples/independent-seller/server.mjs"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("seller", sellerBase, "", "product.order",
    { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" }, "orders.create");
  const gwBase = await start(["gateway/server.mjs"],
    { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle4-admin" },
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  const onboard = await fetch(`${gwBase}/admin/brands`, { method: "POST",
    headers: { "content-type": "application/json", "x-admin-token": "cycle4-admin" },
    body: JSON.stringify({ domain: "cycle4.example.com", name: "Cycle4 Example",
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 50, tags: ["serum"] }] }) });
  if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  await exercise("gateway", gwBase, "/brands/cycle4.example.com", "product.order",
    { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" }, "orders.create");
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch {}
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
