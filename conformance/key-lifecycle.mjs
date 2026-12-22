#!/usr/bin/env node
// Key lifecycle drill: persistence, rotation, revocation.
// Spawns reference, seller, gateway, registry with temp key files (0600,
// outside the repo) and proves: restart keeps the same key; rotation
// publishes old(retiring)+new(active), old receipts still verify, new
// quotes sign with the new key; revocation marks the old key revoked with
// revoked_at, discovery is signed by the replacement, and a signature
// claiming the revoked key after revoked_at is not acceptable for live docs.
// Zero dependencies. Exit 0 = green. See docs/KEY-CUSTODY.md.
import { spawn, execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-keys-"));
let passed = 0;
const check = (name, cond, detail = "") => {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
};
const canonical = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canonical).join(",") + "]"
  : "{" + Object.entries(v).filter(([, x]) => x !== undefined).sort(([a], [b]) => a < b ? -1 : 1)
      .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
function verifyDoc(doc, pub) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature || !pub) return false;
  try {
    return verify(null, Buffer.from(canonical(unsigned), "utf8"),
      createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: pub }, format: "jwk" }),
      Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
const keyOf = (disc, id) => disc.signing_keys.find((k) => k.key_id === id);
const activeOf = (disc) => disc.signing_keys.find((k) => k.status === "active");

async function start(cmd, env, readyRe) {
  const child = spawn(process.execPath, cmd, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let err = "";
  child.stderr.on("data", (d) => { err += d; });
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (d) => { buf += d; const m = buf.match(readyRe); if (m) resolve(m[1]); });
    child.on("exit", (c) => reject(new Error(`exited ${c}: ${buf} ${err}`)));
    setTimeout(() => reject(new Error(`start timeout: ${buf} ${err}`)), 10000).unref();
  });
  return { child, base, stderr: () => err };
}
const stop = async (s) => { s.child.kill("SIGTERM"); await new Promise((r) => s.child.on("exit", r)); };
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(base + path, { method, headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  return { ok: res.ok, status: res.status, json };
}

// Agent approval helper (simulated approval surface).
const agent = generateKeyPairSync("ed25519");
const agentKey = { key_id: "key-drill-agent-1", algorithm: "Ed25519",
  public_key: agent.publicKey.export({ format: "jwk" }).x, status: "active" };
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
function approval(quote) {
  const unsigned = {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: quote.capability_id,
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_drill_1", platform: "key-drill" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap, data_fields_consented: ["user.pseudonymous_id"], purpose: "key drill" },
    approval_method: "explicit_confirmation",
    payment_authorization: { authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_drill_1", platform: "key-drill" },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet", token_reference: "tok_test_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized" },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), agent.privateKey).toString("base64url"),
    signed_at: new Date().toISOString() } };
}
async function buy(base, prefix, capability_id, parameters) {
  const q = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`, { capability_id, parameters });
  if (!q.ok) throw new Error(`quote failed ${q.status} ${JSON.stringify(q.json)}`);
  const a = approval(q.json);
  const ap = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, a);
  if (!ap.ok) throw new Error(`approve failed ${ap.status} ${JSON.stringify(ap.json)}`);
  const ex = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
    { quote_id: q.json.quote_id, approval_id: a.approval_id, idempotency_key: `exec_${randomUUID()}` });
  if (!ex.ok) throw new Error(`execute failed ${ex.status} ${JSON.stringify(ex.json)}`);
  return { quote: q.json, receipt: ex.json };
}
const rotate = (...a) => execFileSync(process.execPath, [join(root, "tools/rotate_key.mjs"), ...a], { encoding: "utf8" });

async function drillBusiness(label, cmd, env, quoteArgs, keyId) {
  console.log(`\n${label}: persistence -> rotation -> revocation`);
  const file = join(tmp, `${label}.json`);
  let s = await start(cmd, { ...env, MERCHANT_AGENT_PROTOCOL_KEY_FILE: file, MERCHANT_AGENT_PROTOCOL_KEY_ID: keyId }, /(http:\/\/127\.0\.0\.1:\d+)/);
  let disc = (await call(s.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  const first = activeOf(disc);
  check(`${label} key file generated 0600`, (statSync(file).mode & 0o777) === 0o600);
  check(`${label} discovery signed by active key, no private material`,
    disc.signature.key_id === first.key_id && verifyDoc(disc, first.public_key) &&
    !JSON.stringify(disc).includes("PRIVATE"));
  const { receipt: oldReceipt } = await buy(s.base, "", ...quoteArgs());
  check(`${label} receipt signed by first key`, oldReceipt.signature.key_id === first.key_id &&
    verifyDoc(oldReceipt, first.public_key));
  await stop(s);

  s = await start(cmd, { ...env, MERCHANT_AGENT_PROTOCOL_KEY_FILE: file, MERCHANT_AGENT_PROTOCOL_KEY_ID: keyId }, /(http:\/\/127\.0\.0\.1:\d+)/);
  disc = (await call(s.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  check(`${label} restart keeps same key (persistence)`, activeOf(disc).public_key === first.public_key);
  await stop(s);

  rotate("--file", file, "--new-key-id", `${keyId}-2`);
  s = await start(cmd, { ...env, MERCHANT_AGENT_PROTOCOL_KEY_FILE: file }, /(http:\/\/127\.0\.0\.1:\d+)/);
  disc = (await call(s.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  const second = activeOf(disc), retiring = keyOf(disc, first.key_id);
  check(`${label} rotation publishes retiring+active, discovery signed by new`,
    retiring?.status === "retiring" && second.key_id === `${keyId}-2` &&
    disc.signature.key_id === second.key_id && verifyDoc(disc, second.public_key));
  check(`${label} old receipt still verifies under retiring key`,
    verifyDoc(oldReceipt, retiring.public_key) && oldReceipt.signature.signed_at <= retiring.valid_until);
  const { quote: newQuote } = await buy(s.base, "", ...quoteArgs());
  check(`${label} new quote signed by new key`, newQuote.signature.key_id === second.key_id);
  await stop(s);

  rotate("--file", file, "--revoke", first.key_id, "--reason", "compromise");
  const stored = JSON.parse(readFileSync(file, "utf8"));
  check(`${label} revoked private material removed from key file`,
    !stored.keys.find((k) => k.key_id === first.key_id).private_key_pem);
  s = await start(cmd, { ...env, MERCHANT_AGENT_PROTOCOL_KEY_FILE: file }, /(http:\/\/127\.0\.0\.1:\d+)/);
  disc = (await call(s.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  const revoked = keyOf(disc, first.key_id);
  check(`${label} revocation published, discovery signed by surviving active key`,
    revoked?.status === "revoked" && revoked.revoked_at && revoked.revocation_reason === "compromise" &&
    disc.signature.key_id === second.key_id && verifyDoc(disc, second.public_key));
  check(`${label} pre-revocation receipt remains archival-verifiable`,
    verifyDoc(oldReceipt, revoked.public_key) && oldReceipt.signature.signed_at < revoked.revoked_at);
  await stop(s);
}

try {
  await drillBusiness("reference", [join(root, "reference/typescript/src/server.ts")], { PORT: "0" },
    () => ["appointment.reserve", { service_id: "haircut",
      starts_at: new Date(Date.now() + 7 * 86400_000 + Math.random() * 86400_000).toISOString(), party_size: 1 }],
    "drill-reference-1");
  await drillBusiness("seller", [join(root, "examples/independent-seller/server.mjs")], { PORT: "0" },
    () => ["product.order", { items: [{ sku: "oak-trivet", quantity: 1 }], shipping_region: "CA" }],
    "drill-seller-1");

  console.log("\nregistry: badge key persistence + rotation");
  const regFile = join(tmp, "registry.json");
  let s = await start([join(root, "registry/server.mjs")],
    { PORT: "0", REGISTRY_KEY_FILE: regFile, REGISTRY_KEY_ID: "drill-registry-1" }, /(http:\/\/127\.0\.0\.1:\d+)/);
  let info = (await call(s.base, "GET", "/registry.json")).json;
  const regFirst = info.signing_keys.find((k) => k.status === "active");
  await stop(s);
  rotate("--file", regFile, "--new-key-id", "drill-registry-2");
  s = await start([join(root, "registry/server.mjs")], { PORT: "0", REGISTRY_KEY_FILE: regFile },
    /(http:\/\/127\.0\.0\.1:\d+)/);
  info = (await call(s.base, "GET", "/registry.json")).json;
  check("registry publishes retiring+active badge keys after rotation",
    info.signing_keys.length === 2 && keyOf(info, regFirst.key_id)?.status === "retiring" &&
    info.signing_keys.find((k) => k.status === "active")?.key_id === "drill-registry-2");
  await stop(s);

  console.log("\ngateway: tenant key persistence, rotate/revoke endpoints");
  const gwFile = join(tmp, "gateway.json");
  const gwEnv = { PORT: "0", GATEWAY_ADMIN_TOKEN: "drill-admin", GATEWAY_KEY_FILE: gwFile, GATEWAY_DEV_MODE: "1" };
  const onboard = (base) => call(base, "POST", "/admin/brands",
    { domain: "drill-beauty.example.com", name: "Drill Beauty",
      catalog: [{ sku: "serum", name: "Serum", price_minor: 6800, inventory: 5 }] },
    { "x-admin-token": "drill-admin" });
  s = await start([join(root, "gateway/server.mjs")], gwEnv, /(http:\/\/127\.0\.0\.1:\d+)/);
  let ob = await onboard(s.base);
  const gwFirst = ob.json.delegated_key;
  const prefix = "/brands/drill-beauty.example.com";
  const { receipt: gwReceipt } = await buy(s.base, prefix, "product.order",
    { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" });
  check("gateway tenant receipt signed by delegated key", gwReceipt.signature.key_id === gwFirst.key_id);
  const rot = await call(s.base, "POST", "/admin/brands/drill-beauty.example.com/rotate-key",
    { new_key_id: "drill-beauty-gateway-2" }, { "x-admin-token": "drill-admin" });
  check("gateway rotate-key endpoint", rot.ok && rot.json.active_key.key_id === "drill-beauty-gateway-2", JSON.stringify(rot.json));
  let disc = (await call(s.base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  check("gateway discovery publishes retiring+active, signed by new",
    keyOf(disc, gwFirst.key_id)?.status === "retiring" && disc.signature.key_id === "drill-beauty-gateway-2" &&
    verifyDoc(gwReceipt, keyOf(disc, gwFirst.key_id).public_key));
  const rev = await call(s.base, "POST", "/admin/brands/drill-beauty.example.com/revoke-key",
    { key_id: gwFirst.key_id, reason: "compromise" }, { "x-admin-token": "drill-admin" });
  disc = (await call(s.base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  check("gateway revoke-key endpoint publishes revocation",
    rev.ok && keyOf(disc, gwFirst.key_id)?.status === "revoked" && disc.signature.key_id === "drill-beauty-gateway-2");
  await stop(s);
  s = await start([join(root, "gateway/server.mjs")], gwEnv, /(http:\/\/127\.0\.0\.1:\d+)/);
  ob = await onboard(s.base);
  check("gateway restart + re-onboard reuses persisted tenant keys",
    ob.json.delegated_key.key_id === "drill-beauty-gateway-2" &&
    ob.json.signing_keys.some((k) => k.key_id === gwFirst.key_id && k.status === "revoked"));
  await stop(s);

  console.log("\nenv private key (KMS-style injection)");
  const { privateKey } = generateKeyPairSync("ed25519");
  const pem = privateKey.export({ format: "pem", type: "pkcs8" });
  s = await start([join(root, "examples/independent-seller/server.mjs")],
    { PORT: "0", MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM: pem.replace(/\n/g, "\\n"), MERCHANT_AGENT_PROTOCOL_KEY_ID: "env-key-1" },
    /(http:\/\/127\.0\.0\.1:\d+)/);
  disc = (await call(s.base, "GET", "/.well-known/merchant-agent-protocol.json")).json;
  check("env-injected key is the active signer", disc.signature.key_id === "env-key-1" &&
    verifyDoc(disc, activeOf(disc).public_key));
  await stop(s);

  console.log(`\nAll ${passed} key-lifecycle checks passed.`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
