// Narrated demonstration of the hosted gateway entity.
// Spawns the gateway, onboards two independent beauty brands, then plays
// Muse (the personal agent): discover via gateway -> verify brand ->
// search -> quote -> user approves exact hash -> execute -> signed receipt.
// Zero dependencies. Run: node demo.mjs
import { spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ADMIN_TOKEN = "demo-admin-token";

function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.entries(value).filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => JSON.stringify(k) + ":" + canonical(v)).join(",") + "}";
}
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature) return false;
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
  return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
}
const usd = (m) => `$${(m.amount_minor / 100).toFixed(2)}`;

const server = spawn(process.execPath, [join(here, "server.mjs")], {
  // Demo brands are fictional example.com domains: explicit dev mode
  // bypasses domain-control proof (production requires DNS/well-known).
  env: { ...process.env, PORT: "0", GATEWAY_ADMIN_TOKEN: ADMIN_TOKEN, GATEWAY_DEV_MODE: "1" },
  stdio: ["ignore", "pipe", "pipe"],
});
try {
  const base = await new Promise((resolve, reject) => {
    let buf = "";
    server.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    server.stderr.on("data", (d) => process.stderr.write(d));
    setTimeout(() => reject(new Error("gateway did not start")), 10000).unref();
  });
  async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { ok: res.ok, status: res.status, json: await res.json().catch(() => null) };
  }
  const admin = { "x-admin-token": ADMIN_TOKEN };

  console.log("[OPERATOR] Two independent beauty brands onboard with the gateway — no marketplace, no protocol code of their own.\n");
  for (const brand of [
    {
      domain: "lumiere-skin.example.com", name: "Lumière Skin",
      catalog: [
        { sku: "vitamin-c-serum", name: "Vitamin C Brightening Serum", description: "15% stabilized vitamin C, 30ml.", price_minor: 6800, inventory: 40, tags: ["serum", "vitamin-c", "brightening"] },
        { sku: "gentle-cleanser", name: "Gentle Gel Cleanser", description: "pH 5.5 gel cleanser, 150ml.", price_minor: 3200, inventory: 60, tags: ["cleanser"] },
      ],
    },
    {
      domain: "petal-polish.example.com", name: "Petal & Polish",
      catalog: [
        { sku: "rose-nail-oil", name: "Rose Nail & Cuticle Oil", description: "Jojoba and rosehip oil, 10ml.", price_minor: 2400, inventory: 30, tags: ["nail", "oil"] },
      ],
    },
  ]) {
    const r = await call("POST", "/admin/brands", brand, admin);
    console.log(`  ✓ ${r.json.name} (${r.json.domain}) onboarded; delegated key ${r.json.delegated_key.key_id}`);
    console.log(`    discovery: ${r.json.discovery_url}`);
  }

  console.log('\n[USER → MUSE] "Find me a vitamin C serum under $90 from an independent beauty brand, not a marketplace."\n');
  const discover = await call("GET", "/discover?capability=product.order&q=serum");
  console.log("[MUSE → GATEWAY] GET /discover?capability=product.order&q=serum");
  for (const l of discover.json.listings) {
    console.log(`  • ${l.name} (${l.domain}) — ${l.matching_products.map((p) => `${p.name} ${usd(p.price)}`).join(", ")}`);
  }
  const listing = discover.json.listings[0];
  const domain = listing.domain;

  const disc = await call("GET", `/brands/${domain}/.well-known/merchant-agent-protocol.json`);
  const brandKey = disc.json.signing_keys[0].public_key;
  console.log(`\n[MUSE] Fetched ${domain} discovery; signature verifies: ${verifyDoc(disc.json, brandKey)}`);
  console.log(`       Business identity is the brand; gateway operates under delegation: ` +
    disc.json.extensions["io.github.jingyao1991.merchant-agent-protocol.gateway"].delegations[0].delegate_domain);

  const search = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/search`,
    { capability_id: "product.search", parameters: { query: "serum", in_stock_only: true } });
  const product = search.json.results[0];
  console.log(`\n[MUSE → BRAND AGENT] Search "serum" → ${product.name}, ${usd(product.price)}, ${product.inventory_available} in stock`);

  const quote = (await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/quote`, {
    capability_id: "product.order",
    parameters: { items: [{ sku: product.sku, quantity: 1 }], shipping_region: "CA" },
  })).json;
  console.log(`\n[MUSE → USER] Exact deal from ${listing.name} — nothing charged until you approve this:`);
  for (const li of quote.line_items) console.log(`    ${li.description}: ${usd(li.amount)}`);
  console.log(`    Total (cap): ${usd(quote.price)}   Quote signature verifies: ${verifyDoc(quote, brandKey)}`);
  console.log(`    Commitment hash: ${quote.commitment_hash.value.slice(0, 16)}… (approval binds to this exact deal)`);

  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const agentKey = { key_id: "demo-agent-1", algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  // Canonical cap: scope.max_amount and payment amount_cap must each
  // exactly equal quote.payment.amount_cap.
  const cap = quote.payment.amount_cap;
  const unsigned = {
    protocol_version: "0.1",
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: "product.order",
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_demo_1", platform: "muse-demo" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap, data_fields_consented: ["user.pseudonymous_id", "shipping.address"], purpose: "demo purchase" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_demo_1", platform: "muse-demo" },
      purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
        ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet", provider: "demo-wallet",
      token_reference: "tok_test_demo_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  const approval = {
    ...unsigned,
    signature: {
      algorithm: "Ed25519", key_id: agentKey.key_id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString(),
    },
  };
  console.log("\n[USER → MUSE] APPROVE");
  await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/approve`, approval);
  const exec = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` });
  const receipt = exec.json;
  console.log(`\n[BRAND AGENT → MUSE] Order ${receipt.references.business_reference} confirmed at ${listing.name}.`);
  console.log(`    Charged ${usd(receipt.amount_charged)} (simulated), receipt signature verifies: ${verifyDoc(receipt, brandKey)}`);
  console.log(`    Dispute window until ${receipt.dispute.window_ends_at.slice(0, 10)}`);
  const log = await call("GET", `/admin/brands/${domain}/webhooks`, undefined, admin);
  console.log(`\n[OPERATOR] Brand order webhook log: ${log.json.webhooks.map((w) => `${w.type} (${w.status})`).join(", ")}`);
  console.log("\n[MUSE → USER] Done — bought directly from the independent brand. The gateway hosted the");
  console.log("Merchant Agent Protocol, the brand kept its domain, customer, and margin, and the signed");
  console.log("receipt is your proof if anything goes wrong.");
} finally {
  server.kill();
}
