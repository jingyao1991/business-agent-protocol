// End-to-end test for the Merchant Agent Protocol hosted gateway prototype.
// Spawns server.mjs on a random port, onboards two beauty brands, then
// drives it the way a personal agent would: discover via the gateway ->
// verify brand discovery -> search -> quote -> approve -> execute ->
// receipt/status -> cancel, plus tenant isolation, wrong-hash rejection,
// signed order webhooks, and suspension. Zero dependencies. Exit 0 = green.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ADMIN_TOKEN = "test-admin-token";
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}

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
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
  } catch {
    return false;
  }
}
function commitmentHashValue(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return createHash("sha256").update(canonical(rest), "utf8").digest("hex");
}

// Brand A's own system receiving order webhooks from the gateway.
const webhookHits = [];
const receiver = createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    webhookHits.push({ headers: req.headers, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) });
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
});
await new Promise((resolve) => receiver.listen(0, "127.0.0.1", resolve));
const webhookUrl = `http://127.0.0.1:${receiver.address().port}/orders`;

const server = spawn(process.execPath, [join(here, "server.mjs")], {
  // Fixture brands use example.com domains they cannot prove control of:
  // explicit dev mode (production proof flow: domain-control.test.mjs).
  env: { ...process.env, PORT: "0", GATEWAY_ADMIN_TOKEN: ADMIN_TOKEN, GATEWAY_DEV_MODE: "1" },
  stdio: ["ignore", "pipe", "pipe"],
});
let base;
try {
  base = await new Promise((resolve, reject) => {
    let buf = "";
    server.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) resolve(m[1]);
    });
    server.stderr.on("data", (d) => process.stderr.write(d));
    server.on("exit", (code) => reject(new Error(`server exited early (${code}): ${buf}`)));
    setTimeout(() => reject(new Error("server did not start in time")), 10000).unref();
  });

  async function call(method, path, body, headers = {}) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: res.ok, status: res.status, json, text };
  }
  const admin = { "x-admin-token": ADMIN_TOKEN };

  // Personal-agent signing key (approval surface simulation).
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const agentKey = { key_id: "test-agent-1", algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const paymentPurpose = (quote) =>
    quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
      ? "deposit" : "full_payment";
  // Signed cancel/dispute ownership proof (same agent key + approver as approval).
  function receiptAction(action, receiptId, key, extra = {}) {
    const unsigned = {
      receipt_id: receiptId, idempotency_key: key, action,
      requester: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
      nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
    };
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: agentKey.key_id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  }
  function makeApproval(quote, hashOverride) {
    const unsigned = {
      approval_id: randomUUID(),
      quote_id: quote.quote_id,
      capability_id: "product.order",
      business: quote.business,
      commitment_hash: hashOverride ?? quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: "user_test_1", platform: "test-agent" },
      approved_at: new Date().toISOString(),
      expires_at: quote.expires_at,
      single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: quote.payment.amount_cap, data_fields_consented: ["user.pseudonymous_id", "shipping.address"], purpose: "test purchase" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        quote_id: quote.quote_id, business: quote.business,
        payer: { pseudonymous_id: "user_test_1", platform: "test-agent" },
        purpose: paymentPurpose(quote), valid_until: quote.expires_at,
        method: "card_wallet",
        provider: "test-wallet",
        token_reference: "tok_test_only",
        amount_cap: quote.payment.amount_cap,
        commitment_hash: hashOverride ?? quote.commitment_hash,
        status: "authorized",
      },
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
    };
    return {
      ...unsigned,
      signature: {
        algorithm: "Ed25519",
        key_id: agentKey.key_id,
        value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
        signed_at: new Date().toISOString(),
      },
    };
  }
  async function buy(domain, parameters) {
    const quoteRes = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/quote`, { capability_id: "product.order", parameters });
    if (!quoteRes.ok) return { quoteRes };
    const quote = quoteRes.json;
    const approval = makeApproval(quote);
    const approveRes = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/approve`, approval);
    const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` };
    const execRes = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/execute`, execBody);
    return { quote, approval, approveRes, execBody, execRes, receipt: execRes.json };
  }
  const available = async (domain, sku) => {
    const { json } = await call("POST", `/brands/${domain}/merchant-agent-protocol/actions/search`,
      { capability_id: "product.search", parameters: { query: sku } });
    return json.results.find((p) => p.sku === sku)?.inventory_available;
  };
  async function waitForWebhookLog(domain, predicate, label) {
    for (let i = 0; i < 50; i++) {
      const { json } = await call("GET", `/admin/brands/${domain}/webhooks`, undefined, admin);
      if (predicate(json.webhooks)) return json.webhooks;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`FAIL: webhook log never satisfied: ${label}`);
  }

  const BRAND_A = "lumiere-skin.example.com";
  const BRAND_B = "petal-polish.example.com";

  console.log("Onboarding: admin auth, validation, two beauty brands");
  const unauth = await call("POST", "/admin/brands", { domain: BRAND_A, name: "Lumière Skin", catalog: [] });
  check("onboarding without admin token rejected", unauth.status === 401, unauth.json.code);
  const invalid = await call("POST", "/admin/brands",
    { domain: "not a domain", name: "", catalog: [{ sku: "x", name: "X", price_minor: -1, inventory: 1 }] }, admin);
  check("invalid brand input rejected with field errors", invalid.status === 400 && invalid.json.field_errors.length >= 3);
  {
    const rawBrand = async (raw) => {
      const res = await fetch(base + "/admin/brands", {
        method: "POST", headers: { "content-type": "application/json", ...admin }, body: raw,
      });
      return { status: res.status, json: await res.json() };
    };
    const dupKeys = await rawBrand('{"domain":"dup.example.com","domain":"dup2.example.com","name":"Dup","catalog":[]}');
    check("duplicate keys -> 400 duplicate_keys, not retryable",
      dupKeys.status === 400 && dupKeys.json.code === "merchant-agent-protocol.validation.duplicate_keys" &&
      dupKeys.json.category === "validation" && dupKeys.json.retryable === false);
    const malformed = await rawBrand("{nope");
    check("malformed JSON keeps invalid_json",
      malformed.status === 400 && malformed.json.code === "merchant-agent-protocol.validation.invalid_json");
  }

  const onboardA = await call("POST", "/admin/brands", {
    domain: BRAND_A,
    name: "Lumière Skin",
    legal_name: "Lumière Skin Inc. (example)",
    webhook_url: webhookUrl,
    catalog: [
      { sku: "vitamin-c-serum", name: "Vitamin C Brightening Serum", description: "15% stabilized vitamin C, 30ml.", price_minor: 6800, inventory: 40, tags: ["serum", "vitamin-c", "brightening"] },
      { sku: "gentle-cleanser", name: "Gentle Gel Cleanser", description: "pH 5.5 gel cleanser, 150ml.", price_minor: 3200, inventory: 60, tags: ["cleanser", "gel"] },
      { sku: "ceramide-moisturizer", name: "Ceramide Moisturizer", description: "Barrier-repair cream, 50ml.", price_minor: 4800, inventory: 25, tags: ["moisturizer", "ceramide"] },
      { sku: "mineral-spf", name: "Mineral SPF 30", description: "Zinc-only sunscreen, 50ml.", price_minor: 2800, inventory: 0, tags: ["spf", "sunscreen"] },
    ],
  }, admin);
  check("brand A onboarded with delegated key", onboardA.status === 201 && onboardA.json.delegated_key.public_key &&
    onboardA.json.delegation.delegate_domain.includes("gateway"), onboardA.json.delegated_key.key_id);
  const onboardB = await call("POST", "/admin/brands", {
    domain: BRAND_B,
    name: "Petal & Polish",
    catalog: [
      { sku: "rose-nail-oil", name: "Rose Nail & Cuticle Oil", description: "Jojoba and rosehip oil, 10ml.", price_minor: 2400, inventory: 30, tags: ["nail", "oil", "rose"] },
      // Same sku as brand A, different product/price/inventory: isolation probe.
      { sku: "vitamin-c-serum", name: "Vitamin C Cuticle Serum", description: "Nail-strengthening serum pen.", price_minor: 2600, inventory: 5, tags: ["nail", "serum"] },
      { sku: "gel-polish-set", name: "Gel Polish Set", description: "Three salon shades plus top coat.", price_minor: 4600, inventory: 12, tags: ["polish", "gel"] },
    ],
  }, admin);
  check("brand B onboarded", onboardB.status === 201, onboardB.json.domain);
  check("each brand gets its own delegated key",
    onboardA.json.delegated_key.public_key !== onboardB.json.delegated_key.public_key);
  const dup = await call("POST", "/admin/brands",
    { domain: BRAND_A, name: "Copycat", catalog: [{ sku: "x", name: "X", price_minor: 100, inventory: 1 }] }, admin);
  check("duplicate domain onboarding rejected", dup.status === 409, dup.json.code);

  console.log("Discovery via gateway (registry-style)");
  const discover = await call("GET", "/discover?capability=product.order");
  check("discover lists both brands for product.order",
    discover.json.count === 2 && discover.json.listings.map((l) => l.domain).join() === `${BRAND_A},${BRAND_B}`,
    discover.json.listings.map((l) => l.name).join(" | "));
  const discoverSerum = await call("GET", "/discover?capability=product.order&q=cleanser");
  check("discover keyword narrows to matching brand + products",
    discoverSerum.json.count === 1 && discoverSerum.json.listings[0].domain === BRAND_A &&
    discoverSerum.json.listings[0].matching_products[0].sku === "gentle-cleanser");
  const discoverNone = await call("GET", "/discover?capability=appointment.reserve");
  check("discover unknown capability returns empty", discoverNone.json.count === 0);

  console.log("Per-brand discovery documents (delegated signing)");
  const discA = await call("GET", `/brands/${BRAND_A}/.well-known/merchant-agent-protocol.json`);
  const keyA = discA.json.signing_keys[0].public_key;
  check("brand A discovery signature verifies", verifyDoc(discA.json, keyA), discA.json.business.domain);
  check("brand discovery declares environment (gateway-wide MERCHANT_AGENT_PROTOCOL_ENVIRONMENT, test default)", discA.json.environment === "test", discA.json.environment);
  check("brand A identity is the brand, gateway is delegate",
    discA.json.business.domain === BRAND_A &&
    discA.json.extensions["io.github.jingyao1991.merchant-agent-protocol.gateway"].delegations[0].delegate_domain.includes("gateway") &&
    discA.json.endpoints.actions === `https://${BRAND_A}/merchant-agent-protocol/actions`);
  const discB = await call("GET", `/brands/${BRAND_B}/.well-known/merchant-agent-protocol.json`);
  const keyB = discB.json.signing_keys[0].public_key;
  check("brand B discovery verifies under B key, not A key",
    verifyDoc(discB.json, keyB) && !verifyDoc(discB.json, keyA));
  const capsA = (await call("GET", `/brands/${BRAND_A}/merchant-agent-protocol/capabilities`)).json.capabilities;
  check("capabilities typed and scoped to brand A",
    capsA.length === 5 && capsA.every((c) => c.business.domain === BRAND_A && c.input_schema?.type),
    capsA.map((c) => c.capability_id).join(", "));
  const storefront = await call("GET", `/brands/${BRAND_A}/`);
  check("human storefront served per brand", storefront.ok && storefront.text.includes("Lumière Skin") &&
    storefront.text.includes("merchant-agent-protocol.json"));

  console.log("Tenant isolation: catalogs and search");
  const searchB = await call("POST", `/brands/${BRAND_B}/merchant-agent-protocol/actions/search`,
    { capability_id: "product.search", parameters: { query: "cleanser" } });
  check("brand B search cannot see brand A catalog", searchB.json.result_count === 0);
  const serumA = await available(BRAND_A, "vitamin-c-serum");
  const serumB = await available(BRAND_B, "vitamin-c-serum");
  check("same sku, independent inventory per tenant", serumA === 40 && serumB === 5, `A=${serumA} B=${serumB}`);

  console.log("Agent buys from brand A (discovered via gateway)");
  const quoteRes = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/quote`, {
    capability_id: "product.order",
    parameters: { items: [{ sku: "vitamin-c-serum", quantity: 1 }], shipping_region: "CA", shipping_method: "standard" },
  });
  const quote = quoteRes.json;
  // 6800 subtotal (< 7500 free-shipping threshold) + 700 shipping + round(6800*8.63%)=587 tax
  check("quote issued with exact math", quoteRes.ok && quote.price.amount_minor === 6800 + 700 + 587, `${quote.price.amount_minor}`);
  check("commitment_hash recomputes", quote.commitment_hash.value === commitmentHashValue(quote));
  check("quote signed by brand A delegated key (not B)", verifyDoc(quote, keyA) && !verifyDoc(quote, keyB));
  check("quote business is brand A", quote.business.domain === BRAND_A);

  const badHash = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/approve`,
    makeApproval(quote, { algorithm: "sha-256", value: "0".repeat(64) }));
  check("wrong-hash approval rejected (consent)", !badHash.ok && badHash.json.category === "consent", badHash.json.code);
  const crossApprove = await call("POST", `/brands/${BRAND_B}/merchant-agent-protocol/actions/approve`, makeApproval(quote));
  check("brand A quote cannot be approved at brand B", crossApprove.status === 404, crossApprove.json.code);

  const approval = makeApproval(quote);
  const approved = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/approve`, approval);
  check("hash-bound approval accepted, signature intact", approved.ok && verifyDoc(approved.json, agentKey.public_key));
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` };
  const crossExec = await call("POST", `/brands/${BRAND_B}/merchant-agent-protocol/actions/execute`, execBody);
  check("brand A order cannot execute at brand B", crossExec.status === 404, crossExec.json.code);
  const exec = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/execute`, execBody);
  const receipt = exec.json;
  check("order executed at brand A", exec.status === 201 && receipt.status === "completed" &&
    receipt.business.domain === BRAND_A, receipt.references?.business_reference);
  check("receipt signed by A key, amount = quote total",
    verifyDoc(receipt, keyA) && receipt.amount_charged.amount_minor === quote.price.amount_minor);
  const replay = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/execute`, execBody);
  check("idempotent replay returns same receipt", replay.json.receipt_id === receipt.receipt_id);
  check("brand A inventory decremented, brand B untouched",
    (await available(BRAND_A, "vitamin-c-serum")) === 39 && (await available(BRAND_B, "vitamin-c-serum")) === 5);
  const crossReceipt = await call("GET", `/brands/${BRAND_B}/merchant-agent-protocol/actions/receipts/${receipt.receipt_id}`);
  check("brand A receipt invisible at brand B", crossReceipt.status === 404);
  const status = await call("GET", `/brands/${BRAND_A}/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
  check("status with signed lifecycle events", status.json.status === "completed" &&
    status.json.lifecycle_events.length === 5 && status.json.lifecycle_events.every((e) => verifyDoc(e, keyA)),
    status.json.lifecycle_events.map((e) => e.event_type).join(" -> "));

  console.log("Order webhooks: signed delivery + log");
  const logA = await waitForWebhookLog(BRAND_A,
    (w) => w.some((e) => e.type === "order.created" && e.status === "delivered"), "order.created delivered");
  check("order.created webhook logged as delivered", logA.length === 1 && logA[0].attempts === 1);
  check("webhook payload signed by brand A delegated key",
    webhookHits.length === 1 && webhookHits[0].body.type === "order.created" &&
    webhookHits[0].body.brand_domain === BRAND_A && verifyDoc(webhookHits[0].body, keyA),
    webhookHits[0]?.body.data.order_reference);
  const logB0 = await call("GET", `/admin/brands/${BRAND_B}/webhooks`, undefined, admin);
  check("brand B webhook log empty (isolation)", logB0.json.count === 0);

  console.log("Second tenant transacts independently, then cancels");
  const buyB = await buy(BRAND_B, { items: [{ sku: "rose-nail-oil", quantity: 2 }], shipping_region: "OR" });
  // 2 x 2400 = 4800 + 700 shipping + 0 OR tax
  check("brand B order executed, signed by B key",
    buyB.execRes.status === 201 && verifyDoc(buyB.receipt, keyB) &&
    buyB.receipt.amount_charged.amount_minor === 5500, buyB.receipt.references?.business_reference);
  check("brand B inventory decremented", (await available(BRAND_B, "rose-nail-oil")) === 28);
  const cancelB = await call("POST", `/brands/${BRAND_B}/merchant-agent-protocol/actions/cancel`,
    receiptAction("cancel", buyB.receipt.receipt_id, `cancel_${randomUUID()}`));
  check("brand B cancel refunds and restocks",
    cancelB.json.status === "cancelled" && cancelB.json.outcome.details.refund.amount_minor === 5500 &&
    (await available(BRAND_B, "rose-nail-oil")) === 30);
  const logB = await call("GET", `/admin/brands/${BRAND_B}/webhooks`, undefined, admin);
  check("brand B order webhooks logged without endpoint",
    logB.json.count === 2 && logB.json.webhooks.every((e) => e.status === "logged"),
    logB.json.webhooks.map((e) => e.type).join(", "));

  console.log("Cancel brand A order: refund, restock, webhook");
  const cancelA = await call("POST", `/brands/${BRAND_A}/merchant-agent-protocol/actions/cancel`,
    receiptAction("cancel", receipt.receipt_id, `cancel_${randomUUID()}`));
  check("brand A cancellation signed, full refund",
    cancelA.json.status === "cancelled" && verifyDoc(cancelA.json, keyA) &&
    cancelA.json.outcome.details.refund.amount_minor === receipt.amount_charged.amount_minor);
  check("brand A inventory restocked", (await available(BRAND_A, "vitamin-c-serum")) === 40);
  await waitForWebhookLog(BRAND_A,
    (w) => w.length === 2 && w.every((e) => e.status === "delivered"), "order.cancelled delivered");
  check("order.cancelled webhook delivered to brand A system",
    webhookHits.length === 2 && webhookHits[1].body.type === "order.cancelled" && verifyDoc(webhookHits[1].body, keyA));

  console.log("Suspension removes a brand from discovery and actions");
  await call("POST", `/admin/brands/${BRAND_B}/suspend`, {}, admin);
  const discSuspended = await call("GET", `/brands/${BRAND_B}/.well-known/merchant-agent-protocol.json`);
  check("suspended brand discovery returns 410", discSuspended.status === 410, discSuspended.json.code);
  const discoverAfter = await call("GET", "/discover?capability=product.order");
  check("suspended brand excluded from /discover",
    discoverAfter.json.count === 1 && discoverAfter.json.listings[0].domain === BRAND_A);
  await call("POST", `/admin/brands/${BRAND_B}/activate`, {}, admin);
  const discRestored = await call("GET", `/brands/${BRAND_B}/.well-known/merchant-agent-protocol.json`);
  check("reactivated brand discovery restored", discRestored.ok && verifyDoc(discRestored.json, keyB));

  console.log(`\nAll ${passed} checks passed — hosted gateway prototype green.`);
} finally {
  server.kill();
  receiver.close();
}
