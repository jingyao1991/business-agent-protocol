// Simulated personal agent (think: Muse) buying from Maren & Oak over Merchant Agent Protocol.
// This is the other side of the demonstration: no connector, no scraping,
// no browser automation — discover, search, quote, approve, execute.
//
//   node agent-client.mjs [base-url] [query]
//
// The approval step simulates the PA approval surface: the user sees the
// exact total and terms from the signed quote and approves the commitment
// hash. Nothing is ordered before that approval exists.
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { parseJsonStrict } from "../../identity/strict-json.mjs";

const base = (process.argv[2] ?? "http://127.0.0.1:8791").replace(/\/$/, "");
const query = process.argv[3] ?? "mug";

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
// Purpose-bound verification (cycle 23): select the published key by
// signature.key_id and require its `use` (absent = all) to permit the
// document class -- a discovery-only key must not sign quotes/receipts.
function verifyDoc(doc, signingKeys, purpose) {
  const { signature, ...unsigned } = doc;
  const matches = (signingKeys ?? []).filter((k) => k.key_id === signature?.key_id);
  if (matches.length !== 1) return false;
  const key = matches[0];
  if (key.use !== undefined && key.use !== purpose) return false;
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
  return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
}
function commitmentHash(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return createHash("sha256").update(canonical(rest), "utf8").digest("hex");
}
async function call(method, path, body) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Strict: duplicate keys in a business document reject before any
  // signature check reads it (KNOWN-ISSUES #9).
  const json = parseJsonStrict(await res.text());
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status}: ${JSON.stringify(json)}`);
  return json;
}
const fmt = (m) => `$${(m.amount_minor / 100).toFixed(2)}`;
function assert(cond, message) {
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  ✓ ${message}`);
}

async function main() {
  console.log(`1. Discover the seller (no connector, no marketplace listing)`);
  const discovery = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const businessKeys = discovery.signing_keys;
  assert(verifyDoc(discovery, businessKeys, "discovery"), `signed discovery verifies — ${discovery.business.display_name} (${discovery.business.domain}), conformance ${discovery.conformance_level}`);
  const actionsPath = new URL(discovery.endpoints.actions).pathname.replace(/\/$/, "");
  const capabilitiesPath = new URL(discovery.endpoints.capabilities).pathname;

  console.log("2. Read typed capabilities");
  const { capabilities } = await call("GET", capabilitiesPath);
  console.log(`  capabilities: ${capabilities.map((c) => `${c.capability_id} (${c.action_type})`).join(", ")}`);

  console.log(`3. Search the live catalog for "${query}" (no identity shared)`);
  const search = await call("POST", `${actionsPath}/search`, {
    capability_id: "product.search",
    parameters: { query, in_stock_only: true },
  });
  for (const p of search.results) console.log(`  - ${p.name} — ${fmt(p.price)}, ${p.inventory_available} available`);
  const product = search.results[0];
  assert(Boolean(product), "found an in-stock product");

  console.log("4. Request a binding quote (price + shipping + tax fixed, inventory held)");
  const quote = await call("POST", `${actionsPath}/quote`, {
    capability_id: "product.order",
    parameters: { items: [{ sku: product.sku, quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
  });
  assert(verifyDoc(quote, businessKeys, "quote"), "quote signature verifies");
  assert(quote.commitment_hash.value === commitmentHash(quote), "commitment_hash recomputes from the quote");
  for (const li of quote.line_items) console.log(`  ${li.quantity} × ${li.description}: ${fmt(li.amount)}`);
  console.log(`  total ${fmt(quote.price)}, held until ${quote.expires_at}`);

  console.log("5. User approves the exact deal on the PA surface (simulated)");
  console.log(`  ┌ Approve purchase from ${discovery.business.display_name}?`);
  console.log(`  │ ${quote.terms.summary}`);
  console.log(`  │ ${quote.terms.cancellation_policy}`);
  console.log(`  └ [Approve ${fmt(quote.price)}]  [Decline]`);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const agentKey = { key_id: "muse-demo-1", algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  // Canonical cap: scope.max_amount and payment amount_cap must each
  // exactly equal quote.payment.amount_cap.
  const cap = quote.payment.amount_cap;
  const approver = { type: "user", pseudonymous_id: `user_${randomUUID().slice(0, 8)}`, platform: "muse-demo" };
  const approvalUnsigned = {
    protocol_version: "0.1",
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: "product.order",
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver,
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: cap,
      data_fields_consented: ["user.pseudonymous_id", "shipping.recipient_name", "shipping.address"],
      purpose: `Buy ${product.name} from Maren & Oak`,
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id,
      business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
        ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet",
      provider: "demo-wallet",
      token_reference: "tok_test_demo_only",
      amount_cap: cap,
      commitment_hash: quote.commitment_hash,
      status: "authorized",
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  const approval = {
    ...approvalUnsigned,
    signature: {
      algorithm: "Ed25519",
      key_id: agentKey.key_id,
      value: sign(null, Buffer.from(canonical(approvalUnsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString(),
    },
  };
  await call("POST", `${actionsPath}/approve`, approval);
  assert(true, "approval recorded, bound to the commitment hash (single-use)");

  console.log("6. Execute idempotently; shipping address released only now, after approval");
  const receipt = await call("POST", `${actionsPath}/execute`, {
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    idempotency_key: `exec_${randomUUID()}`,
    shipping_address: { recipient_name: "Demo Buyer", line1: "1 Example St", city: "San Francisco", region: "CA", postal_code: "94110" },
  });
  assert(verifyDoc(receipt, businessKeys, "receipt"), `signed receipt: order ${receipt.references.business_reference}, charged ${fmt(receipt.amount_charged)}`);

  console.log("7. Follow up by receipt");
  const status = await call("GET", `${actionsPath}/status/${receipt.receipt_id}`);
  console.log(`  status: ${status.status} (${status.order_status}), ships by ${status.estimated_ship_date}, events: ${status.lifecycle_events.map((e) => e.event_type).join(" -> ")}`);
  console.log("\nDone: an independent seller, discovered and paid directly by a personal agent — no marketplace in between.");
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
