// End-to-end test for the Maren & Oak independent-seller example.
// Spawns server.mjs on a random port and drives it the way a personal
// agent would: discover -> search -> quote -> approve -> execute ->
// status -> cancel, plus deposit plan, sold-out, and inventory checks.
// Zero dependencies. Exit 0 = green.
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ""}`);
}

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
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc;
  if (!signature) return false;
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
  return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
}
function commitmentHashValue(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return createHash("sha256").update(canonical(rest), "utf8").digest("hex");
}

const server = spawn(process.execPath, [join(here, "server.mjs")], {
  env: { ...process.env, PORT: "0" },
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

  async function call(method, path, body) {
    const res = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch { json = null; }
    return { ok: res.ok, status: res.status, json, text };
  }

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
  async function buy(parameters) {
    const quoteRes = await call("POST", "/merchant-agent-protocol/actions/quote", { capability_id: "product.order", parameters });
    if (!quoteRes.ok) return { quoteRes };
    const quote = quoteRes.json;
    const approval = makeApproval(quote);
    const approveRes = await call("POST", "/merchant-agent-protocol/actions/approve", approval);
    const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` };
    const execRes = await call("POST", "/merchant-agent-protocol/actions/execute", execBody);
    return { quote, approval, approveRes, execBody, execRes, receipt: execRes.json };
  }
  const available = async (sku) => {
    const { json } = await call("POST", "/merchant-agent-protocol/actions/search", { capability_id: "product.search", parameters: { query: sku } });
    return json.results.find((p) => p.sku === sku)?.inventory_available;
  };

  console.log("Storefront (humans) + discovery (agents), same server");
  const home = await call("GET", "/");
  check("storefront HTML served", home.ok && home.text.includes("Maren &amp; Oak") && home.text.includes("merchant-agent-protocol.json"));
  const products = await call("GET", "/api/products");
  check("catalog has 8 products", products.json.products.length === 8);
  {
    const rawQuote = async (raw) => {
      const res = await fetch(base + "/merchant-agent-protocol/actions/quote", {
        method: "POST", headers: { "content-type": "application/json" }, body: raw,
      });
      return { status: res.status, json: await res.json() };
    };
    const dupKeys = await rawQuote('{"capability_id":"product.order","parameters":{"items":[],"items":[]}}');
    check("duplicate keys (nested) -> 400 duplicate_keys, not retryable",
      dupKeys.status === 400 && dupKeys.json.code === "merchant-agent-protocol.validation.duplicate_keys" &&
      dupKeys.json.category === "validation" && dupKeys.json.retryable === false);
    const malformed = await rawQuote("{nope");
    check("malformed JSON keeps invalid_json",
      malformed.status === 400 && malformed.json.code === "merchant-agent-protocol.validation.invalid_json");
  }
  const disc = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const businessKey = disc.json.signing_keys[0].public_key;
  check("discovery signature verifies", verifyDoc(disc.json, businessKey), disc.json.business.domain);
  check("discovery declares search/order/cancel/support", ["search", "order", "cancel", "support"].every((t) => disc.json.supported_action_types.includes(t)));
  check("discovery declares environment (test default for this simulated-payment example; MERCHANT_AGENT_PROTOCOL_ENVIRONMENT overrides)", disc.json.environment === "test", disc.json.environment);

  console.log("Capabilities + search");
  const caps = (await call("GET", "/merchant-agent-protocol/capabilities")).json.capabilities;
  check("capabilities typed", caps.length === 5 && caps.every((c) => c.input_schema?.type && c.output_schema?.type), caps.map((c) => c.capability_id).join(", "));
  const mugs = await call("POST", "/merchant-agent-protocol/actions/search", { capability_id: "product.search", parameters: { query: "mug", in_stock_only: true } });
  check("search finds the mug in stock", mugs.json.results.some((p) => p.sku === "speckled-mug" && p.inventory_available === 24));
  const vases = await call("POST", "/merchant-agent-protocol/actions/search", { capability_id: "product.search", parameters: { query: "wood-fired" } });
  check("sold-out piece visible but unavailable", vases.json.results[0]?.in_stock === false && vases.json.results[0]?.inventory_available === 0);

  console.log("Quote: exact math, hold, hash, signature");
  const quoteRes = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "product.order",
    parameters: { items: [{ sku: "speckled-mug", quantity: 2 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
  });
  const quote = quoteRes.json;
  check("quote issued", quoteRes.ok && quote.status === "quoted", quote.quote_id);
  // 2 x 4200 = 8400 subtotal, +900 shipping (under $150), tax round(8400*8.63%)=725
  check("quote total = subtotal + shipping + tax", quote.price.amount_minor === 8400 + 900 + 725, `${quote.price.amount_minor}`);
  check("line items sum to total", quote.line_items.reduce((s, li) => s + li.amount.amount_minor, 0) === quote.price.amount_minor);
  check("commitment_hash recomputes", quote.commitment_hash.value === commitmentHashValue(quote));
  check("quote signature verifies", verifyDoc(quote, businessKey));
  check("payment cap equals total", quote.payment.amount_cap.amount_minor === quote.price.amount_minor && quote.payment.timing === "on_execute");
  check("quote holds inventory", (await available("speckled-mug")) === 22, "24 - 2 held");

  console.log("Approval: wrong hash rejected, right hash accepted");
  const bad = await call("POST", "/merchant-agent-protocol/actions/approve", makeApproval(quote, { algorithm: "sha-256", value: "0".repeat(64) }));
  check("wrong-hash approval rejected (consent)", !bad.ok && bad.json.category === "consent", bad.json.code);
  const approval = makeApproval(quote);
  const approved = await call("POST", "/merchant-agent-protocol/actions/approve", approval);
  check("hash-bound approval accepted, signature intact", approved.ok && verifyDoc(approved.json, agentKey.public_key));

  console.log("Execute: receipt, inventory decrement, idempotent replay");
  const execBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` };
  const exec = await call("POST", "/merchant-agent-protocol/actions/execute", execBody);
  const receipt = exec.json;
  check("order executed", exec.status === 201 && receipt.status === "completed", receipt.references?.business_reference);
  check("receipt signature verifies, amount = quote total", verifyDoc(receipt, businessKey) && receipt.amount_charged.amount_minor === quote.price.amount_minor);
  check("inventory decremented", (await available("speckled-mug")) === 22, "hold converted to sale");
  const replay = await call("POST", "/merchant-agent-protocol/actions/execute", execBody);
  check("idempotent replay returns same receipt", replay.json.receipt_id === receipt.receipt_id);
  check("replay did not double-decrement", (await available("speckled-mug")) === 22);
  const noKey = await call("POST", "/merchant-agent-protocol/actions/execute", { quote_id: quote.quote_id, approval_id: approval.approval_id });
  check("execute without idempotency key rejected", !noKey.ok && noKey.json.code.startsWith("merchant-agent-protocol."));

  console.log("Status + support + dispute");
  const status = await call("GET", `/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
  check("status completed/processing with signed events", status.json.status === "completed" && status.json.order_status === "processing" && status.json.lifecycle_events.length === 5 &&
    status.json.lifecycle_events.every((e) => verifyDoc(e, businessKey)), status.json.lifecycle_events.map((e) => e.event_type).join(" -> "));
  const support = await call("POST", "/merchant-agent-protocol/actions/support", { message: "Is the mug dishwasher safe?", receipt_id: receipt.receipt_id, pseudonymous_id: "user_test_1" });
  check("support ticket answered by Merchant Agent Protocol", support.status === 201 && Boolean(support.json.ticket_id && support.json.reply));
  const dispute = await call("POST", "/merchant-agent-protocol/actions/dispute",
    receiptAction("dispute", receipt.receipt_id, `dispute_${randomUUID()}`, { reason: "charged_incorrectly" }));
  check("dispute evidence bundle", dispute.json.status === "opened" && dispute.json.evidence.quote.commitment_hash.value === quote.commitment_hash.value &&
    verifyDoc(dispute.json.evidence.receipt, businessKey));

  console.log("Cancel: full refund, restock, idempotent");
  const cancelBody = receiptAction("cancel", receipt.receipt_id, `cancel_${randomUUID()}`);
  const cancel = await call("POST", "/merchant-agent-protocol/actions/cancel", cancelBody);
  check("cancellation receipt signed, refund = amount charged", cancel.json.status === "cancelled" && verifyDoc(cancel.json, businessKey) &&
    cancel.json.outcome.details.refund.amount_minor === receipt.amount_charged.amount_minor);
  check("inventory restocked", (await available("speckled-mug")) === 24);
  const cancelReplay = await call("POST", "/merchant-agent-protocol/actions/cancel", cancelBody);
  check("cancel idempotent", cancelReplay.json.receipt_id === cancel.json.receipt_id);
  const statusAfter = await call("GET", `/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
  check("status reflects cancellation", statusAfter.json.status === "cancelled");

  console.log("Deposit plan + free shipping");
  const dep = await buy({ items: [{ sku: "dinner-plates-2", quantity: 2 }], shipping_region: "OR", shipping_method: "standard", payment_plan: "deposit" });
  // 2 x 8800 = 17600 >= 15000 free shipping, OR tax 0; deposit 30% = 5280
  check("deposit quote: free shipping, no OR tax", dep.quote.price.amount_minor === 17600, `${dep.quote.price.amount_minor}`);
  check("deposit charged 30%, balance on fulfillment, cap = total",
    dep.receipt.amount_charged.amount_minor === 5280 &&
    dep.receipt.outcome.details.balance_due_on_fulfillment.amount_minor === 17600 - 5280 &&
    dep.quote.payment.amount_cap.amount_minor === 17600 && dep.quote.payment.timing === "deposit_then_balance");
  const depCancel = await call("POST", "/merchant-agent-protocol/actions/cancel",
    receiptAction("cancel", dep.receipt.receipt_id, `cancel_${randomUUID()}`));
  check("deposit refunded in full on cancel", depCancel.json.outcome.details.refund.amount_minor === 5280);

  console.log("Sold out: last teapot, then capacity error");
  const teapot = await buy({ items: [{ sku: "studio-teapot", quantity: 1 }], shipping_region: "CA" });
  check("last teapot ordered", teapot.execRes.status === 201);
  check("teapot now unavailable", (await available("studio-teapot")) === 0);
  const soldOut = await call("POST", "/merchant-agent-protocol/actions/quote", {
    capability_id: "product.order",
    parameters: { items: [{ sku: "studio-teapot", quantity: 1 }], shipping_region: "CA" },
  });
  check("quote for sold-out item rejected (capacity)", soldOut.status === 409 && soldOut.json.code === "merchant-agent-protocol.capacity.insufficient_inventory" &&
    soldOut.json.details.available === 0, soldOut.json.message);
  const unknown = await call("POST", "/merchant-agent-protocol/actions/quote", { capability_id: "product.order", parameters: { items: [{ sku: "nope", quantity: 1 }] } });
  check("unknown sku rejected (validation taxonomy)", !unknown.ok && unknown.json.code === "merchant-agent-protocol.validation.unknown_sku");

  console.log(`\nAll ${passed} checks passed — independent seller example green.`);
} finally {
  server.kill();
}
