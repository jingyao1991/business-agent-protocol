#!/usr/bin/env node
// Independent-seller demo: Muse (personal agent) buys from a seller's own
// website/agent over the Merchant Agent Protocol — no marketplace, no scraping.
//
//   node server.mjs                 # seller agent (separate track), e.g. :8791
//   node demo.mjs http://127.0.0.1:8791 --yes
//   node demo.mjs https://shop.example.com --query "gift for a tea lover" --budget 75
//
// Zero dependencies. Canonicalization/signing follow spec/CANONICALIZATION.md
// and the reference implementation's wire shapes (schemas/ are normative).
// Assumption (seller server built in parallel): Merchant Agent Protocol endpoints as in the
// reference server — GET /.well-known/merchant-agent-protocol.json, capabilities and
// actions endpoints from discovery, POST {actions}/quote|approve|execute,
// GET {actions}/receipts/:id and /status/:id. Product search is attempted
// adaptively (search capability via actions/search or actions/quote, then
// GET /merchant-agent-protocol/products); if none exists the demo quotes the order capability's
// example_input and says so.
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createInterface } from "node:readline/promises";

// ---------- args ----------
const argv = process.argv.slice(2);
const base = (argv.find((a) => a.startsWith("http")) ?? "http://127.0.0.1:8791").replace(/\/$/, "");
const opt = (name, dflt) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : dflt;
};
const query = opt("query", "a gift for someone who loves tea");
const budgetMinor = Math.round(Number(opt("budget", "75")) * 100);
const autoApprove = argv.includes("--yes") || process.env.DEMO_AUTO_APPROVE === "1";

// ---------- Merchant Agent Protocol crypto (spec/CANONICALIZATION.md) ----------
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
const sha256 = (v) => ({ algorithm: "sha-256", value: createHash("sha256").update(canonical(v), "utf8").digest("hex") });
const commitmentHash = (quote) => {
  const { signature, commitment_hash, ...rest } = quote;
  return sha256(rest);
};
const hashesEqual = (a, b) => Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);
function verifyDoc(doc, signingKeys, purpose) {
  const sig = doc?.signature;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  // Purpose-bound (cycle 23): key_id-selected key, `use` must permit class.
  const matches = (signingKeys ?? []).filter((k) => k.key_id === sig.key_id);
  if (matches.length !== 1) return false;
  if (matches[0].use !== undefined && matches[0].use !== purpose) return false;
  const { signature, ...unsigned } = doc;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: matches[0].public_key }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), key, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}
const agentKeys = generateKeyPairSync("ed25519");
const agentPublicKey = agentKeys.publicKey.export({ format: "jwk" }).x;
function signDoc(doc) {
  const { signature, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), agentKeys.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: "muse-demo-agent-1", value, signed_at: new Date().toISOString() } };
}

// ---------- narration ----------
const say = (who, text) => console.log(`\n[${who}] ${text}`);
const detail = (text) => console.log(`    ${text}`);
function assert(cond, message) {
  if (!cond) throw new Error(`assertion failed: ${message}`);
  detail(`✓ ${message}`);
}
const money = (m) =>
  m && typeof m.amount_minor === "number" ? `$${(m.amount_minor / 100).toFixed(2)} ${m.currency ?? "USD"}` : JSON.stringify(m);

async function call(method, path, body, { optional = false } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (optional) return null;
    throw new Error(`${method} ${path} -> ${res.status}: ${JSON.stringify(json)}`);
  }
  return json;
}

// Product shapes vary by seller; normalize defensively for the demo.
function normalizeProducts(payload) {
  const list = payload?.products ?? payload?.results ?? payload?.items ?? payload?.outcome?.details?.products ?? [];
  if (!Array.isArray(list)) return [];
  return list.map((p) => {
    const priceMinor =
      p.price?.amount_minor ?? p.price_minor ?? p.amount_minor ??
      (typeof p.price === "number" ? Math.round(p.price * 100) : undefined);
    return {
      id: p.product_id ?? p.id ?? p.sku,
      name: p.name ?? p.title ?? String(p.product_id ?? p.id ?? "product"),
      description: p.description ?? p.summary ?? "",
      priceMinor,
      currency: p.price?.currency ?? p.currency ?? "USD",
      raw: p,
    };
  }).filter((p) => p.id !== undefined);
}

async function main() {
  say("USER → MUSE", `"Find me ${query}, under $${(budgetMinor / 100).toFixed(0)}. I'd rather buy from an independent seller than a marketplace."`);

  // 1. Discover: in production Muse finds the seller via the verified
  //    registry (search by capability) or a domain the user names, then
  //    fetches the signed discovery document. Here: direct domain.
  say("MUSE", `Looking for independent sellers that speak Merchant Agent Protocol… checking ${base}/.well-known/merchant-agent-protocol.json`);
  const discovery = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const business = discovery.business ?? {};
  const signingKeys = (discovery.signing_keys ?? []).filter((k) => k.status !== "revoked");
  assert(signingKeys.length > 0, "discovery publishes signing keys");
  assert(verifyDoc(discovery, signingKeys, "discovery"), `discovery signature verifies — this really is ${business.display_name ?? business.legal_name ?? business.domain}`);
  detail(`Seller: ${business.display_name ?? business.legal_name} (${business.domain}), Merchant Agent Protocol ${discovery.merchant_agent_protocol_version}, conformance ${discovery.conformance_level ?? "undeclared"}`);
  const endpoints = discovery.endpoints ?? {};
  const capabilitiesPath = new URL(endpoints.capabilities ?? `${base}/merchant-agent-protocol/capabilities`).pathname;
  const actionsPath = new URL(endpoints.actions ?? `${base}/merchant-agent-protocol/actions`).pathname.replace(/\/$/, "");

  // 2. Capabilities: typed actions, not web pages to scrape.
  const capPayload = await call("GET", capabilitiesPath);
  const capabilities = capPayload.capabilities ?? capPayload;
  detail(`Seller agent offers: ${capabilities.map((c) => c.capability_id).join(", ")}`);
  const searchCap = capabilities.find((c) => c.action_type === "search" || /search|catalog|product/.test(c.capability_id) && !/order|buy|checkout/.test(c.capability_id));
  const orderCap =
    capabilities.find((c) => ["order", "purchase", "reserve"].includes(c.action_type)) ??
    capabilities.find((c) => /order|buy|checkout|purchase/.test(c.capability_id)) ??
    capabilities[0];
  assert(Boolean(orderCap), `order capability: ${orderCap.capability_id} (approval=${orderCap.approval_requirement})`);

  // 3. Search for a gift under budget (adaptive; see header assumption).
  let product = null;
  if (searchCap) {
    say("MUSE → SELLER AGENT", `Searching your catalog: "${query}", budget $${(budgetMinor / 100).toFixed(0)}`);
    // Natural-language ask -> keyword searches, widening until something
    // in stock under budget appears (exact-match catalogs need keywords).
    const stop = new Set(["a", "an", "the", "for", "someone", "who", "loves", "gift", "under"]);
    const keywords = query.toLowerCase().replace(/[^a-z0-9 ]/g, "").split(/\s+/).filter((w) => w && !stop.has(w));
    const queries = [query, ...keywords, ""];
    const attempts = queries.map((q) => () =>
      call("POST", `${actionsPath}/search`,
        { capability_id: searchCap.capability_id, parameters: { query: q, max_price_minor: budgetMinor, in_stock_only: true } },
        { optional: true }));
    attempts.push(() => call("GET", `/merchant-agent-protocol/products?q=${encodeURIComponent(query)}&max_price_minor=${budgetMinor}`, undefined, { optional: true }));
    for (const attempt of attempts) {
      const payload = await attempt();
      const products = normalizeProducts(payload);
      if (products.length) {
        // Leave headroom for shipping+tax so the quoted total stays in budget.
        const affordable = products.filter((p) => p.priceMinor === undefined || p.priceMinor <= budgetMinor * 0.85);
        product = affordable[0] ?? products[0];
        detail(`Seller returned ${products.length} product(s): ${products.map((p) => `${p.name}${p.priceMinor !== undefined ? ` (${money({ amount_minor: p.priceMinor, currency: p.currency })})` : ""}`).join("; ")}`);
        break;
      }
    }
  }
  if (product) {
    say("MUSE", `Best match under budget: ${product.name}${product.description ? ` — ${product.description}` : ""}`);
  } else {
    detail("No searchable catalog exposed in this run; quoting the order capability's example input instead.");
  }

  // 4. Binding quote: exact price/terms, signed, expiring.
  const exampleInput = Object.values(orderCap.extensions ?? {}).find((e) => e && typeof e === "object" && e.example_input)?.example_input;
  // Only declared capability parameters: servers reject undeclared fields
  // as data over-collection.
  const parameters = product
    ? { items: [{ sku: product.id, quantity: 1 }], shipping_region: "CA" }
    : { ...(exampleInput ?? {}) };
  say("MUSE → SELLER AGENT", `Requesting a binding quote for ${product ? product.name : JSON.stringify(parameters)}`);
  const quote = await call("POST", `${actionsPath}/quote`, { capability_id: orderCap.capability_id, parameters });
  assert(verifyDoc(quote, signingKeys, "quote"), "quote signature verifies (seller is bound by these terms)");
  assert(hashesEqual(quote.commitment_hash, commitmentHash(quote)), "commitment_hash recomputes from the quote");
  const price = quote.price;
  assert(price.amount_minor <= budgetMinor, `total ${money(price)} is within the $${(budgetMinor / 100).toFixed(0)} budget`);

  // 5. Present terms; user approves the exact commitment hash.
  say("MUSE → USER", "Here's the exact deal — nothing is charged until you approve this:");
  detail(`Item:        ${product?.name ?? quote.parameters?.product_id ?? orderCap.title ?? orderCap.capability_id}`);
  for (const li of quote.line_items ?? []) detail(`  ${li.description ?? li.name ?? "line"}: ${money(li.amount ?? li)}`);
  detail(`Total:       ${money(price)} (cap: ${money(quote.payment?.amount_cap ?? price)})`);
  detail(`Terms:       ${quote.terms?.summary ?? quote.terms?.cancellation_policy ?? "see signed quote"}`);
  detail(`Quote expires: ${quote.expires_at}`);
  detail(`Commitment hash: ${quote.commitment_hash.value.slice(0, 16)}… (your approval binds to this exact deal)`);
  if (!autoApprove) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const answer = await rl.question("\n[USER] Type APPROVE to buy, anything else to stop: ");
    rl.close();
    if (answer.trim() !== "APPROVE") {
      say("MUSE", "Stopped. No approval, no charge — the quote simply expires.");
      return;
    }
  } else {
    say("USER → MUSE", "APPROVE (simulated with --yes)");
  }

  // Canonical cap: scope.max_amount and payment amount_cap must each
  // exactly equal quote.payment.amount_cap.
  const cap = quote.payment.amount_cap;
  const approver = { type: "user", pseudonymous_id: `user_${randomUUID().slice(0, 8)}`, platform: "muse-demo" };
  const approval = signDoc({
    protocol_version: "0.1",
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: orderCap.capability_id,
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver,
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap, data_fields_consented: ["user.pseudonymous_id"], purpose: `Buy gift: ${query}` },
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
      provider: "demo-test-wallet",
      token_reference: "tok_test_demo_only",
      amount_cap: cap,
      commitment_hash: quote.commitment_hash,
      status: "authorized",
    },
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": {
        agent_signing_key: { key_id: "muse-demo-agent-1", algorithm: "Ed25519", public_key: agentPublicKey, status: "active" },
      },
    },
  });
  const recorded = await call("POST", `${actionsPath}/approve`, approval);
  assert(recorded.approval_id === approval.approval_id, "seller recorded the hash-bound approval (single-use, pseudonymous user only)");

  // 6. Execute idempotently; verify signed receipt.
  say("MUSE → SELLER AGENT", "Executing the approved order (idempotency key protects against double-charging on retry)…");
  const executeBody = { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `exec_${randomUUID()}` };
  const receipt = await call("POST", `${actionsPath}/execute`, executeBody);
  assert(verifyDoc(receipt, signingKeys, "receipt"), "signed receipt verifies");
  assert(hashesEqual(receipt.commitment_hash, quote.commitment_hash), "receipt matches the approved commitment hash");
  const replay = await call("POST", `${actionsPath}/execute`, executeBody);
  assert(replay.receipt_id === receipt.receipt_id, "idempotent replay returns the same receipt — no double order");

  const details = receipt.outcome?.details ?? {};
  say("SELLER AGENT → MUSE", receipt.outcome?.summary ?? "Order confirmed.");
  detail(`Receipt: ${receipt.receipt_id}`);
  detail(`Order reference: ${details.order_reference ?? details.booking_reference ?? details.confirmation_code ?? receipt.references?.confirmation_code ?? "(see receipt)"}`);
  detail(`Charged: ${money(receipt.amount_charged ?? price)} (simulated payment)`);
  if (receipt.dispute) detail(`Dispute window until ${receipt.dispute.window_ends_at} via ${receipt.dispute.route_url}`);

  const status = await call("GET", `${actionsPath}/status/${receipt.receipt_id}`, undefined, { optional: true });
  if (status) {
    const events = status.lifecycle_events ?? [];
    detail(`Follow-up status: ${status.status}${events.length ? ` — ${events.map((e) => e.event_type).join(" → ")}` : ""}`);
  }

  say("MUSE → USER", `Done. Bought directly from ${business.display_name ?? business.legal_name} — no marketplace took a cut, ` +
    `you approved the exact signed terms, and the signed receipt is your proof if anything goes wrong.`);
}

main().catch((err) => {
  console.error(`\nDemo failed: ${err.message}`);
  console.error("Is the seller server running? e.g. node server.mjs  (see DEMO.md)");
  process.exit(1);
});
