#!/usr/bin/env node
// Cycle-23 track B: key `use` enforced beyond discovery (server key
// split / signing purposes) + loopback domain-binding exemption
// hardening. Same-author evidence only; Draft 0.1, zero adopters,
// payments simulated, Gates A-D unchanged. Every business below is a
// loopback stub / injected fetch with freshly generated keys.
//
// Bugs fixed and proven here:
//   * `use` was enforced only for discovery: a discovery-only key
//     could sign quotes/receipts/events (and a quote-only key
//     receipts, etc.), unknown/null `use` verified, and the in-repo
//     single-signer servers published their all-purpose key as
//     use:"discovery" while signing every class with it. Now absent
//     use = all purposes, present use = exactly that class
//     (discovery|quote|receipt|event|grant), unknown use verifies
//     nothing, restricted key + unspecified purpose fails closed --
//     in TS/Python SDKs, MCP/A2A/PAP adapters, validator, registry,
//     kit, identity + reference verifiers. Servers/keygen publish no
//     use for the single all-purpose signer and refuse a restricted
//     active key at startup instead of widening it.
//   * Loopback domain-binding exemption covered *.localhost and all
//     of 127.0.0.0/8 (Python even 127.999.0.1) and applied to
//     production/undeclared discovery claiming another domain. Now
//     exact localhost/127.0.0.1/::1 AND environment:"test" only;
//     validator mutating probes likewise refuse production-declared
//     loopback without an exact-host operator override.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MerchantAgentProtocolClient, canonical, capabilityHash, commitmentHash,
  generateKeyPair, keyPolicyViolation, sign, signingKey, verifyWithSigningKey,
} from "../sdk/typescript/src/index.ts";
import { verifyDocument, verifyWithSigningKey as identityVerifyWithKey } from "../identity/verify.mjs";
import { verifyAgainstSigningKeys, verifySignedDocument } from "../kit/core.mjs";
import { validatorProbeGate, validatorIsLoopbackHost } from "./validate.mjs";
import { publicEntry, generateKeyFile } from "../tools/keygen.mjs";
import { compileManifest, validateManifest } from "../tools/compile_manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${String(detail).slice(0, 160)})` : ""}`);
};
async function rejects(fn) { try { await fn(); return null; } catch (e) { return e; } }
const throws = (fn) => { try { fn(); return false; } catch { return true; } };

// ------------------------------------------------------------ unit matrix
const NOW = new Date().toISOString();
const USES = ["discovery", "quote", "receipt", "event", "grant"];
const KINDS = ["discovery", "quote", "receipt", "lifecycle"];
{
  const k = generateKeyPair("matrix-1");
  let ok = true;
  for (const use of [...USES, "bogus", null, 42]) {
    for (const kind of KINDS) {
      const purpose = kind === "lifecycle" ? "event" : kind;
      const usable = keyPolicyViolation({ ...signingKey(k), use }, NOW, kind) === null;
      if (usable !== (use === purpose)) ok = false;
    }
  }
  check("ts keyPolicyViolation: use restricts to exactly its class (bogus/null/grant refused for live kinds)", ok);
  check("ts keyPolicyViolation: absent use = all purposes",
    KINDS.every((kind) => keyPolicyViolation(signingKey(k), NOW, kind) === null));
  const doc = sign({ quote_id: "q", issued_at: NOW }, k);
  check("identity verifyDocument: purpose-bound, unspecified/unknown purpose fails closed",
    verifyDocument(doc, [{ ...signingKey(k), use: "quote" }], { use: "quote" }) &&
    !verifyDocument(doc, [{ ...signingKey(k), use: "quote" }], { use: "receipt" }) &&
    !verifyDocument(doc, [{ ...signingKey(k), use: "discovery" }], { use: "quote" }) &&
    !verifyDocument(doc, [{ ...signingKey(k), use: "quote" }]) &&
    !verifyDocument(doc, [{ ...signingKey(k), use: "bogus" }], { use: "quote" }) &&
    !verifyDocument(doc, [signingKey(k)], { use: "bogus" }) &&
    verifyDocument(doc, [signingKey(k)], { use: "grant" }));
  check("identity/kit/ts verifyWithSigningKey: restricted entry needs its exact purpose",
    identityVerifyWithKey(doc, { ...signingKey(k), use: "quote" }, { use: "quote" }) &&
    !identityVerifyWithKey(doc, { ...signingKey(k), use: "quote" }) &&
    !verifySignedDocument(doc, { ...signingKey(k), use: "receipt" }, { use: "quote" }) &&
    verifyAgainstSigningKeys(doc, [{ ...signingKey(k), use: "quote" }], { use: "quote" }) &&
    !verifyAgainstSigningKeys(doc, [{ ...signingKey(k), use: "quote" }]) &&
    verifyWithSigningKey(doc, { ...signingKey(k), use: "quote" }, "quote") &&
    !verifyWithSigningKey(doc, { ...signingKey(k), use: "quote" }));
  check("keygen: first all-purpose key publishes no use",
    !("use" in publicEntry(generateKeyFile("acme-2026-01").keys[0])));
}

// ------------------------------------------------- split-key fake business
const keys = Object.fromEntries(USES.map((u) => [u, generateKeyPair(`split-${u}-1`)]));
const CAPABILITY = {
  capability_id: "product.order", version: "1.0.0", action_type: "order",
  title: "Order a product", description: "Order a product from the cycle-23 fake business.",
  business: { domain: "shop.example", legal_name: "Cycle23 Test LLC" },
  input_schema: { type: "object", properties: { sku: { type: "string" } }, required: ["sku"] },
  output_schema: { type: "object", properties: { confirmation_code: { type: "string" } } },
  pricing: { model: "fixed", currency: "USD", amount_minor: 4500 },
  commitment: { binding: true, cancellation_policy: "Free until shipment" },
  approval_requirement: "user_approval",
  data_required: [{ field: "contact.email", purpose: "receipt delivery", required: true }],
  idempotency: { required: true, key_ttl_seconds: 86400 },
};
function discoveryDoc(base, state = {}) {
  return sign({
    merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
    ...(state.environment === null ? {} : { environment: state.environment ?? "test" }),
    business: { legal_name: "Cycle23 Test LLC", display_name: "Cycle23 Test", domain: state.domain ?? "shop.example" },
    signing_keys: USES.map((u) => signingKey(keys[u], u)),
    capabilities: [{ capability_id: CAPABILITY.capability_id, version: CAPABILITY.version,
      capability_hash: capabilityHash(CAPABILITY) }],
    endpoints: { capabilities: `${base}/merchant-agent-protocol/capabilities`,
      actions: `${base}/merchant-agent-protocol/actions` },
    supported_action_types: ["order"], conformance_level: "L4",
    policies: { data_use_url: "https://shop.example/data-use" },
    human_fallback: { url: "https://shop.example/book" },
    updated_at: new Date().toISOString(),
  }, keys[state.discoverySigner ?? "discovery"]);
}
async function fakeBusiness(state = {}) {
  let base = "", lastQuote = null;
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json",
        "merchant-agent-protocol-protocol-version": "0.1" });
      res.end(JSON.stringify(body));
    };
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      if (url.pathname === "/.well-known/merchant-agent-protocol.json") {
        return send(200, discoveryDoc(base, state));
      }
      if (url.pathname === "/merchant-agent-protocol/capabilities") {
        return send(200, { capabilities: [CAPABILITY] });
      }
      if (url.pathname === "/merchant-agent-protocol/actions/quote") {
        const now = Date.now();
        const quote = {
          quote_id: randomUUID(), capability_id: "product.order",
          business: { domain: "shop.example", legal_name: "Cycle23 Test LLC" },
          status: "quoted", issued_at: new Date(now).toISOString(),
          expires_at: new Date(now + 15 * 60_000).toISOString(),
          parameters: { sku: "widget" },
          price: { amount_minor: 4500, currency: "USD" },
          line_items: [{ description: "Widget", quantity: 1,
            amount: { amount_minor: 4500, currency: "USD" } }],
          terms: { summary: "One widget, shipped.", cancellation_policy: "Free until shipment",
            cancellation_deadline: new Date(now + 3600_000).toISOString(),
            refund_policy: "Full refund before shipment", terms_url: "https://shop.example/terms" },
          data_required: CAPABILITY.data_required,
          payment: { required: true, methods: ["card_wallet"],
            amount_cap: { amount_minor: 4500, currency: "USD" }, timing: "deposit_then_balance",
            amount_due_on_execute: { amount_minor: 1000, currency: "USD" },
            balance_due_on_fulfillment: { amount_minor: 3500, currency: "USD" } },
          approval_requirement: "user_approval", capability_version: CAPABILITY.version,
          capability_hash: capabilityHash(CAPABILITY), taxes_included: true,
          protocol_version: "0.1",
        };
        quote.commitment_hash = commitmentHash(quote);
        lastQuote = sign(quote, keys[state.quoteSigner ?? "quote"]);
        return send(200, lastQuote);
      }
      if (url.pathname === "/merchant-agent-protocol/actions/approve") {
        return send(200, JSON.parse(body || "{}"));
      }
      if (url.pathname === "/merchant-agent-protocol/actions/execute") {
        const eb = JSON.parse(body || "{}");
        return send(200, sign({
          receipt_id: randomUUID(), quote_id: lastQuote.quote_id,
          capability_id: "product.order",
          business: { domain: "shop.example", legal_name: "Cycle23 Test LLC" },
          status: "completed", executed_at: new Date().toISOString(),
          amount_charged: { amount_minor: 1000, currency: "USD" },
          commitment_hash: lastQuote.commitment_hash, approval_id: eb.approval_id,
          protocol_version: "0.1",
        }, keys[state.receiptSigner ?? "receipt"]));
      }
      if (url.pathname.startsWith("/merchant-agent-protocol/actions/status/")) {
        const receiptId = url.pathname.split("/").pop();
        const event = {
          event_id: randomUUID(), event_type: "receipt.completed",
          subject: { receipt_id: receiptId, business: { domain: "shop.example" } },
          status: "completed", occurred_at: new Date().toISOString(), sequence: 1,
          protocol_version: "0.1",
        };
        event.event_hash = { algorithm: "sha-256",
          value: createHash("sha256").update(canonical(event), "utf8").digest("hex") };
        return send(200, { receipt_id: receiptId, status: "completed",
          lifecycle_events: [sign(event, keys[state.eventSigner ?? "event"])] });
      }
      return send(404, { message: "not found" });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise((r) => server.close(r)) };
}
const APPROVER = { type: "user", pseudonymous_id: "usr_cycle23", platform: "test" };
const PAYMENT = { authorization_id: "auth_cycle23", method: "card_wallet",
  provider: "test-wallet", token_reference: "tok_test_cycle23",
  status: "authorized", purpose: "deposit" };
async function flow(state) {
  const biz = await fakeBusiness(state);
  try {
    const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
    const quote = await client.quote("product.order", { sku: "widget" });
    const approval = await client.approve({ quote, commitmentHash: quote.commitment_hash,
      approver: APPROVER, paymentAuthorization: PAYMENT });
    const receipt = await client.execute({ quoteId: quote.quote_id,
      approvalId: approval.approval_id, expectedCommitmentHash: quote.commitment_hash });
    const status = await client.status(receipt.receipt_id);
    return { quote, receipt, status };
  } finally { await biz.close(); }
}
{
  const okFlow = await rejects(() => flow({}));
  check("split keys: discovery/quote/receipt/event each signed by its own use key accepted",
    okFlow === null, okFlow?.message);
  for (const [name, state] of [
    ["discovery signed by quote-only key", { discoverySigner: "quote" }],
    ["quote signed by discovery-only key", { quoteSigner: "discovery" }],
    ["quote signed by receipt-only key", { quoteSigner: "receipt" }],
    ["receipt signed by quote-only key", { receiptSigner: "quote" }],
    ["receipt signed by grant-only key", { receiptSigner: "grant" }],
    ["event signed by receipt-only key", { eventSigner: "receipt" }],
    ["event signed by discovery-only key", { eventSigner: "discovery" }],
  ]) {
    const err = await rejects(() => flow(state));
    check(`split keys: ${name} refused`, err !== null && /use/.test(err.message), err?.message);
  }
}

// ------------------------------------------------------- loopback exemption
{
  const fetchFor = (state) => async (url) => new Response(
    JSON.stringify(discoveryDoc(new URL(url).origin, state)),
    { status: 200, headers: { "content-type": "application/json" } });
  const trial = async (baseUrl, state) => rejects(() =>
    new MerchantAgentProtocolClient({ baseUrl, fetch: fetchFor(state) }).discover());
  check("loopback: exact 127.0.0.1 + environment:test exempt (canonical domain, local host)",
    await trial("http://127.0.0.1:8787", {}) === null);
  check("loopback: localhost + environment:test exempt",
    await trial("http://localhost:8787", {}) === null);
  check("loopback: [::1] + environment:test exempt",
    await trial("http://[::1]:8787", {}) === null);
  const prod = await trial("http://127.0.0.1:8787", { environment: "production" });
  check("loopback: production discovery claiming another domain refused",
    prod !== null && /domain_mismatch/.test(prod.message), prod?.message);
  const absent = await trial("http://127.0.0.1:8787", { environment: null });
  check("loopback: undeclared-environment discovery claiming another domain refused",
    absent !== null && /domain_mismatch/.test(absent.message), absent?.message);
  const sub = await trial("https://foo.localhost:8787", {});
  check("loopback: *.localhost gets no exemption",
    sub !== null && /domain_mismatch/.test(sub.message), sub?.message);
  const other127 = await trial("https://127.0.0.2:8787", {});
  check("loopback: 127.0.0.2 gets no exemption",
    other127 !== null && /domain_mismatch/.test(other127.message), other127?.message);
  check("loopback: http base refused for *.localhost and 127.0.0.2",
    throws(() => new MerchantAgentProtocolClient({ baseUrl: "http://foo.localhost:8787" })) &&
    throws(() => new MerchantAgentProtocolClient({ baseUrl: "http://127.0.0.2:8787" })) &&
    throws(() => new MerchantAgentProtocolClient({ baseUrl: "http://0x7f000002:8787" })));
  check("loopback: domain actually matching exact loopback host needs no exemption",
    await trial("http://127.0.0.1:8787", { environment: "production", domain: "127.0.0.1" }) === null);
}

// ---------------------------------------------------------- validator gate
{
  const gate = (baseUrl, environment, allow = []) => validatorProbeGate({
    baseUrl, discovery: environment === undefined ? {} : { environment },
    discoverySignatureValid: true, allowProductionProbes: allow });
  check("validator gate: exact loopback test/undeclared allowed, production refused, override recorded",
    gate("http://127.0.0.1:8787", "test").allowed &&
    gate("http://localhost:8787", undefined).allowed &&
    gate("http://[::1]:8787", undefined).allowed &&
    !gate("http://127.0.0.1:8787", "production").allowed &&
    gate("http://127.0.0.1:8787", "production", ["127.0.0.1"]).allowed);
  check("validator gate: *.localhost / 127.0.0.0/8 non-exact refused",
    !gate("http://dev.localhost:8787", undefined).allowed &&
    !gate("http://127.5.0.9:8787", undefined).allowed &&
    validatorIsLoopbackHost("127.0.0.1") && !validatorIsLoopbackHost("127.0.0.2"));
}

// ------------------------------------------------------------- python parity
{
  const py = `
import sys
sys.path.insert(0, ${JSON.stringify(join(root, "sdk/python/src"))})
from merchant_agent_protocol.client import _is_loopback_host, _validate_base_url, key_policy_violation
from merchant_agent_protocol import MerchantAgentProtocolVerificationError
ok = True
for use in ["discovery","quote","receipt","event","grant","bogus",None,42]:
    for kind in ["discovery","quote","receipt","lifecycle"]:
        purpose = "event" if kind == "lifecycle" else kind
        usable = key_policy_violation({"key_id":"k","status":"active","use":use},
                                      "2026-12-25T00:00:00Z", kind) is None
        ok = ok and (usable == (use == purpose))
ok = ok and key_policy_violation({"key_id":"k","status":"active"},
                                 "2026-12-25T00:00:00Z", "quote") is None
for host, want in [("localhost",True),("127.0.0.1",True),("::1",True),
                   ("foo.localhost",False),("127.0.0.2",False),
                   ("127.999.0.1",False),("0177.0.0.1",False)]:
    ok = ok and (_is_loopback_host(host) == want)
for url in ["http://foo.localhost:8787","http://127.0.0.2:8787","http://127.999.0.1:8787"]:
    try:
        _validate_base_url(url); ok = False
    except MerchantAgentProtocolVerificationError:
        pass
print("PYOK" if ok else "PYFAIL")
`;
  const out = execFileSync("python3", ["-c", py], { encoding: "utf8" });
  check("python parity: use matrix + exact loopback (incl. 127.999.0.1)", out.includes("PYOK"), out.trim());
}

// ------------------------------------------- manifest compiler split signer
{
  const manifest = JSON.parse(execFileSync("cat",
    [join(root, "examples/manifest/maren-and-oak.manifest.json")], { encoding: "utf8" }));
  const disc = generateKeyPair("manifest-discovery-1");
  const quote = generateKeyPair("manifest-quote-1");
  manifest.signing_keys = [signingKey(quote, "quote"), signingKey(disc, "discovery")];
  const compiled = compileManifest(manifest);
  check("compile_manifest: discovery signer is the discovery-use key, not first active",
    compiled["merchant-agent-protocol.json"].signature.key_id === "manifest-discovery-1" &&
    validateManifest(manifest).length === 0, JSON.stringify(validateManifest(manifest)).slice(0, 120));
  const bad = { ...manifest, signing_keys: [signingKey(quote, "quote")] };
  check("compile_manifest: no discovery-usable active key refused",
    validateManifest(bad).some((e) => /discovery/.test(e)), validateManifest(bad).join(";"));
  const bogus = { ...manifest,
    signing_keys: [{ ...signingKey(disc), use: "bogus" }] };
  check("compile_manifest: unknown use refused",
    validateManifest(bogus).some((e) => /use invalid/.test(e)));
}

// ------------------------------------- in-repo servers publish all-use key
async function spawnServer(script, env, readyPath = "/.well-known/merchant-agent-protocol.json") {
  const port = 19000 + Math.floor(Math.random() * 2000);
  const child = spawn("node", [join(root, script)], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let err = "";
  child.stderr.on("data", (d) => { err += d; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(base + readyPath);
      if (r.ok) return { child, base, json: await r.json() };
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill("SIGKILL");
  throw new Error(`${script} did not start: ${err.slice(0, 300)}`);
}
for (const [name, script] of [
  ["independent-seller", "examples/independent-seller/server.mjs"],
  ["appointments", "examples/appointments/server.mjs"],
]) {
  const { child, json } = await spawnServer(script, {});
  try {
    check(`server ${name}: single signer published with no use (all purposes), discovery verifies`,
      json.signing_keys?.length >= 1 &&
      json.signing_keys.every((k) => !("use" in k)) &&
      verifyDocument(json, json.signing_keys, { use: "discovery" }),
      JSON.stringify(json.signing_keys));
  } finally { child.kill("SIGKILL"); }
}
{
  // Restricted active key in a key file: seller must refuse startup
  // rather than publish it widened to all uses.
  const { writeFileSync, mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(join(tmpdir(), "cycle23-keys-"));
  const kf = generateKeyFile("restricted-1");
  kf.keys[0].use = "discovery";
  const keyPath = join(dir, "keys.json");
  writeFileSync(keyPath, JSON.stringify(kf), { mode: 0o600 });
  const port = 19000 + Math.floor(Math.random() * 2000);
  const child = spawn("node", [join(root, "examples/independent-seller/server.mjs")], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1",
      MERCHANT_AGENT_PROTOCOL_KEY_FILE: keyPath },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let err = "";
  child.stderr.on("data", (d) => { err += d; });
  const code = await new Promise((r) => {
    const t = setTimeout(() => { child.kill("SIGKILL"); r("timeout"); }, 8000);
    child.on("exit", (c) => { clearTimeout(t); r(c); });
  });
  check("server: purpose-restricted active key refused at startup, not widened",
    code !== 0 && code !== "timeout" && /restricted to use:discovery/.test(err),
    `exit=${code} ${err.slice(0, 200)}`);
}

console.log(`\ncycle23-keys: ${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
