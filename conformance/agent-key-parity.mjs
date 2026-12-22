#!/usr/bin/env node
// Agent/principal key algorithm parity, end to end (CANONICALIZATION
// §2.1): ES256 and RS256 agent_signing_keys must approve at the
// reference TypeScript server, the appointments and independent-seller
// examples, and the gateway exactly as Ed25519 keys do — and algorithm
// confusion (signature.algorithm != agent key algorithm, key_id
// mismatch, DER-form ES256, PSS-as-RS256, `none`) must be refused
// everywhere, with the quote left unburned by each refusal.
//
//   node conformance/agent-key-parity.mjs
import { spawn } from "node:child_process";
import { constants, createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { canonical } from "../identity/verify.mjs";
import { verifyDocument as refVerifyDocument,
         verifyWithSigningKey as refVerifyWithSigningKey }
  from "../reference/typescript/src/protocol.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  ok ? passed++ : failed++;
}

// Reference TypeScript verifier (shared-equivalent, protocol.ts) must
// decide every conformance signature vector identically, as a business
// signing_keys set and as a presented agent/principal key.
{
  const vectors = JSON.parse(readFileSync(
    join(root, "conformance", "vectors", "signatures.json"), "utf8"));
  for (const c of vectors.cases) {
    check(`reference verifier vector ${c.name} -> ${c.valid}`,
      refVerifyDocument(c.document, [c.signing_key]) === c.valid &&
      refVerifyWithSigningKey(c.document, c.signing_key) === c.valid);
  }
}

// --- agent keys, one per algorithm, §2.1 published encodings ---------------
function makeAgent(algorithm, key_id) {
  const { privateKey, publicKey } =
    algorithm === "Ed25519" ? generateKeyPairSync("ed25519")
    : algorithm === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" })
    : generateKeyPairSync("rsa", { modulusLength: 2048 });
  const public_key = algorithm === "Ed25519"
    ? publicKey.export({ format: "jwk" }).x
    : publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  return { algorithm, key_id, privateKey,
           entry: { key_id, algorithm, public_key, status: "active" } };
}
const agents = [makeAgent("ES256", "parity-es256-1"), makeAgent("RS256", "parity-rs256-1")];

function signWith(agent, unsigned, { algorithm = agent.algorithm, key_id = agent.key_id,
                                     encoding = "jose" } = {}) {
  const bytes = Buffer.from(canonical(unsigned), "utf8");
  const value = (agent.algorithm === "Ed25519" ? sign(null, bytes, agent.privateKey)
    : agent.algorithm === "ES256"
      ? sign("sha256", bytes, { key: agent.privateKey,
          dsaEncoding: encoding === "der" ? "der" : "ieee-p1363" })
      : sign("sha256", bytes, { key: agent.privateKey,
          padding: encoding === "pss" ? constants.RSA_PKCS1_PSS_PADDING
                                       : constants.RSA_PKCS1_PADDING,
          ...(encoding === "pss" ? { saltLength: 32 } : {}) })
  ).toString("base64url");
  return { ...unsigned, signature: { algorithm, key_id, value,
                                     signed_at: new Date().toISOString() } };
}

function makeApproval(quote, agent, signOpts, extra = {}) {
  const consented = (quote.data_required ?? []).filter((d) => d.required).map((d) => d.field);
  const unsigned = {
    protocol_version: "0.1",
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_parity_1", platform: "parity-agent" },
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap,
             data_fields_consented: consented.length ? consented : ["user.pseudonymous_id"],
             purpose: "agent-key parity test" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_parity_1", platform: "parity-agent" },
      purpose: quote.parameters?.payment_plan === "deposit" ||
               quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment",
      valid_until: quote.expires_at,
      method: "card_wallet", provider: "parity-test-wallet",
      token_reference: "tok_test_parity_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash,
      status: "authorized",
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.entry } },
    ...extra,
  };
  return signWith(agent, unsigned, signOpts);
}

// --- server spawning ---------------------------------------------------------
const children = [];
function startServer(label, script, env = {}) {
  const child = spawn(process.execPath, [join(root, script)], {
    env: { ...process.env, PORT: "0", HOST: "127.0.0.1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error(`${label} did not start: ${buf}`)), 15000);
    child.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
    child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
    child.on("exit", (code) => { clearTimeout(timer); reject(new Error(`${label} exited ${code}: ${buf}`)); });
  });
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(base + path, {
    method, headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  return { ok: res.ok, status: res.status, json };
}

/** Adversarial approvals against one fresh quote, then the genuine one.
 *  Every refusal must leave the quote approvable (no state burned). */
async function parityFlow(label, base, actionsPath, freshQuote) {
  for (const agent of agents) {
    const quote = await freshQuote();
    const approve = (approval) => call(base, "POST", `${actionsPath}/approve`, approval);
    const otherAlg = agent.algorithm === "ES256" ? "RS256" : "ES256";
    const confused = await approve(makeApproval(quote, agent, { algorithm: otherAlg }));
    check(`${label}: ${agent.algorithm} approval relabeled ${otherAlg} refused`,
      !confused.ok, `HTTP ${confused.status} ${confused.json?.code ?? ""}`);
    const none = await approve(makeApproval(quote, agent, { algorithm: "none" }));
    check(`${label}: ${agent.algorithm} approval relabeled none refused`, !none.ok,
      `HTTP ${none.status} ${none.json?.code ?? ""}`);
    const wrongKid = await approve(makeApproval(quote, agent, { key_id: "parity-other-key" }));
    check(`${label}: ${agent.algorithm} approval with key_id mismatch refused`, !wrongKid.ok,
      `HTTP ${wrongKid.status} ${wrongKid.json?.code ?? ""}`);
    const badEncoding = await approve(makeApproval(quote, agent,
      { encoding: agent.algorithm === "ES256" ? "der" : "pss" }));
    check(`${label}: ${agent.algorithm === "ES256" ? "DER-form ES256" : "PSS-as-RS256"} approval refused`,
      !badEncoding.ok, `HTTP ${badEncoding.status} ${badEncoding.json?.code ?? ""}`);
    const genuine = await approve(makeApproval(quote, agent));
    check(`${label}: ${agent.algorithm} agent approval accepted after refusals`,
      genuine.ok && genuine.json?.signature?.algorithm === agent.algorithm,
      `HTTP ${genuine.status} ${genuine.json?.code ?? ""}`);
  }
}

try {
  // Reference TypeScript server.
  {
    const base = await startServer("reference", "reference/typescript/src/server.ts");
    const caps = (await call(base, "GET", "/merchant-agent-protocol/capabilities")).json.capabilities;
    const cap = caps.find((c) => c.action_type === "reserve") ?? caps[0];
    const example = cap.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.example_input ?? {};
    let n = 0;
    await parityFlow("reference", base, "/merchant-agent-protocol/actions", async () => {
      const parameters = { ...example,
        starts_at: new Date(Date.now() + (10 + n++) * 86400_000).toISOString() };
      const res = await call(base, "POST", "/merchant-agent-protocol/actions/quote",
        { capability_id: cap.capability_id, parameters });
      if (!res.ok) throw new Error(`reference quote failed: ${JSON.stringify(res.json)}`);
      return res.json;
    });
    // Principal/mandate parity: a standing mandate principal-signed with
    // the same ES256/RS256 agent key approves; a principal_signature
    // relabeled to another algorithm is refused.
    for (const agent of agents) {
      const parameters = { ...example,
        starts_at: new Date(Date.now() + (30 + n++) * 86400_000).toISOString() };
      const quote = (await call(base, "POST", "/merchant-agent-protocol/actions/quote",
        { capability_id: cap.capability_id, parameters })).json;
      const principal = { pseudonymous_id: "user_parity_1", platform: "parity-agent" };
      const core = {
        mandate_id: `mandate_${randomUUID()}`, kind: "standing_mandate", principal,
        scope: { capability_ids: [cap.capability_id],
          business_domains: [quote.business.domain],
          max_amount: quote.payment.amount_cap,
          data_fields: (quote.data_required ?? []).map((d) => d.field) },
        valid_from: new Date(Date.now() - 60000).toISOString(),
        valid_until: new Date(Date.now() + 86400_000).toISOString(),
        sub_delegation_allowed: false,
        principal_signing_key: agent.entry,
      };
      const mandateHash = { algorithm: "sha-256",
        value: createHash("sha256").update(canonical(core), "utf8").digest("hex") };
      const principalSig = signWith(agent, core).signature;
      const extra = (sig) => ({ approval_method: "delegated_mandate",
        mandate: { ...core, mandate_hash: mandateHash, principal_signature: sig } });
      const confused = await call(base, "POST", "/merchant-agent-protocol/actions/approve",
        makeApproval(quote, agent, {},
          extra({ ...principalSig, algorithm: agent.algorithm === "ES256" ? "RS256" : "ES256" })));
      check(`reference: ${agent.algorithm} principal_signature relabeled refused`,
        !confused.ok, `HTTP ${confused.status} ${confused.json?.code ?? ""}`);
      const genuine = await call(base, "POST", "/merchant-agent-protocol/actions/approve",
        makeApproval(quote, agent, {}, extra(principalSig)));
      check(`reference: ${agent.algorithm} principal-signed standing mandate accepted`,
        genuine.ok, `HTTP ${genuine.status} ${genuine.json?.code ?? ""}`);
    }
  }
  // Appointments example: each quote holds one slot; take distinct slots.
  {
    const base = await startServer("appointments", "examples/appointments/server.mjs");
    const search = await call(base, "POST", "/merchant-agent-protocol/actions/search", {
      capability_id: "appointment.search_availability",
      parameters: { service_id: "haircut",
        window_start: new Date(Date.now() + 2 * 86400_000).toISOString(),
        window_end: new Date(Date.now() + 9 * 86400_000).toISOString(), party_size: 1 },
    });
    const slots = search.json.slots;
    let n = 0;
    await parityFlow("appointments", base, "/merchant-agent-protocol/actions", async () => {
      const slot = slots[n++];
      const res = await call(base, "POST", "/merchant-agent-protocol/actions/quote", {
        capability_id: "appointment.reserve",
        parameters: { service_id: "haircut", starts_at: slot.starts_at,
          slot_id: slot.slot_id, provider_id: slot.provider_id, party_size: 1 },
      });
      if (!res.ok) throw new Error(`appointments quote failed: ${JSON.stringify(res.json)}`);
      return res.json;
    });
  }
  // Independent seller.
  {
    const base = await startServer("seller", "examples/independent-seller/server.mjs");
    await parityFlow("seller", base, "/merchant-agent-protocol/actions", async () => {
      const res = await call(base, "POST", "/merchant-agent-protocol/actions/quote", {
        capability_id: "product.order",
        parameters: { items: [{ sku: "speckled-mug", quantity: 1 }],
          shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
      });
      if (!res.ok) throw new Error(`seller quote failed: ${JSON.stringify(res.json)}`);
      return res.json;
    });
  }
  // Gateway: onboard one brand in dev mode, approve under its actions path.
  {
    const base = await startServer("gateway", "gateway/server.mjs",
      { GATEWAY_ADMIN_TOKEN: "parity-admin", GATEWAY_DEV_MODE: "1" });
    const domain = "parity-brand.example.com";
    const onboard = await call(base, "POST", "/admin/brands", {
      domain, name: "Parity Brand",
      catalog: [{ sku: "parity-serum", name: "Parity Serum", price_minor: 5000, inventory: 50 }],
    }, { "x-admin-token": "parity-admin" });
    if (onboard.status !== 201) throw new Error(`gateway onboard failed: ${JSON.stringify(onboard.json)}`);
    await parityFlow("gateway", base, `/brands/${domain}/merchant-agent-protocol/actions`, async () => {
      const res = await call(base, "POST", `/brands/${domain}/merchant-agent-protocol/actions/quote`, {
        capability_id: "product.order",
        parameters: { items: [{ sku: "parity-serum", quantity: 1 }],
          shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
      });
      if (!res.ok) throw new Error(`gateway quote failed: ${JSON.stringify(res.json)}`);
      return res.json;
    });
  }
} finally {
  for (const child of children) child.kill();
}
console.log(`\nagent-key parity: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
