#!/usr/bin/env node
// Cycle-2 global rules (docs/reviews/cycle-2.md): cap equality, payment
// authorization binding, must-ignore vs closed schemas, silent-commitment
// closure, receipt-ID capability hardening. Spawns reference + seller and
// attacks each rule; every attack must be refused with no state change,
// and the legitimate flow must still complete.
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
  : JSON.stringify(v);
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  return { key, signDoc(doc) {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  } };
}
async function start(args, env, ready) {
  const proc = spawn("node", args, { cwd: root, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let buf = "";
  const url = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(ready); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
  return { proc, url };
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, ok: res.ok, headers: res.headers, json };
}

async function exercise(label, base, capabilityId, parameters) {
  const agent = makeAgent(`cycle2-${label}`);
  const attacker = makeAgent(`cycle2-attacker-${label}`);
  const approver = { type: "user", pseudonymous_id: `user_cycle2_${label}`, platform: "cycle2-harness" };
  const quoteRes = await call(base, "POST", "/merchant-agent-protocol/actions/quote", { capability_id: capabilityId, parameters });
  const quote = quoteRes.json;
  check(`${label}: quote issued`, quoteRes.ok && quote?.payment?.amount_cap, quoteRes.json?.code ?? "");
  if (!quote?.payment?.amount_cap) return;
  const cap = quote.payment.amount_cap;
  const buildApproval = (mutate) => {
    const approval = {
      approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
      business: quote.business, commitment_hash: quote.commitment_hash, approver,
      approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: cap, data_fields_consented: (quote.data_required ?? []).map((d) => d.field), purpose: "cycle2" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
        payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
        purpose: "full_payment", valid_until: quote.expires_at,
        method: "card_wallet", provider: "cycle2-wallet", token_reference: "tok_test_cycle2_only",
        amount_cap: cap, commitment_hash: quote.commitment_hash, status: "authorized",
      },
      extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } },
    };
    if (mutate) mutate(approval);
    return agent.signDoc(approval);
  };
  const approve = (a) => call(base, "POST", "/merchant-agent-protocol/actions/approve", a);
  const attacks = [
    ["scope cap above quote cap rejected", (a) => { a.scope.max_amount = { amount_minor: cap.amount_minor + 1, currency: cap.currency }; }],
    ["payment cap above quote cap rejected", (a) => { a.payment_authorization.amount_cap = { amount_minor: cap.amount_minor + 100, currency: cap.currency }; }],
    ["payment cap currency mismatch rejected", (a) => { a.payment_authorization.amount_cap = { amount_minor: cap.amount_minor, currency: "EUR" }; }],
    ["approval business mismatch rejected", (a) => { a.business = { domain: "evil.example.com" }; }],
    ["payment payee mismatch rejected", (a) => { a.payment_authorization.business = { domain: "evil.example.com" }; }],
    ["payment payer mismatch rejected", (a) => { a.payment_authorization.payer = { pseudonymous_id: "someone_else", platform: approver.platform }; }],
    ["payment expired valid_until rejected", (a) => { a.payment_authorization.valid_until = new Date(Date.now() - 60000).toISOString(); }],
    ["payment missing purpose rejected", (a) => { delete a.payment_authorization.purpose; }],
    ["unknown approval field refused (critical)", (a) => { a.future_consent_condition = "waive fees"; }],
    ["unknown payment field refused (critical)", (a) => { a.payment_authorization.future_fee = 500; }],
    ["non-namespaced extension key refused", (a) => { a.extensions.loyalty = { points: 10 }; }],
  ];
  for (const [name, mutate] of attacks) {
    const r = await approve(buildApproval(mutate));
    check(`${label}: ${name}`, !r.ok, r.json?.code ?? String(r.status));
  }
  // Legitimate flow still completes after attacks (quote not burned).
  const approval = buildApproval();
  const approved = await approve(approval);
  check(`${label}: legitimate approval accepted after attacks`, approved.ok, approved.json?.code ?? "");
  const exec = await call(base, "POST", "/merchant-agent-protocol/actions/execute",
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `cycle2_${randomUUID()}` });
  check(`${label}: execute succeeds, receipt references authorization`,
    exec.ok && exec.json?.payment_authorization_id === approval.payment_authorization.authorization_id,
    exec.json?.code ?? exec.json?.payment_authorization_id ?? "");
  const receipt = exec.json;
  if (!receipt?.receipt_id) return;
  // Receipt-ID capability hardening.
  const unsignedCancel = await call(base, "POST", "/merchant-agent-protocol/actions/cancel",
    { receipt_id: receipt.receipt_id, idempotency_key: `cancel_${randomUUID()}` });
  check(`${label}: unsigned cancel by receipt_id alone rejected`, !unsignedCancel.ok, unsignedCancel.json?.code ?? "");
  const signedAction = (signer, who, action, extra = {}) => signer.signDoc({
    receipt_id: receipt.receipt_id, idempotency_key: `cancel_${randomUUID()}`, action,
    requester: who, nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signer.key } },
  });
  const wrongKey = await call(base, "POST", "/merchant-agent-protocol/actions/cancel", signedAction(attacker, approver, "cancel"));
  check(`${label}: cancel signed by wrong key rejected`, !wrongKey.ok, wrongKey.json?.code ?? "");
  const wrongUser = await call(base, "POST", "/merchant-agent-protocol/actions/cancel",
    signedAction(agent, { ...approver, pseudonymous_id: "someone_else" }, "cancel"));
  check(`${label}: cancel by wrong requester rejected`, !wrongUser.ok, wrongUser.json?.code ?? "");
  const unsignedDispute = await call(base, "POST", "/merchant-agent-protocol/actions/dispute",
    { receipt_id: receipt.receipt_id, reason: "charged_incorrectly" });
  check(`${label}: unsigned dispute (evidence release) rejected`, !unsignedDispute.ok, unsignedDispute.json?.code ?? "");
  const dispute = await call(base, "POST", "/merchant-agent-protocol/actions/dispute",
    signedAction(agent, approver, "dispute", { reason: "charged_incorrectly" }));
  check(`${label}: signed dispute returns bundle with bound authorization`,
    dispute.ok && dispute.json?.evidence?.payment_authorization?.authorization_id === approval.payment_authorization.authorization_id,
    dispute.json?.code ?? "");
  // CSRF shape: cross-origin + non-JSON content type.
  const crossOrigin = await call(base, "POST", "/merchant-agent-protocol/actions/cancel",
    signedAction(agent, approver, "cancel"), { origin: "https://evil.example.com" });
  check(`${label}: cross-origin mutating request rejected`, !crossOrigin.ok, crossOrigin.json?.code ?? "");
  const cancelBody = signedAction(agent, approver, "cancel");
  const cancel = await call(base, "POST", "/merchant-agent-protocol/actions/cancel", cancelBody);
  check(`${label}: signed owner cancel succeeds`, cancel.ok && cancel.json?.status === "cancelled", cancel.json?.code ?? "");
  const replay = await call(base, "POST", "/merchant-agent-protocol/actions/cancel", cancelBody);
  check(`${label}: signed cancel replay idempotent`, replay.ok && replay.json?.receipt_id === cancel.json?.receipt_id);
  const read = await call(base, "GET", `/merchant-agent-protocol/actions/receipts/${receipt.receipt_id}`);
  check(`${label}: receipt read is no-store`, (read.headers.get("cache-control") ?? "").includes("no-store"),
    read.headers.get("cache-control") ?? "none");
}

const ref = await start(["reference/typescript/src/server.ts"], { PORT: "0" }, /(http:\/\/127\.0\.0\.1:\d+)/);
const seller = await start(["examples/independent-seller/server.mjs"], { PORT: "0" }, /(http:\/\/127\.0\.0\.1:\d+)/);
try {
  const caps = await call(ref.url, "GET", "/merchant-agent-protocol/capabilities");
  const cap = caps.json.capabilities[0];
  const example = cap.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.example_input
    ?? { service_id: "haircut", starts_at: new Date(Date.now() + 86400000).toISOString(), party_size: 1 };
  await exercise("reference", ref.url, cap.capability_id, example);
  await exercise("seller", seller.url, "product.order", { items: [{ sku: "speckled-mug", quantity: 1 }] });
} finally { ref.proc.kill(); seller.proc.kill(); }
console.log(`\n${pass}/${pass + fail} cycle-2 global-rule checks passed`);
process.exit(fail ? 1 : 0);
