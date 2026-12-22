// Crash-recovery / persistence harness (hardening: state survives restart).
//
// For each server (reference, independent seller, gateway tenant):
//   spawn with MERCHANT_AGENT_PROTOCOL_STATE_FILE -> quote -> approve -> execute
//   -> SIGKILL (simulated crash, no graceful shutdown)
//   -> append a torn partial JSON line (crash mid-append)
//   -> restart with the same state file
//   -> idempotent replay returns the SAME receipt (no double order)
//   -> approval replay is still rejected, consumed approval cannot
//      re-execute under a fresh idempotency key
//   -> inventory / booked slot reflects exactly one execution
//   -> discovery signing key is unchanged, receipt still verifies
//   -> a fresh transaction still works after recovery (torn tail truncated)
//   -> cancel, SIGKILL, restart: cancellation + restock/free-slot persist,
//      cancel replay returns the same cancellation receipt
//
// Zero dependencies. Exit 0 = green.
//   node conformance/persistence-test.mjs
import { spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { appendFileSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}`);
}

// --- independent canonical JSON / signature verification -------------------
function canonical(v) {
  if (v === null) return "null";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("non-integer in signed object");
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const entries = Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + entries.map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature) return false;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}

// --- agent approval ---------------------------------------------------------
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const agentKey = { key_id: "persistence-test-agent", algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
// Signed cancel/dispute ownership proof (same agent key + approver as approval).
function receiptAction(action, receiptId, key, extra = {}) {
  const unsigned = {
    receipt_id: receiptId, idempotency_key: key, action,
    requester: { type: "user", pseudonymous_id: "user_persistence_test", platform: "persistence-test" },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
    signed_at: new Date().toISOString() } };
}
function makeApproval(quote) {
  const unsigned = {
    approval_id: randomUUID(),
    quote_id: quote.quote_id,
    capability_id: quote.capability_id,
    business: quote.business,
    commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_persistence_test", platform: "persistence-test" },
    approved_at: new Date().toISOString(),
    expires_at: quote.expires_at,
    single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "persistence crash-recovery test",
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_persistence_test", platform: "persistence-test" },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet",
      provider: "test-wallet",
      token_reference: "tok_test_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash,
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

// --- server lifecycle -------------------------------------------------------
function startServer(script, stateFile, extraEnv = {}) {
  const proc = spawn(process.execPath, [join(root, script)], {
    env: { ...process.env, PORT: "0", MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, ...extraEnv },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += d; });
  const base = new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error(`server did not start: ${buf} ${stderr}`)), 15000);
    proc.stdout.on("data", (d) => {
      buf += d;
      const m = buf.match(/127\.0\.0\.1:(\d+)/);
      if (m) { clearTimeout(timer); resolve(`http://127.0.0.1:${m[1]}`); }
    });
    proc.on("exit", (code) => { clearTimeout(timer); reject(new Error(`server exited early (${code}): ${buf} ${stderr}`)); });
  });
  return { proc, base };
}
async function killHard(proc) {
  if (proc.exitCode !== null) return;
  const exited = new Promise((r) => proc.once("exit", r));
  proc.kill("SIGKILL");
  await exited;
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* html etc. */ }
  return { ok: res.ok, status: res.status, json, text };
}

// --- one crash-recovery scenario ---------------------------------------------
// cfg: { name, script, env, prefix (async (base) => path prefix, may onboard),
//        quoteBody, quoteBody2 (fresh txn after recovery),
//        inventory: async (base, prefix) => number|null (units/slots left),
//        initialInventory, afterExecute, afterCancel }
async function scenario(cfg) {
  console.log(`\n== ${cfg.name} ==`);
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-persistence-"));
  const stateFile = join(dir, "nested", "state.jsonl"); // parent must be created
  let srv = startServer(cfg.script, stateFile, cfg.env);
  try {
    let base = await srv.base;
    const prefix = cfg.prefix ? await cfg.prefix(base) : "";
    const disc1 = await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`);
    check("discovery before crash", disc1.ok && verifyDoc(disc1.json, disc1.json.signing_keys[0].public_key));
    const keyBefore = disc1.json.signing_keys[0].public_key;

    const quote = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`, cfg.quoteBody);
    check("quote issued", quote.ok, quote.text.slice(0, 200));
    const approval = makeApproval(quote.json);
    const approved = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval);
    check("approval recorded", approved.ok, approved.text.slice(0, 200));
    const idem = `persist-${randomUUID()}`;
    const execBody = { quote_id: quote.json.quote_id, approval_id: approval.approval_id, idempotency_key: idem };
    const exec = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`, execBody);
    check("execute succeeds", exec.ok && exec.json.receipt_id, exec.text.slice(0, 200));
    const receipt = exec.json;
    if (cfg.inventory) {
      check("inventory/slot after execute", (await cfg.inventory(base, prefix)) === cfg.afterExecute);
    }
    check("state file is 0600", (statSync(stateFile).mode & 0o777) === 0o600,
      (statSync(stateFile).mode & 0o777).toString(8));

    // Crash: SIGKILL, then a torn append (crash mid-write of the next record).
    await killHard(srv.proc);
    appendFileSync(stateFile, '{"type":"execution","receipt":{"receipt_id":"torn');

    srv = startServer(cfg.script, stateFile, cfg.env);
    base = await srv.base;
    const disc2 = await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`);
    check("signing key survives restart", disc2.ok && disc2.json.signing_keys[0].public_key === keyBefore);
    check("pre-crash receipt still verifies", verifyDoc(receipt, keyBefore));

    const replay = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`, execBody);
    check("idempotent replay returns same receipt after crash",
      replay.ok && replay.json.receipt_id === receipt.receipt_id, replay.text.slice(0, 200));
    const fetched = await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/receipts/${receipt.receipt_id}`);
    check("receipt retrievable after crash", fetched.ok && fetched.json.receipt_id === receipt.receipt_id);
    const status = await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
    check("status + lifecycle events survive crash",
      status.ok && (status.json.lifecycle_events ?? []).length >= 4, status.text.slice(0, 200));

    const approvalReplay = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval);
    check("approval replay still rejected after crash",
      !approvalReplay.ok && /approval_replay|approval_already/.test(approvalReplay.json?.code ?? ""),
      approvalReplay.text.slice(0, 200));
    const reexecute = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
      { ...execBody, idempotency_key: `persist-${randomUUID()}` });
    check("consumed approval cannot re-execute after crash",
      !reexecute.ok && /approval_already_used/.test(reexecute.json?.code ?? ""), reexecute.text.slice(0, 200));
    if (cfg.inventory) {
      check("no double decrement after crash+replays",
        (await cfg.inventory(base, prefix)) === cfg.afterExecute);
    }

    // Fresh transaction after recovery proves the torn tail was truncated,
    // not left to corrupt the next append.
    const quote2 = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`, cfg.quoteBody2);
    check("fresh quote after recovery", quote2.ok, quote2.text.slice(0, 200));
    const approval2 = makeApproval(quote2.json);
    check("fresh approval after recovery",
      (await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval2)).ok);
    const exec2 = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
      { quote_id: quote2.json.quote_id, approval_id: approval2.approval_id, idempotency_key: `persist-${randomUUID()}` });
    check("fresh execute after recovery", exec2.ok && exec2.json.receipt_id !== receipt.receipt_id);

    // Cancel the first order, crash again: cancellation must persist.
    const cancel = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/cancel`,
      receiptAction("cancel", receipt.receipt_id, `persist-cancel-${randomUUID()}`));
    check("cancel succeeds", cancel.ok && cancel.json.status === "cancelled", cancel.text.slice(0, 200));
    await killHard(srv.proc);
    srv = startServer(cfg.script, stateFile, cfg.env);
    base = await srv.base;
    const cancelReplay = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/cancel`,
      receiptAction("cancel", receipt.receipt_id, `persist-cancel-${randomUUID()}`));
    check("cancel replay returns same cancellation after crash",
      cancelReplay.ok && cancelReplay.json.receipt_id === cancel.json.receipt_id);
    const status2 = await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
    check("cancelled status persists", status2.ok && status2.json.status === "cancelled");
    if (cfg.inventory) {
      check("restock/free-slot persists (minus fresh txn)",
        (await cfg.inventory(base, prefix)) === cfg.afterCancel);
    }
    const execReplay2 = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`, execBody);
    check("original idempotent replay still same receipt after cancel+crash",
      execReplay2.ok && execReplay2.json.receipt_id === receipt.receipt_id);
  } finally {
    await killHard(srv.proc);
    rmSync(dir, { recursive: true, force: true });
  }
}

const startsAt = new Date(Date.now() + 7 * 86400_000).toISOString();
const startsAt2 = new Date(Date.now() + 8 * 86400_000).toISOString();

await scenario({
  name: "reference (appointment slot)",
  script: "reference/typescript/src/server.ts",
  quoteBody: { capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 } },
  quoteBody2: { capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt2, party_size: 1 } },
  // Slot inventory: quoting the same slot is allowed, executing is not.
  // Probe via a competing quote+approve+execute would consume approvals;
  // instead the consumed-approval checks above cover double-booking, and
  // afterCancel is unused for reference.
  inventory: null,
});

const mugInventory = async (base, prefix) => {
  const r = await call(base, "GET", `${prefix}/api/products`);
  return r.json.products.find((p) => p.sku === "speckled-mug").inventory_available;
};
await scenario({
  name: "independent seller (inventory)",
  script: "examples/independent-seller/server.mjs",
  quoteBody: { capability_id: "product.order", parameters: { items: [{ sku: "speckled-mug", quantity: 2 }], shipping_region: "CA" } },
  quoteBody2: { capability_id: "product.order", parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } },
  inventory: mugInventory,
  afterExecute: 22, // 24 - 2
  afterCancel: 23,  // 22 - 1 (fresh) + 2 (restock)
});

await scenario({
  name: "gateway tenant (inventory + onboarding)",
  script: "gateway/server.mjs",
  env: { GATEWAY_ADMIN_TOKEN: "persistence-test-admin", GATEWAY_DEV_MODE: "1" },
  prefix: async (base) => {
    const onboard = await call(base, "POST", "/admin/brands", {
      domain: "persist-beauty.example.com",
      name: "Persist Beauty",
      catalog: [
        { sku: "speckled-mug", name: "Serum", description: "test", price_minor: 6800, inventory: 10, tags: ["serum"] },
      ],
    }, { "x-admin-token": "persistence-test-admin" });
    if (!onboard.ok) throw new Error(`onboard failed: ${onboard.text}`);
    return "/brands/persist-beauty.example.com";
  },
  quoteBody: { capability_id: "product.order", parameters: { items: [{ sku: "speckled-mug", quantity: 2 }], shipping_region: "CA" } },
  quoteBody2: { capability_id: "product.order", parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } },
  inventory: mugInventory,
  afterExecute: 8,  // 10 - 2
  afterCancel: 9,   // 8 - 1 + 2
});

console.log(`\nAll ${passed} persistence checks passed — state survives SIGKILL + torn append.`);
