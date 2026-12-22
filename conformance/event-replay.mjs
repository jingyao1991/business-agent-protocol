#!/usr/bin/env node
// Event replay harness (spec/EVENTS-AND-LIFECYCLE.md §8).
//
// For each server (reference, independent seller, gateway tenant), with
// MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN set and MERCHANT_AGENT_PROTOCOL_STATE_FILE persistence:
//   execute -> subject replay requires bearer token + events.read scope
//   (401/403 fail-closed) -> signed envelopes identical to status events,
//   sequence-ordered, hash-chained -> after_sequence exclusive ->
//   limit/cursor pagination walks the full set with no duplicates ->
//   cursor/query mismatch and bad params refused -> cross-subject
//   `since` catch-up (auth required) -> cancel, replay tail only ->
//   SIGKILL restart: replay byte-identical (event_id/sequence/signature)
//   -> restart with a 1ms retention window: gap detected + reported,
//   never a silently truncated "complete" replay.
// Gateway additionally: another tenant cannot replay this tenant's receipt.
//
// Zero dependencies. Exit 0 = green.
//   node conformance/event-replay.mjs
import { spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const TOKEN = "event-replay-test-token";
const AUTH = { authorization: `Bearer ${TOKEN}`, "merchant-agent-protocol-scopes": "events.read" };
let passed = 0;
function check(name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL: ${name} ${detail}`);
  passed++;
  console.log(`  PASS  ${name}`);
}
function canonical(v) {
  if (v === null) return "null";
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "boolean") return String(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature) return false;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const agentKey = { key_id: "event-replay-agent", algorithm: "Ed25519",
  public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
// Signed cancel/dispute ownership proof (same agent key + approver as approval).
function receiptAction(action, receiptId, key, extra = {}) {
  const unsigned = {
    receipt_id: receiptId, idempotency_key: key, action,
    requester: { type: "user", pseudonymous_id: "user_event_replay", platform: "event-replay-harness" },
    nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(), ...extra,
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
    signed_at: new Date().toISOString() } };
}
function makeApproval(quote) {
  const unsigned = {
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: quote.capability_id,
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_event_replay", platform: "event-replay-harness" },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "event replay test" },
    approval_method: "explicit_confirmation",
    payment_authorization: { authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: "user_event_replay", platform: "event-replay-harness" },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet", token_reference: "tok_test_only",
      amount_cap: quote.payment.amount_cap,
      commitment_hash: quote.commitment_hash, status: "authorized" },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agentKey } },
  };
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
    signed_at: new Date().toISOString() } };
}
function startServer(script, stateFile, extraEnv = {}) {
  const proc = spawn(process.execPath, [join(root, script)], {
    env: { ...process.env, PORT: "0", MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile, MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN: TOKEN, ...extraEnv },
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
  const res = await fetch(base + path, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* html */ }
  return { ok: res.ok, status: res.status, json, text };
}
async function transact(base, prefix, quoteBody) {
  const quote = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`, quoteBody);
  if (!quote.ok) throw new Error(`quote failed: ${quote.text}`);
  const approval = makeApproval(quote.json);
  const approved = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval);
  if (!approved.ok) throw new Error(`approve failed: ${approved.text}`);
  const exec = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.json.quote_id, approval_id: approval.approval_id,
      idempotency_key: `replay-${randomUUID()}` });
  if (!exec.ok) throw new Error(`execute failed: ${exec.text}`);
  return exec.json;
}

async function scenario(cfg) {
  console.log(`\n== ${cfg.name} ==`);
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-event-replay-"));
  const stateFile = join(dir, "state.jsonl");
  let srv = startServer(cfg.script, stateFile, cfg.env);
  try {
    let base = await srv.base;
    const prefix = cfg.prefix ? await cfg.prefix(base) : "";
    const disc = await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`);
    check("discovery advertises events endpoint + retention + scope",
      disc.ok && /\/merchant-agent-protocol\/events$/.test(disc.json.endpoints?.events ?? "") &&
      disc.json.policies?.event_retention_days === 30 &&
      (disc.json.scopes_supported ?? []).some((s) => s.id === "events.read"),
      disc.text.slice(0, 200));
    const bizKey = disc.json.signing_keys[0].public_key;

    const receipt = await transact(base, prefix, cfg.quoteBody);
    const receipt2 = await transact(base, prefix, cfg.quoteBody2);
    const status = await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${receipt.receipt_id}`);
    const statusEvents = status.json.lifecycle_events;
    check("status carries last_sequence (§9 gap detection)",
      status.json.last_sequence === statusEvents.at(-1).sequence);

    const subj = `${prefix}/merchant-agent-protocol/events?subject=receipt:${receipt.receipt_id}`;
    const noAuth = await call(base, "GET", subj);
    check("subject replay without token -> 401", noAuth.status === 401 &&
      noAuth.json.code === "merchant-agent-protocol.consent.event_replay_unauthorized", noAuth.text.slice(0, 160));
    const wrong = await call(base, "GET", subj, undefined,
      { authorization: "Bearer wrong", "merchant-agent-protocol-scopes": "events.read" });
    check("subject replay with wrong token -> 401", wrong.status === 401);
    const noScope = await call(base, "GET", subj, undefined, { authorization: `Bearer ${TOKEN}` });
    check("token without events.read scope -> 403", noScope.status === 403 &&
      noScope.json.code === "merchant-agent-protocol.consent.event_replay_scope_required", noScope.text.slice(0, 160));

    const replay = await call(base, "GET", subj, undefined, AUTH);
    check("subject replay returns status events byte-identical, signed, ordered",
      replay.ok && replay.json.count === statusEvents.length &&
      replay.json.events.every((e, i) => e.event_id === statusEvents[i].event_id &&
        e.sequence === statusEvents[i].sequence &&
        e.signature.value === statusEvents[i].signature.value && verifyDoc(e, bizKey)) &&
      replay.json.events.every((e, i) => i === 0 || e.sequence > replay.json.events[i - 1].sequence),
      replay.text.slice(0, 200));
    check("replay reports retention, no gap, dedup guidance, hash chain",
      replay.json.retention.event_retention_days === 30 &&
      replay.json.retention.latest_sequence >= status.json.last_sequence &&
      replay.json.gap.detected === false && replay.json.has_more === false &&
      replay.json.next_cursor === null && replay.json.dedup.key === "event_id" &&
      replay.json.hash_chain_linked_within_page === true);

    const mid = statusEvents[1].sequence;
    const tail = await call(base, "GET", `${subj}&after_sequence=${mid}`, undefined, AUTH);
    check("after_sequence is exclusive",
      tail.ok && tail.json.events.length === statusEvents.length - 2 &&
      tail.json.events.every((e) => e.sequence > mid));

    // Cursor pagination: walk limit=2 pages, full set, no duplicates.
    const walked = [];
    let cursor = null;
    for (let page = 0; page < 10; page++) {
      const r = await call(base, "GET",
        `${subj}&limit=2${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`, undefined, AUTH);
      if (!r.ok) throw new Error(`page failed: ${r.text}`);
      walked.push(...r.json.events.map((e) => e.event_id));
      cursor = r.json.next_cursor;
      if (!r.json.has_more) break;
    }
    check("cursor pagination walks full set exactly once",
      walked.length === statusEvents.length && new Set(walked).size === walked.length &&
      walked.every((id, i) => id === statusEvents[i].event_id));
    const firstPage = await call(base, "GET", `${subj}&limit=2`, undefined, AUTH);
    const mismatch = await call(base, "GET",
      `${prefix}/merchant-agent-protocol/events?subject=receipt:${receipt2.receipt_id}&cursor=${encodeURIComponent(firstPage.json.next_cursor)}`,
      undefined, AUTH);
    check("cursor bound to query (mismatch -> 400)", mismatch.status === 400 &&
      mismatch.json.code === "merchant-agent-protocol.validation.cursor_query_mismatch", mismatch.text.slice(0, 160));

    for (const [name, path, code] of [
      ["missing query", `${prefix}/merchant-agent-protocol/events`, "missing_replay_query"],
      ["bad subject", `${prefix}/merchant-agent-protocol/events?subject=travel:x`, "invalid_subject"],
      ["bad since", `${prefix}/merchant-agent-protocol/events?since=nope`, "invalid_since"],
      ["bad after_sequence", `${subj}&after_sequence=1.5`, "invalid_after_sequence"],
      ["bad limit", `${subj}&limit=0`, "invalid_limit"],
      ["bad cursor", `${subj}&cursor=%%%`, "invalid_cursor"],
    ]) {
      const r = await call(base, "GET", path, undefined, AUTH);
      check(`invalid replay refused: ${name}`, r.status === 400 &&
        r.json.code === `merchant-agent-protocol.validation.${code}`, r.text.slice(0, 160));
    }
    const unknown = await call(base, "GET",
      `${prefix}/merchant-agent-protocol/events?subject=receipt:${randomUUID()}`, undefined, AUTH);
    check("unknown receipt -> 404", unknown.status === 404 &&
      unknown.json.code === "merchant-agent-protocol.validation.unknown_receipt");
    if (cfg.crossTenantPrefix) {
      const other = await cfg.crossTenantPrefix(base);
      const leak = await call(base, "GET",
        `${other}/merchant-agent-protocol/events?subject=receipt:${receipt.receipt_id}`, undefined, AUTH);
      check("tenant isolation: other brand cannot replay receipt", leak.status === 404,
        leak.text.slice(0, 160));
    }

    const sincePast = new Date(Date.now() - 3600_000).toISOString();
    const sinceNoAuth = await call(base, "GET", `${prefix}/merchant-agent-protocol/events?since=${sincePast}`);
    check("cross-subject since without auth -> 401", sinceNoAuth.status === 401);
    const since = await call(base, "GET",
      `${prefix}/merchant-agent-protocol/events?since=${encodeURIComponent(sincePast)}&limit=500`, undefined, AUTH);
    const subjects = new Set(since.json.events.map((e) => e.subject.receipt_id));
    check("since catch-up spans subjects, sequence-ordered",
      since.ok && subjects.has(receipt.receipt_id) && subjects.has(receipt2.receipt_id) &&
      since.json.events.every((e, i) => i === 0 || e.sequence > since.json.events[i - 1].sequence),
      since.text.slice(0, 200));
    const sinceFuture = await call(base, "GET",
      `${prefix}/merchant-agent-protocol/events?since=${encodeURIComponent(new Date(Date.now() + 3600_000).toISOString())}`,
      undefined, AUTH);
    check("since in future -> empty, no gap",
      sinceFuture.ok && sinceFuture.json.count === 0 && sinceFuture.json.gap.detected === false);

    const cancel = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/cancel`,
      receiptAction("cancel", receipt.receipt_id, `replay-cancel-${randomUUID()}`));
    check("cancel succeeds", cancel.ok, cancel.text.slice(0, 160));
    const afterCancel = await call(base, "GET",
      `${subj}&after_sequence=${status.json.last_sequence}`, undefined, AUTH);
    check("replay tail after cancel = cancellation events only",
      afterCancel.ok && afterCancel.json.count >= 1 &&
      afterCancel.json.events.every((e) => /cancel|refund/.test(e.event_type) &&
        e.sequence > status.json.last_sequence && verifyDoc(e, bizKey)),
      afterCancel.text.slice(0, 200));
    const fullBefore = await call(base, "GET", `${subj}&limit=500`, undefined, AUTH);

    // Restart: replay must return byte-identical envelopes from state file.
    await killHard(srv.proc);
    srv = startServer(cfg.script, stateFile, cfg.env);
    base = await srv.base;
    const fullAfter = await call(base, "GET", `${subj}&limit=500`, undefined, AUTH);
    check("replay byte-identical across SIGKILL restart (persistence)",
      fullAfter.ok && JSON.stringify(fullAfter.json.events) === JSON.stringify(fullBefore.json.events));

    // Retention window shrinks to 1ms: everything pruned, gap must surface.
    await killHard(srv.proc);
    await new Promise((r) => setTimeout(r, 20));
    srv = startServer(cfg.script, stateFile, { ...cfg.env, MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS: "1" });
    base = await srv.base;
    const pruned = await call(base, "GET", subj, undefined, AUTH);
    check("retention expiry -> gap detected, not silent truncation",
      pruned.ok && pruned.json.count === 0 && pruned.json.gap.detected === true &&
      pruned.json.gap.reason === "retention_window" &&
      pruned.json.gap.pruned_event_count === fullBefore.json.count &&
      /status/.test(pruned.json.gap.recovery), pruned.text.slice(0, 240));
    const prunedSince = await call(base, "GET",
      `${prefix}/merchant-agent-protocol/events?since=${encodeURIComponent(sincePast)}`, undefined, AUTH);
    check("since before retention window -> gap detected",
      prunedSince.ok && prunedSince.json.gap.detected === true);
  } finally {
    await killHard(srv.proc);
    rmSync(dir, { recursive: true, force: true });
  }
}

const startsAt = new Date(Date.now() + 7 * 86400_000).toISOString();
const startsAt2 = new Date(Date.now() + 8 * 86400_000).toISOString();
await scenario({
  name: "reference (appointments)",
  script: "reference/typescript/src/server.ts",
  quoteBody: { capability_id: "appointment.reserve",
    parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 } },
  quoteBody2: { capability_id: "appointment.reserve",
    parameters: { service_id: "haircut", starts_at: startsAt2, party_size: 1 } },
});
await scenario({
  name: "independent seller",
  script: "examples/independent-seller/server.mjs",
  quoteBody: { capability_id: "product.order",
    parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } },
  quoteBody2: { capability_id: "product.order",
    parameters: { items: [{ sku: "espresso-pair", quantity: 1 }], shipping_region: "CA" } },
});
const onboard = (domain, name) => async (base) => {
  const r = await call(base, "POST", "/admin/brands", {
    domain, name,
    catalog: [{ sku: "speckled-mug", name: "Serum", description: "test",
      price_minor: 6800, inventory: 10, tags: ["serum"] }],
  }, { "x-admin-token": "event-replay-admin" });
  if (!r.ok) throw new Error(`onboard ${domain} failed: ${r.text}`);
  return `/brands/${domain}`;
};
await scenario({
  name: "gateway tenant",
  script: "gateway/server.mjs",
  env: { GATEWAY_ADMIN_TOKEN: "event-replay-admin", GATEWAY_DEV_MODE: "1" },
  prefix: onboard("replay-beauty.example.com", "Replay Beauty"),
  crossTenantPrefix: onboard("replay-other.example.com", "Replay Other"),
  quoteBody: { capability_id: "product.order",
    parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } },
  quoteBody2: { capability_id: "product.order",
    parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } },
});
// No-token mode: subject replay via receipt capability, since fails closed.
{
  console.log("\n== no-token mode (seller) ==");
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-event-replay-notoken-"));
  const srv = startServer("examples/independent-seller/server.mjs",
    join(dir, "state.jsonl"), { MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN: "" });
  try {
    const base = await srv.base;
    const receipt = await transact(base, "", {
      capability_id: "product.order",
      parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" } });
    const subj = await call(base, "GET", `/merchant-agent-protocol/events?subject=receipt:${receipt.receipt_id}`);
    check("no-token subject replay works (receipt capability)",
      subj.ok && subj.json.count >= 4, subj.text.slice(0, 160));
    const since = await call(base, "GET",
      `/merchant-agent-protocol/events?since=${encodeURIComponent(new Date(Date.now() - 3600_000).toISOString())}`);
    check("no-token cross-subject since fails closed (401)", since.status === 401 &&
      since.json.code === "merchant-agent-protocol.consent.event_replay_unauthorized", since.text.slice(0, 160));
  } finally {
    await killHard(srv.proc);
    rmSync(dir, { recursive: true, force: true });
  }
}
console.log(`\nAll ${passed} event-replay checks passed.`);
