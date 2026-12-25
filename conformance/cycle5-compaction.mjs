#!/usr/bin/env node
// Cycle-5 JSONL compaction / snapshot harness.
//
// For each server (reference, independent seller, gateway tenant):
//   spawn with compaction DISABLED -> grant + bound subscription ->
//   execute x2 -> cancel one (webhook/subscription delivery) -> many
//   subscription renewals (redundant upsert records bloat the log)
//   -> SIGKILL, plant a stale compaction tmp file, restart with
//      MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES=1 (startup compaction)
//   -> file shrinks, exactly one snapshot record, 0600, tmp cleaned,
//      signing key unchanged
//   -> receipt + idempotent replay + approval replay rejected +
//      consumed approval cannot re-execute + grant/audit/subscription
//      survive + inventory exact
//   -> renewals exercise pre-append compaction (tail stays bounded)
//   -> fresh execute: event sequences continue past the pre-compaction max
//   -> grant revoke cascade -> SIGKILL -> restart (second compaction,
//      idempotent: one snapshot, no growth, cascade persists)
//   -> corrupt snapshot (tampered state) fails startup loudly
//   -> torn snapshot (truncated mid-record) fails startup loudly
//   -> pre-compaction old-format log (no snapshot) still loads + replays
//   -> byte cap still binds new commitments (429) while a safety
//      record (cancel) still appends over the cap
//
// Zero dependencies. Exit 0 = green.
//   node conformance/cycle5-compaction.mjs
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import {
  copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync,
  truncateSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
function check(label, name, cond, detail = "") {
  if (!cond) throw new Error(`FAIL [${label}] ${name} ${detail}`);
  passed++;
  console.log(`  PASS  [${label}] ${name}${detail ? `  (${String(detail).slice(0, 120)})` : ""}`);
}

// --- canonical JSON / identity / signed docs (independent reimplementation) -
function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  return "{" + Object.entries(v).filter(([, x]) => x !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, x]) => JSON.stringify(k) + ":" + canonical(x)).join(",") + "}";
}
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const alice = {
  pseudonymous_id: "user_alice_compaction", platform: "compaction-harness",
  agentKey: {
    key_id: "alice-compaction-key-1", algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x, status: "active",
  },
};
const ext = { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: alice.agentKey } };
const signDoc = (unsigned) => ({
  ...unsigned,
  signature: {
    algorithm: "Ed25519", key_id: alice.agentKey.key_id,
    value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
    signed_at: new Date().toISOString(),
  },
});
function verifyDoc(doc, publicKeyB64) {
  const { signature, ...unsigned } = doc ?? {};
  if (!signature) return false;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub,
      Buffer.from(signature.value, "base64url"));
  } catch { return false; }
}
const sha256Hash = (v) => ({
  algorithm: "sha-256",
  value: createHash("sha256").update(canonical(v), "utf8").digest("hex"),
});
let currentBusiness = { domain: "unknown.example.com" };
function makeGrantRequest(fields) {
  const grantor = { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform };
  const terms = {
    business: currentBusiness, grantor,
    scopes: fields.scopes, capability_ids: [fields.capabilityId],
    data_fields: fields.dataFields, spending_cap: fields.spendingCap,
    purpose: "compaction harness",
    expires_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  };
  return signDoc({
    business: terms.business, grantor, scopes: terms.scopes,
    capability_ids: terms.capability_ids, data_fields: terms.data_fields,
    spending_cap: terms.spending_cap, purpose: terms.purpose,
    expires_at: terms.expires_at,
    consent: {
      method: "explicit_confirmation", consented_at: new Date().toISOString(),
      terms_hash: sha256Hash(terms),
    },
    nonce: `grantnonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: ext,
  });
}
const paymentPurpose = (quote) =>
  quote.parameters?.payment_plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit" : "full_payment";
function makeApproval(quote, capabilityId, grantId) {
  return signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    ...(grantId ? { grant_id: grantId } : {}),
    business: quote.business, commitment_hash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
    approved_at: new Date().toISOString(), expires_at: quote.expires_at,
    single_use: true, nonce: `nonce-${randomUUID()}`,
    scope: {
      max_amount: quote.payment.amount_cap,
      data_fields_consented: (quote.data_required ?? []).map((d) => d.field),
      purpose: "compaction harness",
    },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`,
      quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      purpose: paymentPurpose(quote), valid_until: quote.expires_at,
      method: "card_wallet", provider: "test-wallet", token_reference: "tok_test_only",
      amount_cap: quote.payment.amount_cap, commitment_hash: quote.commitment_hash,
      status: "authorized",
      ...(grantId ? { grant_id: grantId } : {}),
    },
    extensions: ext,
  });
}
const receiptAction = (action, receiptId, key) => signDoc({
  receipt_id: receiptId, idempotency_key: key, action,
  requester: { type: "user", pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
  nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
  extensions: ext,
});

// --- receiver (subscription challenge + deliveries + gateway webhook) -------
function makeReceiver() {
  const hits = [];
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const ch of req) chunks.push(ch);
    let body = null;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* keep null */ }
    hits.push({ path: req.url, body });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(
      body?.event_type === "business.subscription_challenge"
        ? { challenge_nonce: body.payload.challenge_nonce } : {}));
  });
  return { server, hits };
}
async function waitFor(fn, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return;
    await sleep(40);
  }
  throw new Error(`timeout waiting for ${what}`);
}

// --- server lifecycle ---------------------------------------------------------
const children = [];
function startServer(script, stateFile, extraEnv = {}) {
  const proc = spawn(process.execPath, [join(root, script)], {
    env: {
      ...process.env, PORT: "0", MERCHANT_AGENT_PROTOCOL_STATE_FILE: stateFile,
      MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS: "1",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS: "60000,60000",
      MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS: "2000",
      MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS: "2000",
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(proc);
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
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited early (${code}): ${buf} ${stderr}`));
    });
  });
  return { proc, base, stderr: () => stderr };
}
async function killHard(proc) {
  if (proc.exitCode !== null) return;
  const exited = new Promise((r) => proc.once("exit", r));
  proc.kill("SIGKILL");
  await exited;
}
/** Spawn expecting startup failure (corrupt/torn snapshot). */
async function expectStartupFailure(script, stateFile, extraEnv, pattern) {
  const srv = startServer(script, stateFile, extraEnv);
  const outcome = await Promise.race([
    srv.base.then(() => "started", (err) => `failed: ${err.message}`),
    sleep(10000).then(() => "timeout"),
  ]);
  await killHard(srv.proc);
  return outcome !== "started" && outcome !== "timeout" && pattern.test(outcome + srv.stderr());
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
const bearer = (token) => ({ authorization: `Bearer ${token}` });
const stateLines = (file) =>
  readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
const snapshotRecords = (file) => stateLines(file).filter((r) => r.type === "snapshot");

const NO_COMPACT = { MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES: "0", MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS: "0" };
const FORCE_COMPACT = { MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES: "1", MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS: "0" };
let slotDay = 1;

async function scenario(cfg) {
  const label = cfg.name;
  console.log(`\n== ${label} ==`);
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-compaction-"));
  const stateFile = join(dir, "state.jsonl");
  const receiver = makeReceiver();
  const recvBase = await new Promise((r) =>
    receiver.server.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${receiver.server.address().port}`)));
  let srv = null;
  try {
    // --- Phase A: build state with compaction disabled -----------------------
    srv = startServer(cfg.script, stateFile, { ...cfg.env, ...NO_COMPACT });
    let base = await srv.base;
    const prefix = cfg.prefix ? await cfg.prefix(base, recvBase) : "";
    const api = (method, path, body, headers) => call(base, method, prefix + path, body, headers);
    const discovery = (await api("GET", "/.well-known/merchant-agent-protocol.json")).json;
    currentBusiness = { domain: discovery.business.domain, legal_name: discovery.business.legal_name };
    const keyBefore = discovery.signing_keys[0].public_key;

    const quote = async () => {
      const q = await api("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody());
      if (!q.ok) throw new Error(`[${label}] quote failed: ${q.text}`);
      return q.json;
    };
    const q0 = await quote();
    const price = q0.price.amount_minor;
    const grantReq = makeGrantRequest({
      scopes: [cfg.createScope, "events.read", "receipts.read", "payments.authorize"],
      capabilityId: cfg.capabilityId,
      dataFields: (q0.data_required ?? []).map((d) => d.field),
      spendingCap: { amount_minor: price * 10, currency: q0.price.currency },
    });
    const grantRes = await api("POST", "/merchant-agent-protocol/grants", grantReq);
    check(label, "grant issued", grantRes.status === 201 && grantRes.json?.grant?.grant_id,
      grantRes.text.slice(0, 200));
    const grantId = grantRes.json.grant.grant_id;
    const grantToken = grantRes.json.management_token;

    const subRes = await api("POST", "/merchant-agent-protocol/events/subscriptions", signDoc({
      endpoint: `${recvBase}/good`,
      scopes: ["events.read"], event_types: ["cancellation.*"],
      subscriber: { pseudonymous_id: alice.pseudonymous_id, platform: alice.platform },
      nonce: `subnonce-${randomUUID()}`, requested_at: new Date().toISOString(), grant_id: grantId, extensions: ext,
    }));
    check(label, "grant-bound subscription activates",
      subRes.status === 201 && subRes.json?.subscription_id, subRes.text.slice(0, 200));
    const subId = subRes.json.subscription_id;
    const subToken = subRes.json.management_token;

    const executeFresh = async (grantBound) => {
      const q = await quote();
      const approval = makeApproval(q, cfg.capabilityId, grantBound ? grantId : null);
      const approved = await api("POST", "/merchant-agent-protocol/actions/approve", approval);
      if (!approved.ok) throw new Error(`[${label}] approve failed: ${approved.text}`);
      const execBody = {
        quote_id: q.quote_id, approval_id: approval.approval_id,
        idempotency_key: `compact-${randomUUID()}`,
      };
      const exec = await api("POST", "/merchant-agent-protocol/actions/execute", execBody);
      if (!exec.ok) throw new Error(`[${label}] execute failed: ${exec.text}`);
      return { quote: q, approval, execBody, receipt: exec.json };
    };
    const first = await executeFresh(true);
    const second = await executeFresh(true);
    const cancel = await api("POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction("cancel", second.receipt.receipt_id, `compact-cancel-${randomUUID()}`));
    check(label, "cancel succeeds", cancel.ok && cancel.json.status === "cancelled",
      cancel.text.slice(0, 200));
    await waitFor(
      () => receiver.hits.some((h) => h.path === "/good" &&
        h.body?.event_type === "cancellation.completed"),
      `${label} cancellation delivery`);

    // Redundant upserts: renewals append a full subscription snapshot each.
    for (let i = 0; i < 40; i++) {
      const renewed = await api("POST", `/merchant-agent-protocol/events/subscriptions/${subId}/renew`,
        { expires_at: new Date(Date.now() + 31 * 86400_000 + i * 12 * 3600_000).toISOString() },
        bearer(subToken));
      if (!renewed.ok) throw new Error(`[${label}] renew ${i} failed: ${renewed.text}`);
    }
    const status1 = await api("GET", `/merchant-agent-protocol/actions/status/${first.receipt.receipt_id}`);
    const status2 = await api("GET", `/merchant-agent-protocol/actions/status/${second.receipt.receipt_id}`);
    const maxSeqBefore = Math.max(
      ...(status1.json.lifecycle_events ?? []).map((e) => e.sequence),
      ...(status2.json.lifecycle_events ?? []).map((e) => e.sequence));
    const inventoryBefore = cfg.inventory ? await cfg.inventory(base, prefix) : null;
    check(label, "no snapshot before compaction", snapshotRecords(stateFile).length === 0);
    const sizeBefore = statSync(stateFile).size;
    const oldLogCopy = join(dir, "old-format.jsonl");
    copyFileSync(stateFile, oldLogCopy);
    await killHard(srv.proc);

    // --- Phase B: startup compaction (stale tmp planted) ---------------------
    const staleTmp = `${stateFile}.compact-999999-deadbeef.tmp`;
    writeFileSync(staleTmp, '{"type":"snapshot","state":{"torn');
    srv = startServer(cfg.script, stateFile, { ...cfg.env, ...FORCE_COMPACT });
    base = await srv.base;
    const sizeAfter = statSync(stateFile).size;
    const snaps = snapshotRecords(stateFile);
    check(label, "startup compaction shrinks the log", sizeAfter < sizeBefore,
      `${sizeBefore} -> ${sizeAfter} bytes`);
    check(label, "exactly one snapshot record", snaps.length === 1);
    check(label, "state file stays 0600", (statSync(stateFile).mode & 0o777) === 0o600);
    check(label, "stale compaction tmp cleaned, log intact", !existsSync(staleTmp));
    if (cfg.snapshotStateCheck) {
      check(label, "snapshot carries keys/meta/tenant state",
        cfg.snapshotStateCheck(snaps[0].state));
    }
    const disc2 = await api("GET", "/.well-known/merchant-agent-protocol.json");
    check(label, "signing key unchanged after compaction",
      disc2.ok && disc2.json.signing_keys[0].public_key === keyBefore);
    check(label, "pre-compaction receipt still verifies",
      verifyDoc(first.receipt, keyBefore));

    const replay = await api("POST", "/merchant-agent-protocol/actions/execute", first.execBody);
    check(label, "idempotent replay returns same receipt after compaction",
      replay.ok && replay.json.receipt_id === first.receipt.receipt_id,
      replay.text.slice(0, 200));
    const fetched = await api("GET", `/merchant-agent-protocol/actions/receipts/${first.receipt.receipt_id}`);
    check(label, "receipt retrievable after compaction",
      fetched.ok && fetched.json.receipt_id === first.receipt.receipt_id);
    const approvalReplay = await api("POST", "/merchant-agent-protocol/actions/approve", first.approval);
    check(label, "approval replay still rejected after compaction",
      !approvalReplay.ok && /approval_replay|approval_already/.test(approvalReplay.json?.code ?? ""),
      approvalReplay.text.slice(0, 200));
    const reexecute = await api("POST", "/merchant-agent-protocol/actions/execute",
      { ...first.execBody, idempotency_key: `compact-${randomUUID()}` });
    check(label, "consumed approval cannot re-execute after compaction",
      !reexecute.ok && /approval_already_used/.test(reexecute.json?.code ?? ""),
      reexecute.text.slice(0, 200));
    const grantReplay = await api("POST", "/merchant-agent-protocol/grants", grantReq);
    check(label, "grant nonce replay still rejected after compaction",
      grantReplay.status === 409, grantReplay.text.slice(0, 200));
    const listPath = `/merchant-agent-protocol/grants?grantor_id=${alice.pseudonymous_id}&platform=${alice.platform}`;
    const grantList = await api("GET", listPath, undefined, bearer(grantToken));
    check(label, "grant survives compaction (list + token)",
      grantList.ok && grantList.json.grants.some((g) => g.grant_id === grantId && g.status === "active"));
    const audit = await api("GET", `/merchant-agent-protocol/grants/${grantId}/audit`, undefined, bearer(grantToken));
    check(label, "grant audit survives compaction",
      audit.ok && audit.json.audit.some((a) => a.action === "grant.issued"));
    const subList = await api("GET",
      `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`,
      undefined, bearer(subToken));
    check(label, "subscription survives compaction",
      subList.ok && subList.json.subscriptions.some((s) => s.subscription_id === subId));
    if (cfg.inventory) {
      check(label, "inventory exact after compaction",
        (await cfg.inventory(base, prefix)) === inventoryBefore);
    }
    const statusAfter = await api("GET", `/merchant-agent-protocol/actions/status/${second.receipt.receipt_id}`);
    check(label, "cancelled status + events survive compaction",
      statusAfter.ok && statusAfter.json.status === "cancelled" &&
      (statusAfter.json.lifecycle_events ?? []).length >= 5);

    // Pre-append compaction: each renewal append first rewrites
    // meta+snapshot, so the tail never accumulates.
    // Enough renewals to outgrow the no-benefit cooldown (a snapshot-sized
    // log is not re-serialized on every append): once the tail is
    // meaningful, pre-append compaction folds it back into the snapshot.
    for (let i = 0; i < 100; i++) {
      const renewed = await api("POST", `/merchant-agent-protocol/events/subscriptions/${subId}/renew`,
        { expires_at: new Date(Date.now() + 52 * 86400_000 + i * 3600_000).toISOString() },
        bearer(subToken));
      if (!renewed.ok) throw new Error(`[${label}] post-compaction renew failed: ${renewed.text}`);
    }
    check(label, "pre-append compaction keeps one snapshot + bounded tail",
      snapshotRecords(stateFile).length === 1 && stateLines(stateFile).length <= 12,
      `${stateLines(stateFile).length} lines: ${stateLines(stateFile).map((r) => r.type).join(",")}`);

    // Event sequence continuity across the snapshot boundary.
    const third = await executeFresh(false);
    const status3 = await api("GET", `/merchant-agent-protocol/actions/status/${third.receipt.receipt_id}`);
    const seqs3 = (status3.json.lifecycle_events ?? []).map((e) => e.sequence);
    check(label, "event sequences continue past pre-compaction max",
      seqs3.length >= 4 && Math.min(...seqs3) > maxSeqBefore &&
      seqs3.every((s, i) => i === 0 || s === seqs3[i - 1] + 1),
      `max before ${maxSeqBefore}, new ${seqs3.join(",")}`);

    // Grant revoke cascade on compacted state.
    const revoke = await api("POST", `/merchant-agent-protocol/grants/${grantId}/revoke`,
      { reason: "compaction harness" }, bearer(grantToken));
    check(label, "grant revoke cascade stops bound subscription",
      revoke.ok && (revoke.json.cascade?.subscriptions_stopped ?? []).includes(subId),
      revoke.text.slice(0, 300));
    const sizeBeforeSecond = statSync(stateFile).size;
    await killHard(srv.proc);

    // --- Phase C: second compaction is idempotent ----------------------------
    srv = startServer(cfg.script, stateFile, { ...cfg.env, ...FORCE_COMPACT });
    base = await srv.base;
    check(label, "second compaction: still exactly one snapshot",
      snapshotRecords(stateFile).length === 1);
    check(label, "second compaction: file does not grow",
      statSync(stateFile).size <= sizeBeforeSecond,
      `${sizeBeforeSecond} -> ${statSync(stateFile).size} bytes`);
    const replay3 = await api("POST", "/merchant-agent-protocol/actions/execute", third.execBody);
    check(label, "idempotent replay after second compaction",
      replay3.ok && replay3.json.receipt_id === third.receipt.receipt_id);
    const grantList2 = await api("GET", listPath, undefined, bearer(grantToken));
    check(label, "revoked grant + cascade persist after second compaction",
      grantList2.ok && grantList2.json.grants.some(
        (g) => g.grant_id === grantId && g.status === "revoked"));
    const audit2 = await api("GET", `/merchant-agent-protocol/grants/${grantId}/audit`, undefined, bearer(grantToken));
    check(label, "revocation audit persists after second compaction",
      audit2.ok && audit2.json.audit.some((a) => /revoked/.test(a.action)));
    const subList2 = await api("GET",
      `/merchant-agent-protocol/events/subscriptions?subscriber_id=${alice.pseudonymous_id}&platform=${alice.platform}`,
      undefined, bearer(subToken));
    check(label, "cascade-stopped subscription stays stopped",
      !subList2.ok || subList2.json.subscriptions.every(
        (s) => s.subscription_id !== subId || s.status === "deleted"));
    await killHard(srv.proc);

    // --- Phase D: corrupt / torn snapshot fails loudly -----------------------
    const corruptCopy = join(dir, "corrupt.jsonl");
    copyFileSync(stateFile, corruptCopy);
    const lines = readFileSync(corruptCopy, "utf8").split("\n");
    const snapIdx = lines.findIndex((l) => l.includes('"type":"snapshot"'));
    const snap = JSON.parse(lines[snapIdx]);
    // Tamper with state without fixing the checksum.
    snap.state.__tampered = true;
    lines[snapIdx] = JSON.stringify(snap);
    writeFileSync(corruptCopy, lines.join("\n"));
    check(label, "corrupt snapshot (checksum) fails startup loudly",
      await expectStartupFailure(cfg.script, corruptCopy,
        { ...cfg.env, ...NO_COMPACT }, /snapshot/i));

    const tornCopy = join(dir, "torn.jsonl");
    copyFileSync(stateFile, tornCopy);
    const tornLines = readFileSync(tornCopy, "utf8").split("\n");
    const tornSnapIdx = tornLines.findIndex((l) => l.includes('"type":"snapshot"'));
    const keepBytes = tornLines.slice(0, tornSnapIdx).join("\n").length +
      (tornSnapIdx > 0 ? 1 : 0) + Math.floor(tornLines[tornSnapIdx].length / 2);
    truncateSync(tornCopy, keepBytes);
    check(label, "torn snapshot fails startup loudly (never truncated away)",
      await expectStartupFailure(cfg.script, tornCopy,
        { ...cfg.env, ...NO_COMPACT }, /snapshot/i));

    // --- Phase E: old-format log without snapshot still loads ----------------
    srv = startServer(cfg.script, oldLogCopy, { ...cfg.env, ...NO_COMPACT });
    base = await srv.base;
    const oldReplay = await api("POST", "/merchant-agent-protocol/actions/execute", first.execBody);
    check(label, "old-format log (no snapshot) loads + idempotent replay",
      oldReplay.ok && oldReplay.json.receipt_id === first.receipt.receipt_id,
      oldReplay.text.slice(0, 200));
    const oldApprovalReplay = await api("POST", "/merchant-agent-protocol/actions/approve", first.approval);
    check(label, "old-format log: approval replay still rejected",
      !oldApprovalReplay.ok);
    await killHard(srv.proc);

    // --- Phase F: byte cap binds new work; safety cancel still appends -------
    srv = startServer(cfg.script, stateFile,
      { ...cfg.env, ...FORCE_COMPACT, MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES: "1" });
    base = await srv.base;
    const cappedQuote = await api("POST", "/merchant-agent-protocol/actions/quote", cfg.quoteBody());
    check(label, "byte cap still refuses new commitments after compaction",
      cappedQuote.status === 429 &&
      /state_capacity/.test(cappedQuote.json?.code ?? ""),
      cappedQuote.text.slice(0, 200));
    const safetyCancel = await api("POST", "/merchant-agent-protocol/actions/cancel",
      receiptAction("cancel", first.receipt.receipt_id, `compact-safety-${randomUUID()}`));
    check(label, "safety record (cancel) still appends over the byte cap",
      safetyCancel.ok && safetyCancel.json.status === "cancelled",
      safetyCancel.text.slice(0, 200));
    await killHard(srv.proc);
    srv = startServer(cfg.script, stateFile, { ...cfg.env, ...NO_COMPACT });
    base = await srv.base;
    const finalStatus = await api("GET", `/merchant-agent-protocol/actions/status/${first.receipt.receipt_id}`);
    check(label, "over-cap safety cancel persists across restart",
      finalStatus.ok && finalStatus.json.status === "cancelled");
    await killHard(srv.proc);
    srv = null;
  } finally {
    if (srv) await killHard(srv.proc);
    receiver.server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const mugInventory = (sku) => async (base, prefix) => {
  const r = await call(base, "GET", `${prefix}/api/products`);
  return r.json.products.find((p) => p.sku === sku).inventory_available;
};

try {
  await scenario({
    name: "reference",
    script: "reference/typescript/src/server.ts",
    env: {}, capabilityId: "appointment.reserve", createScope: "bookings.create",
    quoteBody: () => ({
      capability_id: "appointment.reserve",
      parameters: {
        service_id: "haircut",
        starts_at: new Date(Date.UTC(2031, 0, slotDay++, 10)).toISOString(),
        party_size: 1,
      },
    }),
    inventory: null,
    snapshotStateCheck: (state) =>
      state.meta?.type === "meta" && typeof state.meta.private_key_pem === "string" &&
      Number.isSafeInteger(state.event_sequence) && state.receipts.length >= 2 &&
      state.consumed_approvals.length >= 2 && state.grants.length >= 1,
  });
  await scenario({
    name: "seller",
    script: "examples/independent-seller/server.mjs",
    env: {}, capabilityId: "product.order", createScope: "orders.create",
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" },
    }),
    inventory: mugInventory("speckled-mug"),
    snapshotStateCheck: (state) =>
      state.meta?.type === "meta" &&
      typeof state.meta.signing_key_pkcs8_pem === "string" &&
      Number.isSafeInteger(state.inventory?.["speckled-mug"]) &&
      state.receipts.length >= 2 && state.subscription_nonces.length >= 1,
  });
  await scenario({
    name: "gateway",
    script: "gateway/server.mjs",
    env: { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "compaction-admin" },
    capabilityId: "product.order", createScope: "orders.create",
    prefix: async (base, recvBase) => {
      const onboard = await call(base, "POST", "/admin/brands", {
        domain: "compact-beauty.example.com",
        name: "Compact Beauty",
        webhook_url: `${recvBase}/webhook`,
        catalog: [
          { sku: "serum", name: "Serum", description: "test", price_minor: 6800, inventory: 50, tags: ["serum"] },
        ],
      }, { "x-admin-token": "compaction-admin" });
      if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.text}`);
      return "/brands/compact-beauty.example.com";
    },
    quoteBody: () => ({
      capability_id: "product.order",
      parameters: { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" },
    }),
    inventory: mugInventory("serum"),
    snapshotStateCheck: (state) =>
      Array.isArray(state.tenants) && state.tenants.length === 1 &&
      state.tenants[0].domain === "compact-beauty.example.com" &&
      state.tenants[0].domain_control?.status === "unverified" &&
      state.tenants[0].keys?.[0]?.private_key_pem?.includes("BEGIN PRIVATE KEY") &&
      state.tenants[0].webhook_log.length >= 1 &&
      Array.isArray(state.domain_challenges),
  });
  console.log(`\nAll ${passed} compaction checks passed — snapshot+tail replay, crash safety, old logs.`);
} finally {
  for (const proc of children) try { proc.kill("SIGKILL"); } catch { /* already dead */ }
}
