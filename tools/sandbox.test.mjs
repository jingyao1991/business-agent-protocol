#!/usr/bin/env node
// Sandbox verification: boots tools/sandbox.mjs the way a design
// partner (or CI) would, then proves the whole first session works —
// inspector dry-runs against seller + appointments, the quickstart
// agent against reference, and a full quote -> approve -> execute ->
// receipt lifecycle (idempotent re-execute included) against both
// partner-facing verticals via the SDK. Finally SIGINTs the sandbox
// and asserts every business is actually gone (no orphans, ports
// refuse connections). Timed, like examples/quickstart/verify.mjs:
// if the one-command path rots or slows down, this fails.
//
// Run from the repo root: node tools/sandbox.test.mjs
import { spawn, execFile } from "node:child_process";
import { createServer } from "node:net";
import { promisify } from "node:util";
import { parseArgs, planBusinesses, BUSINESSES } from "./sandbox.mjs";
import {
  MerchantAgentProtocolClient, approvalPreview, simulatedPaymentAuthorization,
} from "../sdk/typescript/src/index.ts";

const run = promisify(execFile);
const started = Date.now();
let passed = 0;
function check(name, cond) {
  if (!cond) { console.error(`FAIL ${name}`); process.exitCode = 1; }
  else { passed++; console.log(`  ✓ ${name}`); }
}
const phase = (label, t0) =>
  console.log(`  (${label}: ${((Date.now() - t0) / 1000).toFixed(1)}s)`);

// ---- Unit: argument + port planning --------------------------------
check("defaults: all three businesses on documented ports",
  planBusinesses(parseArgs([])).map((b) => `${b.id}:${b.port}`).join(",") ===
  "reference:8787,seller:8791,appointments:8793");
check("--port-base shifts all three together",
  planBusinesses(parseArgs(["--port-base", "9000"])).map((b) => b.port).join(",") === "9000,9004,9006");
check("--ephemeral plans OS-assigned ports",
  planBusinesses(parseArgs(["--ephemeral"])).every((b) => b.port === 0));
check("--only selects a subset in canonical order",
  planBusinesses(parseArgs(["--only", "appointments,seller"])).map((b) => b.id).join(",") ===
  "seller,appointments");
for (const bad of [["--only", "nope"], ["--port-base", "abc"], ["--ephemeral", "--port-base", "9000"], ["--wat"]]) {
  let threw = false;
  try { parseArgs(bad); } catch { threw = true; }
  check(`parseArgs rejects ${bad.join(" ")}`, threw);
}
check("every business entry exists in the plan", BUSINESSES.length === 3);

// ---- Boot the sandbox as a subprocess -------------------------------
let t0 = Date.now();
const sandbox = spawn(process.execPath, ["tools/sandbox.mjs", "--ephemeral", "--json"],
  { stdio: ["ignore", "pipe", "pipe"] });
let sandboxStderr = "";
sandbox.stderr.on("data", (c) => { sandboxStderr += c; });
const ready = await new Promise((resolve, reject) => {
  let buffer = "";
  const timer = setTimeout(() =>
    reject(new Error(`sandbox not ready in 30s; stderr:\n${sandboxStderr}`)), 30_000);
  sandbox.stdout.on("data", (c) => {
    buffer += c;
    const line = buffer.split("\n").find((l) => l.trim().startsWith("{"));
    if (line) { clearTimeout(timer); resolve(JSON.parse(line)); }
  });
  sandbox.on("exit", (code) => {
    clearTimeout(timer);
    reject(new Error(`sandbox exited early (${code}); stderr:\n${sandboxStderr}`));
  });
});
phase("sandbox boot", t0);
const byId = Object.fromEntries(ready.businesses.map((b) => [b.id, b]));
check("sandbox reports all three businesses", ready.businesses.length === 3);
check("sandbox is honestly labelled simulated", ready.simulated === true && ready.draft === "0.1");
check("ephemeral ports are distinct loopback URLs",
  new Set(ready.businesses.map((b) => b.baseUrl)).size === 3 &&
  ready.businesses.every((b) => /^http:\/\/127\.0\.0\.1:\d+$/.test(b.baseUrl)));
check("ready-line carries inspector + validate commands per business",
  ready.businesses.every((b) => b.commands.dryRun.includes("tools/merchant-agent-protocol.mjs dry-run") &&
    b.commands.validate.includes("--require L4")));

try {
  for (const b of ready.businesses.filter((x) => x.humanUrl)) {
    const res = await fetch(b.humanUrl);
    check(`${b.id}: advertised human page serves (${b.humanLabel})`, res.ok);
  }

  // ---- Inspector dry-run against both partner verticals -------------
  t0 = Date.now();
  for (const [id, capability] of [["seller", "product.order"], ["appointments", "appointment.reserve"]]) {
    const { stdout } = await run(process.execPath,
      ["tools/merchant-agent-protocol.mjs", "dry-run", byId[id].baseUrl, "--json"]);
    const dry = JSON.parse(stdout);
    check(`${id}: inspector dry-run approves/executes nothing`,
      dry.approved === false && dry.executed === false);
    check(`${id}: dry-run preview is for ${capability} and hash-bound`,
      dry.preview.text.includes(capability) &&
      dry.preview.commitmentHash.value === dry.quote.commitment_hash.value);
  }
  phase("inspector dry-runs", t0);

  // ---- Quickstart agent against reference ---------------------------
  t0 = Date.now();
  const agent = (await run(process.execPath,
    ["examples/quickstart/agent.mjs", byId.reference.baseUrl])).stdout;
  check("quickstart agent completes lifecycle vs reference",
    agent.includes("Quickstart complete"));
  check("quickstart receipt charged the quoted price", agent.includes("4500 USD"));
  phase("quickstart agent", t0);

  // ---- Full lifecycle via SDK: seller + appointments ----------------
  // The inspector deliberately cannot approve; a partner's agent can.
  // Prove quote -> approve (exact hash) -> execute -> signed receipt,
  // and that re-executing is idempotent, on both verticals.
  t0 = Date.now();
  const flows = [
    ["seller", "product.order",
      { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA",
        shipping_method: "standard", payment_plan: "full" }],
    ["appointments", "appointment.reserve",
      { service_id: "haircut", party_size: 1, payment_plan: "full",
        starts_at: new Date(Date.now() + 21 * 86400_000).toISOString() }],
  ];
  for (const [id, capabilityId, parameters] of flows) {
    const client = new MerchantAgentProtocolClient({ baseUrl: byId[id].baseUrl });
    const discovery = await client.discover();
    check(`${id}: signed discovery verifies (${discovery.business.legal_name})`,
      Boolean(discovery.business.domain));
    const quote = await client.quote(capabilityId, parameters);
    const preview = approvalPreview(quote);
    const approval = await client.approve({
      quote,
      commitmentHash: preview.commitmentHash,
      approver: { type: "user", pseudonymous_id: "user_sandbox_verify", platform: "sandbox-verify" },
      purpose: `Sandbox verify ${capabilityId}`,
      paymentAuthorization: simulatedPaymentAuthorization(),
    });
    const executeArgs = {
      quoteId: quote.quote_id,
      approvalId: approval.approval_id,
      expectedCommitmentHash: quote.commitment_hash,
      // Stable key: the SDK generates a fresh one per call by default,
      // and a fresh key after execution is (correctly) a 409
      // approval_already_used. Retries must reuse the key.
      idempotencyKey: `sandbox_verify_${id}_${quote.quote_id}`,
    };
    const receipt = await client.execute(executeArgs);
    check(`${id}: lifecycle completes with signed receipt`,
      receipt.status === "completed" && Boolean(receipt.receipt_id));
    check(`${id}: charged amount equals quoted price`,
      receipt.amount_charged.amount_minor === quote.price.amount_minor &&
      receipt.amount_charged.currency === quote.price.currency);
    const again = await client.execute(executeArgs);
    check(`${id}: re-execute is idempotent (same receipt, no double charge)`,
      again.receipt_id === receipt.receipt_id);
  }
  phase("SDK lifecycles", t0);
} finally {
  // ---- Clean shutdown: SIGINT, exit 0, no orphans -------------------
  t0 = Date.now();
  const exited = new Promise((r) => sandbox.on("exit", (code, signal) => r({ code, signal })));
  sandbox.kill("SIGINT");
  const { code } = await Promise.race([
    exited,
    new Promise((r) => setTimeout(() => r({ code: "timeout" }), 10_000)),
  ]);
  check("sandbox exits 0 on SIGINT", code === 0);
  for (const b of ready.businesses) {
    let refused = false;
    try { await fetch(`${b.baseUrl}/health`); } catch { refused = true; }
    check(`${b.id}: port refuses connections after shutdown (no orphan)`, refused);
  }
  phase("shutdown", t0);
}

// ---- Failure path: occupied port fails fast with a useful hint ------
const blocker = createServer();
await new Promise((r) => blocker.listen(0, "127.0.0.1", r));
const occupied = blocker.address().port;
try {
  await run(process.execPath,
    ["tools/sandbox.mjs", "--only", "reference", "--port-base", String(occupied), "--json"]);
  check("occupied port: sandbox refuses to start", false);
} catch (err) {
  check("occupied port: sandbox exits nonzero with --ephemeral hint",
    err.code === 1 && String(err.stderr).includes("already in use") &&
    String(err.stderr).includes("--ephemeral"));
} finally {
  blocker.close();
}

const seconds = ((Date.now() - started) / 1000).toFixed(1);
check(`verify within 60s budget (${seconds}s)`, Date.now() - started < 60_000);
console.log(`\nAll ${passed} sandbox checks passed in ${seconds}s.`);
if (process.exitCode) process.exit(process.exitCode);
