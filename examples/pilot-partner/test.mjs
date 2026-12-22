#!/usr/bin/env node
// Pilot-partner tests: full simulation (keygen -> compile -> serve ->
// inspector dry-run -> SDK lifecycle -> validator L3) plus the
// cleaning-specific rules a generic Core test cannot see: price math,
// crew-slot capacity, required-address consent, idempotent execute.
// Run: node examples/pilot-partner/test.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { simulate } from "./simulate.mjs";
import { MerchantAgentProtocolClient, approvalPreview, simulatedPaymentAuthorization }
  from "../../sdk/typescript/src/index.ts";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0;
const check = (name, cond) => { assert.ok(cond, name); passed++; console.log(`  PASS  ${name}`); };

const result = await simulate({ log: () => {} });
check("simulation: all six steps timed", result.timings.length === 6);
check("simulation: validator achieved at least L3",
  ["L3", "L4"].includes(result.validation.level));
check("simulation: inspector preview shows exact price + address consent",
  result.dryRun.includes("USD 154.00") && result.dryRun.includes("service.address"));
check("simulation: receipt completed at quoted price",
  result.receipt.status === "completed" && result.receipt.amount_charged.amount_minor === 15400);

// Cleaning rules against a fresh ephemeral-key server.
const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
const server = spawn(process.execPath, [join(here, "server.mjs")],
  { env: { ...process.env, PORT: String(port) }, stdio: "ignore" });
try {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/health`)).ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  const client = new MerchantAgentProtocolClient({ baseUrl: base });
  const startsAt = new Date(Date.now() + 21 * 86400000).toISOString();
  const params = {
    service_type: "deep", bedrooms: 3, starts_at: startsAt,
    service_address: { line1: "2 Example Way", city: "San Francisco", postal_code: "94110" },
  };
  const quote = await client.quote("cleaning.book_visit", params);
  check("price math: deep $179 + 2 extra bedrooms $50 = $229", quote.price.amount_minor === 22900);
  check("line items sum to price",
    quote.line_items.reduce((s, li) => s + li.amount.amount_minor, 0) === quote.price.amount_minor);
  check("quote declares required service.address",
    quote.data_required.some((d) => d.field === "service.address" && d.required));

  // Two crews per start time: this quote holds one, one more fits, third refused.
  await client.quote("cleaning.book_visit", params);
  await assert.rejects(client.quote("cleaning.book_visit", params), /crew|slot/i);
  check("crew capacity: third quote at same starts_at refused (slot_unavailable)", true);

  // Missing address / past start are validation errors, not quotes.
  await assert.rejects(
    client.quote("cleaning.book_visit", { ...params, service_address: { line1: "", city: "SF", postal_code: "94110" } }));
  check("empty service address rejected", true);
  await assert.rejects(client.quote("cleaning.book_visit",
    { ...params, starts_at: new Date(Date.now() - 86400000).toISOString() }));
  check("past starts_at rejected", true);

  // Approval without address consent is refused by the business.
  await assert.rejects(client.approve({
    quote, commitmentHash: approvalPreview(quote).commitmentHash,
    approver: { type: "user", pseudonymous_id: "user_pilot", platform: "pilot-agent" },
    dataFieldsConsented: ["user.pseudonymous_id"],
    paymentAuthorization: simulatedPaymentAuthorization(),
  }), /service\.address/);
  check("approval without service.address consent refused", true);

  // Full lifecycle + idempotent replay returns the same receipt.
  const approval = await client.approve({
    quote, commitmentHash: approvalPreview(quote).commitmentHash,
    approver: { type: "user", pseudonymous_id: "user_pilot", platform: "pilot-agent" },
    paymentAuthorization: simulatedPaymentAuthorization(),
  });
  const execOpts = {
    quoteId: quote.quote_id, approvalId: approval.approval_id,
    idempotencyKey: "pilot-test-exec-1", expectedCommitmentHash: quote.commitment_hash,
  };
  const receipt = await client.execute(execOpts);
  const replay = await client.execute(execOpts);
  check("execute idempotent: replay returns same receipt", replay.receipt_id === receipt.receipt_id);
  check("confirmation code is partner-shaped", /^BN-[0-9A-F]{8}$/.test(receipt.references.confirmation_code));
} finally {
  server.kill();
}
console.log(`\nAll ${passed} pilot-partner checks passed.`);
