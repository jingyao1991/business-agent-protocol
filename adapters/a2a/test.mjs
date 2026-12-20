#!/usr/bin/env node
// End-to-end test for the BAP -> A2A adapter.
//
// Starts BOTH BAP businesses in this repo (independent seller + reference
// studio) and an adapter instance per business, then drives each adapter
// over HTTP JSON-RPC exactly as an A2A client would:
//
//   GET  /.well-known/agent-card.json   (card generated from BAP discovery)
//   SendMessage / message/send          quote -> input-required + quote artifact
//   approval refusals                   (no user_confirmed / wrong hash)
//   SendMessage (follow-up, taskId)     approve+execute -> completed + receipt artifact
//   GetTask / tasks/get                 poll, both dialects
//   CancelTask / tasks/cancel           refusal without confirmation, then cancel
//
// Seller flow uses A2A 1.0 names/states/parts; reference flow uses 0.3
// aliases (message/send, tasks/get, kind-tagged parts, lowercase states).
// Exits non-zero on the first failed assertion.
//
//   node test.mjs        # or: npm test
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SELLER = join(HERE, "..", "..", "examples", "independent-seller", "server.mjs");
const REFERENCE = join(HERE, "..", "..", "reference", "typescript", "src", "server.ts");
const ADAPTER = join(HERE, "server.mjs");

let checks = 0;
function assert(cond, message) {
  checks++;
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  PASS  ${message}`);
}

function freePort() {
  return 20000 + Math.floor(Math.random() * 20000);
}

async function waitForHealth(base, deadlineMs = 15000) {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`server did not become healthy at ${base}`);
}

function start(command, args, env, label) {
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  child.stderr.on("data", (d) => process.stderr.write(`[${label}] ${d}`));
  return child;
}

async function rpc(base, method, params, headers = {}) {
  const res = await fetch(`${base}/a2a`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: randomUUID(), method, params }),
  });
  const json = await res.json();
  return json;
}

function dataOf(part) {
  return part?.data;
}

function artifactData(task, name) {
  const found = (task.artifacts ?? []).find((a) => a.name === name);
  return found ? dataOf(found.parts.find((p) => p.data !== undefined)) : undefined;
}

function approvalPayload(quote, overrides = {}) {
  return {
    bap: {
      action: "approve",
      user_confirmed: true,
      commitment_hash: quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: "user_a2a_test", platform: "bap-a2a-adapter-test" },
      scope: {
        max_amount: quote.price,
        data_fields_consented: ["user.pseudonymous_id"],
        purpose: "A2A adapter end-to-end test",
      },
      idempotency_key: `a2a-exec-${randomUUID()}`,
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        method: "card_wallet",
        provider: "reference-test-wallet",
        token_reference: "tok_reference_test_only",
        amount_cap: quote.price,
        commitment_hash: quote.commitment_hash,
        status: "authorized",
      },
      ...overrides,
    },
  };
}

async function sellerFlow() {
  console.log("\n== Independent seller via A2A 1.0 dialect ==");
  const sellerPort = freePort();
  const adapterPort = freePort();
  const sellerBase = `http://127.0.0.1:${sellerPort}`;
  const adapterBase = `http://127.0.0.1:${adapterPort}`;
  const seller = start(process.execPath, [SELLER], { PORT: String(sellerPort) }, "seller");
  let adapter;
  try {
    await waitForHealth(sellerBase);
    adapter = start(process.execPath, [ADAPTER], { PORT: String(adapterPort), BAP_BASE_URL: sellerBase }, "a2a-seller");
    await waitForHealth(adapterBase);
    const v1 = { "a2a-version": "1.0" };

    console.log("agent card");
    const card = await (await fetch(`${adapterBase}/.well-known/agent-card.json`)).json();
    assert(card.name?.includes("Maren & Oak"), `card generated from BAP discovery (${card.name})`);
    assert(
      card.supportedInterfaces?.some((i) => i.protocolBinding === "JSONRPC" && i.protocolVersion === "1.0" && i.url.endsWith("/a2a")),
      "card declares JSONRPC 1.0 supportedInterface",
    );
    const skillIds = (card.skills ?? []).map((s) => s.id);
    assert(skillIds.includes("product.order") && skillIds.includes("product.search"), `skills generated from BAP capabilities (${skillIds.join(", ")})`);
    assert(card.capabilities?.streaming === false && card.capabilities?.pushNotifications === false, "card honestly declares no streaming/push");

    console.log("SendMessage search -> completed + artifact");
    const search = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          parts: [{ text: "Find me a mug" }, { data: { bap: { action: "search", parameters: { query: "mug", in_stock_only: true } } }, mediaType: "application/json" }],
        },
      },
      v1,
    );
    assert(!search.error, "search SendMessage succeeds");
    assert(search.result.task.status.state === "TASK_STATE_COMPLETED", "search task completes immediately");
    assert(artifactData(search.result.task, "search-results")?.bap?.result?.result_count >= 1, "search results returned as artifact");

    console.log("SendMessage quote -> input-required + signed quote artifact");
    const quoted = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          parts: [
            {
              data: {
                bap: {
                  action: "quote",
                  capability_id: "product.order",
                  parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
                },
              },
              mediaType: "application/json",
            },
          ],
        },
      },
      v1,
    );
    assert(!quoted.error, "quote SendMessage succeeds");
    const task = quoted.result.task;
    assert(task.status.state === "TASK_STATE_INPUT_REQUIRED", "quoted task pauses in TASK_STATE_INPUT_REQUIRED (approval boundary)");
    const quote = artifactData(task, "quote")?.bap?.quote;
    assert(Boolean(quote?.quote_id && quote?.signature?.value), "signed quote attached as artifact");
    assert(quote.price.amount_minor === 5462 && quote.price.currency === "USD", `quote fixes exact total incl. shipping+tax (${quote.price.amount_minor})`);
    assert(/^[0-9a-f]{64}$/.test(quote.commitment_hash.value), "quote carries commitment_hash to approve against");

    console.log("approval refusals stay input-required");
    const noConfirm = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          contextId: task.contextId,
          parts: [{ data: approvalPayload(quote, { user_confirmed: false }) }],
        },
      },
      v1,
    );
    assert(noConfirm.result.task.status.state === "TASK_STATE_INPUT_REQUIRED", "approval without user_confirmed refused, task stays input-required (never auto-approve)");
    const wrongHash = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          parts: [{ data: approvalPayload(quote, { commitment_hash: { algorithm: "sha-256", value: "0".repeat(64) } }) }],
        },
      },
      v1,
    );
    assert(wrongHash.result.task.status.state === "TASK_STATE_INPUT_REQUIRED", "approval with wrong commitment_hash refused, quote not burned");

    console.log("approve+execute -> completed + signed receipt artifact");
    const done = await rpc(
      adapterBase,
      "SendMessage",
      {
        message: {
          messageId: randomUUID(),
          role: "ROLE_USER",
          taskId: task.id,
          contextId: task.contextId,
          parts: [{ text: "Approved — buy it." }, { data: approvalPayload(quote) }],
        },
      },
      v1,
    );
    assert(!done.error, "approve SendMessage succeeds");
    assert(done.result.task.status.state === "TASK_STATE_COMPLETED", "task completes after approve+execute");
    const receipt = artifactData(done.result.task, "receipt")?.bap?.receipt;
    assert(Boolean(receipt?.receipt_id && receipt?.signature?.value), "signed receipt attached as artifact");
    assert(receipt.commitment_hash.value === quote.commitment_hash.value, "receipt binds to the approved commitment_hash");
    assert(receipt.amount_charged.amount_minor === quote.price.amount_minor, "charged amount equals quoted price (cap honored)");

    console.log("GetTask polls the completed task");
    const polled = await rpc(adapterBase, "GetTask", { id: task.id }, v1);
    assert(polled.result.task.id === task.id && polled.result.task.status.state === "TASK_STATE_COMPLETED", "GetTask returns the completed task");

    console.log("CancelTask requires confirmation, then cancels with receipt artifact");
    const refused = await rpc(adapterBase, "CancelTask", { id: task.id }, v1);
    assert(Boolean(refused.error), "cancel of executed order without user_confirmed is refused");
    const canceled = await rpc(adapterBase, "CancelTask", { id: task.id, metadata: { user_confirmed: true } }, v1);
    assert(canceled.result.task.status.state === "TASK_STATE_CANCELED", "confirmed cancel moves task to TASK_STATE_CANCELED");
    assert(Boolean(artifactData(canceled.result.task, "cancellation-receipt")?.bap?.receipt?.signature?.value), "signed cancellation receipt attached as artifact");

    console.log("unknown method / task errors");
    const badMethod = await rpc(adapterBase, "SendStreamingMessage", { message: { messageId: randomUUID(), role: "ROLE_USER", parts: [{ text: "hi" }] } }, v1);
    assert(badMethod.error?.code === -32601, "streaming honestly returns method-not-found");
    const badTask = await rpc(adapterBase, "GetTask", { id: randomUUID() }, v1);
    assert(Boolean(badTask.error), "unknown task id returns JSON-RPC error");
  } finally {
    adapter?.kill("SIGTERM");
    seller.kill("SIGTERM");
  }
}

async function referenceFlow() {
  console.log("\n== Reference studio via A2A 0.3 dialect (message/send, tasks/get) ==");
  const refPort = freePort();
  const adapterPort = freePort();
  const refBase = `http://127.0.0.1:${refPort}`;
  const adapterBase = `http://127.0.0.1:${adapterPort}`;
  const reference = start(process.execPath, [REFERENCE], { PORT: String(refPort) }, "reference");
  let adapter;
  try {
    await waitForHealth(refBase);
    adapter = start(process.execPath, [ADAPTER], { PORT: String(adapterPort), BAP_BASE_URL: refBase }, "a2a-reference");
    await waitForHealth(adapterBase);

    const card = await (await fetch(`${adapterBase}/.well-known/agent.json`)).json();
    assert(card.name?.includes("Northwind"), `legacy agent.json alias serves the card (${card.name})`);
    assert(card.skills?.some((s) => s.id === "appointment.reserve"), "appointment.reserve exposed as a skill");

    const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
    const quoted = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        kind: "message",
        parts: [
          { kind: "text", text: "Book a haircut" },
          {
            kind: "data",
            data: { bap: { action: "quote", capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt, party_size: 1 } } },
          },
        ],
      },
    });
    assert(!quoted.error, "message/send quote succeeds (0.3)");
    const task = quoted.result;
    assert(task.kind === "task" && task.status.state === "input-required", "0.3 task shape: kind=task, state=input-required");
    const quote = artifactData(task, "quote")?.bap?.quote;
    assert(quote?.price?.amount_minor === 4500, `reference quote fixes exact price (${quote?.price?.amount_minor})`);

    const done = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        kind: "message",
        taskId: task.id,
        contextId: task.contextId,
        parts: [{ kind: "data", data: approvalPayload(quote) }],
      },
    });
    assert(done.result.status.state === "completed", "0.3 approve+execute completes the task");
    const receipt = artifactData(done.result, "receipt")?.bap?.receipt;
    assert(Boolean(receipt?.receipt_id && receipt?.outcome?.details?.booking_reference), `receipt artifact carries booking reference (${receipt?.outcome?.details?.booking_reference})`);

    const polled = await rpc(adapterBase, "tasks/get", { id: task.id });
    assert(polled.result.status.state === "completed", "tasks/get polls the completed task (0.3)");

    const listed = await rpc(adapterBase, "tasks/list", {});
    assert(Array.isArray(listed.result.tasks) && listed.result.tasks.length >= 1, "tasks/list lists adapter tasks");

    console.log("pre-execution cancel needs no confirmation");
    const startsAt2 = new Date(Date.now() + (40 + Math.random() * 30) * 86400_000).toISOString();
    const quoted2 = await rpc(adapterBase, "message/send", {
      message: {
        messageId: randomUUID(),
        role: "user",
        parts: [
          {
            kind: "data",
            data: { bap: { action: "quote", capability_id: "appointment.reserve", parameters: { service_id: "haircut", starts_at: startsAt2, party_size: 1 } } },
          },
        ],
      },
    });
    const canceled = await rpc(adapterBase, "tasks/cancel", { id: quoted2.result.id });
    assert(canceled.result.status.state === "canceled", "quoted-but-unapproved task cancels locally (hold expires)");
  } finally {
    adapter?.kill("SIGTERM");
    reference.kill("SIGTERM");
  }
}

async function main() {
  await sellerFlow();
  await referenceFlow();
  console.log(`\nAll ${checks} checks passed — A2A adapter bridges the BAP lifecycle end-to-end (seller + reference, 1.0 + 0.3 dialects).`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
