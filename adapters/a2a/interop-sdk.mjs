#!/usr/bin/env node
// Official A2A SDK interop check (manual; NOT part of CI — the adapter
// itself stays zero-dependency, this script needs the upstream SDK).
//
//   mkdir -p /tmp/a2a-interop && cd /tmp/a2a-interop
//   npm init -y && npm install @a2a-js/sdk@1.3.0
//   A2A_SDK_DIR=/tmp/a2a-interop node adapters/a2a/interop-sdk.mjs
//
// (or `npm install --no-save @a2a-js/sdk@1.3.0` in this directory).
// Spawns the independent seller + this adapter, then drives them with
// the official @a2a-js/sdk client — 1.0 transport and, forced via the
// card's 0.3 interface, the SDK's v0.3 compat transport — through
// quote -> input-required -> (refused approval) -> approve+execute ->
// receipt -> getTask -> listTasks -> cancelTask. Exits non-zero on
// failure. Last run: 2026-12-20, @a2a-js/sdk 1.3.0, all checks pass
// (see docs/CONFORMANCE-BY-BINDING.md §3/§7).
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let sdkClient, sdk;
try {
  sdkClient = await import("@a2a-js/sdk/client");
  sdk = await import("@a2a-js/sdk");
} catch {
  const dir = process.env.A2A_SDK_DIR;
  if (!dir) {
    console.error("Install the official SDK first: npm install @a2a-js/sdk@1.3.0 (see header).");
    process.exit(2);
  }
  const { pathToFileURL } = await import("node:url");
  const base = join(dir, "node_modules", "@a2a-js", "sdk", "dist");
  sdkClient = await import(pathToFileURL(join(base, "client", "index.js")).href);
  sdk = await import(pathToFileURL(join(base, "index.js")).href);
}
const { ClientFactory, ClientFactoryOptions, JsonRpcTransportFactory, DefaultAgentCardResolver } = sdkClient;
const { Role, TaskState } = sdk;

const HERE = dirname(fileURLToPath(import.meta.url));
const SELLER = join(HERE, "..", "..", "examples", "independent-seller", "server.mjs");
const ADAPTER = join(HERE, "server.mjs");

let failures = 0;
function check(cond, label, extra = "") {
  console.log(`${cond ? "PASS" : "FAIL"}  ${label}${extra ? " — " + extra : ""}`);
  if (!cond) failures++;
}
const freePort = () => 20000 + Math.floor(Math.random() * 20000);
async function waitForHealth(base) {
  for (let i = 0; i < 150; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`not healthy: ${base}`);
}
const dataPart = (obj) => ({
  content: { $case: "data", value: obj },
  metadata: undefined,
  filename: "",
  mediaType: "application/json",
});
const textPart = (t) => ({
  content: { $case: "text", value: t },
  metadata: undefined,
  filename: "",
  mediaType: "text/plain",
});
const msg = (taskId, parts) => ({
  tenant: "",
  message: {
    messageId: randomUUID(),
    contextId: "",
    taskId,
    role: Role.ROLE_USER,
    parts,
    metadata: undefined,
    extensions: [],
    referenceTaskIds: [],
  },
  configuration: undefined,
  metadata: undefined,
});
const artifactBap = (task, name) =>
  task?.artifacts?.find((a) => a.name === name)?.parts?.find((p) => p.content?.$case === "data")?.content?.value?.merchant_agent_protocol;
const quoteMsg = () =>
  msg("", [
    textPart("Order a speckled mug"),
    dataPart({
      merchant_agent_protocol: {
        action: "quote",
        capability_id: "product.order",
        parameters: { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" },
      },
    }),
  ]);
const approveMsg = (taskId, quote, overrides = {}) =>
  msg(taskId, [
    dataPart({
      merchant_agent_protocol: {
        action: "approve",
        user_confirmed: true,
        commitment_hash: quote.commitment_hash,
        approver: { type: "user", pseudonymous_id: "user_sdk_interop", platform: "a2a-js-sdk-interop" },
        scope: { max_amount: quote.price, data_fields_consented: ["user.pseudonymous_id"] },
        idempotency_key: `sdk-exec-${randomUUID()}`,
        payment_authorization: {
          authorization_id: `auth_${randomUUID()}`,
          method: "card_wallet",
          provider: "reference-test-wallet",
          token_reference: "tok_test_reference_only",
          amount_cap: quote.price,
          commitment_hash: quote.commitment_hash,
          status: "authorized",
        },
        ...overrides,
      },
    }),
  ]);

async function flow(client, label) {
  const task = await client.sendMessage(quoteMsg());
  check(task?.status?.state === TaskState.TASK_STATE_INPUT_REQUIRED, `${label} quote -> INPUT_REQUIRED`);
  const quote = artifactBap(task, "quote")?.quote;
  check(Boolean(quote?.commitment_hash?.value), `${label} signed quote artifact parsed`, `price=${JSON.stringify(quote?.price)}`);
  const refused = await client.sendMessage(approveMsg(task.id, quote, { user_confirmed: false }));
  check(refused?.status?.state === TaskState.TASK_STATE_INPUT_REQUIRED, `${label} unconfirmed approval refused, stays INPUT_REQUIRED`);
  const done = await client.sendMessage(approveMsg(task.id, quote));
  check(done?.status?.state === TaskState.TASK_STATE_COMPLETED, `${label} approve+execute -> COMPLETED`);
  const receipt = artifactBap(done, "receipt")?.receipt;
  check(Boolean(receipt?.receipt_id && receipt?.signature?.value), `${label} signed receipt artifact parsed`);
  const polled = await client.getTask({ tenant: "", id: task.id, historyLength: undefined });
  check(polled?.status?.state === TaskState.TASK_STATE_COMPLETED, `${label} getTask -> COMPLETED`);
  return task;
}

const sellerPort = freePort();
const adapterPort = freePort();
const sellerBase = `http://127.0.0.1:${sellerPort}`;
const adapterBase = `http://127.0.0.1:${adapterPort}`;
const seller = spawn(process.execPath, [SELLER], { env: { ...process.env, PORT: String(sellerPort) }, stdio: "ignore" });
let adapter;
try {
  await waitForHealth(sellerBase);
  adapter = spawn(process.execPath, [ADAPTER], {
    env: { ...process.env, PORT: String(adapterPort), MERCHANT_AGENT_PROTOCOL_BASE_URL: sellerBase },
    stdio: "ignore",
  });
  await waitForHealth(adapterBase);

  // 1.0 transport, card resolved by the SDK from the well-known path.
  const client = await new ClientFactory().createFromUrl(adapterBase);
  check(true, "1.0 ClientFactory.createFromUrl resolved card + transport");
  const card = await client.getAgentCard();
  check(Boolean(card.name && card.skills?.length), "1.0 getAgentCard parsed", card.skills.map((s) => s.id).join(","));
  check(card.capabilities?.streaming === false && card.capabilities?.pushNotifications === false, "1.0 card declares streaming/push false");
  const task = await flow(client, "1.0");
  const list = await client.listTasks({
    tenant: "",
    contextId: "",
    status: TaskState.TASK_STATE_COMPLETED,
    pageSize: 10,
    pageToken: "",
    historyLength: 0,
    statusTimestampAfter: undefined,
    includeArtifacts: false,
  });
  check(
    list.tasks.length >= 1 && list.tasks.every((t) => t.status?.state === TaskState.TASK_STATE_COMPLETED && t.history.length === 0 && t.artifacts.length === 0),
    "1.0 listTasks honors status/historyLength/includeArtifacts",
    `totalSize=${list.totalSize}`,
  );
  const canceled = await client.cancelTask({ tenant: "", id: task.id, metadata: { user_confirmed: true } });
  check(canceled?.status?.state === TaskState.TASK_STATE_CANCELED, "1.0 cancelTask -> CANCELED");
  check(Boolean(artifactBap(canceled, "cancellation-receipt")?.receipt?.signature?.value), "1.0 cancellation receipt artifact parsed");
  try {
    await client.getTask({ tenant: "", id: "no-such-task", historyLength: undefined });
    check(false, "1.0 getTask unknown id should error");
  } catch (e) {
    check(true, "1.0 getTask unknown id errors", e.constructor.name);
  }

  // v0.3 compat transport, forced by offering only the 0.3 interface.
  const rawCard = await (await fetch(`${adapterBase}/.well-known/agent-card.json`)).json();
  rawCard.supportedInterfaces = rawCard.supportedInterfaces.filter((i) => i.protocolVersion === "0.3");
  const compatFactory = new ClientFactory(
    ClientFactoryOptions.createFrom(ClientFactoryOptions.default, {
      transports: [new JsonRpcTransportFactory({ legacyCompat: { enabled: true } })],
      cardResolver: new DefaultAgentCardResolver({ legacyCompat: { enabled: true } }),
    }),
  );
  const compatClient = await compatFactory.createFromAgentCard(rawCard);
  await flow(compatClient, "0.3-compat");
} finally {
  adapter?.kill("SIGTERM");
  seller.kill("SIGTERM");
}
console.log(failures === 0 ? "\nALL SDK INTEROP CHECKS PASSED" : `\n${failures} FAILURES`);
process.exit(failures === 0 ? 0 : 1);
