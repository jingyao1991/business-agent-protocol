#!/usr/bin/env node
// sandbox — one-command local design-partner sandbox (Draft 0.1).
//
// Cycle 6/7 verdict: the top of the funnel exists (inspector +
// verified quickstart) but a prospective design partner still had to
// start each example business by hand, on the right port, in the
// right order, before they could poke at anything. This is the
// missing one command:
//
//   node tools/sandbox.mjs              # all three businesses, Ctrl-C stops
//   node tools/sandbox.mjs --ephemeral  # OS-assigned ports (CI, parallel runs)
//   node tools/sandbox.mjs --only seller,appointments
//   node tools/sandbox.mjs --port-base 9000
//   node tools/sandbox.mjs --json       # one JSON ready-line, for scripts
//
// It starts the three runnable example businesses as child processes:
//
//   reference     reference/typescript/src/server.ts   (default 8787)
//   seller        examples/independent-seller/         (default 8791)
//   appointments  examples/appointments/               (default 8793)
//
// Default ports are each example's own documented default, so every
// command in the READMEs keeps working verbatim. --port-base N shifts
// all three together (N, N+4, N+6); --ephemeral lets the OS pick.
//
// Honesty, up front: these are fictional businesses with in-memory
// state, ephemeral signing keys, and simulated payments. No real
// money moves, nothing persists, and Merchant Agent Protocol Draft 0.1 has zero adopters.
// The sandbox proves the contract layer end to end on your machine;
// it is not a hosted service and not production. See docs/SANDBOX.md.
//
// Child environment is scrubbed of MERCHANT_AGENT_PROTOCOL_STATE_FILE / MERCHANT_AGENT_PROTOCOL_KEY_FILE /
// MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM / MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN so a shell that happens to
// export them cannot silently persist sandbox state or load a real
// key into a throwaway business. Restart = clean slate, by design.
//
// Shutdown: SIGINT/SIGTERM stops every child (SIGTERM, then SIGKILL
// after 3s) and exits 0. If any child dies on its own the sandbox
// reports it, stops the rest, and exits 1 — a half-dead sandbox
// would mislead a partner about what they are looking at.
//
// Exit codes: 0 clean shutdown, 1 startup/child failure, 2 usage.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export const BUSINESSES = [
  {
    id: "reference",
    name: "Northwind Studio (reference implementation)",
    vertical: "appointments, minimal core surface",
    entry: "reference/typescript/src/server.ts",
    portOffset: 0,
    humanUrl: null,
    note: "the quickstart agent's target; smallest surface to read",
  },
  {
    id: "seller",
    name: "Maren & Oak (independent seller)",
    vertical: "retail: search, order, cancel, support, grants, events",
    entry: "examples/independent-seller/server.mjs",
    portOffset: 4,
    humanUrl: "/",
    humanLabel: "human storefront",
    note: "human storefront and Merchant Agent Protocol share one inventory",
  },
  {
    id: "appointments",
    name: "Northwind Studio (appointments profile)",
    vertical: "services: 8 capabilities, slot holds, deposit terms",
    entry: "examples/appointments/server.mjs",
    portOffset: 6,
    humanUrl: "/",
    humanLabel: "human studio page",
    note: "second vertical; deposit/late-cancel/no-show under one cap",
  },
];

export const DEFAULT_PORT_BASE = 8787;

const HELP = `sandbox — local Merchant Agent Protocol design-partner sandbox (Draft 0.1, simulated)

  node tools/sandbox.mjs [--ephemeral] [--port-base N]
                         [--only reference,seller,appointments] [--json]

Starts the reference, independent-seller, and appointments example
businesses on 127.0.0.1 (defaults 8787/8791/8793), prints their URLs
and copy-paste inspector commands, and stops everything on Ctrl-C.
Fictional businesses, in-memory state, ephemeral keys, simulated
payments: no real money, nothing persists. See docs/SANDBOX.md.`;

function fail(message, code = 1) {
  console.error(`error: ${message}`);
  process.exit(code);
}

export function parseArgs(argv) {
  const options = { ephemeral: false, json: false, portBase: DEFAULT_PORT_BASE, only: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--ephemeral") options.ephemeral = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--port-base") {
      const value = Number(argv[++i]);
      if (!Number.isInteger(value) || value < 1 || value > 65529) {
        throw new Error("--port-base needs an integer port (1-65529)");
      }
      options.portBase = value;
    } else if (arg === "--only") {
      const ids = (argv[++i] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      const known = new Set(BUSINESSES.map((b) => b.id));
      if (!ids.length || ids.some((id) => !known.has(id))) {
        throw new Error(`--only needs a comma list from: ${[...known].join(",")}`);
      }
      options.only = ids;
    } else if (arg === "--help" || arg === "-h") options.help = true;
    else throw new Error(`unknown argument ${arg}`);
  }
  if (options.ephemeral && argv.includes("--port-base")) {
    throw new Error("--ephemeral and --port-base are mutually exclusive");
  }
  return options;
}

/** Selected businesses with their planned ports (0 = OS-assigned). */
export function planBusinesses(options) {
  return BUSINESSES
    .filter((b) => !options.only || options.only.includes(b.id))
    .map((b) => ({ ...b, port: options.ephemeral ? 0 : options.portBase + b.portOffset }));
}

function childEnv(port) {
  const env = { ...process.env, PORT: String(port) };
  // A sandbox must never inherit persistence or real keys from the
  // operator's shell; see header. Everything else passes through.
  for (const name of ["MERCHANT_AGENT_PROTOCOL_STATE_FILE", "MERCHANT_AGENT_PROTOCOL_KEY_FILE", "MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM",
    "MERCHANT_AGENT_PROTOCOL_KEY_ID", "MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN", "MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE"]) {
    delete env[name];
  }
  return env;
}

function startBusiness(business, { quiet }) {
  const child = spawn(process.execPath, [business.entry], {
    cwd: ROOT,
    env: childEnv(business.port),
    stdio: ["ignore", "pipe", "pipe"],
  });
  const record = { business, child, port: null, stderrTail: [], exited: null };
  const onLine = (stream) => (chunk) => {
    for (const line of chunk.toString().split("\n")) {
      if (!line.trim()) continue;
      if (stream === "stderr") {
        record.stderrTail.push(line);
        if (record.stderrTail.length > 20) record.stderrTail.shift();
      }
      const match = line.match(/listening on http:\/\/127\.0\.0\.1:(\d+)/);
      if (match) record.port = Number(match[1]);
      if (!quiet) console.error(`[${business.id}] ${line}`);
    }
  };
  child.stdout.on("data", onLine("stdout"));
  child.stderr.on("data", onLine("stderr"));
  child.on("exit", (code, signal) => { record.exited = { code, signal }; });
  return record;
}

async function waitHealthy(record, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (record.exited) {
      const tail = record.stderrTail.join("\n");
      const hint = /EADDRINUSE/.test(tail)
        ? `\n  port ${record.business.port} is already in use — stop that process, ` +
          `or rerun with --port-base <n> or --ephemeral`
        : "";
      throw new Error(
        `${record.business.id} exited during startup ` +
        `(code ${record.exited.code ?? record.exited.signal})${hint}` +
        (tail ? `\n${tail.split("\n").map((l) => `  [${record.business.id}] ${l}`).join("\n")}` : ""));
    }
    if (record.port) {
      try {
        const res = await fetch(`http://127.0.0.1:${record.port}/health`);
        if (res.ok) return;
      } catch { /* not up yet */ }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${record.business.id} did not become healthy within ${timeoutMs / 1000}s`);
}

async function stopAll(records, { force = false } = {}) {
  const alive = records.filter((r) => !r.exited);
  for (const r of alive) r.child.kill(force ? "SIGKILL" : "SIGTERM");
  const deadline = Date.now() + (force ? 1000 : 3000);
  while (records.some((r) => !r.exited) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 50));
  }
  for (const r of records.filter((r) => !r.exited)) r.child.kill("SIGKILL");
  while (records.some((r) => !r.exited)) {
    await new Promise((r) => setTimeout(r, 50));
  }
}

function describe(records) {
  return records.map((r) => {
    const baseUrl = `http://127.0.0.1:${r.port}`;
    return {
      id: r.business.id,
      name: r.business.name,
      vertical: r.business.vertical,
      baseUrl,
      discoveryUrl: `${baseUrl}/.well-known/merchant-agent-protocol.json`,
      humanUrl: r.business.humanUrl ? `${baseUrl}${r.business.humanUrl}` : null,
      humanLabel: r.business.humanLabel ?? null,
      commands: {
        discover: `node tools/merchant-agent-protocol.mjs discover ${baseUrl}`,
        capabilities: `node tools/merchant-agent-protocol.mjs capabilities ${baseUrl}`,
        dryRun: `node tools/merchant-agent-protocol.mjs dry-run ${baseUrl}`,
        validate: `node conformance/validate.mjs ${baseUrl} --require L4`,
      },
    };
  });
}

function printBanner(businesses, startedMs) {
  const lines = [
    "",
    "Merchant Agent Protocol design-partner sandbox — Draft 0.1, zero adopters, simulated payments.",
    "Fictional businesses, in-memory state, ephemeral keys: no real money",
    "moves and nothing survives a restart. Ctrl-C stops everything.",
    "",
  ];
  for (const b of businesses) {
    lines.push(`${b.id.padEnd(13)} ${b.baseUrl}  ${b.name}`);
    lines.push(`${"".padEnd(13)} ${b.vertical}`);
    if (b.humanUrl) lines.push(`${"".padEnd(13)} ${(b.humanLabel + ":").padEnd(17)} ${b.humanUrl}`);
    lines.push(`${"".padEnd(13)} ${"discovery:".padEnd(17)} ${b.discoveryUrl}`);
  }
  lines.push("", "Poke at them (verified, read-only — the inspector cannot approve):");
  for (const b of businesses) lines.push(`  ${b.commands.dryRun}`);
  const reference = businesses.find((b) => b.id === "reference");
  if (reference) {
    lines.push("", "Transact as a personal agent (simulated approval + payment):",
      `  node examples/quickstart/agent.mjs ${reference.baseUrl}`);
  }
  lines.push("", "Prove conformance like a skeptic:");
  for (const b of businesses) lines.push(`  ${b.commands.validate}`);
  lines.push("", `Ready in ${(startedMs / 1000).toFixed(1)}s. Guide: docs/SANDBOX.md`, "");
  console.log(lines.join("\n"));
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`error: ${err.message}\n\n${HELP}`);
    process.exit(2);
  }
  if (options.help) { console.log(HELP); return; }

  const started = Date.now();
  const planned = planBusinesses(options);
  const records = planned.map((b) => startBusiness(b, { quiet: options.json }));

  let shuttingDown = false;
  const shutdown = async (exitCode, reason) => {
    if (shuttingDown) { // second Ctrl-C: stop waiting, kill now
      await stopAll(records, { force: true });
      process.exit(exitCode);
    }
    shuttingDown = true;
    if (reason) console.error(`\n${reason}`); // stderr: stdout stays machine-readable
    await stopAll(records);
    process.exit(exitCode);
  };
  process.on("SIGINT", () => shutdown(0, "Stopping sandbox…"));
  process.on("SIGTERM", () => shutdown(0, "Stopping sandbox…"));

  try {
    await Promise.all(records.map((r) => waitHealthy(r)));
  } catch (err) {
    await stopAll(records, { force: true });
    fail(err.message);
  }

  const businesses = describe(records);
  if (options.json) {
    console.log(JSON.stringify({
      sandbox: "merchant-agent-protocol",
      draft: "0.1",
      simulated: true,
      businesses,
      quickstartAgent: businesses.find((b) => b.id === "reference")
        ? `node examples/quickstart/agent.mjs ${businesses.find((b) => b.id === "reference").baseUrl}`
        : null,
    }));
  } else {
    printBanner(businesses, Date.now() - started);
  }

  // All-or-nothing: a business dying mid-session ends the sandbox
  // loudly instead of leaving a partner poking at a corpse.
  for (const record of records) {
    record.child.on("exit", (code, signal) => {
      if (!shuttingDown) {
        shutdown(1, `error: ${record.business.id} exited unexpectedly ` +
          `(code ${code ?? signal}); stopping the rest of the sandbox`);
      }
    });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
