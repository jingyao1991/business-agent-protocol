#!/usr/bin/env node
// Inspector CLI tests: spawn the reference server, drive tools/merchant-agent-protocol.mjs
// as a subprocess (the way a developer would), assert verified output
// and that dry-run approves/executes nothing.
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { exampleInput, quoteParameters } from "./merchant-agent-protocol.mjs";

const run = promisify(execFile);
let passed = 0;
function check(name, cond) {
  if (!cond) { console.error(`FAIL ${name}`); process.exitCode = 1; }
  else { passed++; console.log(`  ✓ ${name}`); }
}

// Unit: example extraction + parameter rules.
const cap = { capability_id: "x", extensions: { "example.com/ext": { example_input: { starts_at: "2030-01-01T10:00:00Z", service_id: "haircut" } } } };
check("exampleInput finds published example", exampleInput(cap)?.service_id === "haircut");
check("exampleInput null when unpublished", exampleInput({ extensions: {} }) === null);
check("explicit params win over example", quoteParameters(cap, { a: 1 }).a === 1);
const randomized = quoteParameters(cap, null);
check("dry-run starts_at randomized to future", Date.parse(randomized.starts_at) > Date.now());
check("no example + no params = null (usage error path)", quoteParameters({ extensions: {} }, null) === null);

const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
const server = spawn(process.execPath, ["reference/typescript/src/server.ts"], {
  env: { ...process.env, PORT: String(port) }, stdio: "ignore",
});
async function merchantAgentProtocol(...args) {
  const { stdout } = await run(process.execPath, ["tools/merchant-agent-protocol.mjs", ...args]);
  return stdout;
}
try {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/health`)).ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  const discovery = await merchantAgentProtocol("discover", base);
  check("discover verifies signature", discovery.includes("signature verified"));
  const caps = await merchantAgentProtocol("capabilities", base);
  check("capabilities lists appointment.reserve + example", caps.includes("appointment.reserve") && caps.includes("dry-run ready"));
  const dry = await merchantAgentProtocol("dry-run", base);
  check("dry-run renders approval preview with price+cap", dry.includes("USD 45.00") && dry.includes("max charge"));
  check("dry-run states nothing approved/executed", dry.includes("nothing approved, charged, or executed"));
  const json = JSON.parse(await merchantAgentProtocol("dry-run", base, "--json"));
  check("dry-run --json approved/executed false", json.approved === false && json.executed === false);
  check("dry-run --json preview hash matches quote", json.preview.commitmentHash.value === json.quote.commitment_hash.value);
  const quoted = await merchantAgentProtocol("quote", base, "appointment.reserve", "--params",
    JSON.stringify({ service_id: "haircut", starts_at: new Date(Date.now() + 40 * 86400_000).toISOString(), party_size: 1 }));
  check("quote with explicit params verifies", quoted.includes("verified locally"));
  let usageFailed = false;
  try { await merchantAgentProtocol("approve", base); } catch (e) { usageFailed = e.code === 2; }
  check("no approve command exists (usage error)", usageFailed);
  let unknownFailed = false;
  try { await merchantAgentProtocol("quote", base, "nope.capability"); } catch (e) { unknownFailed = e.code === 1; }
  check("unknown capability exits 1", unknownFailed);
} finally {
  server.kill();
}
console.log(`\nAll ${passed} inspector checks passed.`);
if (process.exitCode) process.exit(process.exitCode);
