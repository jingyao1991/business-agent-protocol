#!/usr/bin/env node
// Verified quickstart: proves the 5-minute path in README.md actually
// works, timed. Starts the reference business, runs the inspector
// dry-run, then the quickstart agent end-to-end. CI runs this so the
// quickstart can never silently rot (the MCP lesson: the first five
// minutes are the adoption funnel).
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);
const started = Date.now();
const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
const server = spawn(process.execPath, ["reference/typescript/src/server.ts"], {
  env: { ...process.env, PORT: String(port) }, stdio: "ignore",
});
let passed = 0;
function check(name, cond) {
  if (!cond) { console.error(`FAIL ${name}`); process.exitCode = 1; }
  else { passed++; console.log(`  ✓ ${name}`); }
}
try {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/health`)).ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  const dry = (await run(process.execPath, ["tools/merchant-agent-protocol.mjs", "dry-run", base])).stdout;
  check("inspector dry-run renders verified approval preview", dry.includes("verified locally"));
  const agent = (await run(process.execPath, ["examples/quickstart/agent.mjs", base])).stdout;
  check("quickstart agent completes lifecycle", agent.includes("Quickstart complete"));
  check("quickstart receipt charged the quoted price", agent.includes("4500 USD"));
} finally {
  server.kill();
}
const seconds = ((Date.now() - started) / 1000).toFixed(1);
console.log(`\nAll ${passed} quickstart checks passed in ${seconds}s (budget: 300s for a human, seconds for CI).`);
if (process.exitCode) process.exit(process.exitCode);
