#!/usr/bin/env node
// Design-partner pilot simulation, end to end, locally (Loop 14).
// Fictional partner: BrightNest Home Cleaning. No network beyond
// 127.0.0.1, no real business, simulated payments, nothing published.
//
//   node examples/pilot-partner/simulate.mjs
//
// Steps, each timed (friction log: docs/pilot/SIMULATION-LOG.md):
//   1. keygen      first signing key + public half into a manifest copy
//   2. compile     manifest -> six bindings (tools/compile_manifest.mjs)
//   3. serve       Core lifecycle server (server.mjs, manifest-driven)
//   4. inspect     inspector dry-run (tools/merchant-agent-protocol.mjs) — approval preview
//   5. transact    personal-agent lifecycle via the TypeScript SDK
//   6. validate    conformance validator --require L3
import { spawn, execFile } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { MerchantAgentProtocolClient, approvalPreview, simulatedPaymentAuthorization }
  from "../../sdk/typescript/src/index.ts";

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");

export async function simulate({ log = console.log } = {}) {
  const timings = [];
  const step = async (name, fn) => {
    const t0 = Date.now();
    const out = await fn();
    const ms = Date.now() - t0;
    timings.push({ name, ms });
    log(`[${(ms / 1000).toFixed(2)}s] ${name}`);
    return out;
  };
  const work = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-pilot-"));
  const manifestPath = join(work, "manifest.json");
  const keysPath = join(work, "keys.json");
  copyFileSync(join(here, "manifest.json"), manifestPath);

  await step("1. keygen: first partner key, public half into manifest copy", async () => {
    const { stdout } = await run(process.execPath, [
      join(root, "tools/keygen.mjs"), "--key-id", "brightnest-pilot-2026-01",
      "--out", keysPath, "--manifest", manifestPath, "--replace", // template example key
    ]);
    if (!stdout.includes("mode 600")) throw new Error("keygen did not report mode 600");
    if (readFileSync(manifestPath, "utf8").includes("PRIVATE KEY"))
      throw new Error("private key material leaked into manifest");
  });

  const bindingsDir = join(work, "bindings");
  const discovery = await step("2. compile: manifest -> six bindings", async () => {
    await run(process.execPath, [join(root, "tools/compile_manifest.mjs"), manifestPath, "--out", bindingsDir]);
    const files = readdirSync(bindingsDir).sort();
    const expected = ["agent-card.json", "mcp-tools.json", "merchant-agent-protocol.json", "openapi.json", "poppy.json", "ucp-profile.json"];
    if (JSON.stringify(files) !== JSON.stringify(expected)) throw new Error(`bindings: ${files}`);
    const d = JSON.parse(readFileSync(join(bindingsDir, "merchant-agent-protocol.json"), "utf8"));
    for (const field of ["graceful_gaps", "scopes_supported", "conversation_policy"])
      if (!d[field]) throw new Error(`compiled discovery missing ${field} (validator L1)`);
    if (!d.signature.value.startsWith("UNSIGNED"))
      throw new Error("compiled discovery should carry the unsigned placeholder until the server signs it");
    return d;
  });

  const port = 20000 + Math.floor(Math.random() * 20000);
  const base = `http://127.0.0.1:${port}`;
  const server = spawn(process.execPath, [join(here, "server.mjs")], {
    env: { ...process.env, PORT: String(port), MERCHANT_AGENT_PROTOCOL_MANIFEST: manifestPath, MERCHANT_AGENT_PROTOCOL_KEY_FILE: keysPath },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  server.stdout.on("data", (c) => { serverLog += c; });
  server.stderr.on("data", (c) => { serverLog += c; });
  try {
    await step("3. serve: manifest-driven Core lifecycle server up", async () => {
      for (let i = 0; i < 50; i++) {
        try { if ((await fetch(`${base}/health`)).ok) return; } catch {}
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`server did not start: ${serverLog}`);
    });

    const dryRun = await step("4. inspect: inspector dry-run (verified approval preview, nothing approved)", async () => {
      const { stdout } = await run(process.execPath,
        [join(root, "tools/merchant-agent-protocol.mjs"), "dry-run", base, "cleaning.book_visit"]);
      if (!stdout.includes("verified locally") || !stdout.includes("nothing approved"))
        throw new Error(`unexpected dry-run output:\n${stdout}`);
      if (!stdout.includes("USD 154.00")) throw new Error(`dry-run price drifted:\n${stdout}`);
      return stdout;
    });

    const receipt = await step("5. transact: SDK discover -> quote -> approve -> execute -> receipt", async () => {
      const client = new MerchantAgentProtocolClient({ baseUrl: base });
      const disc = await client.discover();
      if (disc.business.domain !== "brightnest-cleaning.example.com") throw new Error("wrong business");
      // Served discovery must be the compiled document, signed: same
      // capability hash the compiler bound into the unsigned binding.
      if (disc.capabilities[0].capability_hash.value !== discovery.capabilities[0].capability_hash.value)
        throw new Error("served capability_hash differs from compiled binding");
      const quote = await client.quote("cleaning.book_visit", {
        service_type: "standard", bedrooms: 2,
        starts_at: new Date(Date.now() + 14 * 86400000).toISOString(),
        service_address: { line1: "1 Example Way", city: "San Francisco", postal_code: "94110" },
        add_ons: ["inside_fridge"],
      });
      if (quote.price.amount_minor !== 15400) throw new Error(`price ${quote.price.amount_minor} != 15400`);
      const preview = approvalPreview(quote);
      const approval = await client.approve({
        quote, commitmentHash: preview.commitmentHash,
        approver: { type: "user", pseudonymous_id: "user_pilot", platform: "pilot-agent" },
        purpose: "Book cleaning visit",
        paymentAuthorization: simulatedPaymentAuthorization(),
      });
      // Consent default must cover the required service address.
      if (!approval.scope.data_fields_consented.includes("service.address"))
        throw new Error(`consent missing service.address: ${approval.scope.data_fields_consented}`);
      const r = await client.execute({
        quoteId: quote.quote_id, approvalId: approval.approval_id,
        expectedCommitmentHash: quote.commitment_hash,
      });
      if (r.status !== "completed" || r.amount_charged.amount_minor !== 15400)
        throw new Error(`receipt: ${JSON.stringify(r).slice(0, 200)}`);
      const fetched = await client.receipt(r.receipt_id);
      if (fetched.receipt_id !== r.receipt_id) throw new Error("receipt fetch mismatch");
      return r;
    });

    const validation = await step("6. validate: conformance validator --require L3", async () => {
      const { stdout } = await run(process.execPath,
        [join(root, "conformance/validate.mjs"), base, "--require", "L3"]);
      const m = stdout.match(/(\d+)\/(\d+) checks passed — level achieved: (L\d)/);
      if (!m) throw new Error(`validator output unparsed:\n${stdout}`);
      return { passed: Number(m[1]), total: Number(m[2]), level: m[3], stdout };
    });

    const totalMs = timings.reduce((s, t) => s + t.ms, 0);
    log(`\nPilot simulation complete in ${(totalMs / 1000).toFixed(2)}s: ` +
      `validator ${validation.passed}/${validation.total}, level ${validation.level} (required L3); ` +
      `receipt ${receipt.references.confirmation_code}, charged USD 154.00 simulated.`);
    log("Fictional partner, local only: nothing published, no real payment, no outreach.");
    return { timings, totalMs, dryRun, receipt, validation, workDir: work };
  } finally {
    server.kill();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  simulate().catch((err) => { console.error(`simulation failed: ${err.message}`); process.exit(1); });
}
