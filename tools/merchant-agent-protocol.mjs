#!/usr/bin/env node
// merchant-agent-protocol — Merchant Agent Protocol inspector (Draft 0.1).
//
// The MCP Inspector lesson: a protocol nobody can poke at does not get
// adopted. This CLI lets a developer point at any Merchant Agent Protocol business and see,
// with every signature verified locally by the SDK, what it offers and
// exactly what a user would be asked to approve — without approving or
// executing anything. There is deliberately NO approve/execute command:
// consent belongs on the personal agent's approval surface, not in a
// debugging tool (spec/APPROVAL-UX.md).
//
// Usage:
//   node tools/merchant-agent-protocol.mjs discover <base-url> [--json]
//   node tools/merchant-agent-protocol.mjs capabilities <base-url> [--json]
//   node tools/merchant-agent-protocol.mjs quote <base-url> <capability-id> [--params '<json>'] [--json]
//   node tools/merchant-agent-protocol.mjs dry-run <base-url> [capability-id] [--params '<json>'] [--json]
//
// quote/dry-run without --params use the capability's published
// example_input when present (a future starts_at is randomized so
// repeated dry-runs do not collide on capacity; pass --params to be
// exact). A quote may place a short-lived hold; nothing is approved,
// charged, or executed.
//
// Exit codes: 0 ok, 1 business/verification error, 2 usage error.
import { MerchantAgentProtocolClient, DuplicateJsonKeyError, approvalPreview, parseJsonStrict } from "../sdk/typescript/src/index.ts";

const HELP = `merchant-agent-protocol — inspect a Merchant Agent Protocol business (Draft 0.1, read-only)

  node tools/merchant-agent-protocol.mjs discover <base-url> [--json]
  node tools/merchant-agent-protocol.mjs capabilities <base-url> [--json]
  node tools/merchant-agent-protocol.mjs quote <base-url> <capability-id> [--params '<json>'] [--json]
  node tools/merchant-agent-protocol.mjs dry-run <base-url> [capability-id] [--params '<json>'] [--json]

Every signature and commitment hash is verified locally. quote/dry-run
render the exact approval preview a user would see; nothing is
approved, charged, or executed. There is no approve command by design.`;

function fail(message, code = 1) {
  console.error(`error: ${message}`);
  process.exit(code);
}

function parseArgs(argv) {
  const positional = [];
  const flags = { json: false, params: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") flags.json = true;
    else if (arg === "--params") {
      if (i + 1 >= argv.length) fail("--params needs a JSON value", 2);
      try { flags.params = parseJsonStrict(argv[++i]); }
      catch (err) {
        fail(err instanceof DuplicateJsonKeyError
          ? `--params contains duplicate JSON keys (merchant-agent-protocol.validation.duplicate_keys, key ${JSON.stringify(err.key)})`
          : "--params is not valid JSON", 2);
      }
    } else if (arg === "--help" || arg === "-h") { console.log(HELP); process.exit(0); }
    else if (arg.startsWith("--")) fail(`unknown flag ${arg}`, 2);
    else positional.push(arg);
  }
  return { positional, flags };
}

/** Published example_input for a capability, from any extension. */
export function exampleInput(capability) {
  for (const ext of Object.values(capability?.extensions ?? {})) {
    if (ext && typeof ext === "object" && ext.example_input && typeof ext.example_input === "object") {
      return { ...ext.example_input };
    }
  }
  return null;
}

/**
 * Parameters for a quote: explicit --params win; otherwise the
 * capability's example_input, with a randomized future starts_at so
 * repeated dry-runs do not collide on a held slot.
 */
export function quoteParameters(capability, explicitParams) {
  if (explicitParams) return explicitParams;
  const example = exampleInput(capability);
  if (!example) return null;
  if ("starts_at" in example) {
    example.starts_at = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
  }
  return example;
}

function printDiscovery(discovery) {
  const b = discovery.business ?? {};
  console.log(`${b.legal_name ?? b.domain} (${b.domain})`);
  console.log(`  conformance: ${discovery.conformance_level ?? "?"}  protocol: ${(discovery.protocol_versions ?? []).join(", ")}`);
  console.log(`  signing keys: ${(discovery.signing_keys ?? []).map((k) => `${k.key_id}:${k.status}`).join(", ")}`);
  console.log(`  endpoints: ${Object.keys(discovery.endpoints ?? {}).join(", ")}`);
  const gaps = discovery.graceful_gaps?.unsupported_actions ?? [];
  if (gaps.length) console.log(`  will not do via agents: ${gaps.map((g) => g.action ?? g).join(", ")}`);
  console.log("  ✓ discovery signature verified locally");
}

function printCapabilities(capabilities) {
  for (const cap of capabilities) {
    console.log(`${cap.capability_id}  [${cap.action_type}]  approval=${cap.approval_requirement}`);
    if (cap.description) console.log(`  ${cap.description}`);
    const required = cap.input_schema?.required ?? [];
    if (required.length) console.log(`  required input: ${required.join(", ")}`);
    if (exampleInput(cap)) console.log(`  example_input published (dry-run ready)`);
  }
  console.log(`  ✓ ${capabilities.length} capabilities, hashes match signed discovery`);
}

async function quoteFlow(client, capabilityId, explicitParams, { dryRun }) {
  const capabilities = await client.capabilities();
  const capability = capabilityId
    ? capabilities.find((c) => c.capability_id === capabilityId)
    : capabilities.find((c) => exampleInput(c)) ?? capabilities[0];
  if (!capability) fail(`unknown capability: ${capabilityId} (try: merchant-agent-protocol capabilities <base-url>)`);
  const parameters = quoteParameters(capability, explicitParams);
  if (!parameters) {
    fail(`capability ${capability.capability_id} publishes no example_input; pass --params '<json>' ` +
      `(required: ${(capability.input_schema?.required ?? []).join(", ") || "see input_schema"})`, 2);
  }
  const quote = await client.quote(capability.capability_id, parameters);
  return { capability, parameters, quote, preview: approvalPreview(quote), dryRun };
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const [command, baseUrl, capabilityId] = positional;
  if (!command || !baseUrl || !["discover", "capabilities", "quote", "dry-run"].includes(command)) {
    console.error(HELP);
    process.exit(2);
  }
  if (command === "quote" && !capabilityId) fail("quote needs a capability-id", 2);
  const client = new MerchantAgentProtocolClient({ baseUrl });
  try {
    if (command === "discover") {
      const discovery = await client.discover();
      if (flags.json) console.log(JSON.stringify(discovery, null, 2));
      else printDiscovery(discovery);
    } else if (command === "capabilities") {
      const capabilities = await client.capabilities();
      if (flags.json) console.log(JSON.stringify(capabilities, null, 2));
      else printCapabilities(capabilities);
    } else {
      const result = await quoteFlow(client, capabilityId, flags.params, { dryRun: command === "dry-run" });
      if (flags.json) {
        console.log(JSON.stringify({ parameters: result.parameters, quote: result.quote, preview: result.preview, approved: false, executed: false }, null, 2));
      } else {
        console.log("Approval preview (exactly what the user would be asked to approve):");
        console.log(result.preview.text.split("\n").map((l) => `  ${l}`).join("\n"));
        console.log(`  ✓ quote signature + commitment hash verified locally`);
        console.log(command === "dry-run"
          ? "Dry run complete: nothing approved, charged, or executed."
          : "Quote only: nothing approved, charged, or executed.");
      }
    }
  } catch (err) {
    fail(err?.message ?? String(err));
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await main();
}
