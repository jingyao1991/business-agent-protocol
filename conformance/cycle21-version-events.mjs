#!/usr/bin/env node
// Cycle-21 track C (KNOWN-ISSUES #11/#17/#19 residuals):
//   1. Client-side version negotiation: both SDKs and all three
//      adapters read protocol_versions from the signature-verified
//      discovery document, select the highest mutual version, send it
//      as Merchant-Agent-Protocol-Protocol-Version on post-discovery
//      requests, and refuse with a clear unsupported_version error —
//      sending nothing further — when there is no mutual version.
//      Never a silent downgrade (spec/TRANSPORT-BINDING.md §3).
//   2. Reserved lifecycle event types carry schema-enforced per-type
//      payload conditionals (schemas/lifecycle-event.schema.json),
//      proven against receiver fixtures
//      (conformance/fixtures/reserved-events.json).
//   3. spec/TRANSPORT-BINDING.md exists and is linked from the docs
//      that previously described transport by convention.
// Same-author evidence only: Draft 0.1, zero adopters, payments
// simulated, Gates A-D unchanged. The fake business below is a local
// stub with a freshly generated key; no real host is contacted.
import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MerchantAgentProtocolClient,
  MerchantAgentProtocolVersionError,
  generateKeyPair,
  negotiateProtocolVersion,
  sign,
  signingKey,
} from "../sdk/typescript/src/index.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => {
  ok ? pass++ : fail++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};

// ---------------------------------------------------------------- fake business
const bizKey = generateKeyPair("cycle21-biz-1");
const CAPABILITY = {
  capability_id: "product.order",
  version: "1.0.0",
  action_type: "order",
  title: "Order a product",
  description: "Order a product from the cycle-21 fake business.",
  business: { domain: "shop.example", legal_name: "Cycle21 Test LLC" },
  input_schema: { type: "object", properties: { sku: { type: "string" } }, required: ["sku"] },
  output_schema: { type: "object", properties: { confirmation_code: { type: "string" } } },
  pricing: { model: "fixed", currency: "USD", amount_minor: 4500 },
  commitment: { binding: true, cancellation_policy: "Free until shipment" },
  approval_requirement: "user_approval",
  data_required: [],
  idempotency: { required: true, key_ttl_seconds: 86400 },
};

function discoveryDoc(versions, preferred, base) {
  return sign({
    merchant_agent_protocol_version: preferred,
    protocol_versions: versions,
    environment: "test",
    business: { legal_name: "Cycle21 Test LLC", display_name: "Cycle21 Test", domain: "shop.example" },
    signing_keys: [signingKey(bizKey)],
    endpoints: {
      capabilities: `${base}/merchant-agent-protocol/capabilities`,
      actions: `${base}/merchant-agent-protocol/actions`,
    },
    supported_action_types: ["order"],
    conformance_level: "L4",
    policies: { data_use_url: "https://shop.example/data-use" },
    human_fallback: { url: "https://shop.example/book" },
    updated_at: new Date().toISOString(),
  }, bizKey);
}

/** Fake business serving signed discovery with the given versions. */
async function fakeBusiness(versions, preferred, { echoVersion = null } = {}) {
  const calls = []; // {path, versionHeader}
  let base = "";
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    calls.push({
      path: url.pathname,
      versionHeader: req.headers["merchant-agent-protocol-protocol-version"] ?? null,
    });
    const headers = {
      "content-type": "application/json",
      // A conforming business echoes the version it is speaking for
      // this request: the negotiated (requested) one, else its preferred.
      "merchant-agent-protocol-protocol-version":
        echoVersion ?? req.headers["merchant-agent-protocol-protocol-version"] ?? preferred,
    };
    if (url.pathname === "/.well-known/merchant-agent-protocol.json") {
      res.writeHead(200, headers);
      return res.end(JSON.stringify(discoveryDoc(versions, preferred, base)));
    }
    if (url.pathname === "/merchant-agent-protocol/capabilities") {
      res.writeHead(200, headers);
      return res.end(JSON.stringify({ capabilities: [CAPABILITY] }));
    }
    res.writeHead(404, headers);
    res.end(JSON.stringify({ message: "not found" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  return { server, base, calls, close: () => new Promise((r) => server.close(r)) };
}

const capsCall = (calls) => calls.find((c) => c.path.endsWith("/capabilities"));
const discoveryCall = (calls) => calls.find((c) => c.path.includes("/.well-known/"));

// ---------------------------------------------------------------- TS SDK
async function tsSdkChecks() {
  check("ts-sdk: negotiateProtocolVersion selects highest mutual, numerically",
    negotiateProtocolVersion(["0.9", "0.10"], ["0.9", "0.10"]) === "0.10" &&
    negotiateProtocolVersion({ protocol_versions: ["0.2", "0.1"], merchant_agent_protocol_version: "0.2" }) === "0.1");

  {
    const biz = await fakeBusiness(["0.2", "0.1"], "0.2");
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      const caps = await client.capabilities();
      check("ts-sdk: [0.2, 0.1] business negotiates 0.1 and serves capabilities",
        client.negotiatedProtocolVersion === "0.1" && caps[0]?.capability_id === "product.order");
      check("ts-sdk: discovery fetch sent no version header, capabilities sent 0.1",
        discoveryCall(biz.calls)?.versionHeader === null &&
        capsCall(biz.calls)?.versionHeader === "0.1",
        JSON.stringify(biz.calls));
    } finally { await biz.close(); }
  }

  {
    const biz = await fakeBusiness(["0.2"], "0.2");
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      let err = null;
      try { await client.capabilities(); } catch (e) { err = e; }
      check("ts-sdk: 0.2-only business refused with clear unsupported_version error",
        err instanceof MerchantAgentProtocolVersionError &&
        err.code === "merchant-agent-protocol.validation.unsupported_version" &&
        err.message.includes("[0.2]") && err.message.includes("[0.1]") &&
        err.message.includes("human fallback"),
        err?.message ?? "no error");
      check("ts-sdk: no-mutual-version refusal sends nothing beyond discovery",
        biz.calls.length === 1 && client.negotiatedProtocolVersion === null);
    } finally { await biz.close(); }
  }

  {
    // Business declares 0.1 but answers capabilities as 0.2: silent switch.
    const biz = await fakeBusiness(["0.1"], "0.1", { echoVersion: "0.2" });
    try {
      const client = new MerchantAgentProtocolClient({ baseUrl: biz.base });
      let err = null;
      try { await client.capabilities(); } catch (e) { err = e; }
      check("ts-sdk: response version header differing from negotiated is refused",
        err instanceof MerchantAgentProtocolVersionError, err?.message ?? "no error");
    } finally { await biz.close(); }
  }

  {
    const biz = await fakeBusiness(["0.2", "0.1"], "0.2");
    try {
      const client = new MerchantAgentProtocolClient({
        baseUrl: biz.base, supportedProtocolVersions: ["0.2", "0.1"],
      });
      await client.capabilities();
      check("ts-sdk: 0.2-capable client negotiates and sends 0.2",
        client.negotiatedProtocolVersion === "0.2" &&
        capsCall(biz.calls)?.versionHeader === "0.2");
    } finally { await biz.close(); }
  }
}

// ---------------------------------------------------------------- Python parity
function pythonChecks() {
  const script = `
import json, sys
sys.path.insert(0, "sdk/python/src")
from merchant_agent_protocol import (
    negotiate_protocol_version, MerchantAgentProtocolVersionError)
out = {}
out["mutual"] = negotiate_protocol_version(
    {"protocol_versions": ["0.2", "0.1"], "merchant_agent_protocol_version": "0.2"})
out["numeric"] = negotiate_protocol_version(["0.9", "0.10"], ["0.9", "0.10"])
try:
    negotiate_protocol_version(["0.2"])
    out["no_mutual"] = None
except MerchantAgentProtocolVersionError as err:
    out["no_mutual"] = {"code": err.code, "business": err.business_versions,
                        "supported": err.supported_versions,
                        "human_fallback": "human fallback" in str(err)}
print(json.dumps(out))
`;
  const out = JSON.parse(execFileSync("python3", ["-c", script],
    { cwd: root, encoding: "utf8" }));
  check("python-sdk: negotiation parity with TS (mutual, numeric, clear refusal)",
    out.mutual === "0.1" && out.numeric === "0.10" &&
    out.no_mutual?.code === "merchant-agent-protocol.validation.unsupported_version" &&
    out.no_mutual?.business?.join() === "0.2" &&
    out.no_mutual?.supported?.join() === "0.1" &&
    out.no_mutual?.human_fallback === true,
    JSON.stringify(out));
}

// ---------------------------------------------------------------- adapters
function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  return (async () => {
    for (;;) {
      try {
        const res = await fetch(url);
        if (res.status < 500) return res;
      } catch { /* not up yet */ }
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${url}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  })();
}

async function httpAdapterChecks(label, script, surfacePath) {
  // Mutual version: surface works, capabilities request carries 0.1.
  {
    const biz = await fakeBusiness(["0.2", "0.1"], "0.2");
    const port = 19000 + Math.floor(Math.random() * 2000);
    const child = spawn(process.execPath, [join(root, script)], {
      env: { ...process.env, PORT: String(port), HOST: "127.0.0.1",
             MERCHANT_AGENT_PROTOCOL_BASE_URL: biz.base,
             MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += d; });
    try {
      const res = await waitForHttp(`http://127.0.0.1:${port}${surfacePath}`);
      const body = await res.text();
      check(`${label}: [0.2, 0.1] business negotiates 0.1, surface serves`,
        res.ok, `HTTP ${res.status} ${body.slice(0, 160)} ${stderr.slice(-200)}`);
      check(`${label}: discovery sent no version header, capabilities sent 0.1`,
        discoveryCall(biz.calls)?.versionHeader === null &&
        capsCall(biz.calls)?.versionHeader === "0.1",
        JSON.stringify(biz.calls));
    } finally { child.kill("SIGKILL"); await biz.close(); }
  }
  // No mutual version: clear refusal, capabilities never fetched.
  {
    const biz = await fakeBusiness(["0.2"], "0.2");
    const port = 19000 + Math.floor(Math.random() * 2000);
    const child = spawn(process.execPath, [join(root, script)], {
      env: { ...process.env, PORT: String(port), HOST: "127.0.0.1",
             MERCHANT_AGENT_PROTOCOL_BASE_URL: biz.base,
             MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stderr.on("data", () => {});
    try {
      // Poll the surface itself: the first successful connection is the probe.
      let res = null, body = "";
      const deadline = Date.now() + 15000;
      for (;;) {
        try {
          res = await fetch(`http://127.0.0.1:${port}${surfacePath}`);
          body = await res.text();
          break;
        } catch {
          if (Date.now() > deadline) throw new Error(`${label} did not start`);
          await new Promise((r) => setTimeout(r, 100));
        }
      }
      check(`${label}: 0.2-only business refused with unsupported_version`,
        !res.ok && body.includes("unsupported_version") && body.includes("0.2"),
        `HTTP ${res.status} ${body.slice(0, 200)}`);
      check(`${label}: no-mutual-version refusal never fetches capabilities`,
        capsCall(biz.calls) === undefined, JSON.stringify(biz.calls));
    } finally { child.kill("SIGKILL"); await biz.close(); }
  }
}

async function mcpChecks() {
  async function drive(biz, tool) {
    const child = spawn(process.execPath, [join(root, "adapters/mcp/server.mjs")], {
      env: { ...process.env, MERCHANT_AGENT_PROTOCOL_BASE_URL: biz.base,
             MERCHANT_AGENT_PROTOCOL_BEARER_TOKEN: "" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    child.stderr.on("data", () => {});
    const pending = new Map();
    let buffer = "", nextId = 1;
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      let nl;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        pending.get(msg.id)?.(msg);
        pending.delete(msg.id);
      }
    });
    const request = (method, params) => new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`mcp timeout ${method}`)), 15000);
      pending.set(id, (msg) => { clearTimeout(timer); resolve(msg); });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
    try {
      await request("initialize", {
        protocolVersion: "2025-03-26", capabilities: {},
        clientInfo: { name: "cycle21", version: "0.1.0" },
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
      return await request("tools/call", { name: tool, arguments: {} });
    } finally { child.kill("SIGKILL"); }
  }

  {
    const biz = await fakeBusiness(["0.2", "0.1"], "0.2");
    try {
      const msg = await drive(biz, "merchant_agent_protocol_list_capabilities");
      check("mcp-adapter: [0.2, 0.1] business negotiates 0.1, tool succeeds",
        !msg.error && msg.result?.isError !== true, JSON.stringify(msg).slice(0, 200));
      check("mcp-adapter: discovery sent no version header, capabilities sent 0.1",
        discoveryCall(biz.calls)?.versionHeader === null &&
        capsCall(biz.calls)?.versionHeader === "0.1",
        JSON.stringify(biz.calls));
    } finally { await biz.close(); }
  }
  {
    const biz = await fakeBusiness(["0.2"], "0.2");
    try {
      const msg = await drive(biz, "merchant_agent_protocol_list_capabilities");
      check("mcp-adapter: 0.2-only business refused with unsupported_version",
        JSON.stringify(msg).includes("unsupported_version"), JSON.stringify(msg).slice(0, 240));
      check("mcp-adapter: no-mutual-version refusal never fetches capabilities",
        capsCall(biz.calls) === undefined, JSON.stringify(biz.calls));
    } finally { await biz.close(); }
  }
}

// ---------------------------------------------------------------- reserved events
function reservedEventChecks() {
  const script = `
import json, pathlib, sys
sys.path.insert(0, "tools")
from validate_schemas import make_validator, load_json
store, schemas = {}, {}
for p in sorted(pathlib.Path("schemas").glob("*.schema.json")):
    d = load_json(p); schemas[p.name] = d; store[d["$id"]] = d
validator = make_validator(schemas["lifecycle-event.schema.json"], store)
fixtures = json.loads(pathlib.Path("conformance/fixtures/reserved-events.json").read_text())
valid_fail = [c["name"] for c in fixtures["valid"] if list(validator.iter_errors(c["event"]))]
invalid_pass = [c["name"] for c in fixtures["invalid"] if not list(validator.iter_errors(c["event"]))]
reserved = sorted({c["event"]["event_type"] for c in fixtures["valid"]} & {
    "quote.expiring", "receipt.status_changed", "receipt.delayed",
    "receipt.shipped", "receipt.delivered", "receipt.price_changed",
    "receipt.modified", "payment.failed", "subscription.renewing",
    "business.policy_changed"})
print(json.dumps({"valid": len(fixtures["valid"]), "invalid": len(fixtures["invalid"]),
                  "valid_fail": valid_fail, "invalid_pass": invalid_pass,
                  "reserved_covered": reserved}))
`;
  let out;
  try {
    out = JSON.parse(execFileSync("python3", ["-c", script],
      { cwd: root, encoding: "utf8" }));
  } catch (err) {
    check("reserved-events: fixtures validate (python3 + jsonschema required, as in CI)",
      false, String(err.stderr ?? err.message).slice(0, 300));
    return;
  }
  check(`reserved-events: all ${out.valid} valid fixtures pass the schema`,
    out.valid_fail.length === 0, out.valid_fail.join("; "));
  check(`reserved-events: all ${out.invalid} invalid fixtures fail the schema`,
    out.invalid_pass.length === 0, out.invalid_pass.join("; "));
  check("reserved-events: fixtures cover all 10 reserved core types",
    out.reserved_covered.length === 10, out.reserved_covered.join(", "));
}

// ---------------------------------------------------------------- transport doc
function transportDocChecks() {
  const doc = readFileSync(join(root, "spec/TRANSPORT-BINDING.md"), "utf8");
  check("transport-binding: normative doc covers negotiation, body cap, redirects, TLS/origins",
    doc.includes("Merchant-Agent-Protocol-Protocol-Version") &&
    doc.includes("256 KiB") && doc.includes("never followed") &&
    doc.includes("same-origin") && doc.includes("Silently transacting"));
  for (const [label, path] of [
    ["README", "README.md"],
    ["MUST-IGNORE-AND-VERSIONING", "spec/MUST-IGNORE-AND-VERSIONING.md"],
    ["CORE-PROFILE", "spec/CORE-PROFILE.md"],
    ["EVENTS-AND-LIFECYCLE", "spec/EVENTS-AND-LIFECYCLE.md"],
    ["llms.txt", "llms.txt"],
  ]) {
    check(`transport-binding: linked from ${label}`,
      readFileSync(join(root, path), "utf8").includes("TRANSPORT-BINDING.md"));
  }
}

await tsSdkChecks();
pythonChecks();
await mcpChecks();
await httpAdapterChecks("a2a-adapter", "adapters/a2a/server.mjs", "/.well-known/agent-card.json");
await httpAdapterChecks("pap-adapter", "adapters/pap/server.mjs", "/.well-known/poppy.json");
reservedEventChecks();
transportDocChecks();

console.log(`\n${pass}/${pass + fail} checks passed — cycle-21 version negotiation + reserved events${fail ? `, ${fail} FAILED` : ""}.`);
process.exit(fail ? 1 : 0);
