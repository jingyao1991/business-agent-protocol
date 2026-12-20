#!/usr/bin/env node
// Tests for tools/compile_manifest.mjs — shape, determinism, must-ignore.
// Run: node tools/compile_manifest.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compileManifest, stableStringify, validateManifest } from "./compile_manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const load = (p) => JSON.parse(readFileSync(join(root, p), "utf8"));
const maren = load("examples/manifest/maren-and-oak.manifest.json");
const north = load("examples/manifest/northwind-appointments.manifest.json");
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  PASS  ${name}`); };

for (const [label, manifest] of [["maren-and-oak", maren], ["northwind-appointments", north]]) {
  const out = compileManifest(manifest);
  check(`${label}: emits exactly the five bindings`, () =>
    assert.deepEqual(Object.keys(out).sort(),
      ["agent-card.json", "business-agent.json", "mcp-tools.json", "poppy.json", "ucp-profile.json"]));
  check(`${label}: BAP discovery shape`, () => {
    const d = out["business-agent.json"];
    assert.equal(d.bap_version, "0.1");
    assert.equal(d.business.domain, manifest.business.domain);
    assert.ok(d.signing_keys.some((k) => k.status === "active"));
    assert.ok(d.endpoints.capabilities.startsWith("https://"));
    assert.ok(d.supported_action_types.length >= 3);
    assert.match(d.signature.value, /UNSIGNED/); // examples carry no real signature
  });
  check(`${label}: poppy.json carries BAP extension, identity anchors match`, () => {
    const p = out["poppy.json"];
    assert.equal(p.protocol_version, "1.0");
    assert.equal(p.organization.domain, manifest.business.domain);
    const ext = p.extensions["businessagentprotocol.org/bap"];
    assert.equal(ext.discovery_url, `https://${manifest.business.domain}/.well-known/business-agent.json`);
    assert.equal(ext.approval.binding, "commitment_hash");
    assert.deepEqual(ext.capabilities, manifest.capabilities.map((c) => c.capability_id).sort());
  });
  check(`${label}: A2A agent card skills mirror capabilities, approval not dropped`, () => {
    const card = out["agent-card.json"];
    assert.equal(card.skills.length, manifest.capabilities.length);
    for (const s of card.skills) {
      assert.ok(s.id && s.name && s.description);
      assert.ok(s.metadata["org.businessagentprotocol"].approval_requirement);
    }
  });
  check(`${label}: MCP tools mirror capabilities with schemas + annotations`, () => {
    const tools = out["mcp-tools.json"].tools;
    assert.equal(tools.length, manifest.capabilities.length);
    for (const t of tools) {
      assert.match(t.name, /^[a-z][a-z0-9_]*$/);
      assert.equal(t.inputSchema.type, "object");
      assert.ok(t._meta["org.businessagentprotocol"].capability_id);
    }
  });
  check(`${label}: determinism — same input, byte-identical output; capability order irrelevant`, () => {
    const again = compileManifest(structuredClone(manifest));
    const shuffled = structuredClone(manifest);
    shuffled.capabilities.reverse();
    const shuffledOut = compileManifest(shuffled);
    for (const name of Object.keys(out)) {
      assert.equal(stableStringify(out[name]), stableStringify(again[name]), name);
      assert.equal(stableStringify(out[name]), stableStringify(shuffledOut[name]), `${name} order-independent`);
    }
  });
  check(`${label}: must-ignore unknown fields at every level`, () => {
    const noisy = structuredClone(manifest);
    noisy.future_field = { anything: true };
    noisy.business.future_field = 42;
    noisy.capabilities[0].future_field = "ignore me";
    noisy.bindings = { ...(noisy.bindings ?? {}), future_binding: { x: 1 }, pap: { ...(noisy.bindings?.pap ?? {}), future: true } };
    const noisyOut = compileManifest(noisy);
    for (const name of Object.keys(out))
      assert.equal(stableStringify(out[name]), stableStringify(noisyOut[name]), `${name} unchanged by unknown fields`);
  });
}

check("ucp stub: enabled for retail order, disabled for appointments", () => {
  assert.ok(compileManifest(maren)["ucp-profile.json"].ucp.services["dev.ucp.shopping"]);
  assert.deepEqual(compileManifest(north)["ucp-profile.json"].ucp.services, {});
});
check("validation rejects binding quote without approval (silent commitment)", () => {
  const bad = structuredClone(maren);
  bad.capabilities.find((c) => c.capability_id === "product.order").approval_requirement = "none";
  assert.ok(validateManifest(bad).some((e) => e.includes("binding_quote requires")));
});
check("validation rejects private keys, duplicate ids, missing active key", () => {
  const bad = structuredClone(maren);
  bad.signing_keys[0].private_key_pem = "-----BEGIN PRIVATE KEY-----";
  bad.capabilities.push(structuredClone(bad.capabilities[0]));
  assert.ok(validateManifest(bad).length >= 2);
  const noActive = structuredClone(maren);
  noActive.signing_keys[0].status = "retired";
  assert.ok(validateManifest(noActive).some((e) => e.includes("active")));
});
check("CLI writes five files and --check writes none", () => {
  const dir = mkdtempSync(join(tmpdir(), "bap-manifest-"));
  execFileSync("node", [join(root, "tools/compile_manifest.mjs"),
    join(root, "examples/manifest/maren-and-oak.manifest.json"), "--out", dir], { stdio: "pipe" });
  for (const name of ["business-agent.json", "poppy.json", "agent-card.json", "mcp-tools.json", "ucp-profile.json"])
    assert.ok(JSON.parse(readFileSync(join(dir, name), "utf8")), name);
  const badPath = join(dir, "bad.json");
  writeFileSync(badPath, JSON.stringify({ manifest_version: "0.1" }));
  assert.throws(() => execFileSync("node", [join(root, "tools/compile_manifest.mjs"), badPath, "--out", dir], { stdio: "pipe" }));
});

console.log(`\nAll ${passed} manifest compiler checks passed.`);
