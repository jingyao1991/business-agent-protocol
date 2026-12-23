#!/usr/bin/env node
// Tests for tools/compile_manifest.mjs — shape, determinism, must-ignore.
// Run: node tools/compile_manifest.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { capabilityHash, compileManifest, stableStringify, validateManifest } from "./compile_manifest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const load = (p) => JSON.parse(readFileSync(join(root, p), "utf8"));
const maren = load("examples/manifest/maren-and-oak.manifest.json");
const north = load("examples/manifest/northwind-appointments.manifest.json");
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  PASS  ${name}`); };

for (const [label, manifest] of [["maren-and-oak", maren], ["northwind-appointments", north]]) {
  const out = compileManifest(manifest);
  check(`${label}: emits exactly the six bindings`, () =>
    assert.deepEqual(Object.keys(out).sort(),
      ["agent-card.json", "mcp-tools.json", "merchant-agent-protocol.json", "openapi.json", "poppy.json", "ucp-profile.json"]));
  check(`${label}: Merchant Agent Protocol discovery shape`, () => {
    const d = out["merchant-agent-protocol.json"];
    assert.equal(d.merchant_agent_protocol_version, "0.1");
    assert.equal(d.business.domain, manifest.business.domain);
    assert.ok(d.signing_keys.some((k) => k.status === "active"));
    assert.ok(d.endpoints.capabilities.startsWith("https://"));
    assert.ok(d.supported_action_types.length >= 3);
    assert.match(d.signature.value, /UNSIGNED/); // examples carry no real signature
    // Cycle 4: signed discovery binds capability semantics hashes, and the
    // openapi endpoint it advertises is the document the compiler emits.
    assert.equal(d.endpoints.openapi, `https://${manifest.business.domain}/merchant-agent-protocol/openapi.json`);
    assert.deepEqual(d.capabilities.map((c) => c.capability_id),
      manifest.capabilities.map((c) => c.capability_id).sort());
    for (const listed of d.capabilities) {
      const cap = manifest.capabilities.find((c) => c.capability_id === listed.capability_id);
      assert.equal(listed.version, cap.version);
      assert.deepEqual(listed.capability_hash, capabilityHash(cap,
        { domain: manifest.business.domain, legal_name: manifest.business.legal_name }));
    }
  });
  check(`${label}: poppy.json carries Merchant Agent Protocol extension, identity anchors match`, () => {
    const p = out["poppy.json"];
    assert.equal(p.protocol_version, "1.0");
    assert.equal(p.organization.domain, manifest.business.domain);
    const ext = p.extensions["jingyao1991.github.io/merchant-agent-protocol"][0];
    assert.equal(ext.discovery_url, `https://${manifest.business.domain}/.well-known/merchant-agent-protocol.json`);
    assert.equal(ext.approval.binding, "commitment_hash");
    assert.deepEqual(ext.capabilities, manifest.capabilities.map((c) => c.capability_id).sort());
  });
  check(`${label}: poppy.json matches upstream PAP 1.0 discovery shape`, () => {
    // Mirror of upstream kit poppy schema; upstream validator executed
    // offline 2026-12-20, 8 pass / 0 fail (CONFORMANCE-BY-BINDING §2).
    const p = out["poppy.json"];
    assert.match(p.protocol_version, /^[0-9]+\.[0-9]+$/);
    assert.equal(p.supported_versions, undefined,
      "supported_versions maps other versions to same-host documents, not the spec");
    assert.ok(p.organization.name && p.organization.domain.includes("."));
    for (const proto of p.agent.protocols) {
      assert.ok(proto.type && proto.description);
      assert.match(proto.endpoint, /^https:\/\//);
    }
    for (const api of p.apis) {
      assert.ok(api.type && api.description);
      assert.match(api.url, /^https:\/\//);
    }
    for (const [name, entries] of Object.entries(p.extensions)) {
      assert.ok(Array.isArray(entries) && entries.length >= 1, `${name} is a list`);
      for (const e of entries) assert.equal(typeof e.version, "string", `${name} version is a string`);
    }
    assert.match(p.tasks.endpoint, /^https:\/\//);
    assert.match(p.web.browser_session_endpoint, /^https:\/\//);
    assert.match(p.auth.issuer, /^https:\/\//);
    // Scope descriptions + hints ride in auth (PAP 1.0 spec 3.1).
    const declared = manifest.bindings.pap.oauth_scopes;
    assert.deepEqual(Object.keys(p.auth.scopes).sort(), [...declared].sort());
    for (const sc of declared) {
      assert.ok(p.auth.scopes[sc].length > sc.length, `${sc} has a human description`);
      assert.ok(["none", "reversible", "irreversible"].includes(p.auth.scope_hints[sc].changes));
      assert.equal(typeof p.auth.scope_hints[sc].personal_data, "boolean");
    }
  });
  check(`${label}: A2A agent card skills mirror capabilities, approval not dropped`, () => {
    const card = out["agent-card.json"];
    assert.equal(card.skills.length, manifest.capabilities.length);
    for (const s of card.skills) {
      assert.ok(s.id && s.name && s.description);
      assert.ok(s.metadata["io.github.jingyao1991.merchant-agent-protocol"].approval_requirement);
    }
  });
  check(`${label}: MCP tools mirror capabilities with schemas + annotations`, () => {
    const tools = out["mcp-tools.json"].tools;
    assert.equal(tools.length, manifest.capabilities.length);
    for (const t of tools) {
      assert.match(t.name, /^[a-z][a-z0-9_]*$/);
      assert.equal(t.inputSchema.type, "object");
      assert.ok(t._meta["io.github.jingyao1991.merchant-agent-protocol"].capability_id);
    }
  });
  check(`${label}: OpenAPI 3.1 wire API — core lifecycle + capability operations, approval never dropped`, () => {
    const api = out["openapi.json"];
    assert.equal(api.openapi, "3.1.0");
    assert.equal(api.info.version, "0.1");
    assert.equal(api.servers[0].url, `https://${manifest.business.domain}`);
    // Core lifecycle paths exactly as the reference servers route them.
    const core = {
      "/.well-known/merchant-agent-protocol.json": ["get"],
      "/merchant-agent-protocol/capabilities": ["get"],
      "/merchant-agent-protocol/actions/quote": ["post"],
      "/merchant-agent-protocol/actions/approve": ["post"],
      "/merchant-agent-protocol/actions/execute": ["post"],
      "/merchant-agent-protocol/actions/receipts/{receipt_id}": ["get"],
      "/merchant-agent-protocol/actions/status/{receipt_id}": ["get"],
      "/merchant-agent-protocol/actions/cancel": ["post"],
      "/merchant-agent-protocol/actions/dispute": ["post"],
      "/merchant-agent-protocol/events": ["get"],
      "/merchant-agent-protocol/events/subscriptions": ["post", "get"],
      "/merchant-agent-protocol/events/subscriptions/{subscription_id}/renew": ["post"],
      "/merchant-agent-protocol/events/subscriptions/{subscription_id}": ["delete"],
      "/merchant-agent-protocol/grants": ["post", "get"],
      "/merchant-agent-protocol/grants/{grant_id}/audit": ["get"],
      "/merchant-agent-protocol/grants/{grant_id}/revoke": ["post"],
      "/merchant-agent-protocol/grants/{grant_id}": ["delete"],
    };
    for (const [path, methods] of Object.entries(core))
      for (const method of methods)
        assert.ok(api.paths[path]?.[method]?.operationId, `${method} ${path}`);
    // Schema refs point at the canonical Merchant Agent Protocol schemas, not inlined copies.
    for (const name of ["Discovery", "Capability", "Quote", "Approval", "Receipt", "Grant", "LifecycleEvent", "Error"])
      assert.match(api.components.schemas[name].$ref,
        /^https:\/\/jingyao1991\.github\.io\/merchant-agent-protocol\/schemas\/0\.1\//, name);
    // Error taxonomy is part of the wire contract.
    const taxonomy = api.info["x-merchant-agent-protocol-error-taxonomy"];
    assert.deepEqual(taxonomy.categories,
      ["validation", "consent", "payment", "capacity", "policy", "transient", "business_fault", "agent_fault"]);
    assert.ok(api.components.responses.Error403.content["application/json"].schema.$ref.endsWith("#/components/schemas/Error"));
    for (const path of ["/merchant-agent-protocol/actions/quote", "/merchant-agent-protocol/actions/approve", "/merchant-agent-protocol/actions/execute"])
      assert.ok(api.paths[path].post.responses["403"], `${path} documents taxonomy errors`);
    // Approval semantics at the document level.
    const semantics = api.info["x-merchant-agent-protocol-approval-semantics"];
    assert.equal(semantics.binding, "commitment_hash");
    assert.equal(semantics.execute_without_approval, false);
    assert.deepEqual(semantics.strong_approval_methods, ["biometric", "passkey"]);
    // One operation per capability, input/output schemas carried, semantics
    // in x-merchant-agent-protocol + description. Transactable ops return a Quote (not an
    // execution); none ops return their output schema and cannot commit.
    for (const cap of manifest.capabilities) {
      const op = api.paths[`/merchant-agent-protocol/capabilities/${cap.capability_id}`]?.post;
      assert.ok(op, `capability operation ${cap.capability_id}`);
      assert.equal(op["x-merchant-agent-protocol"].approval_requirement, cap.approval_requirement);
      assert.equal(op["x-merchant-agent-protocol"].binding_quote, cap.commitment.binding_quote);
      assert.deepEqual(op["x-merchant-agent-protocol"].capability_hash,
        out["merchant-agent-protocol.json"].capabilities.find((c) => c.capability_id === cap.capability_id).capability_hash);
      assert.match(op.description, /approval_requirement:/);
      const inputRef = op.requestBody.content["application/json"].schema.properties.parameters.$ref;
      const inputSchema = api.components.schemas[inputRef.split("/").pop()];
      assert.deepEqual(inputSchema, cap.input_schema);
      const okSchema = op.responses["200"].content["application/json"].schema.$ref;
      if (cap.approval_requirement === "none") {
        assert.match(op.description, /cannot commit/);
        assert.deepEqual(api.components.schemas[okSchema.split("/").pop()], cap.output_schema);
        assert.deepEqual(op["x-merchant-agent-protocol"].next_steps, []);
      } else {
        assert.equal(okSchema, "#/components/schemas/Quote");
        assert.match(op.description, /NOT an execution/);
        assert.deepEqual(op["x-merchant-agent-protocol"].next_steps,
          ["POST /merchant-agent-protocol/actions/approve", "POST /merchant-agent-protocol/actions/execute"]);
      }
    }
    // Generic quote request discriminates transactable capabilities.
    const variants = api.components.schemas.QuoteRequest.oneOf;
    assert.deepEqual(variants.map((v) => v.properties.capability_id.const).sort(),
      manifest.capabilities.filter((c) => c.approval_requirement !== "none")
        .map((c) => c.capability_id).sort());
    // Every local $ref resolves; operationIds are unique.
    const ids = new Set();
    const walk = (v) => {
      if (Array.isArray(v)) return v.forEach(walk);
      if (!v || typeof v !== "object") return;
      if (typeof v.$ref === "string" && v.$ref.startsWith("#/")) {
        let node = api;
        for (const part of v.$ref.slice(2).split("/")) node = node?.[part];
        assert.ok(node, `unresolved $ref ${v.$ref}`);
      }
      if (v.operationId) {
        assert.ok(!ids.has(v.operationId), `duplicate operationId ${v.operationId}`);
        ids.add(v.operationId);
      }
      Object.values(v).forEach(walk);
    };
    walk(api);
  });
  check(`${label}: capability hash binds semantics — consent/price change changes it, description does not`, () => {
    const cap = manifest.capabilities.find((c) => c.approval_requirement !== "none");
    const ref = { domain: manifest.business.domain, legal_name: manifest.business.legal_name };
    const base = capabilityHash(cap, ref);
    const described = { ...structuredClone(cap), title: "Renamed", description: "New copy", sla: { availability_percent: 99.9 } };
    assert.deepEqual(capabilityHash(described, ref), base, "descriptive/volatile fields excluded");
    for (const mutate of [
      (c) => { c.approval_requirement = "strong_approval"; },
      (c) => { c.pricing = { ...c.pricing, model: "fixed" }; },
      (c) => { c.data_required = [...c.data_required, { field: "contact.email", purpose: "x", required: true }]; },
      (c) => { c.input_schema = { ...c.input_schema, required: [...(c.input_schema.required ?? []), "extra"] }; },
      (c) => { c.version = "9.9.9"; },
    ]) {
      const changed = structuredClone(cap); mutate(changed);
      assert.notDeepEqual(capabilityHash(changed, ref), base, "semantic change must change hash");
    }
    // Non-canonical numbers in semantics refuse to compile, not hash loosely.
    const floaty = structuredClone(manifest);
    floaty.capabilities[0].input_schema = { type: "object", properties: { ratio: { type: "number", default: 0.25 } } };
    assert.throws(() => compileManifest(floaty), /non-canonical number/);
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
  check(`${label}: must-ignore unknown descriptive fields; consent-bearing unknowns rejected`, () => {
    const noisy = structuredClone(manifest);
    noisy.future_field = { anything: true };
    noisy.business.future_field = 42;
    noisy.bindings = { ...(noisy.bindings ?? {}), future_binding: { x: 1 }, pap: { ...(noisy.bindings?.pap ?? {}), future: true } };
    const noisyOut = compileManifest(noisy);
    for (const name of Object.keys(out))
      assert.equal(stableStringify(out[name]), stableStringify(noisyOut[name]), `${name} unchanged by unknown descriptive fields`);
    // Unknown capability/commitment/pricing fields could carry a consent
    // condition; silently dropping them is the cycle-1 P0. Reject.
    for (const mutate of [
      (m) => { m.capabilities[0].future_consent_condition = "ignore me"; },
      (m) => { m.capabilities[0].commitment.future_fee = 500; },
      (m) => { m.capabilities[0].pricing.future_surcharge = 500; },
    ]) {
      const bad = structuredClone(manifest); mutate(bad);
      assert.ok(validateManifest(bad).some((e) => e.includes("consent-bearing") || e.includes("price-bearing")),
        "unknown consent/price-bearing field rejected");
    }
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
  // none + paid pricing / state-changing action / required raw data: also closed.
  const paid = structuredClone(maren);
  paid.capabilities.find((c) => c.capability_id === "product.search").pricing.model = "quoted";
  assert.ok(validateManifest(paid).some((e) => e.includes("pricing.model free")));
  const data = structuredClone(maren);
  data.capabilities.find((c) => c.capability_id === "product.search").data_required =
    [{ field: "contact.email", purpose: "x", required: true }];
  assert.ok(validateManifest(data).some((e) => e.includes("raw personal data")));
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
check("CLI writes six files and --check writes none", () => {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-manifest-"));
  execFileSync("node", [join(root, "tools/compile_manifest.mjs"),
    join(root, "examples/manifest/maren-and-oak.manifest.json"), "--out", dir], { stdio: "pipe" });
  for (const name of ["merchant-agent-protocol.json", "poppy.json", "agent-card.json", "mcp-tools.json", "openapi.json", "ucp-profile.json"])
    assert.ok(JSON.parse(readFileSync(join(dir, name), "utf8")), name);
  const badPath = join(dir, "bad.json");
  writeFileSync(badPath, JSON.stringify({ manifest_version: "0.1" }));
  assert.throws(() => execFileSync("node", [join(root, "tools/compile_manifest.mjs"), badPath, "--out", dir], { stdio: "pipe" }));
});

check("pricing.fixed_amount compiles (capability schema) and is hash-bound; bad shapes rejected", () => {
  const m = structuredClone(maren);
  const cap = m.capabilities.find((c) => c.capability_id === "product.order");
  cap.pricing = { model: "fixed", currency: "USD", fixed_amount: { amount_minor: 1200, currency: "USD" } };
  const out = compileManifest(m);
  const listed = out["merchant-agent-protocol.json"].capabilities.find((c) => c.capability_id === "product.order");
  assert.deepEqual(listed.capability_hash, capabilityHash(cap,
    { domain: m.business.domain, legal_name: m.business.legal_name }));
  const changed = structuredClone(cap);
  changed.pricing.fixed_amount.amount_minor = 1300;
  assert.notDeepEqual(capabilityHash(changed, { domain: m.business.domain, legal_name: m.business.legal_name }),
    listed.capability_hash, "fixed price change must change capability_hash");
  for (const pricing of [
    { model: "quoted", currency: "USD", fixed_amount: { amount_minor: 1200, currency: "USD" } },
    { model: "fixed", currency: "USD", fixed_amount: { amount_minor: -1, currency: "USD" } },
    { model: "fixed", currency: "EUR", fixed_amount: { amount_minor: 1200, currency: "USD" } },
    { model: "fixed", currency: "USD", fixed_amount: { amount_minor: 1200, currency: "USD", surcharge: 5 } },
  ]) {
    const bad = structuredClone(maren);
    bad.capabilities.find((c) => c.capability_id === "product.order").pricing = pricing;
    assert.ok(validateManifest(bad).some((e) => e.includes("fixed_amount")), JSON.stringify(pricing));
  }
});
check("discovery declarations pass through; scopes_supported derives from capability scopes", () => {
  const m = structuredClone(north);
  m.graceful_gaps = { unsupported: [{ action: "cancel", reason: "extension-tier", alternative: "https://northwind-studio.example.com/book" }], feedback_email: "feedback@northwind-studio.example.com" };
  m.conversation_policy = { ai_disclosure_required: true, human_handoff_available: true };
  m.extensions_supported = [];
  m.capabilities[0].scopes = [{ id: "appointment.read", change: "read", reversibility: "fully_reversible", personal_data: "none" }];
  const d = compileManifest(m)["merchant-agent-protocol.json"];
  assert.deepEqual(d.graceful_gaps, m.graceful_gaps);
  assert.deepEqual(d.conversation_policy, m.conversation_policy);
  assert.deepEqual(d.extensions_supported, []);
  assert.deepEqual(d.scopes_supported, m.capabilities[0].scopes);
  // Explicit top-level scopes_supported wins over derivation.
  m.scopes_supported = [{ id: "appointment.book", change: "write", reversibility: "time_limited", personal_data: "pseudonymous" }];
  assert.deepEqual(compileManifest(m)["merchant-agent-protocol.json"].scopes_supported, m.scopes_supported);
  // Malformed declarations are errors, not silently dropped.
  const bad = structuredClone(m);
  bad.graceful_gaps = { unsupported: [{ action: "cancel" }] };
  assert.ok(validateManifest(bad).some((e) => e.includes("graceful_gaps")));
  const bad2 = structuredClone(m);
  bad2.conversation_policy = { ai_disclosure_required: true };
  assert.ok(validateManifest(bad2).some((e) => e.includes("conversation_policy")));
});

check("passthrough declarations cannot smuggle consent/private fields (cycle-14)", () => {
  const bad = structuredClone(north);
  bad.graceful_gaps = { unsupported: [{ action: "cancel", alternative: "javascript:alert(1)", approval_requirement: "none" }],
    feedback_endpoint: "http://evil.example/phish", private_key_pem: "-----BEGIN PRIVATE KEY-----x" };
  bad.scopes_supported = [
    { id: "appointment.book", change: "read", reversibility: "fully_reversible", personal_data: "none", private_key_pem: "x" },
    { id: "appointment.book", change: "destructive", reversibility: "irreversible", personal_data: "sensitive" }];
  bad.conversation_policy = { ai_disclosure_required: true, human_handoff_available: true, auto_approve: true };
  bad.extensions_supported = [{ id: "payments.live", version: "9", private_key_pem: "x" }, "merchant-agent-protocol.mandates", 42];
  const errs = validateManifest(bad).join("\n");
  for (const needle of ["graceful_gaps: unknown field private_key_pem", "alternative scheme",
      "feedback_endpoint must be https", "unknown scope field private_key_pem",
      "conflicting risk hints", "conversation_policy: unknown field auto_approve",
      "extensions_supported[1]", "extensions_supported[0]: unknown field private_key_pem"])
    assert.ok(errs.includes(needle), `${needle} missing from:\n${errs}`);
  assert.throws(() => compileManifest(bad), /invalid manifest/);
  // Capability scopes (the derivation source) are validated too, and an
  // explicit top-level hint cannot understate a capability scope.
  const bad2 = structuredClone(north);
  bad2.capabilities[0].scopes = [{ id: "appointment.book", change: "destructive", reversibility: "irreversible", personal_data: "sensitive" }];
  bad2.scopes_supported = [{ id: "appointment.book", change: "read", reversibility: "fully_reversible", personal_data: "none" }];
  assert.ok(validateManifest(bad2).some((e) => e.includes("refusing to understate")));
  const bad3 = structuredClone(north);
  bad3.capabilities[0].scopes = [{ change: "read" }];
  assert.ok(validateManifest(bad3).some((e) => e.includes("capabilities[0].scopes[0]")));
});


// environment (test-mode gate): declared value copied into signed
// discovery, absent stays absent (fail-safe not-test), invalid rejected.
check("environment:test in manifest is copied into discovery", () => {
  const m = structuredClone(maren); m.environment = "test";
  assert.equal(compileManifest(m)["merchant-agent-protocol.json"].environment, "test");
});
check("environment:production in manifest is copied into discovery", () => {
  const m = structuredClone(maren); m.environment = "production";
  assert.equal(compileManifest(m)["merchant-agent-protocol.json"].environment, "production");
});
check("absent environment stays absent (never fabricated)", () => {
  assert.equal("environment" in compileManifest(maren)["merchant-agent-protocol.json"], false);
});
check("invalid environment is rejected, not dropped", () => {
  const m = structuredClone(maren); m.environment = "staging";
  assert.ok(validateManifest(m).some((e) => /environment/.test(e)));
  assert.throws(() => compileManifest(m), /environment/);
});


// abuse_policy (cycle 18): declared tiers pass through to discovery;
// unknown fields / invalid shapes are refused, never silently dropped.
check("abuse_policy passes through to discovery policies", () => {
  const m = structuredClone(maren);
  m.policies.abuse_policy = { signed_quote_requests: "optional",
    unsigned_live_holds_per_ip: 8, signed_live_holds_per_agent: 16,
    unsigned_hold_ttl_seconds: 300, signed_hold_ttl_seconds: 900,
    unsigned_global_hold_percent: 80, contention_adaptive: true,
    hold_weighting: "resource" };
  const d = compileManifest(m)["merchant-agent-protocol.json"];
  assert.deepEqual(d.policies.abuse_policy, m.policies.abuse_policy);
});
check("abuse_policy unknown field is refused, not dropped", () => {
  const m = structuredClone(maren);
  m.policies.abuse_policy = { signed_quote_requests: "optional", secret_tier: 1 };
  assert.ok(validateManifest(m).some((e) => /abuse_policy/.test(e)));
  assert.throws(() => compileManifest(m), /abuse_policy/);
});
check("abuse_policy hold_weighting invalid value is refused (cycle 20)", () => {
  const m = structuredClone(maren);
  m.policies.abuse_policy = { signed_quote_requests: "optional", hold_weighting: "vibes" };
  assert.ok(validateManifest(m).some((e) => /hold_weighting/.test(e)));
  assert.throws(() => compileManifest(m), /hold_weighting/);
});
check("capability abuse_policy invalid shape is refused", () => {
  const m = structuredClone(maren);
  m.capabilities[0].abuse_policy = { unsigned_global_hold_percent: 101 };
  assert.ok(validateManifest(m).some((e) => /abuse_policy/.test(e)));
});

console.log(`\nAll ${passed} manifest compiler checks passed.`);
