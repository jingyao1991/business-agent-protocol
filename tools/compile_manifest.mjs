#!/usr/bin/env node
// Capability manifest compiler: one business capability model -> many bindings.
//
//   node tools/compile_manifest.mjs <manifest.json> --out <dir> [--check]
//
// Emits (deterministically: sorted keys, sorted capabilities, no wall clock):
//   business-agent.json  BAP discovery document (/.well-known/business-agent.json)
//   poppy.json           PAP 1.0 discovery with the BAP extension (adapters/pap)
//   agent-card.json      A2A agent card (/.well-known/agent-card.json)
//   mcp-tools.json       MCP tool list ({tools:[...]}, tools/list result shape)
//   ucp-profile.json     UCP profile stub (/.well-known/ucp) — stub, see docs/MANIFEST.md
//
// The manifest is authoring input, not a wire protocol. Unknown fields are
// ignored at every level (must-ignore); known fields with wrong types fail.
// Zero dependencies. Exit 0 ok, 1 validation/IO error, 2 usage error.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const ACTION_TYPES = ["search","quote","reserve","order","pay","modify","cancel","support","subscribe","claim","return"];
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const CAP_ID_RE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isHttps = (v) => typeof v === "string" && /^https:\/\/[^/\s]+/.test(v);

export function validateManifest(m) {
  const errs = [];
  const req = (cond, msg) => { if (!cond) errs.push(msg); };
  if (!isObj(m)) return ["manifest must be a JSON object"];
  req(m.manifest_version === "0.1", 'manifest_version must be "0.1"');
  req(isObj(m.business), "business must be an object");
  if (isObj(m.business)) {
    req(typeof m.business.legal_name === "string" && m.business.legal_name.length > 0, "business.legal_name required");
    req(typeof m.business.domain === "string" && DOMAIN_RE.test(m.business.domain), "business.domain must be a hostname");
    if (m.business.display_name !== undefined) req(typeof m.business.display_name === "string", "business.display_name must be a string");
  }
  if (m.base_url !== undefined) req(isHttps(m.base_url) && !/^https:\/\/[^/]+\/.+/.test(m.base_url), "base_url must be an https origin without a path");
  req(Array.isArray(m.signing_keys) && m.signing_keys.length >= 1, "signing_keys must be a non-empty array");
  if (Array.isArray(m.signing_keys)) {
    const ids = new Set();
    for (const [i, k] of m.signing_keys.entries()) {
      req(isObj(k) && typeof k.key_id === "string" && k.key_id, `signing_keys[${i}].key_id required`);
      if (isObj(k)) {
        req(["Ed25519","ES256","RS256"].includes(k.algorithm), `signing_keys[${i}].algorithm unsupported`);
        req(typeof k.public_key === "string" && k.public_key.length > 0, `signing_keys[${i}].public_key required`);
        req(["pending","active","retiring","retired","revoked"].includes(k.status), `signing_keys[${i}].status invalid`);
        req(!("private_key" in k) && !("private_key_pem" in k), `signing_keys[${i}] must not contain private key material`);
        if (k.key_id) { req(!ids.has(k.key_id), `duplicate key_id ${k.key_id}`); ids.add(k.key_id); }
      }
    }
    req(m.signing_keys.some((k) => isObj(k) && k.status === "active"), "at least one signing key must be active");
  }
  req(["L1","L2","L3","L4"].includes(m.conformance_level), "conformance_level must be L1..L4");
  req(isObj(m.policies) && isHttps(m.policies?.data_use_url), "policies.data_use_url (https) required");
  req(isObj(m.human_fallback) && isHttps(m.human_fallback?.url), "human_fallback.url (https) required");
  req(typeof m.updated_at === "string" && !Number.isNaN(Date.parse(m.updated_at)), "updated_at (date-time) required for deterministic output");
  req(Array.isArray(m.capabilities) && m.capabilities.length >= 1, "capabilities must be a non-empty array");
  if (Array.isArray(m.capabilities)) {
    const ids = new Set();
    for (const [i, c] of m.capabilities.entries()) {
      const at = `capabilities[${i}]`;
      if (!isObj(c)) { errs.push(`${at} must be an object`); continue; }
      req(typeof c.capability_id === "string" && CAP_ID_RE.test(c.capability_id), `${at}.capability_id invalid`);
      if (c.capability_id) { req(!ids.has(c.capability_id), `duplicate capability_id ${c.capability_id}`); ids.add(c.capability_id); }
      req(/^[0-9]+\.[0-9]+\.[0-9]+$/.test(c.version ?? ""), `${at}.version must be semver`);
      req(ACTION_TYPES.includes(c.action_type), `${at}.action_type invalid`);
      req(typeof c.title === "string" && c.title.length > 0, `${at}.title required`);
      req(isObj(c.input_schema), `${at}.input_schema must be an object`);
      req(isObj(c.output_schema), `${at}.output_schema must be an object`);
      req(isObj(c.pricing) && ["free","fixed","quoted","metered","auction"].includes(c.pricing.model), `${at}.pricing.model invalid`);
      req(isObj(c.commitment) && typeof c.commitment.binding_quote === "boolean", `${at}.commitment.binding_quote required`);
      req(["none","user_approval","strong_approval"].includes(c.approval_requirement), `${at}.approval_requirement invalid`);
      req(Array.isArray(c.data_required), `${at}.data_required must be an array`);
      req(isObj(c.idempotency) && typeof c.idempotency.required === "boolean", `${at}.idempotency.required required`);
      // Commitment/approval consistency: a binding quote without approval
      // would let an agent commit the user silently. Refuse to compile it.
      if (c.commitment?.binding_quote && c.approval_requirement === "none")
        errs.push(`${at} (${c.capability_id}): binding_quote requires user_approval or strong_approval`);
    }
  }
  if (m.endpoints !== undefined) {
    req(isObj(m.endpoints), "endpoints must be an object");
    if (isObj(m.endpoints)) for (const [k, v] of Object.entries(m.endpoints))
      if (["capabilities","actions","connect","conversation","webhooks","keys","agent","mcp","openapi","oauth_issuer","tasks","browser_session"].includes(k))
        req(isHttps(v), `endpoints.${k} must be https`);
  }
  return errs;
}

// --- deterministic JSON: recursively sorted keys, 2-space indent, final \n
export function stableStringify(value) {
  const sort = (v) => Array.isArray(v) ? v.map(sort)
    : isObj(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(value), null, 2) + "\n";
}
const pick = (obj, keys) => Object.fromEntries(keys.filter((k) => obj?.[k] !== undefined).map((k) => [k, obj[k]]));
const uniqSorted = (arr) => [...new Set(arr)].sort();

export function compileManifest(m) {
  const errors = validateManifest(m);
  if (errors.length) throw new Error("invalid manifest:\n  - " + errors.join("\n  - "));
  const domain = m.business.domain;
  const base = (m.base_url ?? `https://${domain}`).replace(/\/$/, "");
  const ep = {
    capabilities: `${base}/bap/capabilities`, actions: `${base}/bap/actions`,
    connect: `${base}/bap/connect`, conversation: `${base}/bap/conversation`,
    webhooks: `${base}/bap/webhooks`, keys: `${base}/.well-known/business-agent-keys.json`,
    agent: `${base}/agent`, mcp: `${base}/mcp`, openapi: `${base}/bap/openapi.json`,
    oauth_issuer: `${base}/oauth`, tasks: `${base}/poppy/tasks`,
    browser_session: `${base}/poppy/browser-session`,
    ...pick(m.endpoints ?? {}, ["capabilities","actions","connect","conversation","webhooks","keys","agent","mcp","openapi","oauth_issuer","tasks","browser_session"]),
  };
  const caps = [...m.capabilities].sort((a, b) => a.capability_id.localeCompare(b.capability_id));
  const actionTypes = ACTION_TYPES.filter((t) => caps.some((c) => c.action_type === t));
  const profiles = uniqSorted([...(m.vertical_profiles ?? []), ...caps.flatMap((c) => c.vertical_profiles ?? [])]);
  const displayName = m.business.display_name ?? m.business.legal_name;
  const activeKey = m.signing_keys.find((k) => k.status === "active");
  const bindings = isObj(m.bindings) ? m.bindings : {};

  // BAP discovery: only schema-known fields survive (must-ignore the rest).
  const businessAgent = {
    bap_version: "0.1", protocol_versions: ["0.1"],
    business: pick(m.business, ["legal_name","display_name","domain","identifiers","service_areas"]),
    signing_keys: m.signing_keys.map((k) => pick(k, ["key_id","algorithm","public_key","use","status","valid_from","valid_until","revoked_at","revocation_reason"])),
    endpoints: pick(ep, ["connect","capabilities","actions","conversation","webhooks","keys"]),
    supported_action_types: actionTypes,
    ...(profiles.length ? { vertical_profiles: profiles } : {}),
    conformance_level: m.conformance_level,
    policies: {
      ...pick(m.policies, ["data_use_url","agent_conduct_url","terms_url","retention_days"]),
      ...(isObj(m.policies.rate_limits) ? { rate_limits: pick(m.policies.rate_limits, ["requests_per_minute","burst"]) } : {}),
    },
    ...(Array.isArray(m.verification_claims) && m.verification_claims.length
      ? { verification_claims: m.verification_claims.map((c) => pick(c, ["claim","issuer","evidence_url","expires_at"])) } : {}),
    human_fallback: pick(m.human_fallback, ["url","support_email","support_phone"]),
    updated_at: m.updated_at,
    signature: m.discovery_signature ?? {
      algorithm: activeKey.algorithm, key_id: activeKey.key_id,
      value: "UNSIGNED-compile-then-sign-before-publishing", signed_at: m.updated_at,
    },
    extensions: {
      "org.businessagentprotocol.manifest": {
        compiled_from: "capability-manifest/0.1",
        capabilities: caps.map((c) => c.capability_id),
        bindings: ["bap","pap","a2a","mcp","ucp"],
      },
      ...(isObj(m.extensions) ? m.extensions : {}),
    },
  };

  // PAP poppy.json, following adapters/pap/poppy.example.json.
  const poppy = {
    protocol_version: "1.0",
    supported_versions: { "1.0": "https://personalagentprotocol.org/docs/1.0/spec" },
    organization: { name: displayName, domain, ...(m.business.logo_uri ? { logo_uri: m.business.logo_uri } : {}) },
    agent: { protocols: [ep.agent] },
    apis: [{ type: "openapi", url: ep.openapi }, { type: "mcp", url: ep.mcp }],
    auth: { issuer: ep.oauth_issuer },
    tasks: { endpoint: ep.tasks },
    web: { browser_session_endpoint: ep.browser_session },
    extensions: {
      operations: { version: 3 },
      "businessagentprotocol.org/bap": {
        bap_versions: ["0.1"],
        discovery_url: `${base}/.well-known/business-agent.json`,
        endpoints: { capabilities: ep.capabilities, actions: ep.actions },
        capabilities: caps.map((c) => c.capability_id),
        supported_action_types: actionTypes,
        ...(profiles.length ? { vertical_profiles: profiles } : {}),
        conformance_level: m.conformance_level,
        approval: { binding: "commitment_hash", operations_mapping: true },
        session: {
          guest_allowed: bindings.pap?.guest_allowed ?? true,
          oauth_scopes: uniqSorted(bindings.pap?.oauth_scopes ?? []),
          pap_session_required: true,
        },
      },
    },
  };

  // A2A agent card: capabilities become skills. Approval/commitment semantics
  // have no A2A equivalent, so they ride in skill metadata, never silently dropped.
  const agentCard = {
    protocolVersion: "0.3.0",
    name: displayName,
    description: m.business.description ?? `${displayName} business agent`,
    url: ep.agent,
    version: "0.1.0",
    provider: { organization: m.business.legal_name, url: base },
    capabilities: {
      streaming: bindings.a2a?.streaming ?? false,
      pushNotifications: bindings.a2a?.push_notifications ?? false,
      stateTransitionHistory: true,
    },
    defaultInputModes: bindings.a2a?.default_input_modes ?? ["application/json", "text/plain"],
    defaultOutputModes: bindings.a2a?.default_output_modes ?? ["application/json", "text/plain"],
    skills: caps.map((c) => ({
      id: c.capability_id, name: c.title,
      description: c.description ?? c.title,
      tags: uniqSorted([c.action_type, ...(c.tags ?? []), ...(c.vertical_profiles ?? [])]),
      ...(Array.isArray(c.examples) && c.examples.length ? { examples: c.examples } : {}),
      inputModes: ["application/json"], outputModes: ["application/json"],
      metadata: {
        "org.businessagentprotocol": {
          action_type: c.action_type, version: c.version,
          binding_quote: c.commitment.binding_quote,
          approval_requirement: c.approval_requirement,
          approval_binding: "commitment_hash",
          discovery_url: `${base}/.well-known/business-agent.json`,
        },
      },
    })),
    securitySchemes: { oauth2: { type: "oauth2", flows: { authorizationCode: {
      authorizationUrl: `${ep.oauth_issuer}/authorize`, tokenUrl: `${ep.oauth_issuer}/token`,
      scopes: Object.fromEntries(uniqSorted(bindings.pap?.oauth_scopes ?? []).map((s) => [s, s])),
    } } } },
    supportsAuthenticatedExtendedCard: false,
  };

  // MCP tool list. Tool names are namespaced; annotations are hints only —
  // approval_requirement is carried in the description + _meta, because an
  // MCP host must still gate transactable tools behind real user approval.
  const prefix = bindings.mcp?.tool_name_prefix ?? "bap";
  const mcpTools = {
    tools: caps.map((c) => ({
      name: `${prefix}_${c.capability_id.replace(/[.-]/g, "_")}`,
      title: c.title,
      description: `${c.description ?? c.title} [BAP ${c.action_type}; approval: ${c.approval_requirement}` +
        `${c.commitment.binding_quote ? "; binding quote, approval binds to commitment_hash" : ""}]`,
      inputSchema: c.input_schema,
      outputSchema: c.output_schema,
      annotations: {
        readOnlyHint: ["search","support"].includes(c.action_type) && c.approval_requirement === "none",
        destructiveHint: ["cancel","modify","return"].includes(c.action_type),
        idempotentHint: c.idempotency.required === true,
        openWorldHint: true,
      },
      _meta: { "org.businessagentprotocol": {
        capability_id: c.capability_id, action_type: c.action_type,
        approval_requirement: c.approval_requirement, binding_quote: c.commitment.binding_quote,
        endpoints: { capabilities: ep.capabilities, actions: ep.actions },
      } },
    })),
  };

  // UCP profile stub: advertises the business + checkout handoff and points
  // back at BAP for lifecycle. Deliberately a stub — UCP checkout semantics
  // are UCP's to define; BAP does not fork them (docs/MANIFEST.md).
  const transactable = caps.filter((c) => ["order","pay","reserve"].includes(c.action_type));
  const ucpEnabled = bindings.ucp?.enabled ?? transactable.length > 0;
  const currencies = uniqSorted(bindings.ucp?.currencies ?? caps.map((c) => c.pricing.currency).filter(Boolean));
  const ucpProfile = {
    _comment: "UCP profile STUB generated from a BAP capability manifest. Verify field names against the current UCP spec before publishing; checkout remains UCP/ACP's system of record, BAP carries quote/approval/receipt lifecycle. Remove _comment in production.",
    ucp: {
      version: "2026-08-25",
      services: ucpEnabled ? {
        "dev.ucp.shopping": {
          version: "2026-08-25",
          endpoint: bindings.ucp?.checkout_url ?? `${base}/ucp/checkout`,
          capabilities: transactable.map((c) => c.capability_id),
        },
      } : {},
      payment_handlers: [],
    },
    business: { name: displayName, legal_name: m.business.legal_name, domain, url: base },
    currencies,
    extensions: {
      "org.businessagentprotocol": {
        discovery_url: `${base}/.well-known/business-agent.json`,
        conformance_level: m.conformance_level,
        lifecycle: "quote-approve-execute-receipt",
        capabilities: caps.map((c) => c.capability_id),
      },
    },
  };

  return {
    "business-agent.json": businessAgent,
    "poppy.json": poppy,
    "agent-card.json": agentCard,
    "mcp-tools.json": mcpTools,
    "ucp-profile.json": ucpProfile,
  };
}

function main(argv) {
  const [input, ...rest] = argv;
  const outIdx = rest.indexOf("--out");
  if (!input || outIdx === -1 || !rest[outIdx + 1]) {
    console.error("usage: node tools/compile_manifest.mjs <manifest.json> --out <dir> [--check]");
    return 2;
  }
  let manifest;
  try { manifest = JSON.parse(readFileSync(input, "utf8")); }
  catch (e) { console.error(`cannot read manifest: ${e.message}`); return 1; }
  let outputs;
  try { outputs = compileManifest(manifest); }
  catch (e) { console.error(e.message); return 1; }
  const outDir = rest[outIdx + 1];
  if (!rest.includes("--check")) {
    mkdirSync(outDir, { recursive: true });
    for (const [name, doc] of Object.entries(outputs)) writeFileSync(join(outDir, name), stableStringify(doc));
  }
  console.log(`${rest.includes("--check") ? "would write" : "wrote"} ${Object.keys(outputs).length} bindings to ${outDir}: ${Object.keys(outputs).join(", ")}`);
  if (!manifest.discovery_signature)
    console.log("note: business-agent.json carries an UNSIGNED placeholder signature — sign it with the active key before publishing.");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exit(main(process.argv.slice(2)));
