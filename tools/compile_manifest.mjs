#!/usr/bin/env node
// Capability manifest compiler: one business capability model -> many bindings.
//
//   node tools/compile_manifest.mjs <manifest.json> --out <dir> [--check]
//
// Emits (deterministically: sorted keys, sorted capabilities, no wall clock):
//   merchant-agent-protocol.json  Merchant Agent Protocol discovery document (/.well-known/merchant-agent-protocol.json)
//   poppy.json           PAP 1.0 discovery with the Merchant Agent Protocol extension (adapters/pap)
//   agent-card.json      A2A agent card (/.well-known/agent-card.json)
//   mcp-tools.json       MCP tool list ({tools:[...]}, tools/list result shape)
//   openapi.json         OpenAPI 3.1 wire API (core lifecycle + one operation
//                        per capability; approval semantics in x-merchant-agent-protocol-* and
//                        descriptions, never dropped)
//   ucp-profile.json     UCP profile stub (/.well-known/ucp) — stub, see docs/MANIFEST.md
//
// The manifest is authoring input, not a wire protocol. Unknown descriptive
// fields are must-ignored, but unknown fields inside a capability (or its
// commitment/pricing/data_required) are consent-bearing: the compiler
// rejects them rather than silently dropping a consent condition
// (spec/MUST-IGNORE-AND-VERSIONING.md §2, cycle-2 reconciliation).
// Zero dependencies. Exit 0 ok, 1 validation/IO error, 2 usage error.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const ACTION_TYPES = ["search","quote","reserve","order","pay","modify","cancel","support","subscribe","claim","return"];
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const CAP_ID_RE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const isHttps = (v) => typeof v === "string" && /^https:\/\/[^/\s]+/.test(v);
const SCOPE_ID_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const EXT_ID_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
// A scope's risk hints are claims the business is held to (SCOPES.md);
// only the schema fields may survive compilation. Extra keys inside a
// passed-through declaration are consent-bearing (they could smuggle
// e.g. approval_requirement:"none" or private key material into signed
// discovery), so they are rejected, never copied (cycle-14 review).
function scopeErrors(sc, at) {
  if (!isObj(sc)) return [`${at} must be an object`];
  const out = [];
  for (const k of Object.keys(sc))
    if (!["id","change","reversibility","personal_data"].includes(k))
      out.push(`${at}: unknown scope field ${k} is consent-bearing; refusing to pass it through`);
  if (!(typeof sc.id === "string" && SCOPE_ID_RE.test(sc.id)) ||
      !["read","write","destructive"].includes(sc.change) ||
      !["fully_reversible","reversible_with_fee","time_limited","irreversible"].includes(sc.reversibility) ||
      !["none","pseudonymous","contact","identity","sensitive"].includes(sc.personal_data))
    out.push(`${at} needs id (dotted lowercase) + change/reversibility/personal_data enums`);
  return out;
}
const pickScope = (sc) => ({ id: sc.id, change: sc.change, reversibility: sc.reversibility, personal_data: sc.personal_data });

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
  // environment is consent/safety-bearing (it gates validator mutating
  // probes): if declared it must be exactly test|production, and it is
  // copied into signed discovery below -- never silently dropped, never
  // fabricated when absent (absent = not test, fail-safe).
  req(m.environment === undefined || m.environment === "test" || m.environment === "production",
    'environment must be "test" or "production" when declared');
  req(isObj(m.policies) && isHttps(m.policies?.data_use_url), "policies.data_use_url (https) required");
  // abuse_policy (cycle-18, TRUST-AND-IDENTITY §6): declared hold tiers are
  // part of the signed discovery contract; validate shape, never drop or
  // fabricate. Unknown fields are refused (they could carry a limit the
  // compiler would silently not emit).
  const ABUSE_POLICY_FIELDS = ["signed_quote_requests","unsigned_live_holds_per_ip",
    "signed_live_holds_per_agent","unsigned_hold_ttl_seconds","signed_hold_ttl_seconds",
    "unsigned_global_hold_percent","contention_adaptive","hold_weighting","proof_of_intent",
    "holds_concurrent_per_user"];
  const abusePolicyIssue = (ap, at) => {
    if (!isObj(ap)) return `${at} must be an object`;
    for (const k of Object.keys(ap))
      if (!ABUSE_POLICY_FIELDS.includes(k)) return `${at}: unknown field ${k} would be silently dropped`;
    if (ap.signed_quote_requests !== undefined &&
        !["optional","required","unsupported"].includes(ap.signed_quote_requests))
      return `${at}.signed_quote_requests must be optional|required|unsupported`;
    if (ap.proof_of_intent !== undefined &&
        !["none","approval","payment-hold","deposit"].includes(ap.proof_of_intent))
      return `${at}.proof_of_intent must be none|approval|payment-hold|deposit`;
    for (const k of ["unsigned_live_holds_per_ip","signed_live_holds_per_agent",
        "unsigned_hold_ttl_seconds","signed_hold_ttl_seconds","holds_concurrent_per_user"])
      if (ap[k] !== undefined && !(Number.isSafeInteger(ap[k]) && ap[k] >= 1))
        return `${at}.${k} must be a positive integer`;
    if (ap.unsigned_global_hold_percent !== undefined &&
        !(Number.isSafeInteger(ap.unsigned_global_hold_percent) &&
          ap.unsigned_global_hold_percent >= 1 && ap.unsigned_global_hold_percent <= 100))
      return `${at}.unsigned_global_hold_percent must be an integer 1-100`;
    if (ap.contention_adaptive !== undefined && typeof ap.contention_adaptive !== "boolean")
      return `${at}.contention_adaptive must be a boolean`;
    if (ap.hold_weighting !== undefined &&
        !["resource","count"].includes(ap.hold_weighting))
      return `${at}.hold_weighting must be resource|count`;
    return null;
  };
  if (isObj(m.policies) && m.policies.abuse_policy !== undefined) {
    const issue = abusePolicyIssue(m.policies.abuse_policy, "policies.abuse_policy");
    if (issue) errs.push(issue);
  }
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
      // Unknown capability fields are consent-bearing (they could carry a
      // consent/price/safety condition this compiler would silently drop).
      const CAP_FIELDS = ["capability_id","version","action_type","title","description","tags","examples","input_schema","output_schema","pricing","commitment","approval_requirement","data_required","idempotency","rate_limits","abuse_policy","sla","error_codes","vertical_profiles","deprecated","deprecation_date","scopes","extensions"];
      for (const k of Object.keys(c))
        if (!CAP_FIELDS.includes(k)) errs.push(`${at} (${c.capability_id}): unknown capability field ${k} is consent-bearing; refusing to silently drop it`);
      if (c.abuse_policy !== undefined) {
        const issue = abusePolicyIssue(c.abuse_policy, `${at}.abuse_policy`);
        if (issue) errs.push(issue);
      }
      if (isObj(c.commitment)) for (const k of Object.keys(c.commitment))
        if (!["binding_quote","hold_duration_seconds","cancellation_policy"].includes(k))
          errs.push(`${at} (${c.capability_id}): unknown commitment field ${k} is consent-bearing`);
      if (isObj(c.pricing)) for (const k of Object.keys(c.pricing))
        if (!["model","currency","fixed_amount","notes"].includes(k))
          errs.push(`${at} (${c.capability_id}): unknown pricing field ${k} is price-bearing`);
      // pricing.fixed_amount is in schemas/capability.schema.json; the
      // compiler previously rejected it, so a fixed-price partner could
      // only state its price in prose (pilot simulation, Loop 14).
      if (isObj(c.pricing) && c.pricing.fixed_amount !== undefined) {
        const fa = c.pricing.fixed_amount;
        req(c.pricing.model === "fixed",
          `${at} (${c.capability_id}): pricing.fixed_amount requires pricing.model "fixed"`);
        req(isObj(fa) && Number.isSafeInteger(fa.amount_minor) && fa.amount_minor >= 0 &&
            /^[A-Z]{3}$/.test(fa.currency ?? "") &&
            Object.keys(fa).every((k) => ["amount_minor","currency"].includes(k)),
          `${at} (${c.capability_id}): pricing.fixed_amount must be {amount_minor: non-negative integer, currency: "AAA"}`);
        if (isObj(fa) && c.pricing.currency !== undefined)
          req(fa.currency === c.pricing.currency,
            `${at} (${c.capability_id}): pricing.fixed_amount.currency must equal pricing.currency`);
      }
      if (Array.isArray(c.data_required)) for (const [j, d] of c.data_required.entries()) {
        if (!isObj(d)) { errs.push(`${at}.data_required[${j}] must be an object`); continue; }
        for (const k of Object.keys(d))
          if (!["field","purpose","required","retention_days"].includes(k))
            errs.push(`${at}.data_required[${j}]: unknown field ${k} is consent-bearing`);
      }
      if (c.scopes !== undefined) {
        req(Array.isArray(c.scopes), `${at}.scopes must be an array`);
        if (Array.isArray(c.scopes)) for (const [j, sc] of c.scopes.entries())
          errs.push(...scopeErrors(sc, `${at}.scopes[${j}]`));
      }
      if (isObj(c.extensions)) for (const k of Object.keys(c.extensions))
        if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(k))
          errs.push(`${at} (${c.capability_id}): extension key ${k} must be reverse-domain namespaced`);
      // Silent-commitment closure: approval_requirement "none" is only for
      // free, non-binding search/support with no required raw personal data
      // (user.pseudonymous_id identification excepted).
      if (c.approval_requirement === "none") {
        if (c.commitment?.binding_quote)
          errs.push(`${at} (${c.capability_id}): binding_quote requires user_approval or strong_approval`);
        if (!["search","support"].includes(c.action_type))
          errs.push(`${at} (${c.capability_id}): approval_requirement none only for search/support, not ${c.action_type}`);
        if (c.pricing?.model !== "free")
          errs.push(`${at} (${c.capability_id}): approval_requirement none requires pricing.model free`);
        if (Array.isArray(c.data_required) && c.data_required.some((d) => isObj(d) && d.required === true && d.field !== "user.pseudonymous_id"))
          errs.push(`${at} (${c.capability_id}): approval_requirement none cannot require raw personal data`);
      }
    }
  }
  // Discovery-level declarations the validator requires at L1
  // (graceful_gaps, scopes_supported, conversation_policy) must be
  // authorable in the manifest; previously they were silently dropped
  // as unknown top-level fields, so compiled discovery could never
  // pass L1 verbatim (pilot simulation, Loop 14). Validate the shapes
  // the compiler passes through; absent stays absent (never fabricated).
  if (m.graceful_gaps !== undefined) {
    const g = m.graceful_gaps;
    req(isObj(g) && Array.isArray(g.unsupported),
      "graceful_gaps.unsupported must be an array");
    if (isObj(g)) {
      for (const k of Object.keys(g))
        if (!["unsupported","feedback_endpoint","feedback_email","human_hours"].includes(k))
          errs.push(`graceful_gaps: unknown field ${k} is consent-bearing; refusing to pass it through`);
      if (g.feedback_endpoint !== undefined)
        req(isHttps(g.feedback_endpoint), "graceful_gaps.feedback_endpoint must be https");
      if (g.feedback_email !== undefined)
        req(typeof g.feedback_email === "string" && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(g.feedback_email),
          "graceful_gaps.feedback_email must be an email address");
      if (g.human_hours !== undefined)
        req(typeof g.human_hours === "string", "graceful_gaps.human_hours must be a string");
      if (Array.isArray(g.unsupported))
        for (const [i, u] of g.unsupported.entries()) {
          req(isObj(u) && typeof u.action === "string" && u.action && typeof u.alternative === "string" && u.alternative,
            `graceful_gaps.unsupported[${i}] needs action + alternative`);
          if (isObj(u)) {
            for (const k of Object.keys(u))
              if (!["action","reason","alternative"].includes(k))
                errs.push(`graceful_gaps.unsupported[${i}]: unknown field ${k} is consent-bearing; refusing to pass it through`);
            if (u.reason !== undefined) req(typeof u.reason === "string",
              `graceful_gaps.unsupported[${i}].reason must be a string`);
            // alternative is rendered to users as the human route; a
            // javascript:/data:/http: "alternative" is a phishing vector.
            if (typeof u.alternative === "string" && /^[a-z][a-z0-9+.-]*:/i.test(u.alternative))
              req(/^(https:|tel:|mailto:)/i.test(u.alternative),
                `graceful_gaps.unsupported[${i}].alternative scheme must be https/tel/mailto or plain text`);
          }
        }
    }
  }
  if (m.scopes_supported !== undefined) {
    req(Array.isArray(m.scopes_supported), "scopes_supported must be an array");
    if (Array.isArray(m.scopes_supported)) {
      const seen = new Map();
      for (const [i, sc] of m.scopes_supported.entries()) {
        errs.push(...scopeErrors(sc, `scopes_supported[${i}]`));
        if (isObj(sc) && typeof sc.id === "string") {
          // Duplicate ids with different hints let a business show the
          // benign hint to one reader and the real one to another.
          if (seen.has(sc.id) && JSON.stringify(pickScope(seen.get(sc.id))) !== JSON.stringify(pickScope(sc)))
            errs.push(`scopes_supported: duplicate scope id ${sc.id} with conflicting risk hints`);
          seen.set(sc.id, sc);
        }
      }
      // An explicit top-level hint must not understate the same scope
      // declared on a capability (capability semantics are hash-bound).
      if (Array.isArray(m.capabilities))
        for (const c of m.capabilities) if (isObj(c) && Array.isArray(c.scopes))
          for (const sc of c.scopes) if (isObj(sc) && seen.has(sc.id) &&
              JSON.stringify(pickScope(seen.get(sc.id))) !== JSON.stringify(pickScope(sc)))
            errs.push(`scopes_supported: ${sc.id} hints conflict with capability ${c.capability_id} scopes; refusing to understate`);
    }
  }
  if (m.conversation_policy !== undefined) {
    req(isObj(m.conversation_policy) &&
        typeof m.conversation_policy.ai_disclosure_required === "boolean" &&
        typeof m.conversation_policy.human_handoff_available === "boolean",
      "conversation_policy needs ai_disclosure_required + human_handoff_available booleans");
    if (isObj(m.conversation_policy))
      for (const k of Object.keys(m.conversation_policy))
        if (!["ai_disclosure_required","human_handoff_available"].includes(k))
          errs.push(`conversation_policy: unknown field ${k} is consent-bearing; refusing to pass it through`);
  }
  if (m.extensions_supported !== undefined) {
    req(Array.isArray(m.extensions_supported), "extensions_supported must be an array");
    if (Array.isArray(m.extensions_supported)) {
      const seen = new Set();
      for (const [i, e] of m.extensions_supported.entries()) {
        req(isObj(e) && typeof e.id === "string" && EXT_ID_RE.test(e.id) &&
            typeof e.version === "string" && e.version &&
            (e.required === undefined || typeof e.required === "boolean"),
          `extensions_supported[${i}] needs reverse-domain id + version (+ optional required boolean)`);
        if (isObj(e)) {
          for (const k of Object.keys(e))
            if (!["id","version","required"].includes(k))
              errs.push(`extensions_supported[${i}]: unknown field ${k} is consent-bearing; refusing to pass it through`);
          if (typeof e.id === "string") {
            req(!seen.has(e.id), `extensions_supported: duplicate extension id ${e.id}`);
            seen.add(e.id);
          }
        }
      }
    }
  }
  if (m.endpoints !== undefined) {
    req(isObj(m.endpoints), "endpoints must be an object");
    if (isObj(m.endpoints)) for (const [k, v] of Object.entries(m.endpoints))
      if (["capabilities","actions","connect","conversation","webhooks","keys","agent","mcp","openapi","oauth_issuer","tasks","browser_session","events","grants"].includes(k))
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

// --- canonical JSON + capability semantics hash (cycle 4) ------------------
// Canonical form per spec/CANONICALIZATION.md: sorted keys, no whitespace,
// safe integers only. Capability semantics were previously unsigned and
// unbound: the capabilities endpoint is not signed and discovery named only
// capability ids, so approval_requirement/pricing/data_required could change
// between discovery and quote with nothing to check against. The fix is a
// hash over the semantic projection below (descriptive/volatile fields —
// title, description, tags, examples, rate_limits, abuse_policy, sla, extensions — are
// excluded; everything price/consent/identity-bearing is included), carried
// in signed discovery, on each served capability, and inside the signed
// quote (so the approval's commitment_hash binds it transitively).
export const CAPABILITY_SEMANTIC_FIELDS = [
  "capability_id", "version", "action_type", "business", "input_schema",
  "output_schema", "pricing", "commitment", "approval_requirement",
  "data_required", "idempotency", "scopes", "vertical_profiles",
  "error_codes", "deprecated", "deprecation_date",
];
export function canonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value))
      throw new Error(`non-canonical number ${value} in capability semantics (use integer minor units / basis points / strings)`);
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (isObj(value))
    return "{" + Object.keys(value).filter((k) => value[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  throw new Error("value is not canonicalizable JSON");
}
export function capabilitySemantics(capability, businessRef) {
  const withBusiness = businessRef && capability.business === undefined
    ? { ...capability, business: businessRef } : capability;
  return pick(withBusiness, CAPABILITY_SEMANTIC_FIELDS);
}
export function capabilityHash(capability, businessRef) {
  return {
    algorithm: "sha-256",
    value: createHash("sha256")
      .update(canonicalJson(capabilitySemantics(capability, businessRef)), "utf8")
      .digest("hex"),
  };
}


// --- OpenAPI 3.1 wire API (cycle 4) ----------------------------------------
// Previously there were no wire API definitions for the core lifecycle:
// poppy.json advertised an openapi endpoint URL that nothing generated or
// served, and binding conformance rested on metadata hints peers may ignore
// (cycle-1 Spec #12). This generates the definition from the same manifest:
// core lifecycle paths exactly as the reference servers route them, plus one
// operation per capability. Approval semantics are never dropped: every
// transactable capability operation states that it returns a signed quote
// (not an execution), carries approval_requirement/binding_quote/
// capability_hash in x-merchant-agent-protocol, and points at approve -> execute. A capability
// operation must never be implemented as a silent commit.
const SCHEMA_BASE = "https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1";
const ERROR_CATEGORIES = ["validation", "consent", "payment", "capacity",
  "policy", "transient", "business_fault", "agent_fault"];
const componentName = (capabilityId) =>
  "Capability_" + capabilityId.replace(/[^a-zA-Z0-9]+/g, "_");

export function buildOpenApi(m, caps, { base, ep, displayName, capHashes }) {
  const json = (schema) => ({ "application/json": { schema } });
  const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
  const errorResponses = (statuses) => Object.fromEntries(statuses.map((s) => [
    String(s), { $ref: `#/components/responses/Error${s}` },
  ]));
  const approvalNote = (c) => c.approval_requirement === "none"
    ? "approval_requirement: none — free, non-binding, read/support only; this operation cannot commit the user, charge, or reserve."
    : `approval_requirement: ${c.approval_requirement}${c.approval_requirement === "strong_approval" ? " (approval_method must be biometric or passkey)" : ""}; ` +
      `binding_quote: ${c.commitment.binding_quote}. Returns a signed quote, NOT an execution: the user must approve the exact commitment_hash ` +
      "(POST /merchant-agent-protocol/actions/approve) and execution is a separate idempotent step (POST /merchant-agent-protocol/actions/execute). " +
      "Never treat a 200 from this operation as consent or as a completed transaction.";
  const capMeta = (c) => ({
    capability_id: c.capability_id, version: c.version, action_type: c.action_type,
    capability_hash: capHashes.get(c.capability_id),
    approval_requirement: c.approval_requirement,
    binding_quote: c.commitment.binding_quote,
    approval_binding: "commitment_hash",
    pricing_model: c.pricing.model,
    data_required: (c.data_required ?? []).map((d) => d.field),
    error_codes: c.error_codes ?? [],
    next_steps: c.approval_requirement === "none" ? []
      : ["POST /merchant-agent-protocol/actions/approve", "POST /merchant-agent-protocol/actions/execute"],
  });

  const schemas = {
    Discovery: { $ref: `${SCHEMA_BASE}/discovery.schema.json` },
    Capability: { $ref: `${SCHEMA_BASE}/capability.schema.json` },
    Quote: { $ref: `${SCHEMA_BASE}/quote.schema.json` },
    Approval: { $ref: `${SCHEMA_BASE}/approval.schema.json` },
    Receipt: { $ref: `${SCHEMA_BASE}/receipt.schema.json` },
    Grant: { $ref: `${SCHEMA_BASE}/grant.schema.json` },
    LifecycleEvent: { $ref: `${SCHEMA_BASE}/lifecycle-event.schema.json` },
    DisputeEvidence: { $ref: `${SCHEMA_BASE}/dispute-evidence.schema.json` },
    Error: { $ref: `${SCHEMA_BASE}/error.schema.json` },
    Hash: { $ref: `${SCHEMA_BASE}/common.schema.json#/$defs/hash` },
    Signature: { $ref: `${SCHEMA_BASE}/common.schema.json#/$defs/signature` },
    CapabilitiesResponse: {
      type: "object", additionalProperties: false, required: ["capabilities"],
      description: "Typed capabilities. Each capability_hash must equal the hash bound in signed discovery (capabilities[]) and in any quote for that capability; a mismatch means the semantics changed — refuse to transact.",
      properties: { capabilities: { type: "array", items: ref("Capability") } },
    },
    QuoteRequest: {
      type: "object", additionalProperties: false,
      required: ["capability_id", "parameters"],
      description: "Generic quote request. parameters must match the capability input_schema and contain only declared fields (data minimization); numbers must be canonical-safe (integers; fractions as minor units/basis points/strings).",
      properties: {
        capability_id: { type: "string", enum: caps.map((c) => c.capability_id) },
        parameters: { type: "object" },
        protocol_version: { type: "string", enum: ["0.1"] },
      },
      oneOf: caps.filter((c) => c.approval_requirement !== "none").map((c) => ({
        type: "object", additionalProperties: false,
        required: ["capability_id", "parameters"],
        properties: {
          capability_id: { const: c.capability_id },
          parameters: ref(`${componentName(c.capability_id)}Input`),
          protocol_version: { type: "string", enum: ["0.1"] },
        },
        "x-merchant-agent-protocol": capMeta(c),
      })),
    },
    ExecuteRequest: {
      type: "object", additionalProperties: false,
      required: ["quote_id", "approval_id", "idempotency_key"],
      description: "Idempotent execution of an approved quote. Same idempotency_key + same payload returns the original receipt; same key + different payload is merchant-agent-protocol.validation.idempotency_key_reuse (409). Approval is single-use and bound to commitment_hash; payment cap must exactly equal the quote cap.",
      properties: {
        quote_id: { type: "string", format: "uuid" },
        approval_id: { type: "string", format: "uuid" },
        idempotency_key: { type: "string", pattern: "^[!-~]{8,128}$" },
        protocol_version: { type: "string", enum: ["0.1"] },
      },
    },
    ReceiptOwnershipRequest: {
      type: "object", additionalProperties: false,
      required: ["receipt_id", "action", "requester", "nonce", "requested_at", "signature"],
      description: "Signed ownership request for cancel/dispute: requester must equal the receipt approval's approver, signed by the same agent key, fresh requested_at (±5 min), single-use nonce (idempotent cancel replay excepted). receipt_id alone is not a capability.",
      properties: {
        receipt_id: { type: "string", format: "uuid" },
        action: { type: "string", enum: ["cancel", "dispute"] },
        idempotency_key: { type: "string", pattern: "^[!-~]{8,128}$" },
        requester: {
          type: "object", additionalProperties: false,
          required: ["type", "pseudonymous_id", "platform"],
          properties: {
            type: { type: "string" }, pseudonymous_id: { type: "string" },
            platform: { type: "string" },
          },
        },
        nonce: { type: "string", minLength: 16, maxLength: 256 },
        requested_at: { type: "string", format: "date-time" },
        reason: { type: "string" },
        description: { type: "string", maxLength: 4000 },
        protocol_version: { type: "string", enum: ["0.1"] },
        extensions: { type: "object" },
        signature: ref("Signature"),
      },
    },
    StatusResponse: {
      type: "object", additionalProperties: false,
      required: ["receipt_id", "status", "lifecycle_events"],
      properties: {
        receipt_id: { type: "string", format: "uuid" },
        status: { type: "string" },
        outcome: { type: "object" },
        lifecycle_events: { type: "array", items: ref("LifecycleEvent") },
        last_sequence: { type: ["integer", "null"] },
      },
    },
    EventReplayResponse: {
      type: "object", required: ["events", "count", "has_more"],
      description: "Signed lifecycle-event envelopes in sequence order. Deduplicate on event_id; a detected retention gap means poll status, then resume replay.",
      properties: {
        events: { type: "array", items: ref("LifecycleEvent") },
        count: { type: "integer", minimum: 0 },
        has_more: { type: "boolean" },
        next_cursor: { type: ["string", "null"] },
        query: { type: "object" }, retention: { type: "object" },
        gap: { type: "object" },
        hash_chain_linked_within_page: { type: "boolean" },
        dedup: { type: "object" },
      },
    },
    SubscriptionRequest: {
      type: "object", additionalProperties: false,
      required: ["endpoint", "event_types", "scopes", "subscriber", "nonce", "requested_at", "signature"],
      description: "Signed event-subscription registration; the business challenges the endpoint before activation. scopes must include events.read. A grant-bound subscription stops when the grant is revoked. Freshness is the signed requested_at (required, ±5 minutes); signature.signed_at is advisory only (cycle 21).",
      properties: {
        endpoint: { type: "string", format: "uri", pattern: "^https://" },
        event_types: { type: "array", minItems: 1, uniqueItems: true, items: { type: "string" } },
        subject_filter: {
          type: "object", additionalProperties: false, required: ["receipt_ids"],
          properties: { receipt_ids: { type: "array", items: { type: "string" } } },
        },
        scopes: { type: "array", uniqueItems: true, items: { type: "string", enum: ["events.read", "receipts.read"] } },
        subscriber: {
          type: "object", additionalProperties: false,
          required: ["pseudonymous_id", "platform"],
          properties: { pseudonymous_id: { type: "string" }, platform: { type: "string" } },
        },
        expires_at: { type: "string", format: "date-time" },
        subscription_secret: { type: "string", minLength: 16, maxLength: 256 },
        grant_id: { type: "string" },
        nonce: { type: "string", minLength: 16, maxLength: 256 },
        requested_at: { type: "string", format: "date-time", description: "Signed-body freshness timestamp (required, ±5 minutes; cycle 21). signature.signed_at is advisory only." },
        protocol_version: { type: "string", enum: ["0.1"] },
        extensions: { type: "object" },
        signature: ref("Signature"),
      },
    },
    Subscription: {
      type: "object", required: ["subscription_id", "status", "endpoint", "expires_at"],
      properties: {
        subscription_id: { type: "string" }, status: { type: "string" },
        endpoint: { type: "string", format: "uri" },
        event_types: { type: "array", items: { type: "string" } },
        scopes: { type: "array", items: { type: "string" } },
        subject_filter: { type: ["object", "null"] },
        subscriber: { type: "object" },
        expires_at: { type: "string", format: "date-time" },
        signing_kid: { type: "string" },
        grant_id: { type: ["string", "null"] },
        management_token: { type: "string", description: "Returned exactly once at creation; bearer token for list/renew/delete. Never log it." },
      },
    },
    GrantRequest: {
      type: "object", additionalProperties: false,
      required: ["grantor", "business", "scopes", "purpose", "expires_at", "nonce", "requested_at", "consent", "signature"],
      description: "Signed standing-grant issuance with user-consent proof: consent.terms_hash binds the exact terms shown to the user. A grant bounds standing permission; it never replaces hash-bound per-transaction approval. Freshness is the signed requested_at (required, ±5 minutes); signature.signed_at is advisory only (cycle 21).",
      properties: {
        grantor: {
          type: "object", additionalProperties: false,
          required: ["pseudonymous_id", "platform"],
          properties: { pseudonymous_id: { type: "string" }, platform: { type: "string" } },
        },
        business: {
          type: "object", additionalProperties: false, required: ["domain"],
          properties: { domain: { type: "string" }, legal_name: { type: "string" } },
        },
        scopes: { type: "array", minItems: 1, uniqueItems: true, items: { type: "string" } },
        capability_ids: { type: "array", uniqueItems: true, items: { type: "string" } },
        data_fields: { type: "array", uniqueItems: true, items: { type: "string" } },
        spending_cap: { type: ["object", "null"] },
        purpose: { type: "string", minLength: 1, maxLength: 2000 },
        expires_at: { type: "string", format: "date-time" },
        consent: { $ref: `${SCHEMA_BASE}/common.schema.json#/$defs/grant_consent` },
        signer: { $ref: `${SCHEMA_BASE}/common.schema.json#/$defs/signer_authority` },
        nonce: { type: "string", minLength: 16, maxLength: 256 },
        requested_at: { type: "string", format: "date-time", description: "Signed-body freshness timestamp (required, ±5 minutes; cycle 21). signature.signed_at is advisory only." },
        protocol_version: { type: "string", enum: ["0.1"] },
        extensions: { type: "object" },
        signature: ref("Signature"),
      },
    },
    GrantIssued: {
      type: "object", additionalProperties: false, required: ["grant"],
      properties: {
        grant: ref("Grant"),
        management_token: { type: "string", description: "Returned exactly once; bearer token for list/audit/revoke. Never log it." },
      },
    },
  };
  for (const c of caps) {
    schemas[`${componentName(c.capability_id)}Input`] = c.input_schema;
    schemas[`${componentName(c.capability_id)}Output`] = c.output_schema;
  }

  const paths = {
    "/.well-known/merchant-agent-protocol.json": { get: {
      operationId: "getDiscovery", tags: ["discovery"],
      summary: "Signed discovery document",
      description: "Identity, signing keys, endpoints, policies, and capabilities[] with capability_hash for every capability. Verify the signature against signing_keys before trusting any endpoint or hash in it.",
      responses: { "200": { description: "Signed discovery", content: json(ref("Discovery")) },
        ...errorResponses([404, 500]) },
    } },
    "/merchant-agent-protocol/capabilities": { get: {
      operationId: "listCapabilities", tags: ["discovery"],
      summary: "Typed capabilities with input/output schemas and approval semantics",
      responses: { "200": { description: "Capabilities", content: json(ref("CapabilitiesResponse")) },
        ...errorResponses([500]) },
    } },
    "/merchant-agent-protocol/actions/quote": { post: {
      operationId: "requestQuote", tags: ["lifecycle"],
      summary: "Request a signed, binding quote",
      description: "Returns a signed Quote carrying protocol_version, capability_version, and capability_hash (bound by commitment_hash). A quote is a commitment offer, not consent and not an execution. approval_requirement none quotes are free/non-binding and cannot be approved or executed.",
      requestBody: { required: true, content: json(ref("QuoteRequest")) },
      responses: { "200": { description: "Signed binding quote", content: json(ref("Quote")) },
        ...errorResponses([400, 403, 404, 409, 422, 429, 500]) },
    } },
    "/merchant-agent-protocol/actions/approve": { post: {
      operationId: "approveQuote", tags: ["lifecycle"],
      summary: "Record user approval bound to the exact commitment_hash",
      description: "Body is the signed Approval document. Approval is single-use, scoped (capability, data fields, max_amount exactly equal to the quote payment cap, expiry), and cannot be reused for a different payload. strong_approval quotes require approval_method biometric or passkey. A rejected approval does not burn the quote.",
      requestBody: { required: true, content: json(ref("Approval")) },
      responses: { "200": { description: "Recorded approval, returned as signed", content: json(ref("Approval")) },
        ...errorResponses([400, 403, 404, 409, 410, 422, 500]) },
    } },
    "/merchant-agent-protocol/actions/execute": { post: {
      operationId: "executeQuote", tags: ["lifecycle"],
      summary: "Execute an approved quote idempotently; returns the signed receipt",
      description: "There is no execute-without-approval path. Under authenticated reads (discovery policies.authenticated_reads), fresh execute and idempotent replay require the signed execute owner proof (Merchant-Agent-Protocol-Read-* headers, TRUST-AND-IDENTITY 4.5); quote+approval ids alone neither trigger nor disclose. Unknown outcome is a first-class state: query status rather than retrying blindly with a new key.",
      parameters: [{ $ref: "#/components/parameters/ReadSignature" }],
      requestBody: { required: true, content: json(ref("ExecuteRequest")) },
      responses: {
        "201": { description: "Executed; signed receipt", content: json(ref("Receipt")) },
        "200": { description: "Idempotent replay; original signed receipt", content: json(ref("Receipt")) },
        ...errorResponses([400, 403, 404, 409, 410, 422, 429, 500]),
      },
    } },
    "/merchant-agent-protocol/actions/receipts/{receipt_id}": { get: {
      operationId: "getReceipt", tags: ["lifecycle"],
      summary: "Signed receipt by id",
      description: "receipt_id is an identifier, not a capability. Responses are no-store/no-referrer; businesses may require authenticated reads (Merchant-Agent-Protocol-Read-* signed headers, advertised in discovery policies.authenticated_reads).",
      parameters: [{ $ref: "#/components/parameters/ReceiptId" },
        { $ref: "#/components/parameters/ReadSignature" }],
      responses: { "200": { description: "Signed receipt", content: json(ref("Receipt")) },
        ...errorResponses([401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/actions/status/{receipt_id}": { get: {
      operationId: "getStatus", tags: ["lifecycle"],
      summary: "Follow-up status and signed lifecycle events for a receipt",
      parameters: [{ $ref: "#/components/parameters/ReceiptId" },
        { $ref: "#/components/parameters/ReadSignature" }],
      responses: { "200": { description: "Status + events", content: json(ref("StatusResponse")) },
        ...errorResponses([401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/actions/cancel": { post: {
      operationId: "cancelReceipt", tags: ["lifecycle"],
      summary: "Idempotent cancellation with signed ownership request",
      description: "Returns a signed cancellation receipt. Cancelling a cancellation receipt is refused; cancel the original.",
      requestBody: { required: true, content: json(ref("ReceiptOwnershipRequest")) },
      responses: {
        "201": { description: "Cancellation receipt", content: json(ref("Receipt")) },
        "200": { description: "Idempotent replay; existing cancellation receipt", content: json(ref("Receipt")) },
        ...errorResponses([400, 403, 404, 409, 500]),
      },
    } },
    "/merchant-agent-protocol/actions/dispute": { post: {
      operationId: "disputeReceipt", tags: ["lifecycle"],
      summary: "Open a dispute; returns the signed evidence bundle",
      requestBody: { required: true, content: json(ref("ReceiptOwnershipRequest")) },
      responses: { "201": { description: "Dispute evidence bundle", content: json(ref("DisputeEvidence")) },
        ...errorResponses([400, 403, 404, 409, 500]) },
    } },
    "/merchant-agent-protocol/events": { get: {
      operationId: "replayEvents", tags: ["events"],
      summary: "Replay signed lifecycle events (subject-scoped or since)",
      description: "Cross-subject since replay requires the events.read scope credential; receipt/quote subject replay under authenticated reads requires the signed owner proof (Merchant-Agent-Protocol-Read-* headers; unapproved quotes also present Read-Public-Key/Read-Algorithm). Events are hash-chained per subject.",
      parameters: [
        { $ref: "#/components/parameters/ReadSignature" },
        { name: "subject", in: "query", schema: { type: "string", pattern: "^(receipt|quote|subscription|grant):.+$|^business$" } },
        { name: "since", in: "query", schema: { type: "string", format: "date-time" } },
        { name: "after_sequence", in: "query", schema: { type: "integer" } },
        { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 500, default: 100 } },
        { name: "cursor", in: "query", schema: { type: "string" } },
      ],
      responses: { "200": { description: "Event page", content: json(ref("EventReplayResponse")) },
        ...errorResponses([400, 401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/events/subscriptions": {
      post: {
        operationId: "createSubscription", tags: ["events"],
        summary: "Register a signed event subscription (endpoint challenge before activation)",
        requestBody: { required: true, content: json(ref("SubscriptionRequest")) },
        responses: { "201": { description: "Active subscription + one-time management token", content: json(ref("Subscription")) },
          ...errorResponses([400, 403, 409, 422, 500]) },
      },
      get: {
        operationId: "listSubscriptions", tags: ["events"],
        summary: "List subscriptions for a subscriber (management-token bearer)",
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: "subscriber_id", in: "query", required: true, schema: { type: "string" } },
          { name: "platform", in: "query", required: true, schema: { type: "string" } },
        ],
        responses: { "200": { description: "Subscriptions", content: json({
          type: "object", required: ["subscriptions"],
          properties: { subscriptions: { type: "array", items: ref("Subscription") } } }) },
          ...errorResponses([400, 401, 403, 500]) },
      },
    },
    "/merchant-agent-protocol/events/subscriptions/{subscription_id}/renew": { post: {
      operationId: "renewSubscription", tags: ["events"],
      summary: "Renew a subscription (re-challenge; management-token bearer)",
      security: [{ bearerAuth: [] }],
      parameters: [{ name: "subscription_id", in: "path", required: true, schema: { type: "string" } }],
      requestBody: { content: json({ type: "object", additionalProperties: false,
        properties: { expires_at: { type: "string", format: "date-time" } } }) },
      responses: { "200": { description: "Renewed subscription", content: json(ref("Subscription")) },
        ...errorResponses([400, 401, 403, 404, 422, 500]) },
    } },
    "/merchant-agent-protocol/events/subscriptions/{subscription_id}": { delete: {
      operationId: "deleteSubscription", tags: ["events"],
      summary: "Delete a subscription (management-token bearer)",
      security: [{ bearerAuth: [] }],
      parameters: [{ name: "subscription_id", in: "path", required: true, schema: { type: "string" } }],
      responses: { "200": { description: "Deleted", content: json({
        type: "object", required: ["subscription_id", "status"],
        properties: { subscription_id: { type: "string" }, status: { const: "deleted" } } }) },
        ...errorResponses([401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/grants": {
      post: {
        operationId: "issueGrant", tags: ["grants"],
        summary: "Issue a scoped, expiring standing grant with consent proof",
        requestBody: { required: true, content: json(ref("GrantRequest")) },
        responses: { "201": { description: "Signed grant + one-time management token", content: json(ref("GrantIssued")) },
          ...errorResponses([400, 403, 409, 422, 500]) },
      },
      get: {
        operationId: "listGrants", tags: ["grants"],
        summary: "List grants for a grantor (management-token bearer)",
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: "grantor_id", in: "query", required: true, schema: { type: "string" } },
          { name: "platform", in: "query", required: true, schema: { type: "string" } },
        ],
        responses: { "200": { description: "Signed grants", content: json({
          type: "object", required: ["grants"],
          properties: { grants: { type: "array", items: ref("Grant") } } }) },
          ...errorResponses([400, 401, 403, 500]) },
      },
    },
    "/merchant-agent-protocol/grants/{grant_id}/audit": { get: {
      operationId: "getGrantAudit", tags: ["grants"],
      summary: "Grant audit log (management-token bearer)",
      security: [{ bearerAuth: [] }],
      parameters: [{ name: "grant_id", in: "path", required: true, schema: { type: "string" } }],
      responses: { "200": { description: "Audit entries", content: json({
        type: "object", required: ["grant_id", "audit"],
        properties: { grant_id: { type: "string" }, audit: { type: "array", items: { type: "object" } } } }) },
        ...errorResponses([401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/grants/{grant_id}/revoke": { post: {
      operationId: "revokeGrant", tags: ["grants"],
      summary: "Revoke a grant and run the revocation cascade (management-token bearer)",
      description: "Cascade stops bound subscriptions, invalidates pending approvals, voids uncaptured payment authorizations, and records signed events + audit entries. Idempotent: replay returns the recorded cascade.",
      security: [{ bearerAuth: [] }],
      parameters: [{ name: "grant_id", in: "path", required: true, schema: { type: "string" } }],
      requestBody: { content: json({ type: "object", additionalProperties: false,
        properties: { reason: { type: ["string", "null"], maxLength: 512 } } }) },
      responses: { "200": { description: "Revoked grant + cascade + audit", content: json({
        type: "object", required: ["grant", "cascade", "audit"],
        properties: { grant: ref("Grant"), cascade: { type: "object" },
          audit: { type: "array", items: { type: "object" } } } }) },
        ...errorResponses([400, 401, 403, 404, 500]) },
    } },
    "/merchant-agent-protocol/grants/{grant_id}": { delete: {
      operationId: "deleteGrant", tags: ["grants"],
      summary: "Revoke a grant (DELETE form of /revoke; management-token bearer)",
      security: [{ bearerAuth: [] }],
      parameters: [{ name: "grant_id", in: "path", required: true, schema: { type: "string" } }],
      responses: { "200": { description: "Revoked grant + cascade + audit", content: json({
        type: "object", required: ["grant", "cascade", "audit"],
        properties: { grant: ref("Grant"), cascade: { type: "object" },
          audit: { type: "array", items: { type: "object" } } } }) },
        ...errorResponses([401, 403, 404, 500]) },
    } },
  };

  // One operation per capability. Transactable capabilities quote; none
  // capabilities invoke directly and return their output schema.
  for (const c of caps) {
    const transactable = c.approval_requirement !== "none";
    paths[`/merchant-agent-protocol/capabilities/${c.capability_id}`] = { post: {
      operationId: `${transactable ? "quote" : "invoke"}_${c.capability_id.replace(/[^a-zA-Z0-9]+/g, "_")}`,
      tags: ["capabilities", c.action_type],
      summary: c.title,
      description: `${c.description ?? c.title}\n\n${approvalNote(c)}`,
      deprecated: c.deprecated === true,
      "x-merchant-agent-protocol": capMeta(c),
      requestBody: { required: true, content: json({
        type: "object", additionalProperties: false, required: ["parameters"],
        properties: {
          parameters: ref(`${componentName(c.capability_id)}Input`),
          protocol_version: { type: "string", enum: ["0.1"] },
        },
      }) },
      responses: {
        "200": transactable
          ? { description: "Signed binding quote — approve commitment_hash, then execute", content: json(ref("Quote")) }
          : { description: c.title, content: json(ref(`${componentName(c.capability_id)}Output`)) },
        ...errorResponses([400, 403, 404, 409, 422, 429, 500]),
      },
    } };
  }

  return {
    openapi: "3.1.0",
    info: {
      title: `${displayName} — Merchant Agent Protocol API`,
      version: "0.1",
      description:
        "Wire API generated from the capability manifest (one manifest, many bindings). " +
        "Lifecycle: discover -> quote -> approve (hash-bound) -> execute (idempotent) -> receipt -> status/cancel/dispute, " +
        "with signed lifecycle events, subscriptions, and standing grants. Approval semantics are part of the wire contract: " +
        "no operation in this document commits the user without approval of the exact commitment_hash, and approval_requirement " +
        "none is only for free non-binding search/support. Signed instances carry protocol_version; quotes and discovery bind " +
        "capability_hash. Errors use the Merchant Agent Protocol taxonomy (see x-merchant-agent-protocol-error-taxonomy), never bare HTTP status alone.",
      "x-merchant-agent-protocol-approval-semantics": {
        binding: "commitment_hash",
        approval_single_use: true,
        execute_without_approval: false,
        strong_approval_methods: ["biometric", "passkey"],
        cap_rule: "quote payment.amount_cap == approval scope.max_amount == payment authorization amount_cap, exactly, same currency",
        none_rule: "approval_requirement none only for free, non-binding search/support with no required raw personal data; such quotes cannot be approved or executed",
      },
      "x-merchant-agent-protocol-error-taxonomy": {
        code_pattern: "^merchant-agent-protocol\\.(validation|consent|payment|capacity|policy|transient|business_fault|agent_fault)\\.[a-z_]+$",
        categories: ERROR_CATEGORIES,
        retryable_categories: ["transient", "capacity"],
        description: "Every error body matches schemas/error.schema.json: {code, category, message, retryable, occurred_at, http_status?, field_errors?, correlation_id?}. Unknown codes within a known category must be treated as that category, not crashed on (must-ignore).",
      },
      "x-merchant-agent-protocol-capabilities": caps.map(capMeta),
    },
    servers: [{ url: base, description: `${displayName} Merchant Agent Protocol endpoints` }],
    externalDocs: { description: "Signed Merchant Agent Protocol discovery document", url: `${base}/.well-known/merchant-agent-protocol.json` },
    tags: [
      { name: "discovery" }, { name: "lifecycle" }, { name: "capabilities" },
      { name: "events" }, { name: "grants" },
    ],
    paths,
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer",
          description: "Management token issued once at grant/subscription creation, or the events.read bearer for cross-subject replay. Never send cross-origin." },
      },
      parameters: {
        ReceiptId: { name: "receipt_id", in: "path", required: true,
          schema: { type: "string", format: "uuid" } },
        ReadSignature: { name: "Merchant-Agent-Protocol-Read-Signature", in: "header", required: false,
          description: "Authenticated reads (when discovery policies.authenticated_reads): signature by the approval agent key over canonical {action, subject fields, requester, nonce, requested_at} (receipt.read/status.read/events.read/execute), with Merchant-Agent-Protocol-Read-* companion headers (plus Read-Public-Key/Read-Algorithm for unapproved-quote replay). IDs alone are not capabilities in that posture.",
          schema: { type: "string" } },
        ProtocolVersion: { name: "Merchant-Agent-Protocol-Protocol-Version", in: "header", required: false,
          description: "Negotiated protocol version; servers echo it on every response. No mutual version -> merchant-agent-protocol.validation.unsupported_version.",
          schema: { type: "string", enum: ["0.1"] } },
        Extensions: { name: "Merchant-Agent-Protocol-Extensions", in: "header", required: false,
          description: "Extension negotiation: unknown optional extensions are ignored; unknown required (;required) extensions are refused merchant-agent-protocol.validation.unsupported_extension, never silently downgraded.",
          schema: { type: "string" } },
      },
      responses: Object.fromEntries([400, 401, 403, 404, 409, 410, 422, 429, 500].map((s) => [
        `Error${s}`, {
          description: `Merchant Agent Protocol taxonomy error (HTTP ${s}); body code is merchant-agent-protocol.<category>.<name>`,
          content: json(ref("Error")),
        },
      ])),
      schemas,
    },
  };
}

export function compileManifest(m) {
  const errors = validateManifest(m);
  if (errors.length) throw new Error("invalid manifest:\n  - " + errors.join("\n  - "));
  const domain = m.business.domain;
  const base = (m.base_url ?? `https://${domain}`).replace(/\/$/, "");
  const ep = {
    capabilities: `${base}/merchant-agent-protocol/capabilities`, actions: `${base}/merchant-agent-protocol/actions`,
    connect: `${base}/merchant-agent-protocol/connect`, conversation: `${base}/merchant-agent-protocol/conversation`,
    webhooks: `${base}/merchant-agent-protocol/webhooks`, keys: `${base}/.well-known/merchant-agent-protocol-keys.json`,
    agent: `${base}/agent`, mcp: `${base}/mcp`, openapi: `${base}/merchant-agent-protocol/openapi.json`,
    oauth_issuer: `${base}/oauth`, tasks: `${base}/poppy/tasks`,
    browser_session: `${base}/poppy/browser-session`,
    events: `${base}/merchant-agent-protocol/events`, grants: `${base}/merchant-agent-protocol/grants`,
    ...pick(m.endpoints ?? {}, ["capabilities","actions","connect","conversation","webhooks","keys","agent","mcp","openapi","oauth_issuer","tasks","browser_session","events","grants"]),
  };
  const caps = [...m.capabilities].sort((a, b) => a.capability_id.localeCompare(b.capability_id));
  const actionTypes = ACTION_TYPES.filter((t) => caps.some((c) => c.action_type === t));
  const profiles = uniqSorted([...(m.vertical_profiles ?? []), ...caps.flatMap((c) => c.vertical_profiles ?? [])]);
  const displayName = m.business.display_name ?? m.business.legal_name;
  const activeKey = m.signing_keys.find((k) => k.status === "active");
  const bindings = isObj(m.bindings) ? m.bindings : {};
  const businessRef = { domain, legal_name: m.business.legal_name };
  // Capability semantics hashes, bound into signed discovery below and into
  // every quote the business issues for that capability (cycle 4).
  const capHashes = new Map(caps.map((c) => [c.capability_id, capabilityHash(c, businessRef)]));

  // Merchant Agent Protocol discovery: only schema-known fields survive (must-ignore the rest).
  const businessAgent = {
    merchant_agent_protocol_version: "0.1", protocol_versions: ["0.1"],
    ...(m.environment ? { environment: m.environment } : {}),
    business: pick(m.business, ["legal_name","display_name","domain","identifiers","service_areas"]),
    signing_keys: m.signing_keys.map((k) => pick(k, ["key_id","algorithm","public_key","use","status","valid_from","valid_until","revoked_at","revocation_reason"])),
    endpoints: pick(ep, ["connect","capabilities","actions","conversation","webhooks","keys","events","grants","openapi"]),
    capabilities: caps.map((c) => ({
      capability_id: c.capability_id, version: c.version,
      capability_hash: capHashes.get(c.capability_id),
    })),
    supported_action_types: actionTypes,
    ...(profiles.length ? { vertical_profiles: profiles } : {}),
    conformance_level: m.conformance_level,
    policies: {
      ...pick(m.policies, ["data_use_url","agent_conduct_url","terms_url","retention_days"]),
      ...(isObj(m.policies.rate_limits) ? { rate_limits: pick(m.policies.rate_limits, ["requests_per_minute","burst"]) } : {}),
      ...(isObj(m.policies.abuse_policy) ? { abuse_policy: pick(m.policies.abuse_policy,
        ["signed_quote_requests","unsigned_live_holds_per_ip","signed_live_holds_per_agent",
         "unsigned_hold_ttl_seconds","signed_hold_ttl_seconds","unsigned_global_hold_percent",
         "contention_adaptive","hold_weighting","proof_of_intent","holds_concurrent_per_user"]) } : {}),
    },
    ...(Array.isArray(m.verification_claims) && m.verification_claims.length
      ? { verification_claims: m.verification_claims.map((c) => pick(c, ["claim","issuer","subject","evidence_url","issued_at","expires_at","details","issuer_signature"])) } : {}),
    human_fallback: pick(m.human_fallback, ["url","support_email","support_phone"]),
    // L1 discovery declarations, authored in the manifest and passed
    // through (never fabricated). scopes_supported falls back to the
    // union of capability scopes so a partner who declared scopes per
    // capability does not have to repeat them at top level.
    // Whitelist-picked, never verbatim: validateManifest rejects
    // unknown nested fields, and emission copies only schema fields,
    // so nothing else in the manifest can ride into signed discovery.
    ...(isObj(m.graceful_gaps) ? { graceful_gaps: {
      unsupported: m.graceful_gaps.unsupported.map((u) => pick(u, ["action","reason","alternative"])),
      ...pick(m.graceful_gaps, ["feedback_endpoint","feedback_email","human_hours"]),
    } } : {}),
    ...(() => {
      const declared = Array.isArray(m.scopes_supported) && m.scopes_supported.length
        ? m.scopes_supported
        : [...new Map(caps.flatMap((c) => c.scopes ?? []).map((s) => [s.id, s])).values()];
      const scopes = [...new Map(declared.map((s) => [s.id, pickScope(s)])).values()]
        .sort((a, b) => a.id.localeCompare(b.id));
      return scopes.length ? { scopes_supported: scopes } : {};
    })(),
    ...(Array.isArray(m.extensions_supported)
      ? { extensions_supported: m.extensions_supported.map((e) => pick(e, ["id","version","required"])) } : {}),
    ...(isObj(m.conversation_policy)
      ? { conversation_policy: pick(m.conversation_policy, ["ai_disclosure_required","human_handoff_available"]) } : {}),
    updated_at: m.updated_at,
    signature: m.discovery_signature ?? {
      algorithm: activeKey.algorithm, key_id: activeKey.key_id,
      value: "UNSIGNED-compile-then-sign-before-publishing", signed_at: m.updated_at,
    },
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.manifest": {
        compiled_from: "capability-manifest/0.1",
        capabilities: caps.map((c) => c.capability_id),
        bindings: ["merchant-agent-protocol","pap","a2a","mcp","openapi","ucp"],
      },
      ...(isObj(m.extensions) ? m.extensions : {}),
    },
  };

  // PAP poppy.json, following adapters/pap/poppy.example.json.
  // Shape verified against the upstream kit validator offline
  // 2026-12-20, 8 pass / 0 fail (docs/CONFORMANCE-BY-BINDING.md §2): agent.protocols
  // entries are {type, endpoint, description} objects, apis entries carry
  // a description, and each extension is a list of {version: string, ...}
  // entries. supported_versions is omitted: it maps *other* versions to
  // that version's document on this same host, not to the spec.
  const papScopes = uniqSorted(bindings.pap?.oauth_scopes ?? []);
  const papScopeDetails = bindings.pap?.oauth_scope_details ?? {};
  const poppy = {
    protocol_version: "1.0",
    organization: { name: displayName, domain, ...(m.business.logo_uri ? { logo_uri: m.business.logo_uri } : {}) },
    agent: { protocols: [{
      type: "poppy", endpoint: ep.agent,
      description: m.business.description ?? `${displayName} Merchant Agent Protocol: ${caps.map((c) => c.title).join("; ")}`,
    }] },
    apis: [
      { type: "openapi", url: ep.openapi, description: `${displayName} structured actions (Merchant Agent Protocol capabilities) as OpenAPI` },
      { type: "mcp", url: ep.mcp, description: `${displayName} structured actions (Merchant Agent Protocol capabilities) as MCP tools` },
    ],
    auth: {
      issuer: ep.oauth_issuer,
      // PAP 1.0 spec 3.1: scope descriptions + hints (most consequential
      // operation per scope), from bindings.pap.oauth_scope_details.
      ...(papScopes.length ? {
        scopes: Object.fromEntries(papScopes.map((sc) =>
          [sc, papScopeDetails[sc]?.description ?? sc])),
        ...(papScopes.some((sc) => papScopeDetails[sc]) ? {
          scope_hints: Object.fromEntries(papScopes
            .filter((sc) => papScopeDetails[sc])
            .map((sc) => [sc, {
              changes: papScopeDetails[sc].changes,
              personal_data: papScopeDetails[sc].personal_data,
            }])),
        } : {}),
      } : {}),
    },
    tasks: { endpoint: ep.tasks },
    web: { browser_session_endpoint: ep.browser_session },
    extensions: {
      operations: [{ version: "3" }],
      "jingyao1991.github.io/merchant-agent-protocol": [{
        version: "1",
        endpoint: `${base}/.well-known/merchant-agent-protocol.json`,
        merchant_agent_protocol_versions: ["0.1"],
        discovery_url: `${base}/.well-known/merchant-agent-protocol.json`,
        endpoints: { capabilities: ep.capabilities, actions: ep.actions },
        capabilities: caps.map((c) => c.capability_id),
        supported_action_types: actionTypes,
        ...(profiles.length ? { vertical_profiles: profiles } : {}),
        conformance_level: m.conformance_level,
        approval: { binding: "commitment_hash", operations_mapping: true },
        session: {
          guest_allowed: bindings.pap?.guest_allowed ?? true,
          oauth_scopes: papScopes,
          pap_session_required: true,
        },
      }],
    },
  };

  // A2A agent card: capabilities become skills. Approval/commitment semantics
  // have no A2A equivalent, so they ride in skill metadata, never silently dropped.
  const agentCard = {
    protocolVersion: "0.3.0",
    name: displayName,
    description: m.business.description ?? `${displayName} Merchant Agent Protocol`,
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
        "io.github.jingyao1991.merchant-agent-protocol": {
          action_type: c.action_type, version: c.version,
          binding_quote: c.commitment.binding_quote,
          approval_requirement: c.approval_requirement,
          approval_binding: "commitment_hash",
          capability_hash: capHashes.get(c.capability_id),
          discovery_url: `${base}/.well-known/merchant-agent-protocol.json`,
        },
      },
    })),
    securitySchemes: { oauth2: { type: "oauth2", flows: { authorizationCode: {
      authorizationUrl: `${ep.oauth_issuer}/authorize`, tokenUrl: `${ep.oauth_issuer}/token`,
      scopes: Object.fromEntries(papScopes.map((s) => [s, papScopeDetails[s]?.description ?? s])),
    } } } },
    supportsAuthenticatedExtendedCard: false,
  };

  // MCP tool list. Tool names are namespaced; annotations are hints only —
  // approval_requirement is carried in the description + _meta, because an
  // MCP host must still gate transactable tools behind real user approval.
  const prefix = bindings.mcp?.tool_name_prefix ?? "merchant_agent_protocol";
  const mcpTools = {
    tools: caps.map((c) => ({
      name: `${prefix}_${c.capability_id.replace(/[.-]/g, "_")}`,
      title: c.title,
      description: `${c.description ?? c.title} [Merchant Agent Protocol ${c.action_type}; approval: ${c.approval_requirement}` +
        `${c.commitment.binding_quote ? "; binding quote, approval binds to commitment_hash" : ""}]`,
      inputSchema: c.input_schema,
      outputSchema: c.output_schema,
      annotations: {
        readOnlyHint: ["search","support"].includes(c.action_type) && c.approval_requirement === "none",
        destructiveHint: ["cancel","modify","return"].includes(c.action_type),
        idempotentHint: c.idempotency.required === true,
        openWorldHint: true,
      },
      _meta: { "io.github.jingyao1991.merchant-agent-protocol": {
        capability_id: c.capability_id, version: c.version, action_type: c.action_type,
        capability_hash: capHashes.get(c.capability_id),
        approval_requirement: c.approval_requirement, binding_quote: c.commitment.binding_quote,
        endpoints: { capabilities: ep.capabilities, actions: ep.actions },
      } },
    })),
  };

  // UCP profile stub: advertises the business + checkout handoff and points
  // back at Merchant Agent Protocol for lifecycle. Deliberately a stub — UCP checkout semantics
  // are UCP's to define; Merchant Agent Protocol does not fork them (docs/MANIFEST.md).
  const transactable = caps.filter((c) => ["order","pay","reserve"].includes(c.action_type));
  const ucpEnabled = bindings.ucp?.enabled ?? transactable.length > 0;
  const currencies = uniqSorted(bindings.ucp?.currencies ?? caps.map((c) => c.pricing.currency).filter(Boolean));
  const ucpProfile = {
    _comment: "UCP profile STUB generated from a Merchant Agent Protocol capability manifest. Verify field names against the current UCP spec before publishing; checkout remains UCP/ACP's system of record, Merchant Agent Protocol carries quote/approval/receipt lifecycle. Remove _comment in production.",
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
      "io.github.jingyao1991.merchant-agent-protocol": {
        discovery_url: `${base}/.well-known/merchant-agent-protocol.json`,
        conformance_level: m.conformance_level,
        lifecycle: "quote-approve-execute-receipt",
        capabilities: caps.map((c) => c.capability_id),
      },
    },
  };

  const openapi = buildOpenApi(m, caps, { base, ep, displayName, capHashes });

  return {
    "merchant-agent-protocol.json": businessAgent,
    "openapi.json": openapi,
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
    console.log("note: merchant-agent-protocol.json carries an UNSIGNED placeholder signature — sign it with the active key before publishing.");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exit(main(process.argv.slice(2)));
