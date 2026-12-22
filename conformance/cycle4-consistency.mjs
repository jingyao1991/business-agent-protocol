#!/usr/bin/env node
// Cycle-4 consistency rules (docs/reviews/cycle-4.md, track B):
// (1) tier/level namespace: L1-L4 = conformance only, T0-T4 =
//     attestation only, one canonical ladder each across spec/docs/
//     schemas/discovery; tier never self-declared in discovery.
// (2) event envelope: spec == schema == emitted events; signature
//     REQUIRED; sequence global per business from 0, subject order =
//     subsequence + previous_event_hash chain.
// (3) revocation timelines: one normative table
//     (GRANTS-AND-REVOCATION.md §5.1), other docs point at it.
// Static cross-surface checks + live checks against reference, seller,
// and gateway: emitted events validate against
// schemas/lifecycle-event.schema.json, signatures verify, discovery
// tier/level values are canonical. Zero dependencies.
import { spawn } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let pass = 0, fail = 0;
const check = (name, ok, detail = "") => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  (" + detail + ")" : ""}`); };
const read = (p) => readFileSync(join(root, p), "utf8");
const readJson = (p) => JSON.parse(read(p));
const canonical = (v) => Array.isArray(v) ? `[${v.map(canonical).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
  : JSON.stringify(v);
const sha256Hex = (v) => createHash("sha256").update(canonical(v), "utf8").digest("hex");

// --- Minimal JSON-Schema subset validator (enough for Merchant Agent Protocol schemas) ---
const schemaStore = {};
for (const name of ["common", "discovery", "manifest", "lifecycle-event"]) {
  const doc = readJson(`schemas/${name}.schema.json`);
  if (doc.$id) schemaStore[doc.$id] = doc;
}
function resolveRef(ref, base) {
  const [uri, frag] = ref.split("#");
  const doc = uri ? schemaStore[uri] : base;
  if (!doc) return null;
  let node = doc;
  for (const part of (frag ?? "").split("/").filter(Boolean)) {
    node = node?.[part.replace(/~1/g, "/").replace(/~0/g, "~")];
  }
  return node ?? null;
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validate(schema, value, base, path = "$", errors = []) {
  if (!schema || typeof schema !== "object") return errors;
  if (schema.$ref) {
    const target = resolveRef(schema.$ref, base);
    if (!target) { errors.push(`${path}: unresolvable $ref ${schema.$ref}`); return errors; }
    const { $ref, ...rest } = schema;
    validate(target, value, schemaStore[schema.$ref.split("#")[0]] ?? base, path, errors);
    if (Object.keys(rest).length) validate(rest, value, base, path, errors);
    return errors;
  }
  if (schema.anyOf && !schema.anyOf.some((s) => validate(s, value, base, path, []).length === 0))
    errors.push(`${path}: no anyOf branch matches`);
  if (schema.oneOf && schema.oneOf.filter((s) => validate(s, value, base, path, []).length === 0).length !== 1)
    errors.push(`${path}: oneOf must match exactly one branch`);
  if (schema.allOf) for (const s of schema.allOf) validate(s, value, base, path, errors);
  if (schema.not && validate(schema.not, value, base, path, []).length === 0)
    errors.push(`${path}: matches forbidden schema`);
  if (schema.if) {
    const cond = validate(schema.if, value, base, path, []).length === 0;
    if (cond && schema.then) validate(schema.then, value, base, path, errors);
    if (!cond && schema.else) validate(schema.else, value, base, path, errors);
  }
  if ("const" in schema && value !== schema.const) errors.push(`${path}: !== const ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}: ${JSON.stringify(value)} not in enum ${schema.enum.join("|")}`);
  const types = schema.type ? [].concat(schema.type) : [];
  const typeOf = (v) => v === null ? "null" : Array.isArray(v) ? "array"
    : Number.isInteger(v) ? "integer" : typeof v;
  if (types.length && !types.some((t) => t === typeOf(value) || (t === "number" && typeOf(value) === "integer")))
    errors.push(`${path}: type ${typeOf(value)} not in ${types.join("|")}`);
  if (typeof value === "string") {
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: pattern ${schema.pattern}`);
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${path}: minLength`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errors.push(`${path}: maxLength`);
    if (schema.format === "uuid" && !UUID_RE.test(value)) errors.push(`${path}: format uuid`);
    if (schema.format === "date-time" && Number.isNaN(Date.parse(value))) errors.push(`${path}: format date-time`);
    if (schema.format === "uri" && !/^https?:\/\//.test(value)) errors.push(`${path}: format uri`);
    if (schema.format === "email" && !/^[^@\s]+@[^@\s]+$/.test(value)) errors.push(`${path}: format email`);
  }
  if (typeof value === "number") {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${path}: < minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${path}: > maximum`);
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) errors.push(`${path}: <= exclusiveMinimum`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${path}: minItems`);
    if (schema.uniqueItems && new Set(value.map(canonical)).size !== value.length) errors.push(`${path}: uniqueItems`);
    if (schema.items) value.forEach((v, i) => validate(schema.items, v, base, `${path}[${i}]`, errors));
    if (schema.contains && !value.some((v) => validate(schema.contains, v, base, path, []).length === 0))
      errors.push(`${path}: contains`);
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const req of schema.required ?? [])
      if (!(req in value)) errors.push(`${path}: missing required ${req}`);
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(value)) {
      if (props[k]) validate(props[k], v, base, `${path}.${k}`, errors);
      else if (schema.additionalProperties === false) errors.push(`${path}: unknown property ${k}`);
      else if (schema.additionalProperties && typeof schema.additionalProperties === "object")
        validate(schema.additionalProperties, v, base, `${path}.${k}`, errors);
    }
    if (schema.minProperties !== undefined && Object.keys(value).length < schema.minProperties)
      errors.push(`${path}: minProperties`);
  }
  return errors;
}
const validateAgainst = (schemaName, value) => {
  const doc = readJson(`schemas/${schemaName}.schema.json`);
  return validate(doc, value, doc);
};

// --- Static: canonical ladders in schemas ---
const common = readJson("schemas/common.schema.json");
const LEVELS = ["L1", "L2", "L3", "L4"], TIERS = ["T0", "T1", "T2", "T3", "T4"];
check("schema: common conformance_level enum is exactly L1-L4",
  JSON.stringify(common.$defs.conformance_level?.enum) === JSON.stringify(LEVELS));
check("schema: common attestation_tier enum is exactly T0-T4",
  JSON.stringify(common.$defs.attestation_tier?.enum) === JSON.stringify(TIERS));
const CLAIM_NAMES = ["domain_control", "legal_identity", "licensing", "insurance",
  "tax_registration", "physical_premises", "professional_credential", "conformance"];
check("schema: verification_claim enum is the canonical claim names",
  JSON.stringify(common.$defs.verification_claim?.properties?.claim?.enum) === JSON.stringify(CLAIM_NAMES));
for (const name of ["discovery", "manifest"]) {
  const doc = readJson(`schemas/${name}.schema.json`);
  check(`schema: ${name} conformance_level $refs the canonical def (no inline ladder)`,
    doc.properties.conformance_level?.$ref?.endsWith("#/$defs/conformance_level") &&
    doc.properties.verification_claims?.items?.$ref?.endsWith("#/$defs/verification_claim"));
}
check("schema: discovery has no self-declared tier field",
  !("attestation_tier" in readJson("schemas/discovery.schema.json").properties) &&
  !("trust_tier" in readJson("schemas/discovery.schema.json").properties));

// --- Static: lifecycle-event schema ---
const lifecycle = readJson("schemas/lifecycle-event.schema.json");
check("schema: lifecycle-event signature + previous_event_hash are REQUIRED",
  lifecycle.required.includes("signature") && lifecycle.required.includes("previous_event_hash"));
check("schema: lifecycle sequence is integer >= 0 (global from 0), payload canonical-safe",
  lifecycle.properties.sequence.minimum === 0 &&
  lifecycle.properties.payload.additionalProperties?.$ref?.endsWith("#/$defs/canonical_value"));
const exampleEvent = readJson("examples/lifecycle-event.example.json");
check("schema: lifecycle example validates", validateAgainst("lifecycle-event", exampleEvent).length === 0,
  validateAgainst("lifecycle-event", exampleEvent).join("; "));
const unsignedExample = { ...exampleEvent }; delete unsignedExample.signature;
check("schema: unsigned lifecycle event is INVALID (signature required)",
  validateAgainst("lifecycle-event", unsignedExample).some((e) => e.includes("signature")));
const floatPayload = structuredClone(exampleEvent); floatPayload.payload.ratio = 0.25;
check("schema: float in event payload is INVALID (canonical-safe)",
  validateAgainst("lifecycle-event", floatPayload).length > 0);

// --- Static: spec surfaces agree ---
const trust = read("spec/TRUST-AND-IDENTITY.md");
const discoverySpec = read("spec/DISCOVERY-AND-VERIFICATION.md");
const eventsSpec = read("spec/EVENTS-AND-LIFECYCLE.md");
const grantsSpec = read("spec/GRANTS-AND-REVOCATION.md");
check("spec: TRUST trust layers are named, not L-numbered (no L-ladder collision)",
  !/^L[0-4]\s{2}/m.test(trust) && trust.includes("namespace is reserved"));
check("spec: TRUST canonical T-ladder (T2 legal, T3 regulated, T4 conformance)",
  /\| T2 \| Legal entity verified/.test(trust) && /\| T3 \| Regulated\/licensed/.test(trust) &&
  /\| T4 \| Conformance-verified/.test(trust));
check("spec: DISCOVERY restates the same T-ladder (no shifted T0-T3, reputation not a tier)",
  /\| T2 \| Legal entity verified/.test(discoverySpec) && /\| T3 \| Regulated\/licensed/.test(discoverySpec) &&
  /\| T4 \| Conformance-verified/.test(discoverySpec) &&
  !/\| T3 \| Transaction history/.test(discoverySpec) &&
  !/\| T1 \| Legal entity/.test(discoverySpec));
check("spec: EVENTS envelope is event_type/payload/global-sequence, signature REQUIRED",
  eventsSpec.includes('"event_type": "receipt.issued"') && eventsSpec.includes('"payload"') &&
  eventsSpec.includes("global per-business") && eventsSpec.includes("REQUIRED, never optional") &&
  !eventsSpec.includes('"previous_sequence":') && !eventsSpec.includes("per-subject monotonic"));
check("spec: EVENTS canonical type names (receipt.issued/cancellation.completed/refund.issued)",
  eventsSpec.includes("`cancellation.completed` | Cancellation completed") &&
  eventsSpec.includes("`refund.issued` | Refund issued") &&
  !/^\| `receipt\.cancelled`/m.test(eventsSpec) && !/^\| `receipt\.created`/m.test(eventsSpec));
check("spec: one normative revocation timeline table (GRANTS §5.1)",
  grantsSpec.includes("### 5.1 Revocation timelines (single normative table)") &&
  grantsSpec.includes("outer bound 5 minutes from revocation acceptance") &&
  grantsSpec.includes("older than 1 hour"));
check("spec: TRUST/EVENTS/PAYMENTS/APPROVAL point at §5.1, no 24h webhook grace anywhere",
  ["spec/TRUST-AND-IDENTITY.md", "spec/EVENTS-AND-LIFECYCLE.md",
   "spec/PAYMENTS-AND-LIABILITY.md", "spec/APPROVAL-UX.md"]
    .every((p) => read(p).includes("GRANTS-AND-REVOCATION.md §5.1")) &&
  !/webhook delivery within 24h/.test(trust) &&
  !/stop future data release and webhook delivery within 24h/.test(trust));
check("sdk: TS LifecycleEvent signature required; both SDKs reject unsigned events",
  !read("sdk/typescript/src/types.ts").includes("signature?: Signature") &&
  read("sdk/typescript/src/client.ts").includes("event signature is required") &&
  read("sdk/python/src/merchant_agent_protocol/client.py").includes("event signature is required") &&
  !read("sdk/python/src/merchant_agent_protocol/client.py").includes("unsigned events pass"));

// --- Live: discovery + emitted events on all three servers ---
function makeAgent(id) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = { key_id: id, algorithm: "Ed25519", public_key: publicKey.export({ format: "jwk" }).x, status: "active" };
  const signDoc = (doc) => {
    const unsigned = { ...doc }; delete unsigned.signature;
    return { ...unsigned, signature: { algorithm: "Ed25519", key_id: id,
      value: sign(null, Buffer.from(canonical(unsigned), "utf8"), privateKey).toString("base64url"),
      signed_at: new Date().toISOString() } };
  };
  return { key, signDoc };
}
const children = [];
async function start(args, env, ready) {
  const proc = spawn("node", args, { cwd: root, env: { ...process.env, PORT: "0", ...env },
    stdio: ["ignore", "pipe", "pipe"] });
  children.push(proc);
  let buf = "";
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("start timeout: " + buf)), 15000);
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(ready); if (m) { clearTimeout(t); resolve(m[1]); } });
    proc.stderr.on("data", (d) => { buf += d; });
    proc.on("exit", (c) => reject(new Error(`exit ${c}: ${buf}`)));
  });
}
async function call(base, method, path, body, headers = {}) {
  const res = await fetch(`${base}${path}`, { method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, ok: res.ok, json };
}
const CANONICAL_TYPES = new Set(["quote.issued", "quote.expired", "approval.recorded", "execution.completed",
  "payment.captured", "receipt.issued", "cancellation.completed", "refund.issued",
  "subscription.cancelled", "business.grant_issued", "business.grant_revoked",
  "business.grant_cascade_completed", "business.key_rotated", "business.subscription_challenge"]);

function verifyEventSignature(event, discovery) {
  const key = (discovery.signing_keys ?? []).find((k) => k.key_id === event.signature?.key_id);
  if (!key) return false;
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.public_key }, format: "jwk" });
  const unsigned = { ...event }; delete unsigned.signature;
  return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub,
    Buffer.from(event.signature.value, "base64url"));
}
function checkEvents(label, events, discovery, { chainStart = true } = {}) {
  const schemaErrors = events.flatMap((e) => validateAgainst("lifecycle-event", e));
  check(`${label}: every emitted event validates lifecycle-event schema`,
    events.length > 0 && schemaErrors.length === 0, schemaErrors.slice(0, 3).join("; "));
  check(`${label}: every emitted event carries a verifiable signature (required)`,
    events.every((e) => e.signature?.value && verifyEventSignature(e, discovery)));
  check(`${label}: event_hash recomputes (canonical minus event_hash/signature)`,
    events.every((e) => {
      const core = { ...e }; delete core.event_hash; delete core.signature;
      return e.event_hash?.algorithm === "sha-256" && e.event_hash.value === sha256Hex(core);
    }));
  check(`${label}: hash chain links subject events (first previous null)`,
    (!chainStart || events[0]?.previous_event_hash === null) &&
    events.every((e, i) => i === 0 ||
      e.previous_event_hash?.value === events[i - 1].event_hash?.value));
  check(`${label}: sequences are global, strictly increasing integers >= 0`,
    events.every((e, i) => Number.isInteger(e.sequence) && e.sequence >= 0 &&
      (i === 0 || e.sequence > events[i - 1].sequence)),
    events.map((e) => e.sequence).join(","));
  check(`${label}: event types are canonical names only`,
    events.every((e) => CANONICAL_TYPES.has(e.event_type)),
    events.map((e) => e.event_type).join(","));
}

async function exercise(label, base, prefix, capabilityId, parameters) {
  const agent = makeAgent(`cycle4-${label}`);
  const approver = { type: "user", pseudonymous_id: `user_cycle4_${label}`, platform: "cycle4-harness" };
  const discovery = (await call(base, "GET", `${prefix}/.well-known/merchant-agent-protocol.json`)).json;
  check(`${label}: discovery conformance_level is canonical L1-L4`,
    LEVELS.includes(discovery?.conformance_level), discovery?.conformance_level ?? "missing");
  check(`${label}: discovery self-declares no attestation tier`,
    discovery && !("attestation_tier" in discovery) && !("trust_tier" in discovery) && !("tier" in discovery));
  check(`${label}: discovery verification_claims use canonical claim names`,
    (discovery?.verification_claims ?? []).every((c) => CLAIM_NAMES.includes(c.claim)),
    (discovery?.verification_claims ?? []).map((c) => c.claim).join(","));
  const discErrors = validateAgainst("discovery", discovery);
  check(`${label}: discovery validates discovery schema`, discErrors.length === 0,
    discErrors.slice(0, 3).join("; "));

  const quote = (await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/quote`,
    { capability_id: capabilityId, parameters })).json;
  if (!quote?.quote_id) { check(`${label}: quote issued`, false, quote?.code ?? ""); return; }
  const cap = quote.payment.amount_cap;
  const approval = agent.signDoc({
    approval_id: randomUUID(), quote_id: quote.quote_id, capability_id: capabilityId,
    business: quote.business, commitment_hash: quote.commitment_hash, approver,
    approved_at: new Date().toISOString(), expires_at: quote.expires_at, single_use: true,
    nonce: `nonce-${randomUUID()}`,
    scope: { max_amount: cap, data_fields_consented: (quote.data_required ?? []).map((d) => d.field), purpose: "cycle4" },
    approval_method: "explicit_confirmation",
    payment_authorization: {
      authorization_id: `auth_${randomUUID()}`, quote_id: quote.quote_id, business: quote.business,
      payer: { pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      purpose: quote.parameters?.payment_plan === "deposit" ? "deposit" : "full_payment",
      valid_until: quote.expires_at, method: "card_wallet", provider: "cycle4-wallet",
      token_reference: "tok_test_cycle4_only", amount_cap: cap,
      commitment_hash: quote.commitment_hash, status: "authorized",
    },
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } },
  });
  const approved = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/approve`, approval);
  const exec = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/execute`,
    { quote_id: quote.quote_id, approval_id: approval.approval_id, idempotency_key: `cycle4_${randomUUID()}` });
  check(`${label}: approve+execute succeed`, approved.ok && exec.ok && !!exec.json?.receipt_id,
    exec.json?.code ?? approved.json?.code ?? "");
  if (!exec.json?.receipt_id) return;
  const receiptId = exec.json.receipt_id;
  let status = (await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${receiptId}`)).json;
  let events = status?.lifecycle_events ?? [];
  checkEvents(`${label} execute`, events, discovery);
  check(`${label}: status last_sequence is the subject's latest global sequence`,
    status?.last_sequence === events.at(-1)?.sequence,
    `last_sequence=${status?.last_sequence}`);

  const cancelBody = agent.signDoc({
    receipt_id: receiptId, idempotency_key: `cancel_${randomUUID()}`, action: "cancel",
    requester: approver, nonce: `nonce-${randomUUID()}`, requested_at: new Date().toISOString(),
    extensions: { "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: agent.key } },
  });
  const cancel = await call(base, "POST", `${prefix}/merchant-agent-protocol/actions/cancel`, cancelBody);
  check(`${label}: signed owner cancel succeeds`, cancel.ok, cancel.json?.code ?? "");
  status = (await call(base, "GET", `${prefix}/merchant-agent-protocol/actions/status/${receiptId}`)).json;
  events = status?.lifecycle_events ?? [];
  checkEvents(`${label} post-cancel`, events, discovery);
  const cancelEvent = events.find((e) => e.event_type === "cancellation.completed");
  check(`${label}: cancellation.completed emitted with refund payload`,
    !!cancelEvent && cancelEvent.payload?.refund !== undefined &&
    cancelEvent.payload?.status === "cancelled");
}

try {
  const refBase = await start(["reference/typescript/src/server.ts"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("reference", refBase, "", "appointment.reserve",
    { service_id: "haircut", starts_at: new Date(Date.UTC(2033, 0, 2, 10)).toISOString(), party_size: 1 });
  const sellerBase = await start(["examples/independent-seller/server.mjs"], {},
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  await exercise("seller", sellerBase, "", "product.order",
    { items: [{ sku: "speckled-mug", quantity: 1 }], shipping_region: "CA" });
  const gwBase = await start(["gateway/server.mjs"],
    { GATEWAY_DEV_MODE: "1", GATEWAY_ADMIN_TOKEN: "cycle4-admin" },
    /listening on (http:\/\/127\.0\.0\.1:\d+)/);
  const onboard = await fetch(`${gwBase}/admin/brands`, { method: "POST",
    headers: { "content-type": "application/json", "x-admin-token": "cycle4-admin" },
    body: JSON.stringify({ domain: "cycle4.example.com", name: "Cycle4 Example",
      catalog: [{ sku: "serum", name: "Serum", description: "30ml.", price_minor: 6800, inventory: 50, tags: ["serum"] }] }) });
  if (!onboard.ok) throw new Error(`gateway onboard failed: ${onboard.status} ${await onboard.text()}`);
  await exercise("gateway", gwBase, "/brands/cycle4.example.com", "product.order",
    { items: [{ sku: "serum", quantity: 1 }], shipping_region: "CA" });
} finally {
  for (const c of children) try { c.kill("SIGKILL"); } catch {}
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
