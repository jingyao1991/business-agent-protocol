// Business Agent Protocol — hosted gateway prototype (multi-tenant).
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// The pass-through entity: independent brands onboard once with the gateway
// and become discoverable/transactable by personal agents (Muse and any
// BAP-speaking agent) without implementing the protocol themselves and
// without selling through a marketplace.
//
//   Operator:  POST /admin/domain-challenges       issue domain-control proof
//              POST /admin/domain-challenges/:id/verify
//              POST /admin/brands                  onboard a brand tenant
//              GET  /admin/brands                  list tenants
//              GET  /admin/brands/:domain          tenant detail + inventory
//              GET  /admin/brands/:domain/webhooks order webhook log
//              GET  /admin/brands/:domain/webhooks/dead-letter  DLQ view
//              POST /admin/brands/:domain/webhooks/:event_id/redrive
//              POST /admin/brands/:domain/suspend  suspend a tenant
//              POST /admin/brands/:domain/activate reactivate a tenant
//   Agents:    GET  /discover?capability=&q=       registry-style discovery
//              GET  /brands/:domain/.well-known/business-agent.json
//              GET  /brands/:domain/bap/capabilities
//              POST /brands/:domain/bap/actions/search|quote|approve|
//                   execute|cancel|dispute|support
//              GET  /brands/:domain/bap/actions/receipts/:id
//              GET  /brands/:domain/bap/actions/status/:receiptId
//   Humans:    GET  /brands/:domain/               mini storefront
//
// Delegation model (spec/TRUST-AND-IDENTITY.md §1.4): each tenant gets a
// gateway-held delegated signing key. The brand's signed discovery document
// names the brand's own domain as the business identity and the gateway as
// delegate; canonical endpoint URLs live on the brand domain
// (https://<brand>/bap/...) and in production the brand points
// /.well-known/business-agent.json and /bap/* at the gateway (CNAME /
// reverse proxy). The /brands/:domain/ path prefix is how this prototype
// routes tenants on one host — it also makes the conformance validator
// work against http://host/brands/<domain> as the base URL.
// Delegation does not transfer liability: the brand remains bound by
// quotes/receipts issued under its delegation.
//
// Domain control: production is the default. A tenant may claim a domain
// only after a single-use, expiring challenge token is observed in DNS TXT
// at _business-agent-challenge.<domain> or in the HTTPS well-known file
// /.well-known/business-agent-challenge.txt. Only the token hash is stored.
// GATEWAY_DEV_MODE=1 is the explicit local/demo bypass; it is refused when
// NODE_ENV=production, and tenants onboarded under it carry no domain-control
// verification claim and are not served if the gateway later runs without it.
// Tests may inject a mock resolver file (see docs/GATEWAY.md §4.8); mock
// resolution is likewise refused under NODE_ENV=production.
//

// Persistence (opt-in): when BAP_STATE_FILE is set, every state change
// (tenant onboarded/status/keys, quote, approval, execution, cancellation,
// webhook log + delivery outcome) is appended to that file as one JSON
// line (JSONL) and fsynced BEFORE the success response is sent; a failed
// append fails the request with 500 and leaves in-memory state unchanged.
// On startup the file is replayed to rebuild all tenants in isolation
// (delegated keys, catalog inventory, quotes, approvals, receipts, orders,
// idempotency keys, events/sequences, webhook log). A torn/partial final
// line (crash mid-append) is truncated before replay and ignored; a
// corrupt non-final line fails startup; a valid final line missing its
// trailing newline is replayed and the newline is supplied on next append.
// The file is created 0600 (parent directories are created as needed) and
// contains delegated private keys (PKCS8 PEM) — protect it like a secret.
// Webhook delivery state (attempts, next_attempt_at, dead-letter) is part
// of that log: on startup, pending/retrying deliveries are rescheduled
// (immediately if overdue) and dead-lettered ones stay parked for redrive.
// When BAP_STATE_FILE is unset, state is purely in-memory, exactly as
// before. Delegated keys also persist via GATEWAY_KEY_FILE
// (docs/KEY-CUSTODY.md); when both are set the state file is authoritative
// for tenant keys and the key file is kept in sync best-effort.
// This demonstrates multi-tenant protocol semantics, not production
// custody/payments. See README.md for the production gap list.
import { createServer } from "node:http";
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes,
  randomUUID, sign, timingSafeEqual, verify,
} from "node:crypto";
import { resolve4, resolve6, resolveTxt } from "node:dns/promises";
import { isIP } from "node:net";
import {
  chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync,
  renameSync, statSync, truncateSync, writeFileSync, writeSync,
} from "node:fs";
import { dirname, resolve } from "node:path";

const PORT = Number(process.env.PORT ?? 8792);
const PROTOCOL_VERSION = "0.1";
const GATEWAY_DOMAIN = process.env.GATEWAY_DOMAIN ?? "gateway.businessagentprotocol.example";
const GATEWAY_ORIGIN = `https://${GATEWAY_DOMAIN}`;
const ADMIN_TOKEN = process.env.GATEWAY_ADMIN_TOKEN ?? null; // if set, /admin/* requires x-admin-token
const envFlag = (name) => ["1", "true", "yes"].includes(String(process.env[name] ?? "").toLowerCase());
// Secure by default: unset means production domain-control enforcement.
// The bypass must be spelled out, never inferred from NODE_ENV being unset.
const DEV_MODE = envFlag("GATEWAY_DEV_MODE");
const DOMAIN_CHALLENGE_TTL_MS = Math.max(
  1_000,
  Number(process.env.GATEWAY_DOMAIN_CHALLENGE_TTL_MS ?? 24 * 60 * 60 * 1000) || 24 * 60 * 60 * 1000,
);
const DOMAIN_CHALLENGE_MAX_ATTEMPTS = Math.max(
  1,
  Number(process.env.GATEWAY_DOMAIN_CHALLENGE_MAX_ATTEMPTS ?? 10) || 10,
);
// Test-only resolver injection. The file is re-read on every verification so
// a test can "publish" DNS/well-known evidence after a challenge is issued:
// {dns_txt: {"_business-agent-challenge.example.com": [["bap-...=..."]]},
//  well_known: {"example.com": "bap-...=..." | {status, body}}}.
const DOMAIN_MOCK_ENABLED = envFlag("GATEWAY_DOMAIN_VERIFICATION_MOCK");
const DOMAIN_MOCK_FILE = process.env.GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE
  ? resolve(process.env.GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE)
  : null;
if (process.env.NODE_ENV === "production" && DEV_MODE) {
  throw new Error("GATEWAY_DEV_MODE must not be enabled when NODE_ENV=production");
}
if (process.env.NODE_ENV === "production" && DOMAIN_MOCK_ENABLED) {
  throw new Error("GATEWAY_DOMAIN_VERIFICATION_MOCK must not be enabled when NODE_ENV=production");
}
if (DOMAIN_MOCK_ENABLED && !DOMAIN_MOCK_FILE) {
  throw new Error("GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE is required when mock domain verification is enabled");
}
if (!DEV_MODE && !ADMIN_TOKEN) {
  throw new Error("GATEWAY_ADMIN_TOKEN is required outside explicit GATEWAY_DEV_MODE=1");
}
// BAP_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL twin instance for expired-quote attacks); default 15 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.BAP_QUOTE_TTL_MS ?? 15 * 60 * 1000) || 15 * 60 * 1000);
const MAX_BODY_BYTES = 256 * 1024;
const DELEGATION_TTL_MS = 365 * 86400_000;
// Append-only JSONL state store (see header). Unset/empty = in-memory only.
const STATE_FILE = process.env.BAP_STATE_FILE ? resolve(process.env.BAP_STATE_FILE) : null;
let stateNeedsLeadingNewline = false; // replayed file lacked a trailing "\n"

// Order-webhook delivery (spec/EVENTS-AND-LIFECYCLE.md §5): at-least-once
// with exponential backoff + jitter, 429/Retry-After honoured, then a
// dead-letter state instead of silent loss. Default schedule is the spec's
// recommended 1m, 5m, 30m, 2h, 6h, 24h, then daily — 8 retries after the
// first attempt spans >72h before dead-lettering. Env overrides exist for
// tests/ops tuning; invalid values fall back to the defaults.
const WEBHOOK_DEFAULT_DELAYS_MS = [60_000, 300_000, 1_800_000, 7_200_000, 21_600_000, 86_400_000, 86_400_000, 86_400_000];
function parseWebhookDelays(raw) {
  if (!raw) return WEBHOOK_DEFAULT_DELAYS_MS;
  const delays = String(raw).split(",").map((x) => Number(x.trim()));
  return delays.length && delays.every((d) => Number.isFinite(d) && d >= 0)
    ? delays.map((d) => Math.min(Math.round(d), 7 * 86_400_000))
    : WEBHOOK_DEFAULT_DELAYS_MS;
}
const WEBHOOK_RETRY_DELAYS_MS = parseWebhookDelays(process.env.GATEWAY_WEBHOOK_RETRY_DELAYS_MS);
const WEBHOOK_MAX_ATTEMPTS = (() => {
  const n = Number(process.env.GATEWAY_WEBHOOK_MAX_ATTEMPTS);
  return Number.isInteger(n) && n >= 1 ? n : WEBHOOK_RETRY_DELAYS_MS.length + 1;
})();
const WEBHOOK_TIMEOUT_MS = (() => {
  const n = Number(process.env.GATEWAY_WEBHOOK_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : 10_000; // spec §5: 2xx within 10s
})();
const WEBHOOK_JITTER_RATIO = (() => {
  const n = Number(process.env.GATEWAY_WEBHOOK_JITTER_RATIO);
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : 0.25;
})();

// ------------------------------------------------------- protocol helpers
// Canonical JSON + signing per spec/CANONICALIZATION.md (JCS subset:
// sorted keys recursively, no whitespace, integers only in signed objects).
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer or unsafe number in signed/hashed object");
    return String(value);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("lone surrogate in signed/hashed object");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) throw new Error("lone surrogate in signed/hashed object");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([k, v]) => canonical(k) + ":" + canonical(v)).join(",") + "}";
  }
  throw new Error("value is not canonicalizable JSON");
}
const sha256Hash = (value) => ({
  algorithm: "sha-256",
  value: createHash("sha256").update(canonical(value), "utf8").digest("hex"),
});
function commitmentHash(quote) {
  const { signature: _s, commitment_hash: _h, ...rest } = quote;
  return sha256Hash(rest);
}
const hashesEqual = (a, b) =>
  Boolean(a && b && a.algorithm === "sha-256" && b.algorithm === "sha-256" && a.value === b.value);
const money = (amount_minor, currency = "USD") => ({ amount_minor, currency });
const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);


// --- persistent signing keys (docs/KEY-CUSTODY.md) -------------------------
// Key file JSON: {version:1, keys:[{key_id, algorithm:"Ed25519",
// status:"active"|"retiring"|"retired"|"revoked"|"pending", public_key,
// private_key_pem (active signer; omit for public-only history),
// valid_from, valid_until, revoked_at, revocation_reason}]}
// Env private key (PEM, \n-escaped ok) overrides file; key file is
// generated once (0600) if named but absent; neither => ephemeral dev key.
function keyFromPrivate(keyId, privateKey, meta = {}) {
  const publicKey = createPublicKey(privateKey);
  return { key_id: keyId, privateKey, public_key: publicKey.export({ format: "jwk" }).x,
    status: meta.status ?? "active", valid_from: meta.valid_from, valid_until: meta.valid_until,
    revoked_at: meta.revoked_at, revocation_reason: meta.revocation_reason };
}
function parsePrivateKey(material, label) {
  const text = String(material).replace(/\\n/g, "\n").trim();
  try {
    return text.includes("BEGIN") ? createPrivateKey(text)
      : createPrivateKey({ key: Buffer.from(text, "base64"), format: "der", type: "pkcs8" });
  } catch { throw new Error(`${label}: private key material is not a valid Ed25519 PKCS8 PEM/DER key`); }
}
function serializeKeys(keys) {
  return { version: 1, keys: keys.map((k) => ({
    key_id: k.key_id, algorithm: "Ed25519", status: k.status, public_key: k.public_key,
    ...(k.privateKey ? { private_key_pem: k.privateKey.export({ format: "pem", type: "pkcs8" }) } : {}),
    ...(k.valid_from ? { valid_from: k.valid_from } : {}),
    ...(k.valid_until ? { valid_until: k.valid_until } : {}),
    ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}),
    ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
  })) };
}
function writeKeyFile(file, data) {
  mkdirSync(dirname(resolve(file)), { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, file); chmodSync(file, 0o600);
}
function keysFromEntries(entries, label) {
  if (!Array.isArray(entries) || !entries.length) throw new Error(`${label}: key file has no keys[]`);
  const seen = new Set();
  const keys = entries.map((e) => {
    if (!e?.key_id || seen.has(e.key_id)) throw new Error(`${label}: duplicate/missing key_id in key file`);
    seen.add(e.key_id);
    if (e.private_key_pem) {
      const k = keyFromPrivate(e.key_id, parsePrivateKey(e.private_key_pem, label), e);
      if (e.public_key && e.public_key !== k.public_key) throw new Error(`${label}: public_key mismatch for ${e.key_id}`);
      return k;
    }
    if (!e.public_key) throw new Error(`${label}: key ${e.key_id} has neither private_key_pem nor public_key`);
    return { key_id: e.key_id, privateKey: null, public_key: e.public_key, status: e.status ?? "retired",
      valid_from: e.valid_from, valid_until: e.valid_until, revoked_at: e.revoked_at, revocation_reason: e.revocation_reason };
  });
  const actives = keys.filter((k) => k.status === "active");
  if (actives.length !== 1 || !actives[0].privateKey) throw new Error(`${label}: exactly one active key with private material required`);
  return keys;
}
function loadKeySet({ file, privateKeyPem, keyId, label }) {
  if (privateKeyPem) {
    const keys = [keyFromPrivate(keyId, parsePrivateKey(privateKeyPem, label), { valid_from: new Date().toISOString() })];
    return { keys, active: keys[0], source: "env" };
  }
  if (file) {
    if (!existsSync(file)) {
      const { privateKey } = generateKeyPairSync("ed25519");
      const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
      writeKeyFile(file, serializeKeys(keys));
      console.error(`[${label}] generated persistent signing key ${keyId} at ${file} (0600) — back it up, never commit it`);
      return { keys, active: keys[0], source: "file-generated" };
    }
    const mode = statSync(file).mode & 0o777;
    if (mode & 0o077) console.error(`[${label}] WARNING: key file ${file} mode ${mode.toString(8)} is group/world accessible; chmod 600`);
    const keys = keysFromEntries(JSON.parse(readFileSync(file, "utf8")).keys, label);
    return { keys, active: keys.find((k) => k.status === "active"), source: "file" };
  }
  const { privateKey } = generateKeyPairSync("ed25519");
  console.error(`[${label}] WARNING: ephemeral signing key (set a key file/env for persistence; see docs/KEY-CUSTODY.md)`);
  const keys = [keyFromPrivate(keyId, privateKey, { valid_from: new Date().toISOString() })];
  return { keys, active: keys[0], source: "ephemeral" };
}
const publicSigningKeys = (keys, use) => keys.map((k) => ({
  key_id: k.key_id, algorithm: "Ed25519", public_key: k.public_key, ...(use ? { use } : {}), status: k.status,
  ...(k.valid_from ? { valid_from: k.valid_from } : {}), ...(k.valid_until ? { valid_until: k.valid_until } : {}),
  ...(k.revoked_at ? { revoked_at: k.revoked_at } : {}), ...(k.revocation_reason ? { revocation_reason: k.revocation_reason } : {}),
}));

// Tenant delegated keys persist in one gateway key file (0600):
// {version:1, tenants:{<domain>:{keys:[...key-file entries...]}}}
// GATEWAY_KEY_FILE unset => ephemeral per-process tenant keys (dev only).
const GATEWAY_KEY_FILE = process.env.GATEWAY_KEY_FILE ?? process.env.BAP_GATEWAY_KEY_FILE;
let tenantKeyStore = { version: 1, tenants: {} };
if (GATEWAY_KEY_FILE && existsSync(GATEWAY_KEY_FILE)) {
  const mode = statSync(GATEWAY_KEY_FILE).mode & 0o777;
  if (mode & 0o077) console.error(`[gateway] WARNING: key file mode ${mode.toString(8)} group/world accessible; chmod 600`);
  tenantKeyStore = JSON.parse(readFileSync(GATEWAY_KEY_FILE, "utf8"));
  tenantKeyStore.tenants ??= {};
} else if (!GATEWAY_KEY_FILE) {
  console.error("[gateway] WARNING: ephemeral tenant signing keys (set GATEWAY_KEY_FILE for persistence; see docs/KEY-CUSTODY.md)");
}
function persistTenantKeys(t, keys = t.keys) {
  if (!GATEWAY_KEY_FILE) return;
  tenantKeyStore.tenants[t.domain] = serializeKeys(keys);
  writeKeyFile(GATEWAY_KEY_FILE, tenantKeyStore);
}
// Commit a staged key set: state-file append first (a failed append throws
// before anything changes), then the key file (fatal only when it is the
// sole persistence; with BAP_STATE_FILE set it is a best-effort mirror),
// then apply in memory.
function commitTenantKeys(t, newKeys) {
  persistState({
    type: "tenant_keys_changed", domain: t.domain, recorded_at: new Date().toISOString(),
    keys: serializeKeys(newKeys).keys,
  });
  try {
    persistTenantKeys(t, newKeys);
  } catch (err) {
    if (!STATE_FILE) throw err;
    console.error(`[gateway] WARNING: key file sync failed for ${t.domain} (state file is authoritative): ${err.message}`);
  }
  t.keys = newKeys;
  t.key = activeKey(t);
}
function loadTenantKeys(domain) {
  const stored = tenantKeyStore.tenants[domain];
  if (stored) return keysFromEntries(stored.keys, `gateway:${domain}`);
  const { privateKey } = generateKeyPairSync("ed25519");
  return [keyFromPrivate(`${domain.replace(/[^a-z0-9]+/g, "-")}-gateway-1`, privateKey, { valid_from: new Date().toISOString() })];
}
const activeKey = (t) => t.keys.find((k) => k.status === "active");
// Stage a rotation on cloned key objects; nothing in t changes until
// commitTenantKeys applies the staged set after durable append.
function stageRotation(t, keys, newKeyId) {
  const now = new Date().toISOString();
  const staged = keys.map((k) => ({ ...k }));
  const old = staged.find((k) => k.status === "active");
  const { privateKey } = generateKeyPairSync("ed25519");
  const fresh = keyFromPrivate(newKeyId ?? `${t.domain.replace(/[^a-z0-9]+/g, "-")}-gateway-${staged.length + 1}`,
    privateKey, { valid_from: now });
  if (staged.some((k) => k.key_id === fresh.key_id)) throw new Error(`key_id ${fresh.key_id} already exists`);
  old.status = "retiring"; old.valid_until = now;
  staged.push(fresh);
  return { keys: staged, retired: old, active: fresh };
}
function rotateTenantKey(t, newKeyId) {
  const { keys, retired, active } = stageRotation(t, t.keys, newKeyId);
  commitTenantKeys(t, keys);
  return { retired, active };
}
function revokeTenantKey(t, keyId, reason = "compromise") {
  const existing = t.keys.find((k) => k.key_id === keyId);
  if (!existing) throw new Error(`unknown key_id ${keyId}`);
  if (existing.status === "revoked") throw new Error(`key ${keyId} already revoked`);
  let staged = t.keys.map((k) => ({ ...k }));
  let replacement = null;
  if (existing.status === "active") {
    const rotation = stageRotation(t, staged); // discovery must stay signable
    staged = rotation.keys;
    replacement = rotation.active;
  }
  const target = staged.find((k) => k.key_id === keyId);
  target.status = "revoked"; target.revoked_at = new Date().toISOString();
  target.revocation_reason = reason; target.valid_until = target.revoked_at;
  target.privateKey = null; // destroy compromised material in-process
  commitTenantKeys(t, staged);
  return { revoked: target, active: activeKey(t), replacement };
}
function signWith(key, doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: key.key_id, value, signed_at: new Date().toISOString() } };
}
function verifyDoc(doc, publicKeyB64) {
  const sig = doc?.signature;
  if (!sig || sig.algorithm !== "Ed25519" || typeof sig.value !== "string") return false;
  const { signature: _ignored, ...unsigned } = doc;
  try {
    const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKeyB64 }, format: "jwk" });
    return verify(null, Buffer.from(canonical(unsigned), "utf8"), pub, Buffer.from(sig.value, "base64url"));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- tenants
// Every tenant is a fully isolated silo: own catalog copy, delegated key,
// quotes, approvals, receipts, orders, idempotency keys, events, webhook
// log. Nothing is shared between brands except this process.
const tenants = new Map(); // domain -> tenant
const domainChallenges = new Map(); // challenge_id -> challenge (token hash only)

const TAX_BPS = { CA: 863, NY: 888, WA: 1025, OR: 0, TX: 825 };
const DEFAULT_TAX_BPS = 600;
const DEFAULTS = {
  currency: "USD",
  shipping_minor: { standard: 700, expedited: 1800, local_pickup: 0 },
  free_shipping_threshold_minor: 7500,
  cancellation_policy:
    "Free cancellation with a full refund until the order ships (usually within 2 business days). " +
    "Unopened returns within 30 days of delivery; buyer pays return shipping unless the item arrived damaged.",
  refund_policy: "Refunds go to the original payment method within 5 business days of cancellation or return receipt.",
};

// Build a tenant silo from normalized config. Does not register it in
// `tenants` and does not persist anything: callers append the durable
// record first, then register (failed append = no state change).
function buildTenant(config, keys, delegation) {
  const catalog = config.catalog.map((p) => ({ ...p, tags: [...(p.tags ?? [])] }));
  const tenant = {
    domain: config.domain,
    name: config.name,
    legal_name: config.legal_name,
    status: config.status,
    onboarded_at: config.onboarded_at,
    // Absent on pre-proof state records: treat as unverified, never as
    // implicitly verified. Production serving checks this (see
    // requireActiveTenant / handleDiscover).
    domain_control: config.domain_control
      ? { ...config.domain_control }
      : { status: "unverified", method: null, verified_at: null, challenge_id: null },
    vertical_profiles: [...config.vertical_profiles],
    support_email: config.support_email,
    webhook_url: config.webhook_url,
    currency: config.currency,
    shipping_minor: { ...config.shipping_minor },
    free_shipping_threshold_minor: config.free_shipping_threshold_minor,
    cancellation_policy: config.cancellation_policy,
    refund_policy: config.refund_policy,
    catalog,
    bySku: new Map(catalog.map((p) => [p.sku, p])),
    // Delegated signing keys: held by the gateway under the brand's
    // delegation. Domain control is proven before onboarding outside
    // explicit dev mode; production custody should still be KMS/HSM and
    // the brand should countersign the delegation (docs/GATEWAY.md §4.8).
    keys,
    key: null, // set to active below
    delegation: { ...delegation, scope: [...delegation.scope] },
    quotes: new Map(),
    approvals: new Map(),
    approvalNonces: new Set(), // replay protection (recorded approvals only)
    approvalByQuote: new Map(), // quote_id -> approval_id (one approval per quote)
    consumedApprovals: new Set(), // single-use: an approval executes at most once
    receipts: new Map(),
    orders: new Map(),
    cancellations: new Map(),
    idempotency: new Map(),
    eventsByReceipt: new Map(),
    eventSequence: 0,
    webhookLog: [], // order webhook deliveries (and would-be deliveries)
    orderCounter: 0,
  };
  tenant.key = activeKey(tenant);
  return tenant;
}

function createTenant(input, domainControl) {
  const domain = String(input.domain).toLowerCase();
  const now = new Date();
  const config = {
    domain,
    name: String(input.name),
    legal_name: String(input.legal_name ?? input.name),
    status: "active",
    onboarded_at: now.toISOString(),
    domain_control: domainControl,
    vertical_profiles: Array.isArray(input.vertical_profiles) && input.vertical_profiles.length
      ? input.vertical_profiles.map(String)
      : ["retail", "beauty"],
    support_email: String(input.support_email ?? `hello@${domain}`),
    webhook_url: input.webhook_url ? String(input.webhook_url) : null,
    currency: String(input.currency ?? DEFAULTS.currency),
    shipping_minor: { ...DEFAULTS.shipping_minor, ...(input.shipping_minor ?? {}) },
    free_shipping_threshold_minor:
      input.free_shipping_threshold_minor ?? DEFAULTS.free_shipping_threshold_minor,
    cancellation_policy: String(input.cancellation_policy ?? DEFAULTS.cancellation_policy),
    refund_policy: String(input.refund_policy ?? DEFAULTS.refund_policy),
    catalog: input.catalog.map((p) => ({
      sku: String(p.sku),
      name: String(p.name),
      description: String(p.description ?? ""),
      price_minor: p.price_minor,
      inventory: p.inventory,
      tags: Array.isArray(p.tags) ? p.tags.map(String) : [],
    })),
  };
  const delegation = {
    delegate_domain: GATEWAY_DOMAIN,
    scope: ["capabilities:read", "search", "quote", "approve", "execute", "receipt", "cancel", "support"],
    valid_from: now.toISOString(),
    valid_until: new Date(now.getTime() + DELEGATION_TTL_MS).toISOString(),
  };
  // Keys persisted in GATEWAY_KEY_FILE when set (re-onboarding the same
  // domain after restart reuses them); with BAP_STATE_FILE they are also
  // recorded in the tenant_onboarded record (see tenantOnboardedRecord).
  return buildTenant(config, loadTenantKeys(domain), delegation);
}

// ------------------------------------------------- state store (JSONL)
// One record per state change, appended + fsynced before the success
// response. Handlers stage their mutation, call persistState, and only
// then apply it in memory, so a failed append (500) changes nothing.
function tenantOnboardedRecord(t, consumedChallenge = null) {
  const active = activeKey(t);
  return {
    type: "tenant_onboarded",
    domain: t.domain,
    recorded_at: t.onboarded_at,
    tenant: {
      domain: t.domain,
      name: t.name,
      legal_name: t.legal_name,
      status: t.status,
      onboarded_at: t.onboarded_at,
      domain_control: { ...t.domain_control },
      vertical_profiles: [...t.vertical_profiles],
      support_email: t.support_email,
      webhook_url: t.webhook_url,
      currency: t.currency,
      shipping_minor: { ...t.shipping_minor },
      free_shipping_threshold_minor: t.free_shipping_threshold_minor,
      cancellation_policy: t.cancellation_policy,
      refund_policy: t.refund_policy,
      // Full catalog with initial inventory; later records carry the
      // post-execution/cancellation inventory snapshots.
      catalog: t.catalog.map((p) => ({ ...p, tags: [...p.tags] })),
    },
    delegation: { ...t.delegation, scope: [...t.delegation.scope] },
    delegated_key: {
      key_id: active.key_id,
      algorithm: "Ed25519",
      public_key: active.public_key,
      private_key_pkcs8_pem: active.privateKey.export({ format: "pem", type: "pkcs8" }),
    },
    keys: serializeKeys(t.keys).keys, // all delegated keys incl. PKCS8 PEMs
    // Atomic with onboarding: replaying this record also marks the proof
    // challenge consumed, so a crash cannot leave it reusable.
    ...(consumedChallenge ? { domain_challenge: { ...consumedChallenge } } : {}),
  };
}
const inventorySnapshot = (t, deltas = new Map()) =>
  Object.fromEntries(t.catalog.map((p) => [p.sku, p.inventory + (deltas.get(p.sku) ?? 0)]));

function persistState(record) {
  if (!STATE_FILE) return;
  let originalSize = null;
  try {
    originalSize = statSync(STATE_FILE).size;
  } catch { /* absent (or unstatable): append below surfaces real errors */ }
  const prefix = stateNeedsLeadingNewline && originalSize > 0 ? "\n" : "";
  const buf = Buffer.from(prefix + JSON.stringify(record) + "\n", "utf8");
  let fd;
  try {
    fd = openSync(STATE_FILE, "a", 0o600);
    let written = 0;
    while (written < buf.length) written += writeSync(fd, buf, written, buf.length - written);
    fsyncSync(fd);
  } catch (err) {
    // Best effort: roll back a partial append so it cannot become a
    // corrupt non-final line for the next append/restart.
    if (originalSize !== null) {
      try { truncateSync(STATE_FILE, originalSize); } catch { /* keep original error */ }
    }
    const wrapped = new Error(`failed to persist state record ${record.type}: ${err.message}`);
    wrapped.statePersist = true;
    throw wrapped;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  stateNeedsLeadingNewline = false;
}

function applyInventory(t, inventory) {
  for (const [sku, units] of Object.entries(inventory ?? {})) {
    const product = t.bySku.get(sku);
    if (!product || !Number.isInteger(units)) {
      throw new Error(`corrupt state record for ${t.domain}: bad inventory entry ${sku}`);
    }
    product.inventory = units;
  }
}
function applyEvents(t, receiptId, events) {
  const prior = t.eventsByReceipt.get(receiptId) ?? [];
  for (const event of events ?? []) {
    prior.push(event);
    if (Number.isInteger(event.sequence)) {
      t.eventSequence = Math.max(t.eventSequence, event.sequence + 1);
    }
  }
  t.eventsByReceipt.set(receiptId, prior);
}

// Replay one record into memory. Throws on anything malformed: a record
// that parsed as JSON but is semantically invalid is corruption, not a
// torn write, and must fail startup wherever it appears.
function applyStateRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record) ||
      typeof record.type !== "string" || typeof record.domain !== "string") {
    throw new Error("corrupt state record: missing type/domain");
  }
  if (record.type === "tenant_onboarded") {
    if (tenants.has(record.domain)) {
      throw new Error(`corrupt state file: duplicate tenant_onboarded for ${record.domain}`);
    }
    const entries = Array.isArray(record.keys) && record.keys.length
      ? record.keys
      : [{
          key_id: record.delegated_key?.key_id, status: "active",
          public_key: record.delegated_key?.public_key,
          private_key_pem: record.delegated_key?.private_key_pkcs8_pem,
        }];
    const keys = keysFromEntries(entries, `state:${record.domain}`);
    const tenant = buildTenant(record.tenant, keys, record.delegation);
    tenants.set(record.domain, tenant);
    if (record.domain_challenge?.challenge_id) {
      domainChallenges.set(record.domain_challenge.challenge_id, { ...record.domain_challenge });
    }
    return;
  }
  if (record.type.startsWith("domain_challenge_")) {
    const challenge = record.challenge;
    if (!challenge || typeof challenge.challenge_id !== "string" ||
        challenge.domain !== record.domain ||
        !["dns_txt", "well_known"].includes(challenge.method) ||
        typeof challenge.token_hash !== "string" ||
        !["pending", "verified", "consumed"].includes(challenge.status)) {
      throw new Error(`corrupt state record for ${record.domain}: bad domain challenge`);
    }
    // Each transition carries the full challenge snapshot (hash only), so
    // replay is last-write-wins and a consumed challenge stays consumed.
    domainChallenges.set(challenge.challenge_id, { ...challenge });
    return;
  }
  const t = tenants.get(record.domain);
  if (!t) throw new Error(`corrupt state file: ${record.type} for unknown tenant ${record.domain}`);
  switch (record.type) {
    case "tenant_status_changed":
      if (!["active", "suspended"].includes(record.status)) {
        throw new Error(`corrupt state record for ${t.domain}: bad status ${record.status}`);
      }
      t.status = record.status;
      break;
    case "tenant_keys_changed":
      t.keys = keysFromEntries(record.keys, `state:${t.domain}`);
      t.key = activeKey(t);
      break;
    case "tenant_domain_verified":
      if (record.domain_control?.status !== "verified") {
        throw new Error(`corrupt state record for ${t.domain}: bad domain_control`);
      }
      t.domain_control = { ...record.domain_control };
      if (record.domain_challenge?.challenge_id) {
        domainChallenges.set(record.domain_challenge.challenge_id, { ...record.domain_challenge });
      }
      break;
    case "quote_issued":
      t.quotes.set(record.quote.quote_id, record.quote);
      break;
    case "approval_recorded":
      t.approvals.set(String(record.approval.approval_id), record.approval);
      t.approvalNonces.add(String(record.approval.nonce));
      t.approvalByQuote.set(record.approval.quote_id, String(record.approval.approval_id));
      break;
    case "execution_completed": {
      const quote = t.quotes.get(record.quote_id);
      if (quote) quote.executed = true;
      t.consumedApprovals.add(String(record.approval_id));
      t.receipts.set(record.receipt.receipt_id, record.receipt);
      t.orders.set(record.receipt.receipt_id, record.order);
      t.idempotency.set(record.idempotency_key, {
        payload_hash: record.payload_hash, receipt_id: record.receipt.receipt_id,
      });
      t.orderCounter = record.order_counter;
      applyInventory(t, record.inventory);
      applyEvents(t, record.receipt.receipt_id, record.events);
      if (record.webhook_entry) t.webhookLog.push(record.webhook_entry);
      break;
    }
    case "cancellation_completed": {
      const order = t.orders.get(record.receipt_id);
      if (order) order.status = "cancelled";
      t.cancellations.set(record.receipt_id, record.cancellation);
      t.receipts.set(record.cancellation.receipt_id, record.cancellation);
      applyInventory(t, record.inventory);
      applyEvents(t, record.receipt_id, record.events);
      if (record.webhook_entry) t.webhookLog.push(record.webhook_entry);
      break;
    }
    case "webhook_delivery": {
      const entry = t.webhookLog.find((e) => e.event_id === record.event_id);
      if (!entry) {
        throw new Error(`corrupt state file: webhook_delivery for unknown event ${record.event_id}`);
      }
      // Full delivery state; fields absent in pre-retry records keep the
      // entry's defaults. Legacy status "failed" (fire-and-forget era)
      // normalizes to retryable "pending" unless attempts are exhausted.
      entry.status = record.status === "failed"
        ? (record.attempts >= WEBHOOK_MAX_ATTEMPTS ? "dead_letter" : "pending")
        : record.status;
      entry.attempts = record.attempts;
      entry.response_status = record.response_status ?? null;
      entry.error = record.error ?? null;
      for (const field of ["first_attempt_at", "last_attempt_at", "delivered_at",
        "next_attempt_at", "dead_lettered_at", "dead_letter_reason", "redriven_at"]) {
        if (record[field] !== undefined) entry[field] = record[field];
      }
      if (Array.isArray(record.attempt_history)) entry.attempt_history = record.attempt_history;
      break;
    }
    default:
      throw new Error(`corrupt state file: unknown record type ${record.type}`);
  }
}

// Startup replay. Creates the parent directory and the 0600 file when
// absent. A torn final line is truncated from the file before any new
// append can turn it into a corrupt non-final line; corruption anywhere
// else throws and the process exits without listening.
function loadState() {
  if (!STATE_FILE) return;
  mkdirSync(dirname(STATE_FILE), { recursive: true });
  if (!existsSync(STATE_FILE)) {
    closeSync(openSync(STATE_FILE, "a", 0o600));
    chmodSync(STATE_FILE, 0o600);
    // Make the new directory entry itself durable.
    try {
      const dirFd = openSync(dirname(STATE_FILE), "r");
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* directory fsync unsupported on some filesystems */ }
    return;
  }
  if (!statSync(STATE_FILE).isFile()) return; // e.g. /dev/full: appends will fail per-request
  chmodSync(STATE_FILE, 0o600);
  const buf = readFileSync(STATE_FILE);
  if (buf.length === 0) return;
  // Split into lines with byte offsets so a torn tail can be truncated
  // exactly, whatever multi-byte UTF-8 the records contain.
  const lines = [];
  let start = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      lines.push({ start, text: buf.toString("utf8", start, i) });
      start = i + 1;
    }
  }
  const hasTrailingNewline = start === buf.length;
  if (!hasTrailingNewline) lines.push({ start, text: buf.toString("utf8", start) });
  const records = [];
  let tornAt = null;
  lines.forEach((line, index) => {
    if (line.text.trim() === "") return; // tolerate blank lines
    try {
      records.push(JSON.parse(line.text));
    } catch {
      const isFinalContentLine = lines.slice(index + 1).every((l) => l.text.trim() === "");
      if (!isFinalContentLine) {
        throw new Error(`corrupt state file ${STATE_FILE}: line ${index + 1} is not valid JSON`);
      }
      tornAt = line.start; // torn/partial final line: drop it below
    }
  });
  if (tornAt !== null) {
    truncateSync(STATE_FILE, tornAt);
    const fd = openSync(STATE_FILE, "r+");
    try { fsyncSync(fd); } finally { closeSync(fd); }
    console.error(`[gateway] WARNING: truncated torn final line in state file ${STATE_FILE} at byte ${tornAt}`);
  } else if (!hasTrailingNewline) {
    stateNeedsLeadingNewline = true; // valid last record, missing "\n"
  }
  for (const record of records) applyStateRecord(record);
  // State file is authoritative for tenant keys; mirror into the key file.
  if (GATEWAY_KEY_FILE) {
    for (const t of tenants.values()) {
      try { persistTenantKeys(t); } catch (err) {
        console.error(`[gateway] WARNING: key file sync failed for ${t.domain}: ${err.message}`);
      }
    }
  }
  console.error(`[gateway] replayed ${records.length} state record(s) from ${STATE_FILE}; ${tenants.size} tenant(s) restored`);
}

const businessRef = (t) => ({ domain: t.domain, legal_name: t.legal_name });
const brandOrigin = (t) => `https://${t.domain}`;
const signDoc = (t, doc) => signWith(activeKey(t), doc);

function heldUnits(t, sku, now = Date.now()) {
  let held = 0;
  for (const q of t.quotes.values()) {
    if (q.executed || Date.parse(q.expires_at) <= now) continue;
    for (const item of q.parameters.items) if (item.sku === sku) held += item.quantity;
  }
  return held;
}
const availableUnits = (t, product) => product.inventory - heldUnits(t, product.sku);

// Build (but do not record) a batch of lifecycle events for a receipt,
// chained onto the receipt's existing events with consecutive sequences.
// The caller persists them inside its state record, then applyEvents
// commits them — a failed append leaves sequences/events untouched.
function buildEvents(t, receiptId, specs) {
  const prior = [...(t.eventsByReceipt.get(receiptId) ?? [])];
  return specs.map(([eventType, subject, payload], i) => {
    const previous = prior[prior.length - 1];
    const unsigned = {
      event_id: randomUUID(),
      event_type: eventType,
      occurred_at: new Date().toISOString(),
      sequence: t.eventSequence + i,
      actor: { type: "business", id: t.domain },
      subject: { ...subject, capability_id: "product.order", business: businessRef(t) },
      previous_event_hash: previous ? previous.event_hash : null,
      payload,
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(t, unsigned);
    prior.push(event);
    return event;
  });
}

// ------------------------------------------------------------ order webhooks
// The brand's own systems (fulfillment, CRM, email) learn about agent orders
// via signed webhooks. Every order event is appended to the tenant's log
// whether or not a webhook_url is configured, so the log is the audit trail.
// Build the initial webhook log entry without recording or delivering it:
// the caller persists it inside its execution/cancellation record (so the
// entry is durable before the response), applies it to t.webhookLog, and
// only then starts delivery via startOrderWebhookDelivery.
function makeOrderWebhookEntry(t, type, data) {
  const unsigned = {
    event_id: randomUUID(),
    type,
    brand_domain: t.domain,
    occurred_at: new Date().toISOString(),
    data,
  };
  const payload = signDoc(t, unsigned); // brand can verify with the delegated public key
  return {
    event_id: unsigned.event_id,
    type,
    brand_domain: t.domain,
    occurred_at: unsigned.occurred_at,
    webhook_url: t.webhook_url,
    // logged (no endpoint) | pending (awaiting first attempt or retry) |
    // delivered | dead_letter (attempts exhausted; parked for redrive)
    status: t.webhook_url ? "pending" : "logged",
    attempts: 0,
    max_attempts: WEBHOOK_MAX_ATTEMPTS,
    response_status: null,
    error: null,
    first_attempt_at: null,
    last_attempt_at: null,
    delivered_at: null,
    next_attempt_at: t.webhook_url ? unsigned.occurred_at : null,
    dead_lettered_at: null,
    dead_letter_reason: null,
    redriven_at: null,
    attempt_history: [],
    payload, // byte-identical on every retry: receivers dedup by event_id
  };
}

// Delivery engine. One timer + one in-flight guard per (tenant, event):
// entries are independent, so a dead endpoint for one brand/event never
// head-of-line blocks another (spec §5). Timers are process-local; the
// durable state is the log entry itself (attempts/next_attempt_at/status
// persisted per attempt), so restart rescheduling is just re-arming timers
// from the replayed log (resumePendingWebhooks).
const webhookTimers = new Map(); // `${domain}:${event_id}` -> Timeout
const webhookInFlight = new Set();
const webhookKey = (t, entry) => `${t.domain}:${entry.event_id}`;

function webhookBackoffMs(attemptsSoFar, retryAfterMs) {
  const base = WEBHOOK_RETRY_DELAYS_MS[Math.min(attemptsSoFar - 1, WEBHOOK_RETRY_DELAYS_MS.length - 1)];
  const jittered = Math.round(base * (1 + Math.random() * WEBHOOK_JITTER_RATIO));
  // 429 + Retry-After is a floor, never shortened by our schedule (§5).
  return retryAfterMs !== null && retryAfterMs > jittered ? retryAfterMs : jittered;
}
function parseRetryAfterMs(header) {
  if (!header) return null;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(Math.round(seconds * 1000), 7 * 86_400_000);
  const at = Date.parse(header);
  if (!Number.isNaN(at)) return Math.min(Math.max(at - Date.now(), 0), 7 * 86_400_000);
  return null;
}

function scheduleWebhookDelivery(t, entry, delayMs) {
  if (!entry.webhook_url || entry.status !== "pending") return;
  const key = webhookKey(t, entry);
  const existing = webhookTimers.get(key);
  if (existing) clearTimeout(existing);
  const due = delayMs !== undefined
    ? delayMs
    : Math.max(0, Date.parse(entry.next_attempt_at ?? "") - Date.now() || 0);
  const timer = setTimeout(() => {
    webhookTimers.delete(key);
    void attemptWebhookDelivery(t, entry);
  }, Math.min(due, 2_147_483_647)); // setTimeout ceiling; re-armed on fire if still future
  timer.unref?.();
  webhookTimers.set(key, timer);
}

function persistWebhookOutcome(t, entry) {
  try {
    persistState({
      type: "webhook_delivery", domain: t.domain, recorded_at: new Date().toISOString(),
      event_id: entry.event_id, status: entry.status, attempts: entry.attempts,
      response_status: entry.response_status, error: entry.error,
      first_attempt_at: entry.first_attempt_at, last_attempt_at: entry.last_attempt_at,
      delivered_at: entry.delivered_at, next_attempt_at: entry.next_attempt_at,
      dead_lettered_at: entry.dead_lettered_at, dead_letter_reason: entry.dead_letter_reason,
      redriven_at: entry.redriven_at, attempt_history: entry.attempt_history,
    });
  } catch (err) {
    // No response left to fail: in-memory entry reflects what actually
    // happened; a restart reverts to the last persisted state and
    // redelivers (at-least-once; receiver dedups by event_id).
    console.error(`[gateway] WARNING: failed to persist webhook delivery outcome for ${t.domain}: ${err.message}`);
  }
}

async function attemptWebhookDelivery(t, entry) {
  const key = webhookKey(t, entry);
  if (!entry.webhook_url || entry.status !== "pending" || webhookInFlight.has(key)) return;
  // Timer may have fired early (setTimeout ceiling on multi-day delays).
  const waitMs = Date.parse(entry.next_attempt_at ?? "") - Date.now();
  if (waitMs > 1000) return scheduleWebhookDelivery(t, entry, waitMs);
  webhookInFlight.add(key);
  const attemptedAt = new Date().toISOString();
  let responseStatus = null;
  let error = null;
  let retryAfterMs = null;
  try {
    const res = await fetch(entry.webhook_url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        // Spec §5 headers; x-bap-* kept for receivers built on the prototype.
        "bap-event-id": entry.event_id,
        "bap-event-type": entry.type,
        "bap-signature": entry.payload.signature.value,
        "x-bap-event": entry.type,
        "x-bap-brand": t.domain,
        "x-bap-attempt": String(entry.attempts + 1),
      },
      body: JSON.stringify(entry.payload),
      signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
    });
    responseStatus = res.status;
    if (res.status === 429) retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"));
    await res.body?.cancel().catch(() => {}); // body ignored (§5); free the socket
    if (!res.ok) error = `webhook endpoint returned ${res.status}`;
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  } finally {
    webhookInFlight.delete(key);
  }

  entry.attempts += 1;
  entry.first_attempt_at ??= attemptedAt;
  entry.last_attempt_at = attemptedAt;
  entry.response_status = responseStatus;
  entry.error = error;
  const history = { attempt: entry.attempts, attempted_at: attemptedAt, response_status: responseStatus, error };
  if (error === null) {
    entry.status = "delivered";
    entry.delivered_at = new Date().toISOString();
    entry.next_attempt_at = null;
  } else if (entry.attempts >= WEBHOOK_MAX_ATTEMPTS) {
    // Dead-letter: parked, inspectable, redrivable — never silently dropped.
    entry.status = "dead_letter";
    entry.dead_lettered_at = new Date().toISOString();
    entry.dead_letter_reason = `max_attempts_exceeded (${WEBHOOK_MAX_ATTEMPTS}): ${error}`;
    entry.next_attempt_at = null;
    console.error(`[gateway] webhook dead-lettered for ${t.domain} event ${entry.event_id} after ${entry.attempts} attempts: ${error}`);
  } else {
    const delayMs = webhookBackoffMs(entry.attempts, retryAfterMs);
    history.next_delay_ms = delayMs;
    entry.status = "pending";
    entry.next_attempt_at = new Date(Date.now() + delayMs).toISOString();
  }
  entry.attempt_history = [...(entry.attempt_history ?? []), history];
  persistWebhookOutcome(t, entry);
  if (entry.status === "pending") scheduleWebhookDelivery(t, entry);
}

function startOrderWebhookDelivery(t, entry) {
  scheduleWebhookDelivery(t, entry, 0);
}

// Startup: re-arm timers for every undelivered entry restored from the
// state file (overdue retries fire immediately). Legacy entries persisted
// before retry existed may lack the new fields — normalize in place.
// Dead-lettered entries stay parked until an operator redrives them.
function resumePendingWebhooks() {
  let resumed = 0;
  for (const t of tenants.values()) {
    for (const entry of t.webhookLog) {
      entry.attempt_history ??= [];
      entry.max_attempts = WEBHOOK_MAX_ATTEMPTS;
      if (entry.status === "failed") {
        entry.status = entry.attempts >= WEBHOOK_MAX_ATTEMPTS ? "dead_letter" : "pending";
      }
      if (entry.status === "pending" && entry.attempts >= WEBHOOK_MAX_ATTEMPTS) {
        entry.status = "dead_letter";
        entry.dead_lettered_at ??= new Date().toISOString();
        entry.dead_letter_reason ??= `max_attempts_exceeded (${WEBHOOK_MAX_ATTEMPTS}): ${entry.error ?? "attempts exhausted before restart"}`;
        entry.next_attempt_at = null;
        persistWebhookOutcome(t, entry);
      }
      if (entry.status === "pending" && entry.webhook_url) {
        scheduleWebhookDelivery(t, entry);
        resumed++;
      }
    }
  }
  if (resumed) console.error(`[gateway] rescheduled ${resumed} pending webhook deliver${resumed === 1 ? "y" : "ies"} from state`);
  return resumed;
}

// Operator redrive of a dead-lettered entry: fresh attempt budget, history
// retained, immediate delivery. Persisted before scheduling so a crash
// between redrive and delivery still redelivers on restart.
function redriveWebhook(t, entry) {
  entry.status = "pending";
  entry.attempts = 0;
  entry.error = null;
  entry.response_status = null;
  entry.dead_lettered_at = null;
  entry.dead_letter_reason = null;
  entry.redriven_at = new Date().toISOString();
  entry.next_attempt_at = entry.redriven_at;
  persistWebhookOutcome(t, entry);
  scheduleWebhookDelivery(t, entry, 0);
  return entry;
}

// ---------------------------------------------------------------- plumbing

// Extension negotiation (spec/MUST-IGNORE-AND-VERSIONING.md): unknown
// optional extensions ignored; unknown required extensions refused.
const SUPPORTED_EXTENSIONS = ["org.businessagentprotocol.reference"];
function negotiateExtensions(req, res) {
  res.setHeader("bap-protocol-version", PROTOCOL_VERSION);
  const raw = req.headers["bap-extensions"];
  if (!raw) return true;
  const accepted = [];
  for (const part of String(raw).split(",")) {
    const [id, ...params] = part.trim().split(";").map((x) => x.trim());
    if (!id) continue;
    if (SUPPORTED_EXTENSIONS.includes(id)) { accepted.push(id); continue; }
    if (params.includes("required")) {
      fail(res, 400, "validation", "unsupported_extension",
        `Required extension ${id} is not supported. Supported: ${SUPPORTED_EXTENSIONS.join(", ")}`);
      return false;
    }
  }
  if (accepted.length) res.setHeader("bap-extensions-accepted", accepted.join(", "));
  return true;
}

function send(res, status, body, contentType = "application/json") {
  res.writeHead(status, { "content-type": contentType });
  res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
}
function fail(res, status, category, code, message, fieldErrors, details) {
  send(res, status, {
    code: `bap.${category}.${code}`,
    category,
    message,
    retryable: category === "transient" || category === "capacity",
    http_status: status,
    ...(fieldErrors ? { field_errors: fieldErrors } : {}),
    ...(details ? { details } : {}),
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  });
}
/** Client error carrying taxonomy fields; thrown by readJson, mapped in the router. */
class RequestError extends Error {
  constructor(status, category, code, message) {
    super(message);
    this.status = status;
    this.category = category;
    this.code = code;
  }
}
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
/**
 * Read a JSON object body with a hard size cap. Oversized, malformed, and
 * non-object bodies are taxonomy errors, never 500s or unbounded reads.
 */
async function readJson(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw new RequestError(413, "validation", "body_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    }
    chunks.push(chunk);
  }
  if (total === 0) return {};
  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new RequestError(400, "validation", "invalid_json", "Request body is not valid JSON.");
  }
  if (!isPlainObject(parsed)) {
    throw new RequestError(400, "validation", "invalid_json", "Request body must be a JSON object.");
  }
  return parsed;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[!-~]{8,128}$/; // printable ASCII, no spaces
const APPROVAL_METHODS = new Set(["explicit_confirmation", "biometric", "passkey", "delegated_mandate"]);
const PAYMENT_METHODS = new Set(["card_wallet", "card", "bank", "invoice", "escrow"]);
const APPROVAL_FIELDS = new Set([
  "approval_id", "quote_id", "capability_id", "commitment_hash", "approver",
  "approved_at", "expires_at", "single_use", "nonce", "scope",
  "approval_method", "payment_authorization", "signature", "extensions",
]);
const problem = (status, category, code, message) => ({ status, category, code, message });
const isMoney = (v) =>
  isPlainObject(v) && Number.isInteger(v.amount_minor) && v.amount_minor >= 0 &&
  typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);

/**
 * Validate an approval against its quote (schemas/approval.schema.json +
 * consent rules), per tenant. Returns the first problem found, or null.
 * Recording (nonce/id/quote binding) happens only after this passes, so a
 * rejected approval never burns the quote for the legitimate approver.
 */
function validateApproval(t, body, quote) {
  const price = quote.price;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) {
      return problem(400, "validation", "unknown_field", `Unknown approval field: ${field}`);
    }
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (t.approvals.has(body.approval_id) || (typeof body.nonce === "string" && t.approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  // One live approval per quote; an expired recorded approval may be
  // superseded (see seller example / conformance/faults.mjs).
  const priorApproval = t.approvals.get(t.approvalByQuote.get(quote.quote_id));
  if (priorApproval && Date.parse(priorApproval.expires_at) > Date.now()) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) return problem(400, "validation", "invalid_approver", "approver is required.");
  for (const field of Object.keys(approver)) {
    if (!["type", "pseudonymous_id", "platform"].includes(field)) {
      return problem(403, "policy", "data_overcollection", `approver.${field} is raw identity; only type/pseudonymous_id/platform are accepted.`);
    }
  }
  if (!["user", "delegate"].includes(approver.type) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(body.approved_at ?? "");
  const expiresAt = Date.parse(body.expires_at ?? "");
  // Symmetric ±5min clock-skew tolerance; backdated approvals rejected.
  if (Number.isNaN(approvedAt) || approvedAt > now + 5 * 60_000 ||
      approvedAt < Date.parse(quote.issued_at) - 5 * 60_000) {
    return problem(400, "consent", "invalid_approval_time", "approved_at must be a valid date-time within clock-skew tolerance of the quote and not in the future.");
  }
  if (Number.isNaN(expiresAt) || expiresAt <= now) {
    return problem(410, "consent", "approval_expired", "Approval has expired.");
  }
  if (expiresAt > Date.parse(quote.expires_at)) {
    return problem(400, "consent", "approval_outlives_quote", "Approval expires_at must not exceed the quote expiry.");
  }
  if (!APPROVAL_METHODS.has(body.approval_method)) {
    return problem(400, "validation", "invalid_approval_method", "approval_method is not recognized.");
  }
  const scope = body.scope;
  if (!isPlainObject(scope) || !isMoney(scope.max_amount) ||
      scope.max_amount.currency !== price.currency || scope.max_amount.amount_minor < price.amount_minor) {
    return problem(403, "consent", "scope_amount_insufficient", "scope.max_amount must cover the quote price in the quote currency.");
  }
  const allowedFields = new Set((quote.data_required ?? []).map((d) => String(d.field)));
  const consented = scope.data_fields_consented;
  if (!Array.isArray(consented) || consented.some((f) => typeof f !== "string") ||
      new Set(consented).size !== consented.length) {
    return problem(400, "validation", "invalid_scope", "scope.data_fields_consented must be an array of unique field names.");
  }
  for (const field of consented) {
    if (!allowedFields.has(field)) {
      return problem(403, "policy", "data_overcollection", `Data field ${field} is not in the quote's data_required.`);
    }
  }
  for (const d of quote.data_required ?? []) {
    if (d.required === true && !consented.includes(String(d.field))) {
      return problem(403, "consent", "required_data_not_consented", `Required data field ${d.field} was not consented to.`);
    }
  }
  const paymentRequired = quote.payment?.required === true;
  const payment = body.payment_authorization;
  if (paymentRequired && !isPlainObject(payment)) {
    return problem(402, "payment", "payment_authorization_invalid", "Quote requires a payment authorization bound to the commitment hash.");
  }
  if (isPlainObject(payment)) {
    for (const field of Object.keys(payment)) {
      if (!["authorization_id", "method", "provider", "token_reference", "amount_cap", "commitment_hash", "status"].includes(field)) {
        return problem(403, "policy", "data_overcollection", `payment_authorization.${field} is not accepted; raw payment credentials must never appear.`);
      }
    }
    const token = payment.token_reference;
    if (typeof token !== "string" || !token || token.length > 256 || /^[0-9][0-9 -]{11,}[0-9]$/.test(token)) {
      return problem(403, "policy", "data_overcollection", "token_reference must be an opaque provider token, never a card/account number.");
    }
    if (!PAYMENT_METHODS.has(payment.method) || payment.status !== "authorized" ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
        !isMoney(payment.amount_cap) || payment.amount_cap.currency !== price.currency ||
        payment.amount_cap.amount_minor < price.amount_minor) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Payment authorization must be authorized, bound to the commitment hash, with a cap >= quote price.");
    }
  }
  return null;
}
function requireAdmin(req, res) {
  if (!ADMIN_TOKEN) return true;
  if (req.headers["x-admin-token"] === ADMIN_TOKEN) return true;
  fail(res, 401, "consent", "admin_unauthorized", "x-admin-token header required for /admin/*.");
  return false;
}
function requireActiveTenant(res, domain) {
  const t = tenants.get(domain);
  if (!t) {
    fail(res, 404, "validation", "unknown_brand", `No onboarded brand for domain: ${domain}`);
    return null;
  }
  if (t.status !== "active") {
    fail(res, 410, "business_fault", "brand_suspended", `${t.name} is suspended on this gateway.`);
    return null;
  }
  if (!DEV_MODE && !isDomainVerified(t)) {
    // Covers dev-mode and pre-proof legacy tenants restored from state:
    // claiming/serving a domain in production requires current proof.
    fail(res, 403, "consent", "domain_control_unverified",
      `${t.domain} has no current domain-control proof on this gateway. ` +
      "Issue and verify a domain challenge to attach proof to the tenant.");
    return null;
  }
  return t;
}

// --------------------------------------------------------------- discovery
function discoveryDoc(t) {
  const origin = brandOrigin(t);
  return signDoc(t, {
    bap_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    business: {
      legal_name: t.legal_name,
      display_name: t.name,
      domain: t.domain,
      service_areas: ["US"],
    },
    signing_keys: publicSigningKeys(t.keys, "discovery"),
    endpoints: {
      capabilities: `${origin}/bap/capabilities`,
      actions: `${origin}/bap/actions`,
      conversation: `${origin}/bap/actions/support`,
    },
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: t.vertical_profiles,
    conformance_level: "L4",
    policies: {
      data_use_url: `${origin}/privacy`,
      agent_conduct_url: `${origin}/agent-policy`,
      terms_url: `${origin}/terms`,
      retention_days: 365,
      rate_limits: { requests_per_minute: 120, burst: 20 },
    },
    // Only claim what was actually proven. Dev-mode/legacy tenants get an
    // empty list rather than a gateway-asserted domain_control claim.
    verification_claims: isDomainVerified(t)
      ? [{
          claim: "domain_control",
          issuer: GATEWAY_DOMAIN,
          ...(t.domain_control.evidence?.url ? { evidence_url: t.domain_control.evidence.url } : {}),
          ...(t.domain_control.reverify_by ? { expires_at: t.domain_control.reverify_by } : {}),
        }]
      : [],
    human_fallback: { url: `${origin}/`, support_email: t.support_email },
    scopes_supported: [
      { id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" },
      { id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
      { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
    ],
    extensions_supported: [{ id: "org.businessagentprotocol.reference", version: "1", required: false }],
    graceful_gaps: t.graceful_gaps ?? {
      unsupported: [{ action: "in_person_services", reason: "Not offered via agents", alternative: `${origin}/` }],
      feedback_endpoint: `${origin}/bap/feedback`,
    },
    conversation_policy: {
      ai_disclosure_required: true, human_handoff_available: true,
      participant: { kind: "ai_agent", role: "business_agent", display_name: `${t.name} assistant`, disclosure: `AI assistant for ${t.name}` },
    },
    updated_at: new Date().toISOString(),
    extensions: {
      "org.businessagentprotocol.gateway": {
        hosted_by: GATEWAY_DOMAIN,
        domain_control: { ...t.domain_control },
        gateway_discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
        delegations: [
          {
            delegate_domain: t.delegation.delegate_domain,
            delegate_keys: publicSigningKeys(t.keys),
            scope: t.delegation.scope,
            valid_from: t.delegation.valid_from,
            valid_until: t.delegation.valid_until,
          },
        ],
        note:
          "Hosted business agent: the gateway operates this endpoint under the brand's delegation. " +
          "Delegation does not transfer liability; the brand remains bound by quotes/receipts issued here.",
      },
    },
  });
}

const DATA_REQUIRED_ORDER = [
  { field: "user.pseudonymous_id", purpose: "Identify the order without raw user identity", required: true, retention_days: 365 },
  { field: "shipping.recipient_name", purpose: "Address the parcel; released by the personal agent only after approval", required: false, retention_days: 365 },
  { field: "shipping.address", purpose: "Deliver the order; released only after approval", required: false, retention_days: 365 },
  { field: "contact.email", purpose: "Shipping notifications, if the user consents", required: false, retention_days: 365 },
];

function capabilities(t) {
  const base = (id, actionType, title, description) => ({
    capability_id: id,
    version: "1.0.0",
    action_type: actionType,
    title,
    description,
    business: businessRef(t),
    vertical_profiles: t.vertical_profiles,
    scopes: ({ search: [{ id: "orders.read", change: "read", reversibility: "fully_reversible", personal_data: "none" }],
      order: [{ id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" }],
      cancel: [{ id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" }],
      support: [{ id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" }] })[actionType] ?? [],
    rate_limits: { requests_per_minute: 120, burst: 20 },
    sla: { response_time_ms_p95: 2000, availability_percent: 99 },
  });
  const firstSku = t.catalog.find((p) => p.inventory > 0)?.sku ?? t.catalog[0]?.sku;
  return {
    capabilities: [
      {
        // Listed first: the transactable capability (validator quotes it).
        ...base("product.order", "order", `Order from ${t.name}`,
          "Binding quote with shipping and tax, inventory held until quote expiry, then hash-bound approval and idempotent execution."),
        input_schema: {
          type: "object",
          required: ["items"],
          properties: {
            items: {
              type: "array", minItems: 1,
              items: {
                type: "object", required: ["sku", "quantity"],
                properties: { sku: { type: "string" }, quantity: { type: "integer", minimum: 1, maximum: 20 } },
                additionalProperties: false,
              },
            },
            shipping_region: { type: "string", description: "US state code for tax/shipping, e.g. CA. Full address is released only after approval." },
            shipping_method: { type: "string", enum: ["standard", "expedited", "local_pickup"] },
            payment_plan: { type: "string", enum: ["full", "deposit"] },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object", required: ["order_reference", "estimated_ship_date"],
          properties: { order_reference: { type: "string" }, estimated_ship_date: { type: "string", format: "date" } },
        },
        pricing: { model: "quoted", currency: t.currency, notes: "Catalog price + shipping + tax, fixed exactly in the signed quote." },
        commitment: { binding_quote: true, hold_duration_seconds: QUOTE_TTL_MS / 1000, cancellation_policy: t.cancellation_policy },
        approval_requirement: "user_approval",
        data_required: DATA_REQUIRED_ORDER,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: [
          "bap.validation.unknown_capability", "bap.validation.unknown_sku",
          "bap.capacity.insufficient_inventory", "bap.consent.commitment_hash_mismatch",
          "bap.payment.payment_authorization_invalid",
        ],
        extensions: {
          "org.businessagentprotocol.reference": {
            example_input: { items: [{ sku: firstSku, quantity: 1 }], shipping_region: "CA", shipping_method: "standard", payment_plan: "full" },
          },
        },
      },
      {
        ...base("product.search", "search", `Search ${t.name}`,
          "Search the catalog by keyword, price, and live availability. No identity required."),
        input_schema: {
          type: "object",
          properties: {
            query: { type: "string" },
            max_price_minor: { type: "integer", minimum: 0 },
            in_stock_only: { type: "boolean" },
          },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["results"], properties: { results: { type: "array", items: { type: "object" } } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: "Search is informational; only a signed quote binds price and inventory." },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.unknown_capability"],
      },
      {
        ...base("order.cancel", "cancel", "Cancel an order", "Cancel before shipment for a full refund; idempotent, restocks inventory."),
        input_schema: {
          type: "object", required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" }, idempotency_key: { type: "string" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "user_approval",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Match the order to its buyer", required: false, retention_days: 365 }],
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: ["bap.validation.unknown_receipt"],
      },
      {
        ...base("order.status", "support", "Order status", "Fulfillment status and signed lifecycle events for an order receipt."),
        input_schema: {
          type: "object", required: ["receipt_id"],
          properties: { receipt_id: { type: "string", format: "uuid" } },
          additionalProperties: false,
        },
        output_schema: { type: "object", required: ["status"], properties: { status: { type: "string" } } },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "none",
        data_required: [],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.unknown_receipt"],
      },
      {
        ...base("shop.support", "support", `Message ${t.name}`,
          "Support conversation with the brand's business agent; a human can join. Conversation never expands consent."),
        input_schema: {
          type: "object", required: ["message"],
          properties: {
            message: { type: "string", minLength: 1 },
            receipt_id: { type: "string", format: "uuid" },
            pseudonymous_id: { type: "string" },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object", required: ["ticket_id", "reply"],
          properties: { ticket_id: { type: "string" }, reply: { type: "string" } },
        },
        pricing: { model: "free", currency: t.currency },
        commitment: { binding_quote: false, hold_duration_seconds: null, cancellation_policy: t.cancellation_policy },
        approval_requirement: "none",
        data_required: [{ field: "user.pseudonymous_id", purpose: "Thread the conversation without raw identity", required: false, retention_days: 365 }],
        idempotency: { required: false, key_ttl_seconds: 0 },
        error_codes: ["bap.validation.invalid_message"],
      },
    ],
  };
}

// ------------------------------------------------------------------- admin
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;
const SKU_RE = /^[a-z0-9][a-z0-9-_]*$/i;

// ------------------------------------------------------- domain control
// A challenge proves the operator onboarding a tenant can publish content
// under the claimed domain. It does not prove legal identity, trademark
// rights, or that the catalog is truthful; those remain separate tiers.
// Tokens are 256-bit random, shown once at issuance, stored only as a
// SHA-256 hash, bound to one domain + method + gateway, expiring, and
// consumed by the onboarding (or re-verification) that relies on them.
const DOMAIN_CHALLENGE_PREFIX = "business-agent-domain-verification";
const DOMAIN_PROOF_TTL_MS = 90 * 86400_000; // re-prove quarterly, like badges
const isDomainVerified = (t, now = Date.now()) =>
  t?.domain_control?.status === "verified" &&
  (!t.domain_control.reverify_by || Date.parse(t.domain_control.reverify_by) > now);
const domainChallengeHost = (domain) => `_business-agent-challenge.${domain}`;
const domainChallengeUrl = (domain) => `https://${domain}/.well-known/business-agent-challenge.txt`;
const domainTokenHash = (token) => createHash("sha256").update(token, "utf8").digest("hex");

function domainChallengeInstructions(challenge, token = null) {
  const value = token ? `${DOMAIN_CHALLENGE_PREFIX}=${token}` : `${DOMAIN_CHALLENGE_PREFIX}=<token from issuance>`;
  return challenge.method === "dns_txt"
    ? {
        method: "dns_txt",
        record_type: "TXT",
        record_name: domainChallengeHost(challenge.domain),
        record_value: value,
        note: "Publish exactly this TXT value, wait for DNS propagation, then call the verify endpoint. Remove it after onboarding if you wish; the proof is recorded by the gateway.",
      }
    : {
        method: "well_known",
        url: domainChallengeUrl(challenge.domain),
        body: value,
        note: "Serve exactly this value as the HTTPS response body (200, no redirect), then call the verify endpoint. Remove it after onboarding if you wish; the proof is recorded by the gateway.",
      };
}
function publicDomainChallenge(challenge, token = null) {
  return {
    challenge_id: challenge.challenge_id,
    domain: challenge.domain,
    method: challenge.method,
    status: challenge.status,
    created_at: challenge.created_at,
    expires_at: challenge.expires_at,
    attempts: challenge.attempts,
    attempts_remaining: Math.max(0, DOMAIN_CHALLENGE_MAX_ATTEMPTS - challenge.attempts),
    verified_at: challenge.verified_at,
    consumed_at: challenge.consumed_at,
    ...(token ? { token } : {}),
    instructions: domainChallengeInstructions(challenge, token),
    verify_url: `/admin/domain-challenges/${challenge.challenge_id}/verify`,
  };
}
function domainProofFromChallenge(challenge, verifiedAt) {
  return {
    status: "verified",
    method: challenge.method,
    verified_at: verifiedAt,
    reverify_by: new Date(Date.parse(verifiedAt) + DOMAIN_PROOF_TTL_MS).toISOString(),
    challenge_id: challenge.challenge_id,
    gateway_domain: GATEWAY_DOMAIN,
    evidence: challenge.method === "dns_txt"
      ? { type: "dns_txt", record_name: domainChallengeHost(challenge.domain) }
      : { type: "well_known", url: domainChallengeUrl(challenge.domain) },
  };
}
function persistDomainChallenge(challenge, type) {
  persistState({
    type,
    domain: challenge.domain,
    recorded_at: new Date().toISOString(),
    challenge: { ...challenge },
  });
}

// Mock resolver (tests only; refused under NODE_ENV=production above). The
// file is deliberately re-read per verification: a test issues a challenge,
// then writes the evidence a real brand would publish, then verifies.
function loadDomainMock() {
  if (!DOMAIN_MOCK_ENABLED) return null;
  try {
    const parsed = JSON.parse(readFileSync(DOMAIN_MOCK_FILE, "utf8"));
    if (!isPlainObject(parsed)) throw new Error("mock file must contain a JSON object");
    return parsed;
  } catch (err) {
    if (err.code === "ENOENT") return {};
    throw new Error(`domain verification mock file is unreadable: ${err.message}`);
  }
}
function mockTxtValues(mock, host) {
  const raw = mock?.dns_txt?.[host];
  if (raw === undefined) return [];
  const records = Array.isArray(raw) ? raw : [raw];
  return records.map((record) => Array.isArray(record) ? record.map(String).join("") : String(record));
}
async function dnsTxtEvidence(challenge) {
  const host = domainChallengeHost(challenge.domain);
  const mock = loadDomainMock();
  if (mock) return mockTxtValues(mock, host);
  try {
    const records = await resolveTxt(host);
    return records.map((chunks) => chunks.join(""));
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    throw err;
  }
}

function isPrivateIp(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) || // CGNAT shared address space
      (a === 169 && b === 254) || // link-local / cloud metadata
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 0 || b === 168)) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0) || a >= 240;
  }
  if (isIP(ip) === 6) {
    const normalized = ip.toLowerCase();
    return normalized === "::" || normalized === "::1" ||
      normalized.startsWith("fc") || normalized.startsWith("fd") || // unique-local
      /^fe[89ab]/.test(normalized) || // link-local
      normalized.startsWith("ff") || // multicast
      normalized.startsWith("2001:db8:") || // documentation
      normalized.startsWith("::ffff:"); // v4-mapped: refuse rather than decode
  }
  return true; // unparseable resolver output is not evidence
}
async function assertPublicWellKnownHost(domain) {
  const results = await Promise.allSettled([resolve4(domain), resolve6(domain)]);
  const addresses = results.flatMap((r) => r.status === "fulfilled" ? r.value : []);
  if (!addresses.length) throw new Error(`no A/AAAA records resolved for ${domain}`);
  // Any private answer poisons the set: a rebinding domain must not get a
  // second chance through fetch's own resolution. (Residual TOCTOU between
  // this check and fetch remains; production should pin the validated IP
  // with SNI/Host preserved — see docs/GATEWAY.md §4.8.)
  if (addresses.some(isPrivateIp)) {
    throw new Error(`${domain} resolves to a non-public address; refusing well-known fetch`);
  }
}
async function wellKnownEvidence(challenge) {
  const url = domainChallengeUrl(challenge.domain);
  const mock = loadDomainMock();
  if (mock) {
    const raw = mock?.well_known?.[challenge.domain] ?? mock?.well_known?.[url];
    if (raw === undefined) return [];
    const status = isPlainObject(raw) ? Number(raw.status ?? 200) : 200;
    const body = isPlainObject(raw) ? String(raw.body ?? "") : String(raw);
    if (status !== 200) throw new Error(`well-known challenge returned HTTP ${status}`);
    return [body];
  }
  await assertPublicWellKnownHost(challenge.domain);
  const res = await fetch(url, {
    redirect: "manual", // proof must be served by the claimed domain itself
    signal: AbortSignal.timeout(5_000),
    headers: { accept: "text/plain", "user-agent": `business-agent-gateway/${PROTOCOL_VERSION}` },
  });
  if (res.status !== 200) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`well-known challenge returned HTTP ${res.status}`);
  }
  const reader = res.body?.getReader();
  if (!reader) return [await res.text()];
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > 16 * 1024) {
      await reader.cancel().catch(() => {});
      throw new Error("well-known challenge body exceeds 16 KiB");
    }
    chunks.push(value);
  }
  return [Buffer.concat(chunks).toString("utf8")];
}
function evidenceContainsToken(values, challenge) {
  const expected = Buffer.from(challenge.token_hash, "hex");
  const candidates = [];
  for (const value of values) {
    for (const match of String(value).matchAll(new RegExp(`${DOMAIN_CHALLENGE_PREFIX}=([A-Za-z0-9_-]+)`, "g"))) {
      candidates.push(match[1]);
    }
    // A bare token line is accepted for the well-known file (the file's
    // location is already namespaced); DNS requires the prefixed value.
    if (challenge.method === "well_known") {
      for (const line of String(value).split(/\r?\n/)) {
        const trimmed = line.trim();
        if (/^bap_dcv_[A-Za-z0-9_-]+$/.test(trimmed)) candidates.push(trimmed);
      }
    }
  }
  return candidates.some((candidate) => {
    const actual = Buffer.from(domainTokenHash(candidate), "hex");
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  });
}

async function handleCreateDomainChallenge(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req);
  const domain = String(body.domain ?? "").toLowerCase();
  const method = String(body.method ?? "dns_txt");
  if (!DOMAIN_RE.test(domain)) {
    return fail(res, 400, "validation", "invalid_domain", "domain must be a valid hostname.");
  }
  if (!["dns_txt", "well_known"].includes(method)) {
    return fail(res, 400, "validation", "invalid_challenge_method",
      "method must be dns_txt or well_known.");
  }
  const existing = tenants.get(domain);
  if (existing && isDomainVerified(existing)) {
    return fail(res, 409, "validation", "domain_already_verified",
      `${domain} already has current domain-control proof on this gateway.`);
  }
  const now = new Date();
  const token = `bap_dcv_${randomBytes(32).toString("base64url")}`;
  const challenge = {
    challenge_id: randomUUID(),
    domain,
    method,
    token_hash: domainTokenHash(token),
    gateway_domain: GATEWAY_DOMAIN,
    status: "pending",
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + DOMAIN_CHALLENGE_TTL_MS).toISOString(),
    attempts: 0,
    verified_at: null,
    consumed_at: null,
  };
  // Durable before visible, like onboarding; only the hash is persisted.
  persistDomainChallenge(challenge, "domain_challenge_issued");
  domainChallenges.set(challenge.challenge_id, challenge);
  send(res, 201, {
    ...publicDomainChallenge(challenge, token),
    next_steps: [
      "Publish the challenge value exactly as instructed.",
      `POST /admin/domain-challenges/${challenge.challenge_id}/verify`,
      existing
        ? "Verification attaches proof to the existing tenant and consumes the challenge."
        : "Then POST /admin/brands with domain_challenge_id set to this challenge_id; onboarding consumes it.",
    ],
  });
}

async function handleVerifyDomainChallenge(req, res, challengeId) {
  if (!requireAdmin(req, res)) return;
  await readJson(req).catch(() => ({})); // body optional; drain if present
  const challenge = domainChallenges.get(challengeId);
  if (!challenge) {
    return fail(res, 404, "validation", "unknown_domain_challenge",
      `No domain challenge with id: ${challengeId}`);
  }
  if (challenge.status === "consumed") {
    return fail(res, 409, "validation", "domain_challenge_consumed",
      "This challenge was already consumed; issue a new one.");
  }
  if (challenge.status === "verified") {
    return send(res, 200, {
      ...publicDomainChallenge(challenge),
      domain_control: domainProofFromChallenge(challenge, challenge.verified_at),
      next_step: "POST /admin/brands with domain_challenge_id set to this challenge_id before it expires.",
    });
  }
  if (Date.parse(challenge.expires_at) <= Date.now()) {
    return fail(res, 410, "validation", "domain_challenge_expired",
      "This challenge has expired; issue a new one.");
  }
  if (challenge.attempts >= DOMAIN_CHALLENGE_MAX_ATTEMPTS) {
    return fail(res, 429, "capacity", "domain_challenge_attempts_exhausted",
      "Verification attempt limit reached; issue a new challenge.");
  }

  let values;
  let lookupError = null;
  try {
    values = challenge.method === "dns_txt"
      ? await dnsTxtEvidence(challenge)
      : await wellKnownEvidence(challenge);
  } catch (err) {
    values = [];
    lookupError = err instanceof Error ? err.message : String(err);
  }

  // Re-read after the await: a concurrent verify/onboard may have moved
  // this challenge while evidence was being fetched.
  const current = domainChallenges.get(challengeId);
  if (!current || current.status === "consumed") {
    return fail(res, 409, "validation", "domain_challenge_consumed",
      "This challenge was already consumed; issue a new one.");
  }
  if (current.status === "verified") {
    return send(res, 200, {
      ...publicDomainChallenge(current),
      domain_control: domainProofFromChallenge(current, current.verified_at),
    });
  }
  if (Date.parse(current.expires_at) <= Date.now()) {
    return fail(res, 410, "validation", "domain_challenge_expired",
      "This challenge has expired; issue a new one.");
  }

  if (!evidenceContainsToken(values, current)) {
    const attempted = { ...current, attempts: current.attempts + 1 };
    persistDomainChallenge(attempted, "domain_challenge_attempt_failed");
    domainChallenges.set(attempted.challenge_id, attempted);
    return fail(res, 422, "validation", "domain_control_not_proven",
      lookupError
        ? `Challenge evidence could not be read: ${lookupError}`
        : "Challenge token was not found in the published evidence. Check propagation and exact value.",
      undefined,
      {
        challenge: publicDomainChallenge(attempted),
        ...(lookupError ? { lookup_error: lookupError } : {}),
      });
  }

  const verifiedAt = new Date().toISOString();
  const proof = domainProofFromChallenge(current, verifiedAt);
  const existing = tenants.get(current.domain);
  if (existing && !isDomainVerified(existing)) {
    // Migration / re-verification: attach + consume in one durable record.
    const consumed = { ...current, status: "consumed", verified_at: verifiedAt, consumed_at: verifiedAt };
    persistState({
      type: "tenant_domain_verified",
      domain: current.domain,
      recorded_at: verifiedAt,
      domain_control: proof,
      domain_challenge: consumed,
    });
    existing.domain_control = proof;
    domainChallenges.set(consumed.challenge_id, consumed);
    return send(res, 200, {
      ...publicDomainChallenge(consumed),
      domain_control: proof,
      tenant_attached: true,
      next_step: "Domain control is proven for the existing tenant; no onboarding step remains.",
    });
  }
  const verified = { ...current, status: "verified", verified_at: verifiedAt };
  persistDomainChallenge(verified, "domain_challenge_verified");
  domainChallenges.set(verified.challenge_id, verified);
  send(res, 200, {
    ...publicDomainChallenge(verified),
    domain_control: proof,
    tenant_attached: false,
    next_step: "POST /admin/brands with domain_challenge_id set to this challenge_id before it expires; onboarding consumes it.",
  });
}

// Resolve the proof an onboarding request relies on. Returns
// {domainControl, consumedChallenge} or null after sending the error.
// No await between this check and tenant registration in handleOnboard,
// so check-and-consume is atomic within the event loop.
function domainControlForOnboard(body, domain, res) {
  const challengeId = body.domain_challenge_id ? String(body.domain_challenge_id) : null;
  if (!challengeId) {
    if (DEV_MODE) {
      return {
        domainControl: { status: "unverified", method: "dev_mode", verified_at: null, challenge_id: null },
        consumedChallenge: null,
      };
    }
    fail(res, 403, "consent", "domain_control_required",
      `Production onboarding requires domain-control proof for ${domain}. ` +
      "Issue a challenge, publish it via DNS TXT or the well-known file, verify it, " +
      "then retry with domain_challenge_id. (Local demos may set GATEWAY_DEV_MODE=1.)",
      undefined,
      {
        challenge_endpoint: "/admin/domain-challenges",
        methods: ["dns_txt", "well_known"],
        dns_record_name: domainChallengeHost(domain),
        well_known_url: domainChallengeUrl(domain),
      });
    return null;
  }
  const challenge = domainChallenges.get(challengeId);
  if (!challenge) {
    fail(res, 404, "validation", "unknown_domain_challenge",
      `No domain challenge with id: ${challengeId}`);
    return null;
  }
  if (challenge.status === "consumed") {
    fail(res, 409, "validation", "domain_challenge_consumed",
      "This challenge was already consumed; issue a new one.");
    return null;
  }
  if (challenge.domain !== domain) {
    fail(res, 403, "consent", "domain_challenge_domain_mismatch",
      `Challenge was issued for ${challenge.domain}, not ${domain}.`);
    return null;
  }
  if (challenge.status !== "verified") {
    fail(res, 403, "consent", "domain_control_not_proven",
      "Challenge has not been verified yet; publish the token and call its verify endpoint first.");
    return null;
  }
  if (Date.parse(challenge.expires_at) <= Date.now()) {
    fail(res, 410, "validation", "domain_challenge_expired",
      "Verified challenge expired before onboarding; issue and verify a new one.");
    return null;
  }
  const consumedAt = new Date().toISOString();
  return {
    domainControl: domainProofFromChallenge(challenge, challenge.verified_at),
    consumedChallenge: { ...challenge, status: "consumed", consumed_at: consumedAt },
  };
}

function validateBrandInput(body) {
  const errors = [];
  if (!body || typeof body !== "object") return ["body must be a JSON object"];
  if (!DOMAIN_RE.test(String(body.domain ?? "").toLowerCase())) errors.push("domain must be a valid hostname");
  if (!String(body.name ?? "").trim()) errors.push("name is required");
  if (!Array.isArray(body.catalog) || body.catalog.length === 0) {
    errors.push("catalog must be a non-empty array");
  } else {
    const seen = new Set();
    body.catalog.forEach((p, i) => {
      if (!SKU_RE.test(String(p?.sku ?? ""))) errors.push(`catalog[${i}].sku is invalid`);
      else if (seen.has(p.sku)) errors.push(`catalog[${i}].sku duplicates ${p.sku}`);
      else seen.add(p.sku);
      if (!String(p?.name ?? "").trim()) errors.push(`catalog[${i}].name is required`);
      if (!Number.isInteger(p?.price_minor) || p.price_minor < 0) errors.push(`catalog[${i}].price_minor must be an integer >= 0`);
      if (!Number.isInteger(p?.inventory) || p.inventory < 0) errors.push(`catalog[${i}].inventory must be an integer >= 0`);
    });
  }
  if (body.webhook_url !== undefined && body.webhook_url !== null) {
    try {
      const u = new URL(String(body.webhook_url));
      if (!["http:", "https:"].includes(u.protocol)) errors.push("webhook_url must be http(s)");
    } catch {
      errors.push("webhook_url must be a valid URL");
    }
  }
  return errors;
}

function tenantSummary(t) {
  return {
    domain: t.domain,
    name: t.name,
    legal_name: t.legal_name,
    status: t.status,
    onboarded_at: t.onboarded_at,
    domain_control: { ...t.domain_control },
    vertical_profiles: t.vertical_profiles,
    discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
    canonical_discovery_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
    endpoints: {
      capabilities: `${brandOrigin(t)}/bap/capabilities`,
      actions: `${brandOrigin(t)}/bap/actions`,
    },
    delegated_key: { key_id: activeKey(t).key_id, algorithm: "Ed25519", public_key: activeKey(t).public_key },
    signing_keys: publicSigningKeys(t.keys),
    delegation: t.delegation,
    webhook_url: t.webhook_url,
    catalog_size: t.catalog.length,
    orders: t.orders.size,
  };
}

async function handleOnboard(req, res) {
  if (!requireAdmin(req, res)) return;
  const body = await readJson(req);
  const errors = validateBrandInput(body);
  if (errors.length) {
    return fail(res, 400, "validation", "invalid_brand", "Brand onboarding input is invalid.",
      errors.map((issue) => ({ field: "brand", issue })));
  }
  const domain = String(body.domain).toLowerCase();
  if (tenants.has(domain)) {
    return fail(res, 409, "validation", "brand_already_onboarded", `${domain} is already onboarded on this gateway.`);
  }
  const proof = domainControlForOnboard(body, domain, res);
  if (!proof) return;
  const t = createTenant(body, proof.domainControl);
  // Durable before visible: append first (failed append = 500, tenant not
  // registered, challenge not consumed), then mirror keys to
  // GATEWAY_KEY_FILE, then register tenant + consumed challenge together.
  persistState(tenantOnboardedRecord(t, proof.consumedChallenge));
  try {
    persistTenantKeys(t);
  } catch (err) {
    if (!STATE_FILE) throw err;
    console.error(`[gateway] WARNING: key file sync failed for ${t.domain} (state file is authoritative): ${err.message}`);
  }
  tenants.set(domain, t);
  if (proof.consumedChallenge) {
    domainChallenges.set(proof.consumedChallenge.challenge_id, proof.consumedChallenge);
  }
  send(res, 201, {
    ...tenantSummary(t),
    next_steps: [
      `Point https://${t.domain}/.well-known/business-agent.json and https://${t.domain}/bap/* at this gateway (CNAME/reverse proxy), or link agents to the gateway discovery_url.`,
      "Verify the delegation by fetching the discovery document and checking the signature against delegated_key.public_key.",
      "Submit the brand domain to a verified registry for an expiring conformance badge; gateway listing alone is not independent verification.",
    ],
  });
}

// ---------------------------------------------------------------- discover
// Registry-style discovery across onboarded brands. This is the gateway's
// own directory (hosted brands only) — a convenience entry point, never a
// gatekeeper: agents can always go straight to a brand's well-known doc.
function handleDiscover(res, url) {
  const capability = url.searchParams.get("capability");
  const actionType = url.searchParams.get("action_type");
  const profile = url.searchParams.get("profile");
  const q = (url.searchParams.get("q") ?? "").toLowerCase().trim();
  const listings = [...tenants.values()]
    .filter((t) => t.status === "active" && (DEV_MODE || isDomainVerified(t)))
    .map((t) => {
      const caps = capabilities(t).capabilities;
      const matchingProducts = q
        ? t.catalog
            .filter((p) => `${p.name} ${p.description} ${p.tags.join(" ")} ${p.sku}`.toLowerCase().includes(q))
            .map((p) => ({ sku: p.sku, name: p.name, price: money(p.price_minor, t.currency), in_stock: availableUnits(t, p) > 0 }))
        : undefined;
      return {
        domain: t.domain,
        name: t.name,
        legal_name: t.legal_name,
        status: t.status,
        vertical_profiles: t.vertical_profiles,
        conformance_level: "L4",
        discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/business-agent.json`,
        canonical_discovery_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
        capabilities: caps.map((c) => ({ capability_id: c.capability_id, action_type: c.action_type, title: c.title })),
        hosted_by: GATEWAY_DOMAIN,
        domain_control: { ...t.domain_control },
        onboarded_at: t.onboarded_at,
        ...(matchingProducts ? { matching_products: matchingProducts } : {}),
        _caps: caps,
      };
    })
    .filter((l) => !capability || l._caps.some((c) => c.capability_id === capability))
    .filter((l) => !actionType || l._caps.some((c) => c.action_type === actionType))
    .filter((l) => !profile || l.vertical_profiles.includes(profile))
    .filter((l) => !q || l.name.toLowerCase().includes(q) || (l.matching_products?.length ?? 0) > 0)
    .sort((a, b) => a.domain.localeCompare(b.domain)) // alphabetical; no pay-to-rank
    .map(({ _caps, ...listing }) => listing);
  send(res, 200, { gateway: GATEWAY_DOMAIN, count: listings.length, listings });
}

// ------------------------------------------------------------- BAP actions
function publicProduct(t, p) {
  const available = availableUnits(t, p);
  return {
    sku: p.sku,
    name: p.name,
    description: p.description,
    price: money(p.price_minor, t.currency),
    inventory_available: available,
    in_stock: available > 0,
    tags: p.tags,
    url: `${brandOrigin(t)}/products/${p.sku}`,
  };
}

async function handleSearch(t, req, res) {
  const body = await readJson(req);
  if (body.capability_id && body.capability_id !== "product.search") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability for search: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? body ?? {};
  if (!isPlainObject(params)) return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  for (const field of Object.keys(params)) {
    if (!["query", "max_price_minor", "in_stock_only", "capability_id"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  if ((params.query !== undefined && typeof params.query !== "string") ||
      (params.max_price_minor !== undefined && (!Number.isInteger(params.max_price_minor) || params.max_price_minor < 0)) ||
      (params.in_stock_only !== undefined && typeof params.in_stock_only !== "boolean")) {
    return fail(res, 400, "validation", "invalid_parameters", "query must be a string, max_price_minor a non-negative integer, in_stock_only a boolean.");
  }
  const query = String(params.query ?? "").toLowerCase().trim();
  const results = t.catalog
    .map((p) => publicProduct(t, p))
    .filter((p) => !query || `${p.name} ${p.description} ${p.tags.join(" ")} ${p.sku}`.toLowerCase().includes(query))
    .filter((p) => params.max_price_minor === undefined || p.price.amount_minor <= params.max_price_minor)
    .filter((p) => !params.in_stock_only || p.in_stock);
  send(res, 200, { capability_id: "product.search", business: businessRef(t), results, result_count: results.length });
}

async function handleQuote(t, req, res) {
  const body = await readJson(req);
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? {};
  if (!isPlainObject(params)) return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  for (const field of Object.keys(params)) {
    if (!["items", "shipping_region", "shipping_method", "payment_plan"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  if (params.shipping_region !== undefined &&
      (typeof params.shipping_region !== "string" || !/^[A-Za-z]{2}$/.test(params.shipping_region))) {
    return fail(res, 400, "validation", "invalid_shipping_region", "shipping_region must be a 2-letter region code.");
  }
  if (params.shipping_method !== undefined && t.shipping_minor[params.shipping_method] === undefined) {
    return fail(res, 400, "validation", "invalid_shipping_method", "shipping_method must be standard, expedited, or local_pickup.");
  }
  if (params.payment_plan !== undefined && !["full", "deposit"].includes(params.payment_plan)) {
    return fail(res, 400, "validation", "invalid_payment_plan", "payment_plan must be full or deposit.");
  }
  const itemsIn = Array.isArray(params.items) ? params.items : [];
  if (itemsIn.length === 0) {
    return fail(res, 400, "validation", "missing_items", "parameters.items must contain at least one {sku, quantity}.",
      [{ field: "parameters.items", issue: "at least one item required" }]);
  }
  const merged = new Map();
  for (const item of itemsIn) {
    if (!isPlainObject(item) || Object.keys(item).some((f) => !["sku", "quantity"].includes(f))) {
      return fail(res, 400, "validation", "invalid_item", "Each item must be exactly {sku, quantity}.");
    }
    const sku = typeof item.sku === "string" ? item.sku : "";
    const quantity = item.quantity;
    if (!t.bySku.has(sku)) {
      return fail(res, 400, "validation", "unknown_sku", `Unknown sku for ${t.domain}: ${sku}`,
        [{ field: "parameters.items", issue: `unknown sku ${sku}` }]);
    }
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", "quantity must be an integer 1-20.",
        [{ field: "parameters.items", issue: "quantity must be an integer 1-20" }]);
    }
    merged.set(sku, (merged.get(sku) ?? 0) + quantity);
  }
  const items = [...merged.entries()].map(([sku, quantity]) => ({ sku, quantity }));
  for (const { sku, quantity } of items) {
    if (quantity > 20) {
      return fail(res, 400, "validation", "invalid_quantity", `Merged quantity for ${sku} exceeds the per-item maximum of 20.`,
        [{ field: "parameters.items", issue: `merged quantity for ${sku} over maximum` }]);
    }
  }
  for (const { sku, quantity } of items) {
    const available = availableUnits(t, t.bySku.get(sku));
    if (quantity > available) {
      return fail(res, 409, "capacity", "insufficient_inventory",
        available === 0 ? `${t.bySku.get(sku).name} is sold out.` : `Only ${available} × ${t.bySku.get(sku).name} available; ${quantity} requested.`,
        [{ field: "parameters.items", issue: `insufficient inventory for ${sku}` }],
        { sku, requested: quantity, available });
    }
  }
  const shippingRegion = String(params.shipping_region ?? "CA").toUpperCase();
  const shippingMethod = t.shipping_minor[params.shipping_method] !== undefined ? params.shipping_method : "standard";
  const paymentPlan = params.payment_plan === "deposit" ? "deposit" : "full";

  const lineItems = items.map(({ sku, quantity }) => {
    const p = t.bySku.get(sku);
    return { description: p.name, quantity, unit_amount: money(p.price_minor, t.currency), amount: money(p.price_minor * quantity, t.currency) };
  });
  const subtotal = lineItems.reduce((sum, li) => sum + li.amount.amount_minor, 0);
  const shipping = shippingMethod === "standard" && subtotal >= t.free_shipping_threshold_minor
    ? 0
    : t.shipping_minor[shippingMethod];
  const taxBps = TAX_BPS[shippingRegion] ?? DEFAULT_TAX_BPS;
  const tax = Math.round((subtotal * taxBps) / 10000);
  lineItems.push({
    description: shipping === 0 && shippingMethod === "standard"
      ? `Shipping (standard, free over $${(t.free_shipping_threshold_minor / 100).toFixed(0)})`
      : `Shipping (${shippingMethod.replace("_", " ")})`,
    quantity: 1, unit_amount: money(shipping, t.currency), amount: money(shipping, t.currency),
  });
  lineItems.push({
    description: `Sales tax (${shippingRegion} ${(taxBps / 100).toFixed(2)}%)`,
    quantity: 1, unit_amount: money(tax, t.currency), amount: money(tax, t.currency),
  });
  const total = subtotal + shipping + tax;
  const depositDue = paymentPlan === "deposit" ? Math.round(total * 0.3) : total;
  const now = Date.now();
  const quote = {
    quote_id: randomUUID(),
    capability_id: "product.order",
    business: businessRef(t),
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + QUOTE_TTL_MS).toISOString(),
    parameters: { items, shipping_region: shippingRegion, shipping_method: shippingMethod, payment_plan: paymentPlan },
    price: money(total, t.currency),
    line_items: lineItems,
    taxes_included: false,
    terms: {
      summary:
        `${items.map((i) => `${i.quantity} × ${t.bySku.get(i.sku).name}`).join(", ")} from ${t.name} — ` +
        `$${(total / 100).toFixed(2)} total including shipping and ${shippingRegion} tax. ` +
        (paymentPlan === "deposit"
          ? `$${(depositDue / 100).toFixed(2)} deposit (30%) charged on order, $${((total - depositDue) / 100).toFixed(2)} balance on fulfillment; never more than the total.`
          : "Charged in full on order.") +
        " Ships within 2 business days. Inventory is held until this quote expires.",
      cancellation_policy: t.cancellation_policy,
      cancellation_deadline: new Date(now + 2 * 86400_000).toISOString(),
      refund_policy: t.refund_policy,
      terms_url: `${brandOrigin(t)}/terms`,
    },
    hold: { hold_id: `hold_${randomUUID()}`, expires_at: new Date(now + QUOTE_TTL_MS).toISOString() },
    data_required: DATA_REQUIRED_ORDER,
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(total, t.currency),
      timing: paymentPlan === "deposit" ? "deposit_then_balance" : "on_execute",
    },
    approval_requirement: "user_approval",
    extensions: {
      "org.businessagentprotocol.gateway": {
        hosted_by: GATEWAY_DOMAIN,
        subtotal: money(subtotal, t.currency),
        shipping: money(shipping, t.currency),
        tax: money(tax, t.currency),
        amount_due_on_execute: money(depositDue, t.currency),
        balance_due_on_fulfillment: money(total - depositDue, t.currency),
      },
    },
  };
  quote.commitment_hash = commitmentHash(quote);
  const signed = signDoc(t, quote);
  persistState({
    type: "quote_issued", domain: t.domain, recorded_at: new Date().toISOString(), quote: signed,
  });
  t.quotes.set(signed.quote_id, signed);
  send(res, 200, signed);
}

async function handleApprove(t, req, res) {
  const body = await readJson(req);
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Schema + consent validation (hash binding, replay, expiry, scope,
  // data minimization, payment binding). Nothing is recorded on failure.
  const issue = validateApproval(t, body, quote);
  if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
  const agentKey = isPlainObject(body.extensions)
    ? (body.extensions["org.businessagentprotocol.reference"]?.agent_signing_key ?? {})
    : {};
  if (
    agentKey.algorithm !== "Ed25519" ||
    typeof agentKey.public_key !== "string" ||
    body.signature?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey.public_key)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  persistState({
    type: "approval_recorded", domain: t.domain, recorded_at: new Date().toISOString(), approval: body,
  });
  t.approvals.set(String(body.approval_id), body);
  t.approvalNonces.add(String(body.nonce));
  t.approvalByQuote.set(quote.quote_id, String(body.approval_id));
  send(res, 200, body);
}

async function handleExecute(t, req, res) {
  const body = await readJson(req);
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const prior = t.idempotency.get(idempotencyKey);
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, t.receipts.get(prior.receipt_id));
  }
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  // Single-use enforcement: executed quote / consumed approval can never
  // execute again, even after cancellation restocks the inventory.
  if (quote.executed || t.consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  const approval = t.approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  const payment = approval.payment_authorization ?? {};
  const cap = payment.amount_cap;
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) || !cap || cap.currency !== t.currency || cap.amount_minor < quote.price.amount_minor) {
    return fail(res, 402, "payment", "payment_authorization_invalid", "Payment authorization must be bound to the commitment hash with a cap >= quote total.");
  }
  // Stage every mutation; nothing in t changes until the execution record
  // (receipt/order/idempotency/events/order counter/inventory/webhook
  // entry) is durably appended below.
  const ext = quote.extensions["org.businessagentprotocol.gateway"];
  const charged = ext.amount_due_on_execute;
  const receiptId = randomUUID();
  const prefix = t.name.replace(/[^A-Za-z]/g, "").slice(0, 2).toUpperCase() || "GW";
  const orderCounter = t.orderCounter + 1;
  const orderReference = `${prefix}-${orderCounter.toString().padStart(4, "0")}-${randomUUID().slice(0, 4).toUpperCase()}`;
  const executedAt = new Date();
  const estimatedShipDate = new Date(executedAt.getTime() + 2 * 86400_000).toISOString().slice(0, 10);
  const receipt = signDoc(t, {
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    capability_id: "product.order",
    business: businessRef(t),
    commitment_hash: quote.commitment_hash,
    status: "completed",
    executed_at: executedAt.toISOString(),
    idempotency_key: idempotencyKey,
    outcome: {
      summary: `Order ${orderReference} confirmed at ${t.name}: ${quote.parameters.items.map((i) => `${i.quantity} × ${t.bySku.get(i.sku).name}`).join(", ")}. Ships by ${estimatedShipDate}.`,
      details: {
        order_reference: orderReference,
        items: quote.parameters.items,
        shipping_method: quote.parameters.shipping_method,
        shipping_region: quote.parameters.shipping_region,
        shipping_address_provided: Boolean(body.shipping_address),
        estimated_ship_date: estimatedShipDate,
        order_total: quote.price,
        amount_charged_now: charged,
        balance_due_on_fulfillment: ext.balance_due_on_fulfillment,
        hosted_by: GATEWAY_DOMAIN,
      },
    },
    amount_charged: charged,
    line_items: quote.line_items,
    references: {
      business_reference: orderReference,
      payment_reference: String(payment.authorization_id ?? ""),
      confirmation_code: orderReference,
    },
    terms_snapshot: { cancellation_policy: t.cancellation_policy, refund_policy: t.refund_policy, terms_url: `${brandOrigin(t)}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${brandOrigin(t)}/bap/actions/dispute`,
    },
    support: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
  const order = { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate };
  const events = buildEvents(t, receiptId, [
    ["quote.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { price: quote.price }],
    ["approval.recorded", { quote_id: quote.quote_id, receipt_id: receiptId }, { approval_id: approval.approval_id }],
    ["execution.completed", { quote_id: quote.quote_id, receipt_id: receiptId }, { status: "processing", order_reference: orderReference }],
    ["receipt.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { receipt_id: receiptId, status: "completed" }],
  ]);
  const webhookEntry = makeOrderWebhookEntry(t, "order.created", {
    order_reference: orderReference,
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    commitment_hash: quote.commitment_hash,
    items: quote.parameters.items,
    order_total: quote.price,
    amount_charged: charged,
    shipping_region: quote.parameters.shipping_region,
    shipping_method: quote.parameters.shipping_method,
    estimated_ship_date: estimatedShipDate,
    pseudonymous_id: approval.approver.pseudonymous_id,
  });
  const inventory = inventorySnapshot(t,
    new Map(quote.parameters.items.map(({ sku, quantity }) => [sku, -quantity])));
  persistState({
    type: "execution_completed", domain: t.domain, recorded_at: executedAt.toISOString(),
    quote_id: quote.quote_id, approval_id: approval.approval_id,
    receipt, order, idempotency_key: idempotencyKey, payload_hash: payloadHash,
    order_counter: orderCounter, inventory, events, webhook_entry: webhookEntry,
  });
  // Durable: now apply in memory, start webhook delivery, respond.
  for (const { sku, quantity } of quote.parameters.items) t.bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  t.consumedApprovals.add(String(approval.approval_id));
  t.orderCounter = orderCounter;
  t.receipts.set(receiptId, receipt);
  t.orders.set(receiptId, order);
  t.idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
  applyEvents(t, receiptId, events);
  t.webhookLog.push(webhookEntry);
  startOrderWebhookDelivery(t, webhookEntry);
  send(res, 201, receipt);
}

async function handleCancel(t, req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = t.receipts.get(String(body.receipt_id));
  if (!receipt || !t.orders.has(String(body.receipt_id))) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  }
  const existing = t.cancellations.get(receipt.receipt_id);
  if (existing) return send(res, 200, existing);
  const order = t.orders.get(receipt.receipt_id);
  // Stage restock/status change until the cancellation record is durable.
  const executedAt = new Date();
  const cancellation = signDoc(t, {
    receipt_id: randomUUID(),
    quote_id: receipt.quote_id,
    approval_id: receipt.approval_id,
    capability_id: "product.order",
    business: businessRef(t),
    commitment_hash: receipt.commitment_hash,
    status: "cancelled",
    executed_at: executedAt.toISOString(),
    idempotency_key: String(body.idempotency_key ?? `cancel_${receipt.receipt_id}`),
    outcome: {
      summary: `Order ${receipt.references.business_reference} at ${t.name} cancelled before shipment; $${(receipt.amount_charged.amount_minor / 100).toFixed(2)} refunded to the original payment method.`,
      details: { cancels_receipt_id: receipt.receipt_id, refund: receipt.amount_charged, restocked: order.items },
    },
    amount_charged: money(0, t.currency),
    references: receipt.references,
    terms_snapshot: { cancellation_policy: t.cancellation_policy, refund_policy: t.refund_policy, terms_url: `${brandOrigin(t)}/terms` },
    dispute: {
      window_ends_at: new Date(executedAt.getTime() + 90 * 86400_000).toISOString(),
      route_url: `${brandOrigin(t)}/bap/actions/dispute`,
    },
    support: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
  const events = buildEvents(t, receipt.receipt_id, [
    ["cancellation.completed", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
      { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled", refund: receipt.amount_charged }],
    ["refund.issued", { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
      { refund: receipt.amount_charged }],
  ]);
  const webhookEntry = makeOrderWebhookEntry(t, "order.cancelled", {
    order_reference: receipt.references.business_reference,
    receipt_id: receipt.receipt_id,
    cancellation_receipt_id: cancellation.receipt_id,
    refund: receipt.amount_charged,
    restocked: order.items,
  });
  const inventory = inventorySnapshot(t,
    new Map(order.items.map(({ sku, quantity }) => [sku, quantity])));
  persistState({
    type: "cancellation_completed", domain: t.domain, recorded_at: executedAt.toISOString(),
    receipt_id: receipt.receipt_id, cancellation, inventory, events, webhook_entry: webhookEntry,
  });
  for (const { sku, quantity } of order.items) t.bySku.get(sku).inventory += quantity;
  order.status = "cancelled";
  t.cancellations.set(receipt.receipt_id, cancellation);
  t.receipts.set(cancellation.receipt_id, cancellation);
  applyEvents(t, receipt.receipt_id, events);
  t.webhookLog.push(webhookEntry);
  startOrderWebhookDelivery(t, webhookEntry);
  send(res, 201, cancellation);
}

const DISPUTE_REASONS = new Set(["not_as_quoted", "not_fulfilled", "charged_incorrectly", "cancellation_refused", "data_misuse", "unauthorized", "other"]);
async function handleDispute(t, req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  const receipt = t.receipts.get(String(body.receipt_id));
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  const quote = t.quotes.get(String(receipt.quote_id));
  const approval = t.approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  const { executed: _held, ...quoteEvidence } = quote;
  const discovery = discoveryDoc(t);
  send(res, 201, {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason: DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other",
    description: String(body.description ?? "Dispute opened."),
    receipt_id: receipt.receipt_id,
    claim_amount: receipt.amount_charged,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        bap_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${brandOrigin(t)}/.well-known/business-agent.json`,
      },
      quote: quoteEvidence,
      approval,
      receipt,
      lifecycle_events: t.eventsByReceipt.get(receipt.receipt_id) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  });
}

async function handleSupport(t, req, res) {
  const body = await readJson(req);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message must be at most 4000 characters.");
  if (!message) return fail(res, 400, "validation", "invalid_message", "message is required.");
  const order = body.receipt_id ? t.orders.get(String(body.receipt_id)) : undefined;
  const wantsHuman = /\b(human|person|damage|complaint|allergy)\b/i.test(message);
  send(res, 201, {
    ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
    status: wantsHuman ? "pending_human" : "open",
    participant: { kind: "ai_agent", role: "business_agent", display_name: `${t.name} assistant`, disclosure: `AI assistant for ${t.name}` },
    handoff: wantsHuman
      ? { state: "requested", from_kind: "ai_agent", to_kind: "human", reason: "User request or sensitive topic", human_fallback_url: `${brandOrigin(t)}/support` }
      : { state: "offered", from_kind: "ai_agent", to_kind: "human", human_fallback_url: `${brandOrigin(t)}/support` },
    message: `I'm an AI assistant for ${t.name}` + (wantsHuman ? " and I've handed this to a human on the team." : "; a human can join this thread on request."),
    reply:
      `Thanks for writing to ${t.name}. ` +
      (order ? `Your order is ${order.status} and estimated to ship by ${order.estimated_ship_date}. ` : "") +
      "The brand's business agent has your message; a human can join this thread. " +
      "Note: conversation can't change an order — changes go through a new quote you approve.",
    human_fallback: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
}

function storefrontHtml(t) {
  const items = t.catalog.map((p) => {
    const pub = publicProduct(t, p);
    return `<li><strong>${escapeHtml(p.name)}</strong> — $${(p.price_minor / 100).toFixed(2)} ` +
      `${pub.in_stock ? `(${pub.inventory_available} available)` : "(sold out)"}<br>${escapeHtml(p.description)}</li>`;
  }).join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>${escapeHtml(t.name)} — hosted on the BAP gateway</title></head><body>
<h1>${escapeHtml(t.name)}</h1>
<p>Independent brand, own domain (<code>${escapeHtml(t.domain)}</code>), business agent hosted by
<code>${escapeHtml(GATEWAY_DOMAIN)}</code> under delegation. Humans shop here; personal agents
discover <a href="/brands/${escapeHtml(t.domain)}/.well-known/business-agent.json">/.well-known/business-agent.json</a>
and transact via the Business Agent Protocol — no marketplace in between.</p>
<ul>\n${items}\n</ul>
</body></html>`;
}

// ------------------------------------------------------------------ routes
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  void (async () => {
    try {
      if (req.method === "GET" && path === "/health") {
        return send(res, 200, { ok: true, brands: tenants.size, mode: DEV_MODE ? "development" : "production" });
      }
      if (req.method === "GET" && path === "/") {
        return send(res, 200, {
          gateway: GATEWAY_DOMAIN,
          protocol: "business-agent-protocol",
          bap_version: PROTOCOL_VERSION,
          description: "Hosted business-agent gateway: brands onboard once, personal agents discover and transact via BAP.",
          mode: DEV_MODE ? "development" : "production",
          domain_control_required: !DEV_MODE,
          endpoints: {
            domain_challenge: "POST /admin/domain-challenges",
            verify_domain_challenge: "POST /admin/domain-challenges/:challenge_id/verify",
            onboard_brand: "POST /admin/brands",
            discover: "GET /discover?capability=product.order&q=serum",
            brand_discovery: "GET /brands/:domain/.well-known/business-agent.json",
            brand_actions: "POST /brands/:domain/bap/actions/{search,quote,approve,execute,cancel}",
          },
          brands_onboarded: tenants.size,
        });
      }
      if (req.method === "GET" && path === "/discover") return handleDiscover(res, url);
      if (req.method === "POST" && path === "/admin/domain-challenges") {
        return await handleCreateDomainChallenge(req, res);
      }
      const challengeMatch = path.match(/^\/admin\/domain-challenges\/([^/]+)\/verify$/);
      if (req.method === "POST" && challengeMatch) {
        return await handleVerifyDomainChallenge(req, res, decodeURIComponent(challengeMatch[1]));
      }
      if (req.method === "POST" && path === "/admin/brands") return await handleOnboard(req, res);
      if (req.method === "GET" && path === "/admin/brands") {
        if (!requireAdmin(req, res)) return;
        return send(res, 200, { brands: [...tenants.values()].map(tenantSummary) });
      }

      const adminMatch = path.match(/^\/admin\/brands\/([^/]+)(\/webhooks\/dead-letter|\/webhooks\/[^/]+\/redrive|\/webhooks|\/suspend|\/activate|\/rotate-key|\/revoke-key)?$/);
      if (adminMatch) {
        if (!requireAdmin(req, res)) return;
        const domain = decodeURIComponent(adminMatch[1]).toLowerCase();
        const t = tenants.get(domain);
        if (!t) return fail(res, 404, "validation", "unknown_brand", `No onboarded brand for domain: ${domain}`);
        const sub = adminMatch[2] ?? "";
        if (req.method === "GET" && sub === "") {
          return send(res, 200, {
            ...tenantSummary(t),
            catalog: t.catalog.map((p) => publicProduct(t, p)),
            webhook_log_size: t.webhookLog.length,
          });
        }
        if (req.method === "GET" && sub === "/webhooks") {
          return send(res, 200, {
            domain: t.domain, count: t.webhookLog.length,
            pending_count: t.webhookLog.filter((w) => w.status === "pending").length,
            dead_letter_count: t.webhookLog.filter((w) => w.status === "dead_letter").length,
            webhooks: t.webhookLog,
          });
        }
        if (req.method === "GET" && sub === "/webhooks/dead-letter") {
          const dead = t.webhookLog.filter((w) => w.status === "dead_letter");
          return send(res, 200, { domain: t.domain, count: dead.length, dead_letters: dead });
        }
        if (req.method === "POST" && sub.startsWith("/webhooks/") && sub.endsWith("/redrive")) {
          const eventId = decodeURIComponent(sub.slice("/webhooks/".length, -"/redrive".length));
          const entry = t.webhookLog.find((w) => w.event_id === eventId);
          if (!entry) return fail(res, 404, "validation", "unknown_webhook_event", `No webhook event ${eventId} for ${domain}`);
          if (entry.status !== "dead_letter") {
            return fail(res, 409, "validation", "webhook_not_dead_lettered",
              `Webhook ${eventId} is ${entry.status}; only dead_letter entries can be redriven.`);
          }
          redriveWebhook(t, entry);
          return send(res, 202, { domain: t.domain, webhook: entry });
        }
        if (req.method === "POST" && (sub === "/suspend" || sub === "/activate")) {
          const status = sub === "/suspend" ? "suspended" : "active";
          persistState({
            type: "tenant_status_changed", domain: t.domain,
            recorded_at: new Date().toISOString(), status,
          });
          t.status = status;
          return send(res, 200, tenantSummary(t));
        }
        if (req.method === "POST" && sub === "/rotate-key") {
          const body = await readJson(req).catch(() => ({}));
          try {
            const { retired, active } = rotateTenantKey(t, body?.new_key_id);
            return send(res, 200, { domain: t.domain, retired_key_id: retired.key_id,
              active_key: { key_id: active.key_id, public_key: active.public_key },
              signing_keys: publicSigningKeys(t.keys) });
          } catch (err) {
            if (err.statePersist) throw err; // failed append = 500, no state change
            return fail(res, 409, "validation", "key_rotation_failed", err.message);
          }
        }
        if (req.method === "POST" && sub === "/revoke-key") {
          const body = await readJson(req).catch(() => ({}));
          if (!body?.key_id) return fail(res, 400, "validation", "key_id_required", "POST {key_id, reason?}");
          try {
            const { revoked, active } = revokeTenantKey(t, body.key_id, body.reason ?? "compromise");
            return send(res, 200, { domain: t.domain, revoked_key_id: revoked.key_id, revoked_at: revoked.revoked_at,
              active_key: { key_id: active.key_id, public_key: active.public_key },
              signing_keys: publicSigningKeys(t.keys) });
          } catch (err) {
            if (err.statePersist) throw err; // failed append = 500, no state change
            return fail(res, 409, "validation", "key_revocation_failed", err.message);
          }
        }
        return fail(res, 404, "validation", "unknown_route", `No route for ${req.method} ${path}`);
      }

      const brandMatch = path.match(/^\/brands\/([^/]+)(\/.*)?$/);
      if (brandMatch) {
        const domain = decodeURIComponent(brandMatch[1]).toLowerCase();
        const rest = brandMatch[2] ?? "/";
        const t = requireActiveTenant(res, domain);
        if (!t) return;
        const route = `${req.method} ${rest}`;
        if (!negotiateExtensions(req, res)) return;
        if (route === "GET /" || route === "GET ") return send(res, 200, storefrontHtml(t), "text/html; charset=utf-8");
        if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc(t));
        if (route === "GET /bap/capabilities") return send(res, 200, capabilities(t));
        if (route === "GET /health") return send(res, 200, { ok: true, brand: t.domain });
        if (route === "GET /api/products") return send(res, 200, { products: t.catalog.map((p) => publicProduct(t, p)) });
        if (route === "POST /bap/actions/search") return await handleSearch(t, req, res);
        if (route === "POST /bap/actions/quote") return await handleQuote(t, req, res);
        if (route === "POST /bap/actions/approve") return await handleApprove(t, req, res);
        if (route === "POST /bap/actions/execute") return await handleExecute(t, req, res);
        if (route === "POST /bap/actions/cancel") return await handleCancel(t, req, res);
        if (route === "POST /bap/actions/dispute") return await handleDispute(t, req, res);
        if (route === "POST /bap/actions/support") return await handleSupport(t, req, res);
        const receiptMatch = rest.match(/^\/bap\/actions\/receipts\/(.+)$/);
        if (req.method === "GET" && receiptMatch) {
          const receipt = t.receipts.get(decodeURIComponent(receiptMatch[1]));
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
          return send(res, 200, receipt);
        }
        const statusMatch = rest.match(/^\/bap\/actions\/status\/(.+)$/);
        if (req.method === "GET" && statusMatch) {
          const id = decodeURIComponent(statusMatch[1]);
          const receipt = t.receipts.get(id);
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
          const order = t.orders.get(id);
          return send(res, 200, {
            receipt_id: id,
            status: t.cancellations.has(id) ? "cancelled" : receipt.status,
            order_status: order?.status,
            order_reference: receipt.references?.business_reference,
            estimated_ship_date: order?.estimated_ship_date,
            outcome: receipt.outcome,
            lifecycle_events: t.eventsByReceipt.get(id) ?? [],
          });
        }
        return fail(res, 404, "validation", "unknown_route", `No route for ${route} on brand ${domain}`);
      }

      return fail(res, 404, "validation", "unknown_route", `No route for ${req.method} ${path}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

// Replay durable state before accepting traffic; corruption (other than a
// torn final line, truncated in loadState) throws here and exits nonzero.
loadState();
resumePendingWebhooks(); // redeliver pending/retrying webhooks restored from state

server.listen(PORT, () => {
  console.log(`BAP hosted gateway listening on http://127.0.0.1:${server.address().port}`);
  if (STATE_FILE) console.log(`State persistence: append-only JSONL at ${STATE_FILE} (${tenants.size} tenant(s) restored)`);
  console.log(`Onboard a brand:  POST http://127.0.0.1:${server.address().port}/admin/brands`);
  console.log(`Discover brands:  GET  http://127.0.0.1:${server.address().port}/discover?capability=product.order`);
  if (DEV_MODE) {
    console.log("WARNING: GATEWAY_DEV_MODE=1 — domain-control proof bypassed; tenants carry no verification claim.");
  } else {
    console.log("Domain control:   production mode — verified DNS TXT / well-known challenge required to claim a domain.");
  }
  if (DOMAIN_MOCK_ENABLED) console.log("WARNING: mock domain resolver enabled (tests only).");
  if (!ADMIN_TOKEN) console.log("WARNING: GATEWAY_ADMIN_TOKEN unset — /admin/* is open (explicit dev mode only).");
});
