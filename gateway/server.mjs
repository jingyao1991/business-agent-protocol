// Merchant Agent Protocol — hosted gateway prototype (multi-tenant).
// Zero dependencies: Node.js builtins only (Node >= 18).
//
// The pass-through entity: independent brands onboard once with the gateway
// and become discoverable/transactable by personal agents (Muse and any
// Merchant-Agent-Protocol-speaking agent) without implementing the protocol themselves and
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
//              GET  /brands/:domain/.well-known/merchant-agent-protocol.json
//              GET  /brands/:domain/merchant-agent-protocol/capabilities
//              GET  /brands/:domain/merchant-agent-protocol/openapi.json  OpenAPI 3.1 (tenant-scoped)
//              POST /brands/:domain/merchant-agent-protocol/actions/search|quote|approve|
//                   execute|cancel|dispute|support
//              GET  /brands/:domain/merchant-agent-protocol/actions/receipts/:id
//              GET  /brands/:domain/merchant-agent-protocol/actions/status/:receiptId
//              GET  /brands/:domain/merchant-agent-protocol/events?subject=receipt:<id>  replay
//              POST /brands/:domain/merchant-agent-protocol/events/subscriptions  PA event subs
//              GET  /brands/:domain/merchant-agent-protocol/events/subscriptions?subscriber_id=&platform=
//              POST /brands/:domain/merchant-agent-protocol/events/subscriptions/:id/renew
//              DELETE /brands/:domain/merchant-agent-protocol/events/subscriptions/:id
//              POST /brands/:domain/merchant-agent-protocol/grants   issue standing grant
//              GET  /brands/:domain/merchant-agent-protocol/grants?grantor_id=&platform=
//              POST /brands/:domain/merchant-agent-protocol/grants/:id/revoke  (or DELETE)
//              GET  /brands/:domain/merchant-agent-protocol/grants/:id/audit
//   Humans:    GET  /brands/:domain/               mini storefront
//
// Delegation model (spec/TRUST-AND-IDENTITY.md §1.4): each tenant gets a
// gateway-held delegated signing key. The brand's signed discovery document
// names the brand's own domain as the business identity and the gateway as
// delegate; canonical endpoint URLs live on the brand domain
// (https://<brand>/merchant-agent-protocol/...) and in production the brand points
// /.well-known/merchant-agent-protocol.json and /merchant-agent-protocol/* at the gateway (CNAME /
// reverse proxy). The /brands/:domain/ path prefix is how this prototype
// routes tenants on one host — it also makes the conformance validator
// work against http://host/brands/<domain> as the base URL.
// Delegation does not transfer liability: the brand remains bound by
// quotes/receipts issued under its delegation.
//
// Domain control: production is the default. A tenant may claim a domain
// only after a single-use, expiring challenge token is observed in DNS TXT
// at _merchant-agent-protocol-challenge.<domain> or in the HTTPS well-known file
// /.well-known/merchant-agent-protocol-challenge.txt. Only the token hash is stored.
// GATEWAY_DEV_MODE=1 is the explicit local/demo bypass; it is refused when
// NODE_ENV=production, and tenants onboarded under it carry no domain-control
// verification claim and are not served if the gateway later runs without it.
// Tests may inject a mock resolver file (see docs/GATEWAY.md §4.8); mock
// resolution is likewise refused under NODE_ENV=production.
//
// Outbound callback safety (gateway/outbound.mjs): webhook URLs are
// attacker-controlled, so production requires https on port 443 to a
// public DNS name/IP, re-resolves and re-checks every address before
// every delivery attempt, pins the connection to the validated
// addresses (no DNS-rebinding window), never follows redirects, and
// rate-limits per endpoint. Dev mode relaxes scheme/port/address rules
// for local fixtures only; redirect refusal and rate limits still apply.
// PA event subscription endpoints (EVENTS §4) share the public-address
// policy and pinned delivery. Cycle-4: loopback http and non-443 ports
// are dev-mode-only (GATEWAY_DEV_MODE / MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS) —
// in production the challenge POST must not be an SSRF primitive against
// loopback services or a port-scan oracle.
//

// Persistence (opt-in): when MERCHANT_AGENT_PROTOCOL_STATE_FILE is set, every state change
// (tenant onboarded/status/keys, quote, approval, execution, cancellation,
// webhook log + delivery outcome, PA event subscriptions + deliveries,
// grants + revocation cascades)
// is appended to that file as one JSON
// line (JSONL) and fsynced BEFORE the success response is sent; a failed
// append fails the request with 500 and leaves in-memory state unchanged.
// On startup the file is replayed to rebuild all tenants in isolation
// (delegated keys, catalog inventory, quotes, approvals, receipts, orders,
// idempotency keys, events/sequences, webhook log, subscriptions and
// their deliveries, grants/audit/grant events, invalidated approvals,
// voided payment authorizations). A torn/partial final
// line (crash mid-append) is truncated before replay and ignored; a
// corrupt non-final line fails startup; a valid final line missing its
// trailing newline is replayed and the newline is supplied on next append.
// The file is created 0600 (parent directories are created as needed) and
// contains delegated private keys (PKCS8 PEM) — protect it like a secret.
// Webhook delivery state (attempts, next_attempt_at, dead-letter) is part
// of that log: on startup, pending/retrying deliveries are rescheduled
// (immediately if overdue) and dead-lettered ones stay parked for redrive.
// Compaction (cycle 5): when the log reaches MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES
// (default 16 MiB, 0 disables) or MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS tail records
// since the last snapshot (default 10000, 0 disables), the file is
// atomically rewritten as one checksummed "snapshot" record capturing
// the full durable state (every tenant silo incl. delegated keys,
// catalog inventory, event sequences and order counters, plus domain
// challenges), via a 0600 tmp file in the same directory + fsync +
// rename + directory fsync; later records append as the tail. The
// check runs before an append (in-memory state then reflects exactly
// the records already in the log) and on startup after replay. A crash
// before the rename leaves the old log intact (stale tmp files are
// cleaned on startup); a torn/corrupt snapshot fails startup loudly —
// never truncated away like a torn append, since it may be the only
// copy of the state. Pre-compaction logs replay unchanged. The
// snapshot contains delegated private keys and subscription secrets:
// the file stays 0600, protect it like a secret. Single-process only.
// When MERCHANT_AGENT_PROTOCOL_STATE_FILE is unset, state is purely in-memory, exactly as
// before. Delegated keys also persist via GATEWAY_KEY_FILE
// (docs/KEY-CUSTODY.md); when both are set the state file is authoritative
// for tenant keys and the key file is kept in sync best-effort.
// This demonstrates multi-tenant protocol semantics, not production
// custody/payments. See README.md for the production gap list.
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes,
  randomUUID, sign, timingSafeEqual,
} from "node:crypto";
import { resolve4, resolve6, resolveTxt } from "node:dns/promises";
import { isIP } from "node:net";
import {
  chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync,
  readdirSync, renameSync, statSync, truncateSync, unlinkSync, writeFileSync, writeSync,
} from "node:fs";
import { basename, dirname, resolve } from "node:path";
import {
  OutboundUrlError, createEndpointRateLimiter, endpointRateLimitKey,
  isPublicIp, postOutboundJson, validateOutboundUrl,
} from "./outbound.mjs";
// Cycle-5 track A: serve the OpenAPI 3.1 wire API live at
// GET /brands/:domain/merchant-agent-protocol/openapi.json (tenant-scoped;
// canonical brand origin https://<brand>/merchant-agent-protocol/openapi.json in discovery), generated from this server's actual
// capabilities() so x-merchant-agent-protocol capability_hash values match signed discovery
// exactly. Shared import of the manifest compiler's buildOpenApi (not a
// duplicated builder): one source of truth, so the served document can
// never drift from the compiler-emitted binding or drop approval
// semantics. Zero-dependency; verified to load under Node's native TS
// type stripping. Trade-off: this server now depends on the repo layout
// (tools/compile_manifest.mjs) — copying this directory standalone means
// copying that file too and adjusting the import path.
import { buildOpenApi } from "../tools/compile_manifest.mjs";
// Shared abuse brakes (cycle 20): IPv6 /64 rate-limit buckets +
// resource-weighted quote holds. Copying standalone means copying
// identity/rate-limit.mjs too and adjusting the import path.
import { quoteHoldWeight, rateLimitBucketKey } from "../identity/rate-limit.mjs";
import { SIGNING_ALGORITHMS, verifyDocument, verifyWithSigningKey } from "../identity/verify.mjs";
import { guardedFetch } from "../identity/guarded-fetch.mjs";
import { isDuplicateJsonKeyError, parseJsonStrict } from "../identity/strict-json.mjs";

const PORT = Number(process.env.PORT ?? 8792);
const PROTOCOL_VERSION = "0.1";
const GATEWAY_DOMAIN = process.env.GATEWAY_DOMAIN ?? "gateway.merchant-agent-protocol.example";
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
// {dns_txt: {"_merchant-agent-protocol-challenge.example.com": [["merchant-agent-protocol-...=..."]]},
//  well_known: {"example.com": "merchant-agent-protocol-...=..." | {status, body}}}.
const DOMAIN_MOCK_ENABLED = envFlag("GATEWAY_DOMAIN_VERIFICATION_MOCK");
const DOMAIN_MOCK_FILE = process.env.GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE
  ? resolve(process.env.GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE)
  : null;
if (["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) && DEV_MODE) {
  throw new Error("GATEWAY_DEV_MODE must not be enabled when NODE_ENV=production");
}
if (["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) && DOMAIN_MOCK_ENABLED) {
  throw new Error("GATEWAY_DOMAIN_VERIFICATION_MOCK must not be enabled when NODE_ENV=production");
}
if (DOMAIN_MOCK_ENABLED && !DOMAIN_MOCK_FILE) {
  throw new Error("GATEWAY_DOMAIN_VERIFICATION_MOCK_FILE is required when mock domain verification is enabled");
}
if (!DEV_MODE && !ADMIN_TOKEN) {
  throw new Error("GATEWAY_ADMIN_TOKEN is required outside explicit GATEWAY_DEV_MODE=1");
}
// MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL twin instance for expired-quote attacks); default 15 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS ?? 15 * 60 * 1000) || 15 * 60 * 1000);
// Discovery environment declaration (schemas/discovery.schema.json,
// KNOWN-ISSUES #7): validators/registries run mutating probes only
// against environment:"test" (or loopback / explicit operator
// override). This is a prototype with simulated payments, so the
// default is "test" -- but a deployment running with
// NODE_ENV=production defaults to "production" (fail-safe: a real
// deployment must opt into test probes explicitly with
// MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=test, never inherit them by forgetting to configure).
// An invalid value fails startup rather than silently declaring either.
const MERCHANT_AGENT_PROTOCOL_ENVIRONMENT = (() => {
  const raw = process.env.MERCHANT_AGENT_PROTOCOL_ENVIRONMENT;
  if (raw === undefined || raw === "") {
    return ["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) ? "production" : "test";
  }
  if (raw !== "test" && raw !== "production") {
    throw new Error(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT must be "test" or "production", got ${JSON.stringify(raw)}`);
  }
  return raw;
})();

// Cycle-17 secure defaults (security review R3/R6/R8/R10): environment is
// posture, not just a discovery declaration. Production implies
// authenticated reads + signer authority (an explicit =0 refuses startup
// rather than silently weakening either), requires persistent state/key
// custody (checked immediately below), refuses sandbox payment tokens,
// and every environment binds loopback unless HOST is explicitly set
// (HOST=0.0.0.0 is the deliberate opt-in to network exposure; production
// still belongs behind a TLS reverse proxy on the business domain).
const IS_PRODUCTION = MERCHANT_AGENT_PROTOCOL_ENVIRONMENT === "production";
const HOST = process.env.HOST?.trim() || "127.0.0.1";
const displayHost = HOST.includes(":") && !HOST.startsWith("[") ? `[${HOST}]` : HOST;
function productionFlag(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return IS_PRODUCTION;
  if (raw === "1") return true;
  if (raw === "0") {
    if (IS_PRODUCTION) {
      throw new Error(`${name}=0 must not disable this protection when MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production`);
    }
    return false;
  }
  throw new Error(`${name} must be "1" or "0", got ${JSON.stringify(raw)}`);
}
const SANDBOX_TOKEN_RE = /^tok_(test|sandbox)_[A-Za-z0-9_-]+$/;
if (IS_PRODUCTION) {
  // Evaluate both flags now so an explicit =0 fails with its own message
  // instead of being masked by the missing-requirements error below.
  productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY");
  productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS");
  const missing = [];
  if (!process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE) missing.push(
    "MERCHANT_AGENT_PROTOCOL_STATE_FILE (persistent state; its meta record also persists the signing key unless explicit MERCHANT_AGENT_PROTOCOL_KEY_FILE/MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM custody supersedes it)");
  if (!process.env.MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE) missing.push(
    "MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE (signer authority is required in production; without a pinned platform directory every approval would fail closed)");
  if (!process.env.MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN) missing.push(
    "MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN (authenticated event replay; receipt_id alone must not be a bearer capability in production)");
  if (!process.env.GATEWAY_KEY_FILE && !process.env.MERCHANT_AGENT_PROTOCOL_GATEWAY_KEY_FILE) missing.push(
    "GATEWAY_KEY_FILE (persistent tenant signing keys; ephemeral tenant keys are dev-only)");
  if (!process.env.GATEWAY_ADMIN_TOKEN) missing.push("GATEWAY_ADMIN_TOKEN");
  if (DEV_MODE) missing.push("GATEWAY_DEV_MODE unset (dev mode bypasses domain-control proof)");
  if (DOMAIN_MOCK_ENABLED) missing.push("GATEWAY_DOMAIN_VERIFICATION_MOCK unset (mock resolver is tests-only)");
  if (missing.length) {
    throw new Error(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production requires: ${missing.join("; ")}`);
  }
}

const MAX_BODY_BYTES = 256 * 1024;
const DELEGATION_TTL_MS = 365 * 86400_000;
// Append-only JSONL state store (see header). Unset/empty = in-memory only.
const STATE_FILE = process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE ? resolve(process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE) : null;
// Cycle-4 bounded state (see the rate-limit block below fail()).
function envInt(name, fallback, min = 0) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}
const STATE_MAX_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES", 256 * 1024 * 1024); // 0 = unlimited (operator opt-out)
// Cycle-5 compaction triggers (see header): rewrite as one snapshot record
// when the log is at least this many bytes, or this many records sit in
// the tail after the last snapshot. 0 disables that trigger.
const STATE_COMPACT_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES", 16 * 1024 * 1024);
const STATE_COMPACT_RECORDS = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS", 10_000);
class StateCapacityError extends Error {
  constructor(resource, limit) {
    super(`state capacity reached for ${resource} (limit ${limit})`);
    this.resource = resource;
    this.limit = limit;
  }
}
let stateNeedsLeadingNewline = false; // replayed file lacked a trailing "\n"
let stateTailRecords = 0; // records after the last snapshot
let stateReplayed = false; // compaction only once in-memory state reflects the log
let compactSuppressedUntilBytes = 0; // no-benefit/failure cooldown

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
// Per-endpoint delivery fairness (spec §5: MUST rate-limit per endpoint).
// Defaults: sustained 60/min per endpoint, burst 10, 4 concurrent. Two
// buckets guard each delivery — one keyed by endpoint alone (a shared
// receiver cannot be flooded by many tenants) and one by tenant+endpoint
// (one tenant cannot starve others sharing that receiver). Deferral by
// either bucket reschedules without consuming a retry attempt.
const webhookRateEnv = (name, fallback, min = 1) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= min ? n : fallback;
};
const WEBHOOK_RATE_LIMIT = webhookRateEnv("GATEWAY_WEBHOOK_RATE_LIMIT", 60);
const WEBHOOK_RATE_WINDOW_MS = webhookRateEnv("GATEWAY_WEBHOOK_RATE_WINDOW_MS", 60_000, 10);
const WEBHOOK_RATE_BURST = webhookRateEnv("GATEWAY_WEBHOOK_RATE_BURST", 10);
const WEBHOOK_MAX_CONCURRENT = webhookRateEnv("GATEWAY_WEBHOOK_MAX_CONCURRENT_PER_ENDPOINT", 4);
const webhookEndpointLimiter = createEndpointRateLimiter({
  limit: WEBHOOK_RATE_LIMIT, windowMs: WEBHOOK_RATE_WINDOW_MS,
  burst: WEBHOOK_RATE_BURST, maxConcurrent: WEBHOOK_MAX_CONCURRENT,
});
const webhookTenantLimiter = createEndpointRateLimiter({
  limit: WEBHOOK_RATE_LIMIT, windowMs: WEBHOOK_RATE_WINDOW_MS,
  burst: WEBHOOK_RATE_BURST, maxConcurrent: WEBHOOK_MAX_CONCURRENT,
});
// Test-only outbound DNS mock, same discipline as the domain-control
// mock: explicit flag + file, re-read on every resolution (so a test
// can flip answers between registration and delivery to simulate DNS
// rebinding), refused under NODE_ENV=production. File shape:
// {"hooks.example.com": ["93.184.216.34", "2606:4700:4700::1111"]}
const OUTBOUND_DNS_MOCK_ENABLED = envFlag("GATEWAY_OUTBOUND_DNS_MOCK");
const OUTBOUND_DNS_MOCK_FILE = process.env.GATEWAY_OUTBOUND_DNS_MOCK_FILE
  ? resolve(process.env.GATEWAY_OUTBOUND_DNS_MOCK_FILE)
  : null;
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) && OUTBOUND_DNS_MOCK_ENABLED) {
  throw new Error("GATEWAY_OUTBOUND_DNS_MOCK must not be enabled when NODE_ENV=production");
}
if (OUTBOUND_DNS_MOCK_ENABLED && !OUTBOUND_DNS_MOCK_FILE) {
  throw new Error("GATEWAY_OUTBOUND_DNS_MOCK_FILE is required when mock outbound DNS is enabled");
}
async function outboundResolver(hostname) {
  if (!OUTBOUND_DNS_MOCK_ENABLED) return undefined; // outbound.mjs default
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(OUTBOUND_DNS_MOCK_FILE, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") parsed = {};
    else throw new Error(`outbound DNS mock file is unreadable: ${err.message}`);
  }
  const answers = parsed?.[hostname];
  if (!Array.isArray(answers) || !answers.length) {
    const err = new Error(`mock DNS: no records for ${hostname}`);
    err.code = "ENOTFOUND";
    throw err;
  }
  return answers;
}
// Validation options for every outbound callback this gateway makes.
// Production (the default) is strict; explicit dev mode is the only
// relaxation, for local http://127.0.0.1 fixtures.
function outboundOptions(label) {
  return {
    label,
    allowInsecureHttp: DEV_MODE,
    allowPrivateAddresses: DEV_MODE,
    ...(OUTBOUND_DNS_MOCK_ENABLED ? { resolver: outboundResolver } : {}),
  };
}

// PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4): synchronous
// endpoint-ownership challenge, then at-least-once lifecycle delivery on
// the spec §5 retry schedule (1m, 5m, 30m, 2h, 6h, 24h, then daily x2),
// 429/Retry-After as a floor, then dead-letter. Env overrides are the
// test/ops tuning hooks; invalid values fall back to the defaults.
const EVENT_SUBSCRIPTION_CHALLENGE_TIMEOUT_MS = (() => {
  const n = Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.round(n), 300_000) : 5_000;
})();
const EVENT_DELIVERY_TIMEOUT_MS = (() => {
  const n = Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.round(n), 300_000) : 10_000;
})();
const EVENT_DELIVERY_RETRY_DELAYS_MS =
  parseWebhookDelays(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS);
const EVENT_DELIVERY_MAX_ATTEMPTS = EVENT_DELIVERY_RETRY_DELAYS_MS.length + 1;
// Per-endpoint delivery fairness (§5), independent of the brand webhook
// limiter so the two engines cannot starve each other.
const EVENT_DELIVERY_RATE_LIMIT = webhookRateEnv("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RATE_LIMIT", 600);
const EVENT_DELIVERY_RATE_WINDOW_MS = webhookRateEnv("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RATE_WINDOW_MS", 60_000, 10);
const EVENT_DELIVERY_RATE_BURST = webhookRateEnv("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RATE_BURST", 100);
const EVENT_DELIVERY_MAX_CONCURRENT =
  webhookRateEnv("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_MAX_CONCURRENT_PER_ENDPOINT", 16);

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
// Closed hash objects (cycle 18): exactly {algorithm, value}; extras
// are unknown critical terms, never ignored.
const hashesEqual = (a, b) => {
  const closed = (h) => h && typeof h === "object" && !Array.isArray(h) &&
    Object.keys(h).length === 2 && "algorithm" in h && "value" in h;
  return Boolean(closed(a) && closed(b) && a.algorithm === "sha-256" &&
    b.algorithm === "sha-256" && typeof a.value === "string" && a.value === b.value);
};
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
const GATEWAY_KEY_FILE = process.env.GATEWAY_KEY_FILE ?? process.env.MERCHANT_AGENT_PROTOCOL_GATEWAY_KEY_FILE;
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
// sole persistence; with MERCHANT_AGENT_PROTOCOL_STATE_FILE set it is a best-effort mirror),
// then apply in memory.
function commitTenantKeys(t, newKeys, event = null) {
  persistState({
    type: "tenant_keys_changed", domain: t.domain, recorded_at: new Date().toISOString(),
    keys: serializeKeys(newKeys).keys,
    ...(event ? { event } : {}),
  });
  try {
    persistTenantKeys(t, newKeys);
  } catch (err) {
    if (!STATE_FILE) throw err;
    console.error(`[gateway] WARNING: key file sync failed for ${t.domain} (state file is authoritative): ${err.message}`);
  }
  t.keys = newKeys;
  t.key = activeKey(t);
  if (event) {
    // business.key_rotated rides in the same durable record as the key
    // change; deliver only after the commit has applied.
    applyBusinessEvent(t, event);
    enqueueEventSubscriptionDeliveries(t, [event]);
  }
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
  const event = buildKeyRotatedEvent(t, retired, active);
  commitTenantKeys(t, keys, event);
  return { retired, active };
}
function revokeTenantKey(t, keyId, reason = "compromise") {
  const existing = t.keys.find((k) => k.key_id === keyId);
  if (!existing) throw new Error(`unknown key_id ${keyId}`);
  if (existing.status === "revoked") throw new Error(`key ${keyId} already revoked`);
  let staged = t.keys.map((k) => ({ ...k }));
  let replacement = null;
  let retired = null;
  if (existing.status === "active") {
    const rotation = stageRotation(t, staged); // discovery must stay signable
    staged = rotation.keys;
    replacement = rotation.active;
    retired = rotation.retired;
  }
  const target = staged.find((k) => k.key_id === keyId);
  target.status = "revoked"; target.revoked_at = new Date().toISOString();
  target.revocation_reason = reason; target.valid_until = target.revoked_at;
  target.privateKey = null; // destroy compromised material in-process
  // Revoking the active key rotates to the replacement: that rotation
  // emits business.key_rotated. Revoking a non-active key does not.
  const event = replacement ? buildKeyRotatedEvent(t, retired, replacement) : null;
  commitTenantKeys(t, staged, event);
  return { revoked: target, active: activeKey(t), replacement };
}
function signWith(key, doc) {
  const { signature: _prior, ...unsigned } = doc;
  const value = sign(null, Buffer.from(canonical(unsigned), "utf8"), key.privateKey).toString("base64url");
  return { ...unsigned, signature: { algorithm: "Ed25519", key_id: key.key_id, value, signed_at: new Date().toISOString() } };
}
// Document signatures verify through the shared strict verifier
// (identity/verify.mjs, CANONICALIZATION §2.1: Ed25519/ES256/RS256 with
// strict encodings, for business, agent, and principal keys alike).
// `key` is a presented signing-key entry ({key_id, algorithm,
// public_key, status?} — agent_signing_key / principal_signing_key):
// signature key_id AND algorithm must equal the entry's and a presented
// status must be "active" (verifyWithSigningKey). A bare public_key
// string is a legacy form whose algorithm the CALLER names (default
// Ed25519, never signature.algorithm alone, so a document cannot
// reinterpret a presented key). Published business signing_keys sets
// go through verifyDocument directly, with their real statuses.
function verifyDoc(doc, key, algorithm = "Ed25519") {
  if (key !== null && typeof key === "object") return verifyWithSigningKey(doc, key);
  const sig = doc?.signature;
  if (!sig || typeof sig !== "object" || typeof sig.key_id !== "string" || !sig.key_id) return false;
  return verifyDocument(doc, [{
    key_id: sig.key_id, algorithm, public_key: key, status: "active",
  }]);
}

// ---------------------------------------------------------------- tenants
// Every tenant is a fully isolated silo: own catalog copy, delegated key,
// quotes, approvals, receipts, orders, idempotency keys, events, webhook
// log. Nothing is shared between brands except this process.
const tenants = new Map(); // domain -> tenant
const quoteOwnerAgent = new Map(); // `${domain}:${quote_id}` -> sha256(agent public_key), signed tier only (cycle 21: persisted owner binding)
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
    disputes: new Map(), // Cycle 22: receipt_id -> {idempotency_key, bundle}
    idempotency: new Map(),
    eventsByReceipt: new Map(),
    eventSequence: 0,
    webhookLog: [], // order webhook deliveries (and would-be deliveries)
    subscriptions: new Map(), // PA event subscriptions (EVENTS §4), by id
    deliveries: new Map(), // subscription deliveries, by `${subscription_id}:${event_id}`
    grants: new Map(), // standing consent grants, by grant_id
    invalidatedApprovals: new Set(), // approval_ids invalidated by grant revocation
    voidedPaymentAuthorizations: new Set(), // authorization_ids voided by grant revocation
    grantEvents: new Map(), // grant_id -> signed business.grant_* events
    eventsByQuote: new Map(), // quote_id -> signed quote.expired events
    eventsBySubscription: new Map(), // subscription_id -> subscription.cancelled
    businessEvents: [], // signed business.key_rotated chain (business subject)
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
  // domain after restart reuses them); with MERCHANT_AGENT_PROTOCOL_STATE_FILE they are also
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


// --- Cycle-5 snapshot records ---------------------------------------------
// A snapshot captures the FULL durable state at a record boundary: every
// tenant silo (config, domain-control proof, catalog with current
// inventory, delegated keys incl. PKCS8 PEMs, delegation, quotes,
// approvals/nonces, consumed approvals, receipts, orders, cancellations,
// idempotency, lifecycle + grant events with the tenant event sequence,
// order counter, webhook log, subscriptions/deliveries, grants/audit,
// invalidated approvals, voided payment authorizations) plus the
// gateway-global domain challenges. Replay replaces all state from it,
// then applies the tail records after it, so snapshot+tail equals
// full-log replay. Validation is strict (shape, duplicate keys, nonce
// supersets, event-sequence sanity, SHA-256 checksum over the state
// object): a corrupt snapshot fails startup loudly rather than serving
// partial state. Cross-references the TTL sweep may legitimately have
// pruned are NOT required. In-memory-only state (rate limiters, quote
// owner IPs, read/request nonces, delivery timers, subscription nonce
// reservations) is excluded, exactly as it is excluded from the log.
const snapshotChecksum = (state) =>
  createHash("sha256").update(JSON.stringify(state), "utf8").digest("hex");

function serializeTenantSnapshot(t) {
  return {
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
    catalog: t.catalog.map((prod) => ({ ...prod, tags: [...(prod.tags ?? [])] })),
    delegation: { ...t.delegation, scope: [...t.delegation.scope] },
    keys: serializeKeys(t.keys).keys,
    event_sequence: t.eventSequence,
    order_counter: t.orderCounter,
    quotes: [...t.quotes.entries()],
    approvals: [...t.approvals.entries()],
    approval_nonces: [...t.approvalNonces],
    approval_by_quote: [...t.approvalByQuote.entries()],
    consumed_approvals: [...t.consumedApprovals],
    receipts: [...t.receipts.entries()],
    orders: [...t.orders.entries()],
    cancellations: [...t.cancellations.entries()],
    idempotency: [...t.idempotency.entries()],
    events_by_receipt: [...t.eventsByReceipt.entries()],
    webhook_log: cloneJson(t.webhookLog),
    subscriptions: [...t.subscriptions.entries()],
    deliveries: [...t.deliveries.values()],
    grants: [...t.grants.entries()],
    grant_events: [...t.grantEvents.entries()],
    events_by_quote: [...t.eventsByQuote.entries()],
    quote_owner_agents: [...quoteOwnerAgent.entries()]
      .filter(([key]) => key.startsWith(`${t.domain}:`))
      .map(([key, hash]) => [key.slice(t.domain.length + 1), hash])
      .filter(([quoteId]) => t.quotes.has(quoteId) || t.eventsByQuote.has(quoteId)),
    events_by_subscription: [...t.eventsBySubscription.entries()],
    business_events: cloneJson(t.businessEvents),
    invalidated_approvals: [...t.invalidatedApprovals],
    voided_payment_authorizations: [...t.voidedPaymentAuthorizations],
  };
}

function buildSnapshotRecord() {
  const state = {
    tenants: [...tenants.values()].map(serializeTenantSnapshot),
    domain_challenges: [...domainChallenges.entries()],
  };
  return {
    type: "snapshot", version: 1, recorded_at: new Date().toISOString(),
    state, checksum: snapshotChecksum(state),
  };
}

function snapshotEntries(owner, field, where) {
  const value = owner[field];
  if (!Array.isArray(value)) {
    throw new Error(`corrupt snapshot (${where}): "${field}" must be an array of [key, value] pairs`);
  }
  const seen = new Set();
  for (const pair of value) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" ||
        !pair[0] || seen.has(pair[0])) {
      throw new Error(`corrupt snapshot (${where}): "${field}" has a malformed or duplicate key`);
    }
    seen.add(pair[0]);
  }
  return value;
}
function snapshotStrings(owner, field, where) {
  const value = owner[field];
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string" || !v) ||
      new Set(value).size !== value.length) {
    throw new Error(`corrupt snapshot (${where}): "${field}" must be an array of unique non-empty strings`);
  }
  return value;
}
function snapshotEventEntries(owner, field, where, sequences, eventSeq) {
  for (const [, events] of snapshotEntries(owner, field, where)) {
    if (!Array.isArray(events)) {
      throw new Error(`corrupt snapshot (${where}): "${field}" values must be event arrays`);
    }
    for (const event of events) {
      if (!isPlainObject(event) || typeof event.event_id !== "string" || !event.event_id ||
          !Number.isSafeInteger(event.sequence) || event.sequence < 0 ||
          event.sequence >= eventSeq || sequences.has(event.sequence)) {
        throw new Error(`corrupt snapshot (${where}): event sequence ${String(event?.sequence)} is duplicate or outside event_sequence ${eventSeq}`);
      }
      sequences.add(event.sequence);
    }
  }
}

function validateTenantSnapshot(ts) {
  const where = typeof ts?.domain === "string" ? ts.domain : "unknown tenant";
  const bad = (msg) => new Error(`corrupt snapshot (${where}): ${msg}`);
  if (!isPlainObject(ts) || typeof ts.domain !== "string" || !ts.domain ||
      typeof ts.name !== "string" || typeof ts.legal_name !== "string" ||
      !["active", "suspended"].includes(ts.status) ||
      typeof ts.onboarded_at !== "string" ||
      !isPlainObject(ts.domain_control) || typeof ts.domain_control.status !== "string" ||
      !Array.isArray(ts.vertical_profiles) ||
      ts.vertical_profiles.some((v) => typeof v !== "string") ||
      !(ts.support_email === null || typeof ts.support_email === "string") ||
      !(ts.webhook_url === null || typeof ts.webhook_url === "string") ||
      typeof ts.currency !== "string" || !isPlainObject(ts.shipping_minor) ||
      !Number.isSafeInteger(ts.free_shipping_threshold_minor) ||
      typeof ts.cancellation_policy !== "string" ||
      typeof ts.refund_policy !== "string" ||
      !Array.isArray(ts.catalog) ||
      !isPlainObject(ts.delegation) || !Array.isArray(ts.delegation.scope) ||
      !Number.isSafeInteger(ts.event_sequence) || ts.event_sequence < 0 ||
      !Number.isSafeInteger(ts.order_counter) || ts.order_counter < 0) {
    throw bad("malformed tenant config");
  }
  const skus = new Set();
  for (const prod of ts.catalog) {
    if (!isPlainObject(prod) || typeof prod.sku !== "string" || !prod.sku || skus.has(prod.sku) ||
        typeof prod.name !== "string" ||
        !Number.isSafeInteger(prod.price_minor) || prod.price_minor < 0 ||
        !Number.isSafeInteger(prod.inventory) || prod.inventory < 0 ||
        !(prod.tags === undefined || (Array.isArray(prod.tags) &&
          prod.tags.every((tag) => typeof tag === "string")))) {
      throw bad("malformed catalog entry");
    }
    skus.add(prod.sku);
  }
  keysFromEntries(ts.keys, `snapshot:${ts.domain}`); // validates delegated keys
  for (const [quoteId, quote] of snapshotEntries(ts, "quotes", where)) {
    if (!isPlainObject(quote) || quote.quote_id !== quoteId || !isPlainObject(quote.parameters)) {
      throw bad("quotes key mismatch");
    }
  }
  const approvalNonceSet = new Set(snapshotStrings(ts, "approval_nonces", where));
  for (const [approvalId, approval] of snapshotEntries(ts, "approvals", where)) {
    if (!isPlainObject(approval) || String(approval.approval_id) !== approvalId ||
        typeof approval.quote_id !== "string" || typeof approval.nonce !== "string" ||
        !approvalNonceSet.has(approval.nonce)) {
      throw bad("approvals key mismatch or nonce not burned");
    }
  }
  for (const [, approvalId] of snapshotEntries(ts, "approval_by_quote", where)) {
    if (typeof approvalId !== "string" || !approvalId) {
      throw bad("approval_by_quote values must be approval ids");
    }
  }
  snapshotStrings(ts, "consumed_approvals", where);
  for (const [receiptId, receipt] of snapshotEntries(ts, "receipts", where)) {
    if (!isPlainObject(receipt) || receipt.receipt_id !== receiptId) {
      throw bad("receipts key mismatch");
    }
  }
  for (const [, order] of snapshotEntries(ts, "orders", where)) {
    if (!isPlainObject(order) || typeof order.status !== "string" ||
        !Array.isArray(order.items) || order.items.length === 0 ||
        order.items.some((item) => !isPlainObject(item) || !skus.has(item.sku) ||
          !Number.isSafeInteger(item.quantity) || item.quantity < 1)) {
      throw bad("orders entries must carry status + known-sku items");
    }
  }
  for (const [, cancellation] of snapshotEntries(ts, "cancellations", where)) {
    if (!isPlainObject(cancellation) || typeof cancellation.receipt_id !== "string") {
      throw bad("cancellations entries must carry receipt_id");
    }
  }
  for (const [, entry] of snapshotEntries(ts, "idempotency", where)) {
    if (!isPlainObject(entry) || typeof entry.payload_hash !== "string" || !entry.payload_hash ||
        typeof entry.receipt_id !== "string" || !entry.receipt_id) {
      throw bad("idempotency entries must carry payload_hash + receipt_id");
    }
  }
  const sequences = new Set();
  snapshotEventEntries(ts, "events_by_receipt", where, sequences, ts.event_sequence);
  snapshotEventEntries(ts, "grant_events", where, sequences, ts.event_sequence);
  // Optional for snapshots written before quote/subscription/business
  // subject events existed; required-valid when present.
  if (ts.events_by_quote !== undefined) {
    snapshotEventEntries(ts, "events_by_quote", where, sequences, ts.event_sequence);
  }
  if (ts.events_by_subscription !== undefined) {
    snapshotEventEntries(ts, "events_by_subscription", where, sequences, ts.event_sequence);
  }
  // Optional for snapshots written before cycle 21 owner binding.
  if (ts.quote_owner_agents !== undefined) {
    for (const [, hash] of snapshotEntries(ts, "quote_owner_agents", where)) {
      if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
        throw bad("quote_owner_agents values must be sha256 hex");
      }
    }
  }
  if (ts.business_events !== undefined) {
    if (!Array.isArray(ts.business_events)) throw bad("business_events must be an array");
    for (const event of ts.business_events) {
      if (!isPlainObject(event) || !Number.isSafeInteger(event.sequence) ||
          event.sequence < 0 || event.sequence >= ts.event_sequence ||
          sequences.has(event.sequence)) {
        throw bad("business_events carries a duplicate or out-of-range sequence");
      }
      sequences.add(event.sequence);
    }
  }
  if (!Array.isArray(ts.webhook_log)) throw bad("webhook_log must be an array");
  const webhookIds = new Set();
  for (const entry of ts.webhook_log) {
    if (!isPlainObject(entry) || typeof entry.event_id !== "string" || !entry.event_id ||
        webhookIds.has(entry.event_id) ||
        !["logged", "pending", "delivered", "dead_letter"].includes(entry.status) ||
        !Number.isSafeInteger(entry.attempts) || entry.attempts < 0) {
      throw bad("malformed webhook_log entry");
    }
    webhookIds.add(entry.event_id);
  }
  for (const [subId, subscription] of snapshotEntries(ts, "subscriptions", where)) {
    validateSubscriptionSnapshot({ domain: ts.domain, subscription });
    if (subscription.subscription_id !== subId) throw bad("subscriptions key mismatch");
  }
  if (!Array.isArray(ts.deliveries)) throw bad("deliveries must be an array");
  const deliveryKeysSeen = new Set();
  for (const delivery of ts.deliveries) {
    validateDeliverySnapshot({ domain: ts.domain, delivery });
    const key = deliveryKey(delivery.subscription_id, delivery.event_id);
    if (deliveryKeysSeen.has(key)) throw bad("duplicate delivery");
    deliveryKeysSeen.add(key);
  }
  for (const [grantId, grant] of snapshotEntries(ts, "grants", where)) {
    validateGrantSnapshot({ domain: ts.domain, grant });
    if (grant.grant_id !== grantId) throw bad("grants key mismatch");
  }
  snapshotStrings(ts, "invalidated_approvals", where);
  snapshotStrings(ts, "voided_payment_authorizations", where);
}

function validateSnapshotRecord(record) {
  if (record.version !== 1 || !isPlainObject(record.state) ||
      typeof record.checksum !== "string" ||
      record.checksum !== snapshotChecksum(record.state)) {
    throw new Error("corrupt snapshot: version/checksum mismatch; refusing to start with partial state");
  }
  const state = record.state;
  if (!Array.isArray(state.tenants)) {
    throw new Error("corrupt snapshot: state.tenants must be an array");
  }
  const domains = new Set();
  for (const ts of state.tenants) {
    validateTenantSnapshot(ts);
    if (domains.has(ts.domain)) {
      throw new Error(`corrupt snapshot: duplicate tenant ${ts.domain}`);
    }
    domains.add(ts.domain);
  }
  for (const [challengeId, challenge] of snapshotEntries(state, "domain_challenges", "gateway")) {
    if (!isPlainObject(challenge) || challenge.challenge_id !== challengeId ||
        typeof challenge.domain !== "string" ||
        !["dns_txt", "well_known"].includes(challenge.method) ||
        typeof challenge.token_hash !== "string" ||
        !["pending", "verified", "consumed"].includes(challenge.status)) {
      throw new Error("corrupt snapshot: malformed domain challenge");
    }
  }
}

/** Replace all durable in-memory state from a validated snapshot. */
function applySnapshotRecord(record) {
  const state = record.state;
  const newTenants = new Map();
  for (const ts of state.tenants) {
    const t = buildTenant(ts, keysFromEntries(ts.keys, `snapshot:${ts.domain}`), ts.delegation);
    const fill = (map, field) => {
      for (const [key, value] of ts[field]) map.set(key, cloneJson(value));
    };
    const fillSet = (set, field) => {
      for (const value of ts[field]) set.add(value);
    };
    fill(t.quotes, "quotes");
    fill(t.approvals, "approvals");
    fillSet(t.approvalNonces, "approval_nonces");
    fill(t.approvalByQuote, "approval_by_quote");
    fillSet(t.consumedApprovals, "consumed_approvals");
    fill(t.receipts, "receipts");
    fill(t.orders, "orders");
    fill(t.cancellations, "cancellations");
    for (const [key, value] of ts.idempotency) {
      const receipt = t.receipts.get(value.receipt_id);
      t.idempotency.set(
        storedIdempotencyKey(key, receipt, t.approvals.get(String(receipt?.approval_id))),
        cloneJson(value));
    }
    fill(t.eventsByReceipt, "events_by_receipt");
    t.webhookLog = cloneJson(ts.webhook_log);
    fill(t.subscriptions, "subscriptions");
    for (const delivery of ts.deliveries) {
      t.deliveries.set(deliveryKey(delivery.subscription_id, delivery.event_id), cloneJson(delivery));
    }
    fill(t.grants, "grants");
    fill(t.grantEvents, "grant_events");
    if (ts.events_by_quote !== undefined) fill(t.eventsByQuote, "events_by_quote");
    // Optional pre-cycle-21 snapshots have no owner binding. Snapshot is
    // full state: drop this tenant's stale bindings before refilling.
    for (const key of [...quoteOwnerAgent.keys()]) {
      if (key.startsWith(`${t.domain}:`)) quoteOwnerAgent.delete(key);
    }
    if (ts.quote_owner_agents !== undefined) {
      for (const [quoteId, hash] of ts.quote_owner_agents) {
        if (typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash)) {
          quoteOwnerAgent.set(`${t.domain}:${quoteId}`, hash);
        }
      }
    }
    if (ts.events_by_subscription !== undefined) {
      fill(t.eventsBySubscription, "events_by_subscription");
    }
    if (ts.business_events !== undefined) t.businessEvents = cloneJson(ts.business_events);
    fillSet(t.invalidatedApprovals, "invalidated_approvals");
    fillSet(t.voidedPaymentAuthorizations, "voided_payment_authorizations");
    t.eventSequence = ts.event_sequence;
    t.orderCounter = ts.order_counter;
    newTenants.set(t.domain, t);
  }
  tenants.clear();
  for (const [domain, t] of newTenants) tenants.set(domain, t);
  domainChallenges.clear();
  for (const [challengeId, challenge] of state.domain_challenges) {
    domainChallenges.set(challengeId, cloneJson(challenge));
  }
}


/**
 * Cycle-5 compaction: atomically rewrite the log as one snapshot record.
 * Runs only at a record boundary where in-memory state reflects exactly
 * the records already in the file (before an append, or after startup
 * replay), so snapshot+tail replay equals full replay. The rewrite goes
 * to a 0600 tmp file in the same directory, is fsynced, renamed over
 * the log, and the directory is fsynced; a crash before the rename
 * leaves the old log untouched (the stale tmp is cleaned on the next
 * startup). Only rewrites when the result is strictly smaller;
 * otherwise (or on failure) the log is left as-is and the next attempt
 * waits for meaningful growth, so a snapshot-sized log is not
 * re-serialized on every append. Compaction failure never fails the
 * mutation that triggered it: the append proceeds against the intact
 * log under the usual byte-cap rules.
 */
function maybeCompactState(when) {
  if (!STATE_FILE || !stateReplayed) return;
  if (STATE_COMPACT_BYTES <= 0 && STATE_COMPACT_RECORDS <= 0) return;
  let size;
  try {
    size = statSync(STATE_FILE).size;
  } catch {
    return;
  }
  const due = (STATE_COMPACT_BYTES > 0 && size >= STATE_COMPACT_BYTES) ||
    (STATE_COMPACT_RECORDS > 0 && stateTailRecords >= STATE_COMPACT_RECORDS);
  if (!due || size < compactSuppressedUntilBytes) return;
  try {
    // Rename would replace a symlink itself, not its target: never
    // compact through one (the state file must be a regular file).
    if (lstatSync(STATE_FILE).isSymbolicLink()) {
      console.error(`[gateway] WARNING: state file ${STATE_FILE} is a symlink; compaction skipped (use a regular file)`);
      compactSuppressedUntilBytes = Number.MAX_SAFE_INTEGER;
      return;
    }
  } catch { return; }
  const suppress = () => {
    compactSuppressedUntilBytes = size + Math.max(64 * 1024, Math.floor(size / 4));
  };
  let content;
  try {
    content = Buffer.from(JSON.stringify(buildSnapshotRecord()) + "\n", "utf8");
  } catch (err) {
    console.error(`[gateway] WARNING: state compaction (${when}) could not serialize snapshot: ${err.message}; log left unchanged`);
    suppress();
    return;
  }
  if (content.length >= size) {
    suppress(); // log is already snapshot-sized; nothing to gain
    return;
  }
  const tmp = `${STATE_FILE}.compact-${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
  try {
    const tmpFd = openSync(tmp, "wx", 0o600);
    try {
      chmodSync(tmp, 0o600);
      let written = 0;
      while (written < content.length) {
        const n = writeSync(tmpFd, content, written, content.length - written);
        if (n <= 0) throw new Error(`short write to compaction tmp file ${tmp}`);
        written += n;
      }
      fsyncSync(tmpFd);
    } finally {
      closeSync(tmpFd);
    }
    renameSync(tmp, STATE_FILE);
    chmodSync(STATE_FILE, 0o600);
    try {
      const dirFd = openSync(dirname(STATE_FILE), "r");
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* directory fsync unsupported on some filesystems */ }
    stateTailRecords = 0;
    stateNeedsLeadingNewline = false;
    compactSuppressedUntilBytes = 0;
    console.error(`[gateway] compacted state file ${STATE_FILE} (${when}): ${size} -> ${content.length} bytes (snapshot)`);
  } catch (err) {
    console.error(`[gateway] WARNING: state compaction (${when}) failed: ${err.message}; original log left unchanged`);
    try { unlinkSync(tmp); } catch { /* stale tmp is cleaned on startup */ }
    suppress();
  }
}

function persistState(record) {
  if (!STATE_FILE) return;
  // Compact BEFORE appending: in-memory state reflects exactly the
  // records already in the log, so the snapshot is a clean record
  // boundary and this record becomes the first tail record. This can
  // also bring an over-cap log back under MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES; if it
  // does not, the cap rules below apply unchanged (safety records
  // still append, new commitments still stop).
  maybeCompactState("pre-append");
  let originalSize = null;
  try {
    originalSize = statSync(STATE_FILE).size;
  } catch { /* absent (or unstatable): append below surfaces real errors */ }
  const prefix = stateNeedsLeadingNewline && originalSize > 0 ? "\n" : "";
  const buf = Buffer.from(prefix + JSON.stringify(record) + "\n", "utf8");
  // Cycle-4 disk-fill bound: safety records tied to existing commitments
  // (cancel, grant revoke, subscription delete, delivery/webhook
  // outcomes, tenant suspend/key change) still append; new commitments
  // (onboard, quote, approval, execution, subscription, grant) stop.
  const safetyRecord = [
    "cancellation_completed", "grant_revoked", "event_subscription_deleted",
    "quote_expired", "subscription_cancelled",
    "event_subscription_delivery_created", "event_subscription_delivery_outcome",
    "webhook_delivery", "tenant_status_changed", "tenant_keys_changed",
    "domain_challenge_verified", "domain_challenge_consumed",
  ].includes(record.type);
  if (STATE_MAX_BYTES > 0 && !safetyRecord && originalSize !== null &&
      originalSize + buf.length > STATE_MAX_BYTES) {
    throw new StateCapacityError("state_file_bytes", STATE_MAX_BYTES);
  }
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
  if (record.type === "snapshot") stateTailRecords = 0;
  else stateTailRecords++;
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
/** Replay quote/subscription-subject events into their map (dedupe by id). */
function applySubjectEvents(t, map, subjectId, events) {
  const prior = map.get(subjectId) ?? [];
  const seen = new Set(prior.map((e) => e.event_id));
  for (const event of events ?? []) {
    if (!event || seen.has(event.event_id)) continue;
    seen.add(event.event_id);
    prior.push(event);
    if (Number.isInteger(event.sequence)) {
      t.eventSequence = Math.max(t.eventSequence, event.sequence + 1);
    }
  }
  map.set(subjectId, prior);
}
function applyBusinessEvent(t, event) {
  if (!event || t.businessEvents.some((e) => e.event_id === event.event_id)) return;
  t.businessEvents.push(event);
  if (Number.isInteger(event.sequence)) {
    t.eventSequence = Math.max(t.eventSequence, event.sequence + 1);
  }
}

// Replay one record into memory. Throws on anything malformed: a record
// that parsed as JSON but is semantically invalid is corruption, not a
// torn write, and must fail startup wherever it appears.
function applyStateRecord(record) {
  if (record && typeof record === "object" && !Array.isArray(record) &&
      record.type === "snapshot") {
    // Full-state replace (all tenants + domain challenges); tail records
    // apply after it. Corruption here is fatal wherever it appears: the
    // snapshot may be the only copy of the state.
    validateSnapshotRecord(record);
    applySnapshotRecord(record);
    return;
  }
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
      // A rotation carries its signed business.key_rotated event in the
      // same record; older records (and non-rotation key changes) have none.
      if (record.event !== undefined) {
        if (record.event?.event_type !== "business.key_rotated") {
          throw new Error(`corrupt state record for ${t.domain}: bad tenant_keys_changed event`);
        }
        applyBusinessEvent(t, record.event);
      }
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
      if (typeof record.owner_agent_key_hash === "string" &&
          /^[0-9a-f]{64}$/.test(record.owner_agent_key_hash)) {
        quoteOwnerAgent.set(`${t.domain}:${record.quote.quote_id}`, record.owner_agent_key_hash);
      }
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
      t.idempotency.set(storedIdempotencyKey(record.idempotency_key, record.receipt,
        t.approvals.get(String(record.approval_id))), {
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
        "next_attempt_at", "dead_lettered_at", "dead_letter_reason", "redriven_at",
        "deferrals", "last_deferred_at", "deferral_reason"]) {
        if (record[field] !== undefined) entry[field] = record[field];
      }
      if (Array.isArray(record.attempt_history)) entry.attempt_history = record.attempt_history;
      break;
    }
    case "event_subscription_registered":
    case "event_subscription_activated":
    case "event_subscription_challenge_failed":
    case "event_subscription_renewed":
    case "event_subscription_renewal_challenge_failed":
    case "event_subscription_deleted": {
      // Full subscription snapshot per transition, last-write-wins;
      // tombstones (deleted) and challenge_failed records replay too,
      // so nonces/tokens stay burned and delivery never resurrects.
      const sub = validateSubscriptionSnapshot(record);
      t.subscriptions.set(sub.subscription_id, sub);
      break;
    }
    case "event_subscription_delivery_created":
    case "event_subscription_delivery_outcome": {
      const entry = validateDeliverySnapshot(record);
      t.deliveries.set(deliveryKey(entry.subscription_id, entry.event_id), entry);
      break;
    }
    case "grant_issued": {
      const grant = validateGrantSnapshot(record);
      if (t.grants.has(grant.grant_id)) {
        throw new Error(`corrupt state file: duplicate grant_issued for ${grant.grant_id}`);
      }
      t.grants.set(grant.grant_id, grant);
      applyGrantEvents(t, grant.grant_id, record.events);
      break;
    }
    case "grant_revoked": {
      // One atomic cascade record: grant snapshot (incl. audit + recorded
      // cascade), subscription/delivery snapshots, approval
      // invalidations, payment-authorization voids, signed grant events.
      const grant = validateGrantSnapshot(record);
      t.grants.set(grant.grant_id, grant);
      for (const subSnapshot of record.subscriptions ?? []) {
        const sub = validateSubscriptionSnapshot(
          { domain: record.domain, subscription: subSnapshot });
        t.subscriptions.set(sub.subscription_id, sub);
      }
      for (const deliverySnapshot of record.deliveries ?? []) {
        const entry = validateDeliverySnapshot(
          { domain: record.domain, delivery: deliverySnapshot });
        t.deliveries.set(deliveryKey(entry.subscription_id, entry.event_id), entry);
      }
      for (const id of record.invalidated_approval_ids ?? []) {
        t.invalidatedApprovals.add(String(id));
      }
      for (const id of record.voided_payment_authorization_ids ?? []) {
        t.voidedPaymentAuthorizations.add(String(id));
      }
      applyGrantEvents(t, grant.grant_id, record.events);
      for (const event of record.subscription_events ?? []) {
        if (event?.event_type !== "subscription.cancelled" ||
            typeof event.subject?.subscription_id !== "string") {
          throw new Error(`corrupt state file: bad subscription_events in grant_revoked`);
        }
        applySubjectEvents(t, t.eventsBySubscription, event.subject.subscription_id, [event]);
      }
      break;
    }
    case "quote_expired": {
      if (typeof record.quote_id !== "string" ||
          record.event?.event_type !== "quote.expired" ||
          record.event.subject?.quote_id !== record.quote_id ||
          record.event.subject?.receipt_id) {
        throw new Error(`corrupt state file: bad quote_expired record for ${t.domain}`);
      }
      applySubjectEvents(t, t.eventsByQuote, record.quote_id, [record.event]);
      break;
    }
    case "subscription_cancelled": {
      const sub = validateSubscriptionSnapshot(record);
      if (sub.status !== "deleted" ||
          record.event?.event_type !== "subscription.cancelled" ||
          record.event.subject?.subscription_id !== sub.subscription_id) {
        throw new Error(`corrupt state file: bad subscription_cancelled record for ${t.domain}`);
      }
      t.subscriptions.set(sub.subscription_id, sub);
      // Delivery cancellations staged with the tombstone (cycle 22;
      // absent in pre-cycle-22 records, whose pending entries the
      // startup resume dead-letters as before).
      for (const deliverySnapshot of record.deliveries ?? []) {
        const entry = validateDeliverySnapshot(
          { domain: record.domain, delivery: deliverySnapshot });
        t.deliveries.set(deliveryKey(entry.subscription_id, entry.event_id), entry);
      }
      applySubjectEvents(t, t.eventsBySubscription, sub.subscription_id, [record.event]);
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
  // Clean stale compaction tmp files from a crash before rename. The
  // original log is authoritative; a tmp is never read. Single-process
  // only: no other live server may be compacting this file.
  try {
    const prefix = `${basename(STATE_FILE)}.compact-`;
    for (const entry of readdirSync(dirname(STATE_FILE))) {
      if (entry.startsWith(prefix) && entry.endsWith(".tmp")) {
        try {
          unlinkSync(resolve(dirname(STATE_FILE), entry));
          console.error(`[gateway] removed stale compaction tmp file ${entry} (crash before rename; log intact)`);
        } catch { /* best effort */ }
      }
    }
  } catch { /* directory listing is best effort */ }
  if (!existsSync(STATE_FILE)) {
    closeSync(openSync(STATE_FILE, "a", 0o600));
    chmodSync(STATE_FILE, 0o600);
    // Make the new directory entry itself durable.
    try {
      const dirFd = openSync(dirname(STATE_FILE), "r");
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* directory fsync unsupported on some filesystems */ }
    stateReplayed = true; // empty log: in-memory state reflects it
    return;
  }
  if (!statSync(STATE_FILE).isFile()) return; // e.g. /dev/full: appends will fail per-request
  chmodSync(STATE_FILE, 0o600);
  const buf = readFileSync(STATE_FILE);
  if (buf.length === 0) {
    stateReplayed = true;
    return;
  }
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
      // A snapshot only becomes visible via atomic rename of a fully
      // fsynced tmp file, so a torn snapshot means corruption, not a
      // crash mid-append — and it may be the only copy of the state.
      // Never truncate it away: fail loudly.
      if (/"type"\s*:\s*"snapshot"/.test(line.text)) {
        throw new Error(`corrupt state file ${STATE_FILE}: torn/corrupt snapshot record at line ${index + 1}; refusing to start with partial state (restore from backup)`);
      }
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
  for (const record of records) {
    applyStateRecord(record);
    if (record.type === "snapshot") stateTailRecords = 0;
    else stateTailRecords++;
  }
  stateReplayed = true;
  // State file is authoritative for tenant keys; mirror into the key file.
  if (GATEWAY_KEY_FILE) {
    for (const t of tenants.values()) {
      try { persistTenantKeys(t); } catch (err) {
        console.error(`[gateway] WARNING: key file sync failed for ${t.domain}: ${err.message}`);
      }
    }
  }
  console.error(`[gateway] replayed ${records.length} state record(s) from ${STATE_FILE}; ${tenants.size} tenant(s) restored`);
  // Startup compaction: collapse an over-threshold log (e.g. one grown
  // under a higher threshold, or full of superseded upserts) before
  // serving. Snapshot state is the exact replayed state here — the TTL
  // sweep runs later and its evictions fold into the next snapshot.
  maybeCompactState("startup");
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
      protocol_version: PROTOCOL_VERSION,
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

/**
 * Quote/subscription/business-subject events (EVENTS §2-§3): same signed,
 * sequenced, hash-chained envelope as receipt/grant events, chained per
 * subject. Built uncommitted so they ride inside the persistence
 * transaction of the transition that caused them.
 */
function buildSubjectEvent(t, eventType, subject, payload, prior, sequence, occurredAt, signingKey = null) {
  const previous = prior[prior.length - 1];
  const unsigned = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: occurredAt ?? new Date().toISOString(),
    sequence,
    actor: { type: "business", id: t.domain },
    subject: { ...subject, business: businessRef(t) },
    previous_event_hash: previous ? previous.event_hash : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  return signingKey ? signWith(signingKey, unsigned) : signDoc(t, unsigned);
}
function commitSubjectEvents(t, map, subjectId, events) {
  applySubjectEvents(t, map, subjectId, events);
}
function buildSubscriptionCancelledEvent(t, sub, cancelledBy, effectiveAt, sequence, extra = {}) {
  return buildSubjectEvent(t, "subscription.cancelled",
    { subscription_id: sub.subscription_id },
    { subscription_id: sub.subscription_id, effective_at: effectiveAt,
      cancelled_by: cancelledBy, ...extra },
    t.eventsBySubscription.get(sub.subscription_id) ?? [], sequence, effectiveAt);
}
function buildKeyRotatedEvent(t, retired, active) {
  return buildSubjectEvent(t, "business.key_rotated", {},
    { new_key_id: active.key_id, old_key_id: retired.key_id,
      valid_from: active.valid_from },
    t.businessEvents, t.eventSequence, active.valid_from, active);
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
    protocol_version: PROTOCOL_VERSION,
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
    deferrals: 0, // rate-limit deferrals; never consume retry attempts
    last_deferred_at: null,
    deferral_reason: null,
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
      deferrals: entry.deferrals ?? 0, last_deferred_at: entry.last_deferred_at ?? null,
      deferral_reason: entry.deferral_reason ?? null,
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
  if (waitMs > 25) return scheduleWebhookDelivery(t, entry, waitMs);
  // Per-endpoint fairness first: a rate-limited delivery is deferred,
  // not attempted — it consumes no retry budget and records no failure.
  const endpointKey = endpointRateLimitKey(entry.webhook_url);
  const endpointGrant = webhookEndpointLimiter.acquire(endpointKey);
  const tenantGrant = endpointGrant.allowed
    ? webhookTenantLimiter.acquire(`${t.domain}|${endpointKey}`)
    : null;
  const denial = !endpointGrant.allowed ? endpointGrant
    : !tenantGrant.allowed ? tenantGrant : null;
  if (denial) {
    if (endpointGrant.allowed) endpointGrant.release();
    entry.deferrals = (entry.deferrals ?? 0) + 1;
    entry.last_deferred_at = new Date().toISOString();
    entry.deferral_reason = `rate_limited (${denial.reason})`;
    entry.next_attempt_at = new Date(Date.now() + Math.max(denial.retryAfterMs, 10)).toISOString();
    // Deferrals are NOT persisted (cycle 22): outcome records are
    // cap-exempt safety records, so persisting every deferral let a
    // saturated endpoint append+fsync unboundedly past the state-file
    // byte cap. A restart reverts next_attempt_at to the last
    // persisted attempt schedule and the limiter simply defers again.
    scheduleWebhookDelivery(t, entry, Math.max(denial.retryAfterMs, 10));
    return;
  }
  webhookInFlight.add(key);
  const attemptedAt = new Date().toISOString();
  let responseStatus = null;
  let error = null;
  let retryAfterMs = null;
  try {
    // SSRF guard on every attempt, not just registration: the URL is
    // re-validated and DNS re-resolved, the socket is pinned to the
    // validated public addresses, and redirects are refused — an
    // endpoint that rebinds to a private/metadata address after
    // onboarding is blocked here and never connected to.
    const res = await postOutboundJson(entry.webhook_url, {
      ...outboundOptions("webhook_url"),
      timeoutMs: WEBHOOK_TIMEOUT_MS,
      headers: {
        "content-type": "application/json",
        // Spec §5 headers; x-merchant-agent-protocol-* kept for receivers built on the prototype.
        "merchant-agent-protocol-event-id": entry.event_id,
        "merchant-agent-protocol-event-type": entry.type,
        "merchant-agent-protocol-signature": entry.payload.signature.value,
        "x-merchant-agent-protocol-event": entry.type,
        "x-merchant-agent-protocol-brand": t.domain,
        "x-merchant-agent-protocol-attempt": String(entry.attempts + 1),
      },
      body: JSON.stringify(entry.payload),
    });
    responseStatus = res.status;
    if (res.status === 429) retryAfterMs = parseRetryAfterMs(res.headers["retry-after"]);
    if (res.redirect) {
      error = `webhook endpoint redirect rejected (${res.status}); re-register the final URL`;
    } else if (res.status < 200 || res.status >= 300) {
      error = `webhook endpoint returned ${res.status}`;
    }
  } catch (err) {
    error = err instanceof OutboundUrlError
      ? `ssrf_blocked: ${err.code}: ${err.message}`
      : err instanceof Error ? err.message : String(err);
  } finally {
    webhookInFlight.delete(key);
    endpointGrant.release();
    tenantGrant.release();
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
      entry.deferrals ??= 0;
      entry.last_deferred_at ??= null;
      entry.deferral_reason ??= null;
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


// ------------------------------------------------- PA event subscriptions
// Spec/EVENTS-AND-LIFECYCLE.md §4: a personal agent registers an endpoint
// per brand tenant, proves endpoint ownership by echoing a signed
// business.subscription_challenge nonce, and then receives the tenant's
// signed lifecycle events for subjects its own approval created. This is
// independent of the gateway->brand order webhook engine above: separate
// timers, retry schedule, rate limiter, and state records, so a failing
// PA endpoint never blocks or fails execute/cancel (or vice versa).
//
// Tenant isolation is structural (subscriptions/deliveries live in the
// tenant silo) and delivery matching is approval-bound: an event is sent
// only when the approval behind its receipt names this subscriber
// (pseudonymous_id + platform) and was signed by the same agent key that
// signed the registration. There is no implicit subscription from having
// transacted, and no backfill of events from before (re)activation.
//
// Persistence: every transition appends a domain-scoped state record
// carrying the full subscription/delivery snapshot (last-write-wins on
// replay), fsynced before the response like every other mutation. The
// management token is returned once at registration and stored only as
// a SHA-256 hash; the optional subscription_secret must be stored to be
// sent as a header, so the state file holds it (it already holds
// delegated private keys — protect it like a secret).
const SUBSCRIPTION_FIELDS = new Set([
  "endpoint", "event_types", "subject_filter", "scopes", "subscriber",
  "expires_at", "subscription_secret", "nonce", "requested_at", "signature", "extensions",
  "grant_id", "protocol_version",
]);
const SUBSCRIPTION_SCOPES = new Set(["events.read", "receipts.read"]);
const SUBSCRIPTION_EVENT_NAMESPACES = new Set([
  "quote", "approval", "execution", "receipt", "cancellation", "refund",
  "payment", "subscription", "order", "business",
]);
const SUBSCRIPTION_STATUSES = new Set(["pending", "active", "challenge_failed", "deleted"]);
const DELIVERY_STATUSES = new Set(["pending", "delivered", "dead_letter", "cancelled"]);
const subscriptionTimers = new Map(); // `${domain}:${subscription_id}:${event_id}` -> Timeout
const subscriptionInFlight = new Set();
// In-flight registration nonces, gateway-wide (cycle 22): the signed
// registration body carries no audience/business binding, so a nonce
// burned at one tenant must burn at every tenant on this gateway or a
// captured body replays verbatim cross-tenant and returns that
// tenant's management token to the replayer. Persisted burns are the
// subscription records themselves (scanned across tenants); this set
// only closes the concurrent-registration race.
const subscriptionNonceReservations = new Set();
const subscriptionEndpointLimiter = createEndpointRateLimiter({
  limit: EVENT_DELIVERY_RATE_LIMIT, windowMs: EVENT_DELIVERY_RATE_WINDOW_MS,
  burst: EVENT_DELIVERY_RATE_BURST, maxConcurrent: EVENT_DELIVERY_MAX_CONCURRENT,
});
const sha256Hex = (value) => createHash("sha256").update(value, "utf8").digest("hex");
const cloneJson = (value) => JSON.parse(JSON.stringify(value));
const deliveryKey = (subscriptionId, eventId) => `${subscriptionId}:${eventId}`;
const subscriptionTimerKey = (t, entry) => `${t.domain}:${entry.subscription_id}:${entry.event_id}`;

function subscriptionComputedStatus(sub, now = Date.now()) {
  if (sub.status === "active" && Date.parse(sub.expires_at) <= now) return "expired";
  return sub.status;
}
function publicSubscriptionView(t, sub) {
  const deliveries = { pending: 0, delivered: 0, dead_letter: 0, cancelled: 0 };
  for (const entry of t.deliveries.values()) {
    if (entry.subscription_id === sub.subscription_id && deliveries[entry.status] !== undefined) {
      deliveries[entry.status] += 1;
    }
  }
  return {
    id: sub.subscription_id,
    subscription_id: sub.subscription_id,
    status: subscriptionComputedStatus(sub),
    endpoint: sub.endpoint,
    event_types: [...sub.event_types],
    scopes: [...sub.scopes],
    subject_filter: sub.subject_filter ? cloneJson(sub.subject_filter) : null,
    subscriber: { ...sub.subscriber },
    grant_id: sub.grant_id ?? null,
    expires_at: sub.expires_at,
    created_at: sub.created_at,
    activated_at: sub.activated_at ?? null,
    signing_kid: activeKey(t).key_id,
    deliveries,
  };
}
function persistSubscription(t, sub, type) {
  persistState({
    type, domain: t.domain, recorded_at: new Date().toISOString(),
    subscription: cloneJson(sub),
  });
}
function validateSubscriptionSnapshot(record) {
  const sub = record.subscription;
  if (!isPlainObject(sub) || typeof sub.subscription_id !== "string" ||
      !SUBSCRIPTION_STATUSES.has(sub.status) || typeof sub.endpoint !== "string" ||
      typeof sub.nonce !== "string" || !isPlainObject(sub.subscriber) ||
      !Array.isArray(sub.event_types) || !Array.isArray(sub.scopes) ||
      typeof sub.expires_at !== "string" || typeof sub.created_at !== "string") {
    throw new Error(`corrupt state record for ${record.domain}: bad event subscription`);
  }
  return sub;
}
function validateDeliverySnapshot(record) {
  const entry = record.delivery;
  if (!isPlainObject(entry) || typeof entry.subscription_id !== "string" ||
      typeof entry.event_id !== "string" || !DELIVERY_STATUSES.has(entry.status) ||
      !Number.isInteger(entry.attempts) || !isPlainObject(entry.event)) {
    throw new Error(`corrupt state record for ${record.domain}: bad event delivery`);
  }
  return entry;
}

// Management-token auth: Bearer token issued once at registration,
// stored only as a SHA-256 hash, compared timing-safe. Unknown id,
// another tenant's id, a deleted subscription, and a wrong token are
// indistinguishable — all 403 invalid_management_token, no existence leak.
function managementToken(req) {
  const match = String(req.headers.authorization ?? "").match(/^Bearer[ \t]+([^ \t]+)$/i);
  return match ? match[1] : null;
}
function tokenHashMatches(storedHash, presentedToken) {
  const presented = Buffer.from(sha256Hex(presentedToken ?? ""), "utf8");
  const stored = Buffer.from(
    typeof storedHash === "string" && /^[0-9a-f]{64}$/.test(storedHash)
      ? storedHash
      : "0".repeat(64),
    "utf8");
  return presented.length === stored.length && timingSafeEqual(presented, stored) &&
    typeof storedHash === "string";
}
function subscriptionForToken(t, subscriptionId, presentedToken) {
  const sub = t.subscriptions.get(subscriptionId);
  if (!sub || sub.status === "deleted" || !presentedToken ||
      !tokenHashMatches(sub.management_token_hash, presentedToken)) {
    return null;
  }
  return sub;
}
const invalidManagementToken = (res) => fail(res, 403, "policy", "invalid_management_token",
  "A valid Bearer management_token for this subscription is required.");

// ------------------------------------------------------- endpoint policy
// Contract shape: https on port 443 to a public host; no credentials, no
// fragment; private/reserved/loopback IP literals and DNS answers are
// rejected with the same public-address policy as outbound callbacks
// (isPublicIp in gateway/outbound.mjs). Loopback http (any port) is a
// local-development receiver only: explicit GATEWAY_DEV_MODE or
// MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1 (the latter refused in production).
// DNS is re-resolved and re-checked
// before the challenge and before every delivery attempt, and the
// socket is pinned to the validated addresses (Host/SNI still name the
// original hostname), so an endpoint that rebinds to a private address
// after registration is blocked without ever connecting to it.
const SUBSCRIPTION_NON_PUBLIC_SUFFIXES = [".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];
const ALLOW_LOOPBACK_CALLBACKS = DEV_MODE || process.env.MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS === "1";
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) &&
    process.env.MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS === "1") {
  throw new Error("MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS must not be enabled when NODE_ENV=production");
}
function isLoopbackHost(host, literal) {
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (isIP(literal) === 4) return Number(literal.split(".")[0]) === 127;
  if (isIP(literal) === 6) return literal === "::1";
  return false;
}
function parseSubscriptionEndpoint(raw) {
  const reject = (message) => { throw new OutboundUrlError("invalid_endpoint", message); };
  if (typeof raw !== "string" || !raw || raw.length > 2048) {
    reject("endpoint must be a URL of at most 2048 characters");
  }
  let url;
  try {
    url = new URL(raw);
  } catch {
    reject("endpoint must be a valid URL");
  }
  if (url.username || url.password) reject("endpoint must not embed credentials");
  if (url.hash) reject("endpoint must not contain a fragment");
  if (url.port === "0") reject("endpoint port must not be 0");
  let host = url.hostname.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1); // FQDN root dot
  if (!host) reject("endpoint must contain a host");
  const literal = host.startsWith("[") ? host.slice(1, -1) : host;
  const loopback = isLoopbackHost(host, literal);
  if (loopback && !ALLOW_LOOPBACK_CALLBACKS) {
    reject("endpoint host is loopback; loopback callbacks require GATEWAY_DEV_MODE=1 or MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1 (local development only)");
  }
  if (!loopback && url.port && url.port !== "443") {
    reject("endpoint must use port 443");
  }
  if (url.protocol === "http:") {
    if (!loopback) reject("endpoint must use https (http is allowed only for loopback endpoints in local development)");
  } else if (url.protocol === "https:") {
    if (loopback) reject("endpoint host is loopback; use http for a loopback endpoint");
  } else {
    reject("endpoint must use https (http is allowed only for loopback endpoints in local development)");
  }
  if (isIP(literal)) {
    if (!(url.protocol === "http:" && loopback) && !isPublicIp(literal)) {
      reject(`endpoint host ${literal} is not a public address`);
    }
  } else {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host)) {
      reject(`endpoint host ${host} is not a valid DNS name`);
    }
    if (!loopback) {
      if (SUBSCRIPTION_NON_PUBLIC_SUFFIXES.some((s) => host.endsWith(s)) || !host.includes(".")) {
        reject(`endpoint host ${host} is not a public DNS name`);
      }
    }
    if (url.hostname !== host) url.hostname = host;
  }
  return { url, host, literal, loopbackHttp: url.protocol === "http:" && loopback };
}
function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, rejectPromise) => {
      timer = setTimeout(() => rejectPromise(new Error(message)), ms);
      timer.unref?.();
    }),
  ]).finally(() => clearTimeout(timer));
}
async function resolveSubscriptionAddresses(parsed, timeoutMs) {
  const { host, literal, loopbackHttp } = parsed;
  if (isIP(literal)) return [{ address: literal, family: isIP(literal) }];
  if (loopbackHttp) return [{ address: "127.0.0.1", family: 4 }]; // localhost/.localhost
  let raw;
  if (OUTBOUND_DNS_MOCK_ENABLED) {
    // Same test-only mock as brand webhooks, so rebinding between
    // registration and delivery can be simulated without real DNS.
    raw = await withTimeout(outboundResolver(host), timeoutMs, `DNS lookup for ${host} timed out`);
  } else {
    const results = await withTimeout(
      Promise.allSettled([resolve4(host), resolve6(host)]),
      timeoutMs, `DNS lookup for ${host} timed out`);
    raw = results.flatMap((r) => (r.status === "fulfilled" ? r.value : []));
    if (!raw.length) {
      const failure = results.find((r) => r.status === "rejected");
      const err = new Error(`endpoint host ${host} did not resolve` +
        (failure ? ` (${failure.reason?.code ?? failure.reason?.message ?? "DNS error"})` : ""));
      err.code = failure?.reason?.code ?? "ENOTFOUND";
      throw err;
    }
  }
  const addresses = (Array.isArray(raw) ? raw : [raw])
    .map((entry) => (typeof entry === "string" ? entry : entry?.address))
    .filter((address) => isIP(String(address)))
    .map((address) => ({ address: String(address), family: isIP(String(address)) }));
  if (!addresses.length) {
    const err = new Error(`no A/AAAA records resolved for ${host}`);
    err.code = "ENOTFOUND";
    throw err;
  }
  if (addresses.length > 32) {
    throw new OutboundUrlError("invalid_endpoint", `too many A/AAAA records for ${host}`);
  }
  const bad = addresses.find((e) => !isPublicIp(e.address));
  if (bad) {
    throw new OutboundUrlError("invalid_endpoint",
      `endpoint host ${host} resolves to non-public address ${bad.address}; refusing`);
  }
  return addresses;
}
// Registration-time validation: shape + literal policy + DNS answers.
// A host that simply does not resolve yet is not rejected here — the
// synchronous challenge below will fail and the subscription is
// persisted challenge_failed, never delivered to. A host that resolves
// to a private/reserved address is rejected outright (invalid_endpoint).
async function validateSubscriptionEndpoint(raw) {
  const parsed = parseSubscriptionEndpoint(raw);
  try {
    await resolveSubscriptionAddresses(parsed, 5_000);
  } catch (err) {
    if (err instanceof OutboundUrlError) throw err;
    // Unresolvable for now: challenge decides (422), not registration.
  }
  return parsed;
}
// POST JSON to a subscription endpoint: re-validates + re-resolves on
// every call, pins the socket to the validated addresses, never follows
// redirects (a 3xx is returned to the caller as a failure), caps the
// response body, and enforces one overall deadline including DNS.
// Returns {status, headers, body, bodyTooLarge}; body is null when the
// cap was exceeded. (postOutboundJson in outbound.mjs discards bodies
// and enforces the brand-webhook port/dev policy, so the challenge —
// which must read the echoed nonce — cannot reuse it; the address
// policy and DNS mock above are shared.)
async function postSubscriptionJson(endpoint, { headers = {}, body = "", timeoutMs, maxResponseBytes }) {
  const startedAt = Date.now();
  const parsed = parseSubscriptionEndpoint(endpoint);
  const addresses = await resolveSubscriptionAddresses(parsed, timeoutMs);
  const { url, host, literal } = parsed;
  const payload = Buffer.from(String(body), "utf8");
  const transport = url.protocol === "https:" ? httpsRequest : httpRequest;
  const remainingMs = Math.max(1, timeoutMs - (Date.now() - startedAt));
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn(value);
    };
    const req = transport(url, {
      method: "POST",
      agent: false, // no pooling: a reused socket would skip re-validation
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      ...(url.protocol === "https:" && !isIP(literal) ? { servername: host } : {}),
      headers: {
        "user-agent": `merchant-agent-protocol-gateway/${PROTOCOL_VERSION}`,
        ...headers,
        "content-length": String(payload.length),
        connection: "close",
      },
    }, (res) => {
      const chunks = [];
      let total = 0;
      let bodyTooLarge = false;
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total > maxResponseBytes) {
          bodyTooLarge = true;
          res.destroy(); // cap exceeded: stop reading; status already known
        } else {
          chunks.push(chunk);
        }
      });
      const done = () => settle(resolvePromise, {
        status: res.statusCode,
        headers: res.headers,
        body: bodyTooLarge ? null : Buffer.concat(chunks).toString("utf8"),
        bodyTooLarge,
      });
      res.on("end", done);
      res.on("close", done);
      res.on("error", done);
    });
    const deadline = setTimeout(() => {
      req.destroy(new Error(`subscription callback timed out after ${timeoutMs}ms`));
    }, remainingMs);
    deadline.unref?.();
    req.on("error", (err) => settle(rejectPromise, err));
    req.end(payload);
  });
}
function subscriptionHeaders(sub, event) {
  return {
    "content-type": "application/json",
    "merchant-agent-protocol-event-id": event.event_id,
    "merchant-agent-protocol-event-type": event.event_type,
    "merchant-agent-protocol-signature": event.signature.value,
    "merchant-agent-protocol-subscription-id": sub.subscription_id,
    ...(sub.subscription_secret
      ? { "merchant-agent-protocol-subscription-secret": sub.subscription_secret }
      : {}),
  };
}
// Synchronous endpoint-ownership challenge (§4.1): POST a signed
// business.subscription_challenge lifecycle event; the endpoint must
// echo the nonce exactly in a 2xx JSON body. Anything else — non-2xx,
// redirect, timeout, oversized or non-JSON body, wrong nonce, DNS now
// private — fails closed and the subscription is never delivered to.
async function runSubscriptionChallenge(t, sub) {
  const challengeNonce = randomBytes(32).toString("base64url");
  const now = new Date();
  const unsigned = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: "business.subscription_challenge",
    occurred_at: now.toISOString(),
    sequence: 0,
    actor: { type: "business", id: t.domain },
    subject: { business: businessRef(t) },
    previous_event_hash: null,
    payload: {
      subscription_id: sub.subscription_id,
      challenge_nonce: challengeNonce,
      endpoint: sub.endpoint,
      challenge_expires_at: new Date(now.getTime() + 5 * 60_000).toISOString(),
    },
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(t, unsigned);
  let res;
  try {
    res = await postSubscriptionJson(sub.endpoint, {
      headers: subscriptionHeaders(sub, event),
      body: JSON.stringify(event),
      timeoutMs: EVENT_SUBSCRIPTION_CHALLENGE_TIMEOUT_MS,
      maxResponseBytes: 16 * 1024,
    });
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  if (res.status < 200 || res.status >= 300) {
    return { ok: false, error: `challenge endpoint returned ${res.status}` };
  }
  if (res.bodyTooLarge) return { ok: false, error: "challenge response exceeds 16 KiB" };
  let parsed;
  try {
    parsed = parseJsonStrict(res.body ?? "");
  } catch (err) {
    return { ok: false, error: isDuplicateJsonKeyError(err)
      ? "challenge response contains duplicate JSON keys (merchant-agent-protocol.validation.duplicate_keys)"
      : "challenge response is not JSON" };
  }
  const echoed = isPlainObject(parsed) ? (parsed.challenge_nonce ?? parsed.nonce) : null;
  const echoedHash = Buffer.from(sha256Hex(typeof echoed === "string" ? echoed : ""), "utf8");
  const expectedHash = Buffer.from(sha256Hex(challengeNonce), "utf8");
  if (typeof echoed !== "string" || !timingSafeEqual(echoedHash, expectedHash)) {
    return { ok: false, error: "challenge nonce was not echoed exactly" };
  }
  return { ok: true, error: null };
}

// ---------------------------------------------------- registration input
function validateSubscriptionScopes(scopes) {
  if (scopes === undefined) {
    return problem(403, "policy", "subscription_scope_exceeded",
      "scopes is required and must include events.read.");
  }
  if (!Array.isArray(scopes) || scopes.some((s) => typeof s !== "string") ||
      new Set(scopes).size !== scopes.length) {
    return problem(400, "validation", "invalid_scopes",
      "scopes must be an array of unique scope strings.");
  }
  if (!scopes.includes("events.read") || scopes.some((s) => !SUBSCRIPTION_SCOPES.has(s))) {
    return problem(403, "policy", "subscription_scope_exceeded",
      "scopes must include events.read and may include only events.read and receipts.read.");
  }
  return null;
}
function validateSubscriptionEventTypes(eventTypes) {
  if (!Array.isArray(eventTypes) || eventTypes.length === 0 ||
      eventTypes.some((type) => typeof type !== "string") ||
      new Set(eventTypes).size !== eventTypes.length) {
    return problem(400, "validation", "invalid_event_types",
      "event_types must be a non-empty array of unique event type patterns.");
  }
  for (const type of eventTypes) {
    if (type === "*") continue;
    const match = type.match(/^([a-z][a-z0-9_-]*)\.(\*|[a-z][a-z0-9_-]*)$/);
    if (!match) {
      return problem(400, "validation", "invalid_event_types",
        `event_types entry ${JSON.stringify(type)} must be "*", "<namespace>.*", or "<namespace>.<name>".`);
    }
    if (!SUBSCRIPTION_EVENT_NAMESPACES.has(match[1])) {
      return problem(403, "policy", "subscription_scope_exceeded",
        `event_types namespace ${match[1]} is not subscribable; allowed namespaces: ` +
        [...SUBSCRIPTION_EVENT_NAMESPACES].join(", ") + ".");
    }
  }
  return null;
}
const approvalAgentPublicKey = (approval) =>
  approval?.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key?.public_key;
// The approval behind a receipt, when it belongs to this subscriber and
// was signed by this agent key. This is the subject-scope test for both
// subject_filter registration and delivery matching: a subscription can
// only ever observe its own approver's subjects, in this tenant.
function approvalObjectMatchesSubscriber(approval, subscriber, agentPublicKey) {
  return Boolean(approval &&
    approval.approver?.pseudonymous_id === subscriber.pseudonymous_id &&
    approval.approver?.platform === subscriber.platform &&
    approvalAgentPublicKey(approval) === agentPublicKey);
}
function approvalMatchesSubscriber(t, receiptId, subscriber, agentPublicKey) {
  const receipt = t.receipts.get(receiptId);
  const approval = receipt ? t.approvals.get(String(receipt.approval_id)) : null;
  return approvalObjectMatchesSubscriber(approval, subscriber, agentPublicKey);
}
/** A quote's owner is its recorded approval's approver + agent key; a
 *  quote nobody approved has no owner and is delivered to nobody. */
function quoteMatchesSubscriber(t, quoteId, subscriber, agentPublicKey) {
  const approval = t.approvals.get(String(t.approvalByQuote.get(quoteId)));
  return approvalObjectMatchesSubscriber(approval, subscriber, agentPublicKey);
}
function parseSubscriptionExpiry(value, nowMs) {
  if (value === undefined) return nowMs + 30 * 86400_000;
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed) || parsed <= nowMs || parsed > nowMs + 90 * 86400_000) {
    return null;
  }
  return parsed;
}

async function handleCreateEventSubscription(t, req, res) {
  const body = await readJson(req);
  const subscriptionVersionIssue = protocolVersionIssue(body);
  if (subscriptionVersionIssue) return fail(res, subscriptionVersionIssue.status, subscriptionVersionIssue.category, subscriptionVersionIssue.code, subscriptionVersionIssue.message);
  const subExtIssue = extensionsIssue(body.extensions);
  if (subExtIssue) return fail(res, subExtIssue.status, subExtIssue.category, subExtIssue.code, subExtIssue.message);
  const subSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (subSigIssue) return fail(res, subSigIssue.status, subSigIssue.category, subSigIssue.code, subSigIssue.message);
  for (const field of Object.keys(body)) {
    if (!SUBSCRIPTION_FIELDS.has(field)) {
      return fail(res, 400, "validation", "unknown_critical_field",
        `Unknown subscription field: ${field}`);
    }
  }
  // Signed like approvals: the agent signing key travels in the
  // reference extension and the signature covers the canonical body
  // minus signature, with signed requested_at within ±5 minutes
  // (cycle 21; signature.signed_at advisory only).
  const agentKey = isPlainObject(body.extensions)
    ? body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key
    : null;
  const signature = body.signature;
  // Cycle 21: freshness from SIGNED body requested_at (required, ±5m);
  // signature.signed_at is unauthenticated advisory, never consulted.
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!isPlainObject(agentKey) || !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id || agentKey.key_id.length > 256 ||
      typeof agentKey.public_key !== "string" ||
      !isPlainObject(signature) || signature.algorithm !== agentKey.algorithm ||
      signature.key_id !== agentKey.key_id ||
      typeof signature.value !== "string" || !signature.value ||
      typeof body.signature?.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKey)) {
    return fail(res, 403, "consent", "invalid_subscription_signature",
      "Subscription signature does not verify against the agent signing key " +
      "(extensions[\"io.github.jingyao1991.merchant-agent-protocol.reference\"].agent_signing_key), " +
      "or signed requested_at is missing/outside ±5 minutes (signature.signed_at is advisory only).");
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return fail(res, 400, "validation", "invalid_nonce",
      "nonce must be a replay-protection string of 16-256 characters.");
  }
  // Replay protection gateway-wide (cycle 22), persisted via the
  // subscription snapshot (pending/challenge_failed/deleted
  // subscriptions still burn their nonce, at every tenant: the signed
  // body has no audience binding, so per-tenant burns allowed a
  // captured registration to replay cross-tenant). The in-memory
  // reservation closes the concurrent-registration race across the
  // async endpoint validation + challenge; it is released if
  // validation fails before anything is persisted, so a corrected
  // registration may reuse the nonce.
  if (subscriptionNonceReservations.has(body.nonce) ||
      [...tenants.values()].some((tenant) =>
        [...tenant.subscriptions.values()].some((sub) => sub.nonce === body.nonce))) {
    return fail(res, 409, "consent", "subscription_replay",
      "Subscription nonce was already recorded on this gateway; registrations are single-use.");
  }
  subscriptionNonceReservations.add(body.nonce);
  try {
    const scopeIssue = validateSubscriptionScopes(body.scopes);
    if (scopeIssue) return fail(res, scopeIssue.status, scopeIssue.category, scopeIssue.code, scopeIssue.message);
    const typeIssue = validateSubscriptionEventTypes(body.event_types);
    if (typeIssue) return fail(res, typeIssue.status, typeIssue.category, typeIssue.code, typeIssue.message);
    const subscriber = body.subscriber;
    if (isPlainObject(subscriber)) {
      for (const field of Object.keys(subscriber)) {
        if (!["pseudonymous_id", "platform"].includes(field)) {
          return fail(res, 400, "validation", "unknown_critical_field",
            `Unknown subscriber field: ${field}`);
        }
      }
    }
    if (!isPlainObject(subscriber) ||
        typeof subscriber.pseudonymous_id !== "string" ||
        !subscriber.pseudonymous_id.trim() || subscriber.pseudonymous_id.length > 256 ||
        typeof subscriber.platform !== "string" ||
        !subscriber.platform.trim() || subscriber.platform.length > 256) {
      return fail(res, 400, "validation", "invalid_subscriber",
        "subscriber.pseudonymous_id and subscriber.platform are required strings.");
    }
    let grantId = null;
    if (body.grant_id !== undefined) {
      if (typeof body.grant_id !== "string" || !GRANT_ID_RE.test(body.grant_id)) {
        return fail(res, 400, "validation", "invalid_grant_id",
          "grant_id must be a grant identifier issued by this brand.");
      }
      grantId = body.grant_id;
      const grantIssue = validateSubscriptionGrant(
        t, grantId, subscriber, agentKey.public_key, body.scopes);
      if (grantIssue) {
        return fail(res, grantIssue.status, grantIssue.category,
          grantIssue.code, grantIssue.message);
      }
    }
    let subjectFilter = null;
    if (body.subject_filter !== undefined) {
      const filter = body.subject_filter;
      if (isPlainObject(filter)) {
        for (const field of Object.keys(filter)) {
          if (field !== "receipt_ids") {
            return fail(res, 400, "validation", "unknown_critical_field",
              `Unknown subject_filter field: ${field}`);
          }
        }
      }
      if (!isPlainObject(filter) || !Array.isArray(filter.receipt_ids) ||
          filter.receipt_ids.length === 0 ||
          filter.receipt_ids.some((id) => typeof id !== "string" || !id || id.length > 256) ||
          new Set(filter.receipt_ids).size !== filter.receipt_ids.length) {
        return fail(res, 400, "validation", "invalid_subject_filter",
          "subject_filter must be {receipt_ids: [<receipt_id>, ...]} with unique receipt ids.");
      }
      subjectFilter = { receipt_ids: [...filter.receipt_ids] };
      for (const receiptId of subjectFilter.receipt_ids) {
        if (!approvalMatchesSubscriber(t, receiptId, subscriber, agentKey.public_key)) {
          return fail(res, 403, "policy", "subject_not_in_scope",
            "Every subject_filter receipt must belong to this brand and to an approval " +
            "by this subscriber signed with the registration agent key.");
        }
      }
    }
    try {
      await validateSubscriptionEndpoint(body.endpoint);
    } catch (err) {
      return fail(res, 400, "validation", "invalid_endpoint",
        err instanceof Error ? err.message : "endpoint is invalid.",
        [{ field: "endpoint", issue: err instanceof Error ? err.message : "invalid endpoint" }]);
    }
    const nowMs = Date.now();
    const expiresMs = parseSubscriptionExpiry(body.expires_at, nowMs);
    if (expiresMs === null) {
      return fail(res, 400, "validation", "invalid_expires_at",
        "expires_at must be a future date-time at most 90 days from now (default: 30 days).");
    }
    if (body.subscription_secret !== undefined &&
        (typeof body.subscription_secret !== "string" ||
         body.subscription_secret.length < 16 || body.subscription_secret.length > 256)) {
      return fail(res, 400, "validation", "invalid_subscription_secret",
        "subscription_secret must be a string of 16-256 characters when present.");
    }
    sweepState();
    if (t.subscriptions.size >= STATE_CAPS.subscriptions) {
      return stateCapacityExceeded(res, "subscriptions", STATE_CAPS.subscriptions);
    }
    if (challengeRateLimited(res, body.endpoint, agentKey.public_key)) return;
    const sub = {
      subscription_id: `sub_${randomUUID()}`,
      status: "pending",
      endpoint: body.endpoint,
      event_types: [...body.event_types],
      scopes: [...body.scopes],
      subject_filter: subjectFilter,
      subscriber: {
        pseudonymous_id: subscriber.pseudonymous_id,
        platform: subscriber.platform,
      },
      grant_id: grantId,
      agent_signing_key: {
        algorithm: agentKey.algorithm, key_id: agentKey.key_id, public_key: agentKey.public_key,
      },
      subscription_secret: body.subscription_secret ?? null,
      nonce: body.nonce,
      created_at: new Date(nowMs).toISOString(),
      activated_at: null,
      expires_at: new Date(expiresMs).toISOString(),
      signing_kid: activeKey(t).key_id,
      management_token_hash: null,
      challenge_failed_at: null,
      challenge_error: null,
      renewed_at: null,
      deleted_at: null,
    };
    // Pending first, durable before the challenge is sent: a crash
    // mid-challenge leaves a pending subscription that is never
    // delivered to and whose nonce stays burned.
    persistSubscription(t, sub, "event_subscription_registered");
    t.subscriptions.set(sub.subscription_id, sub);
    const challenge = await runSubscriptionChallenge(t, sub);
    if (!challenge.ok) {
      if (t.subscriptions.get(sub.subscription_id)?.status === "deleted") {
        // Revoked-grant cascade tombstoned it mid-challenge; never
        // overwrite the tombstone.
        return fail(res, 403, "consent", "grant_revoked",
          "The bound grant was revoked during registration; the subscription was not activated.");
      }
      const failed = {
        ...sub, status: "challenge_failed",
        challenge_failed_at: new Date().toISOString(), challenge_error: challenge.error,
      };
      persistSubscription(t, failed, "event_subscription_challenge_failed");
      t.subscriptions.set(failed.subscription_id, failed);
      return fail(res, 422, "policy", "subscription_challenge_failed",
        "Endpoint did not echo the subscription challenge nonce; " +
        "the subscription was not activated and will not receive events.",
        undefined, { subscription_id: sub.subscription_id, status: "challenge_failed" });
    }
    if (grantId) {
      // The grant may have been revoked/expired during the challenge;
      // the cascade tombstones bound subscriptions, and activation must
      // never resurrect one.
      const grantIssue = validateSubscriptionGrant(
        t, grantId, subscriber, agentKey.public_key, body.scopes);
      const current = t.subscriptions.get(sub.subscription_id);
      if (grantIssue || current?.status === "deleted") {
        if (current && current.status !== "deleted") {
          const failed = {
            ...sub, status: "challenge_failed",
            challenge_failed_at: new Date().toISOString(),
            challenge_error: grantIssue?.code ?? "subscription_deleted",
          };
          persistSubscription(t, failed, "event_subscription_challenge_failed");
          t.subscriptions.set(failed.subscription_id, failed);
        }
        const issue = grantIssue ?? problem(403, "consent", "grant_revoked",
          "The bound grant was revoked during registration; the subscription was not activated.");
        return fail(res, issue.status, issue.category, issue.code, issue.message);
      }
    }
    const managementToken = randomBytes(32).toString("base64url");
    const activated = {
      ...sub, status: "active", activated_at: new Date().toISOString(),
      signing_kid: activeKey(t).key_id,
      management_token_hash: sha256Hex(managementToken),
    };
    persistSubscription(t, activated, "event_subscription_activated");
    t.subscriptions.set(activated.subscription_id, activated);
    return send(res, 201, {
      subscription_id: activated.subscription_id,
      status: "active",
      endpoint: activated.endpoint,
      event_types: [...activated.event_types],
      scopes: [...activated.scopes],
      subject_filter: activated.subject_filter ? cloneJson(activated.subject_filter) : null,
      subscriber: { ...activated.subscriber },
      grant_id: activated.grant_id ?? null,
      expires_at: activated.expires_at,
      signing_kid: activated.signing_kid,
      management_token: managementToken, // shown once; only its hash is stored
    });
  } finally {
    subscriptionNonceReservations.delete(body.nonce);
  }
}

function handleListEventSubscriptions(t, req, res, url) {
  const subscriberId = url.searchParams.get("subscriber_id");
  const platform = url.searchParams.get("platform");
  if (!subscriberId || !platform) {
    return fail(res, 400, "validation", "invalid_subscriber_query",
      "subscriber_id and platform query parameters are required.");
  }
  const presented = managementToken(req);
  // Deleted subscriptions stay listed as tombstones (status "deleted"):
  // after a grant revocation cascade the PA must be able to see that its
  // subscriptions stopped, and a stopped subscription's management token
  // still authenticates the list (matching the reference implementation).
  const mine = [...t.subscriptions.values()].filter((sub) =>
    sub.subscriber.pseudonymous_id === subscriberId &&
    sub.subscriber.platform === platform);
  if (!presented || !mine.some((sub) => tokenHashMatches(sub.management_token_hash, presented))) {
    return invalidManagementToken(res);
  }
  const subscriptions = mine
    .sort((a, b) => a.created_at.localeCompare(b.created_at) ||
      a.subscription_id.localeCompare(b.subscription_id))
    .map((sub) => publicSubscriptionView(t, sub));
  return send(res, 200, { subscriptions });
}

async function handleRenewEventSubscription(t, req, res, subscriptionId) {
  const body = await readJson(req);
  const sub = subscriptionForToken(t, subscriptionId, managementToken(req));
  if (!sub || sub.status !== "active") return invalidManagementToken(res);
  for (const field of Object.keys(body)) {
    if (field !== "expires_at") {
      return fail(res, 400, "validation", "unknown_field",
        `Unknown renew field: ${field}`);
    }
  }
  if (sub.grant_id) {
    const grantIssue = validateSubscriptionGrant(t, sub.grant_id, sub.subscriber,
      sub.agent_signing_key.public_key, sub.scopes);
    if (grantIssue) {
      return fail(res, grantIssue.status, grantIssue.category,
        grantIssue.code, grantIssue.message);
    }
  }
  const nowMs = Date.now();
  const currentExpiryMs = Date.parse(sub.expires_at);
  const expired = currentExpiryMs <= nowMs;
  let expiresMs;
  if (body.expires_at === undefined) {
    expiresMs = Math.min(nowMs + 90 * 86400_000,
      Math.max(nowMs, currentExpiryMs) + 30 * 86400_000);
  } else {
    expiresMs = parseSubscriptionExpiry(body.expires_at, nowMs);
    if (expiresMs === null || (!expired && expiresMs <= currentExpiryMs)) {
      return fail(res, 400, "validation", "invalid_expires_at",
        "expires_at must be in the future, at most 90 days from now, " +
        "and later than the current expiry while the subscription is active.");
    }
  }
  if (!expired) {
    const renewed = {
      ...sub, expires_at: new Date(expiresMs).toISOString(),
      renewed_at: new Date(nowMs).toISOString(), signing_kid: activeKey(t).key_id,
    };
    persistSubscription(t, renewed, "event_subscription_renewed");
    t.subscriptions.set(renewed.subscription_id, renewed);
    resumeSubscriptionDeliveries(t, renewed);
    return send(res, 200, publicSubscriptionView(t, renewed));
  }
  // Expired: endpoint ownership is re-proven before delivery resumes.
  // A failed re-challenge leaves the subscription expired (retryable),
  // never active, and no events from the expired gap are backfilled —
  // activated_at moves to the reactivation time on success.
  if (challengeRateLimited(res, sub.endpoint, sub.agent_signing_key.public_key)) return;
  const challenge = await runSubscriptionChallenge(t, sub);
  const current = subscriptionForToken(t, subscriptionId, managementToken(req));
  if (!current || current.status !== "active") return invalidManagementToken(res);
  if (current.grant_id) {
    const grantIssue = validateSubscriptionGrant(t, current.grant_id,
      current.subscriber, current.agent_signing_key.public_key, current.scopes);
    if (grantIssue) {
      return fail(res, grantIssue.status, grantIssue.category,
        grantIssue.code, grantIssue.message);
    }
  }
  if (Date.parse(current.expires_at) > Date.now()) {
    // A concurrent renew already reactivated it; do not shorten it.
    return send(res, 200, publicSubscriptionView(t, current));
  }
  if (!challenge.ok) {
    const failed = {
      ...current,
      challenge_failed_at: new Date().toISOString(), challenge_error: challenge.error,
    };
    persistSubscription(t, failed, "event_subscription_renewal_challenge_failed");
    t.subscriptions.set(failed.subscription_id, failed);
    return fail(res, 422, "policy", "subscription_challenge_failed",
      "Endpoint did not echo the subscription challenge nonce; " +
      "the subscription remains expired and will not receive events.",
      undefined, { subscription_id: sub.subscription_id, status: "expired" });
  }
  const reactivatedAt = new Date();
  const renewed = {
    ...current, status: "active",
    expires_at: new Date(expiresMs).toISOString(),
    activated_at: reactivatedAt.toISOString(),
    renewed_at: reactivatedAt.toISOString(),
    signing_kid: activeKey(t).key_id,
    challenge_failed_at: null, challenge_error: null,
  };
  persistSubscription(t, renewed, "event_subscription_renewed");
  t.subscriptions.set(renewed.subscription_id, renewed);
  resumeSubscriptionDeliveries(t, renewed);
  return send(res, 200, publicSubscriptionView(t, renewed));
}

async function handleDeleteEventSubscription(t, req, res, subscriptionId) {
  await readJson(req).catch((err) => { // body optional; drain if present
    if (err instanceof RequestError &&
        (err.code === "cross_origin_request" || err.code === "unsupported_content_type")) throw err;
    return {};
  });
  // Read the subscription only after the body drain (cycle 22): a
  // concurrent delete/revoke landing during the drain must win, not
  // emit a second subscription.cancelled for the same tombstone.
  const sub = subscriptionForToken(t, subscriptionId, managementToken(req));
  if (!sub || sub.status !== "active") return invalidManagementToken(res);
  const effectiveAt = new Date().toISOString();
  const deleted = { ...sub, status: "deleted", deleted_at: effectiveAt };
  const event = buildSubscriptionCancelledEvent(t, sub, "subscriber", effectiveAt, t.eventSequence);
  // Pending deliveries cancel in the same atomic record (cycle 22,
  // grant-cascade parity): timers alone left entries "pending"
  // forever, and only a restart dead-lettered them. An in-flight
  // attempt holding the old entry object sees the cancelled snapshot
  // in the map and does not overwrite it.
  const cancelledDeliveries = [...t.deliveries.values()]
    .filter((entry) =>
      entry.subscription_id === subscriptionId && entry.status === "pending")
    .map((entry) => ({
      ...entry, status: "cancelled", error: "subscription_deleted",
      last_error: "subscription_deleted", next_attempt_at: null,
      cancelled_at: effectiveAt, cancellation_reason: "subscription_deleted",
    }));
  // Tombstone + subscription.cancelled + delivery cancellations in one
  // atomic record, then cancel timers: a restart must never resurrect
  // delivery to a deleted subscription, and its nonce/token stay burned.
  persistState({
    type: "subscription_cancelled", domain: t.domain, recorded_at: effectiveAt,
    subscription: cloneJson(deleted), event,
    deliveries: cloneJson(cancelledDeliveries),
  });
  t.subscriptions.set(deleted.subscription_id, deleted);
  for (const entry of cancelledDeliveries) {
    t.deliveries.set(deliveryKey(entry.subscription_id, entry.event_id), entry);
  }
  commitSubjectEvents(t, t.eventsBySubscription, deleted.subscription_id, [event]);
  cancelSubscriptionDeliveryTimers(t, deleted.subscription_id);
  enqueueEventSubscriptionDeliveries(t, [event]);
  return send(res, 200, { subscription_id: deleted.subscription_id, status: "deleted" });
}

// ------------------------------------------------------------- delivery
function eventTypeMatches(patterns, eventType) {
  return patterns.some((pattern) =>
    pattern === "*" || pattern === eventType ||
    (pattern.endsWith(".*") && eventType.startsWith(pattern.slice(0, -1))));
}
function subscriptionMatchesEvent(t, sub, event) {
  if (sub.status !== "active" || !sub.activated_at) return false;
  if (sub.grant_id) {
    // Delivery requires the bound grant to still be active/unexpired.
    const grant = t.grants.get(sub.grant_id);
    if (!grant || grant.status === "revoked" ||
        Date.parse(grant.expires_at) <= Date.now()) return false;
  }
  const occurredMs = Date.parse(event.occurred_at);
  // No pre-activation backfill, and no delivery for events that
  // occurred while the subscription was expired (a later renewal moves
  // activated_at forward, so the expired gap stays excluded on scans).
  if (!Number.isFinite(occurredMs) ||
      occurredMs < Date.parse(sub.activated_at) ||
      occurredMs >= Date.parse(sub.expires_at)) {
    return false;
  }
  if (!eventTypeMatches(sub.event_types, event.event_type)) return false;
  const subject = event.subject ?? {};
  const receiptId = subject.receipt_id;
  if (typeof receiptId === "string") {
    if (sub.subject_filter) {
      // A filter may name the cancellation receipt; its subject is the
      // original receipt the lifecycle events carry.
      const subjectIds = sub.subject_filter.receipt_ids.map((id) =>
        t.receipts.get(id)?.outcome?.details?.cancels_receipt_id ?? id);
      if (!subjectIds.includes(receiptId)) return false;
    }
    return approvalMatchesSubscriber(t, receiptId, sub.subscriber, sub.agent_signing_key.public_key);
  }
  // subject_filter names receipt ids only; non-receipt subjects never match it.
  if (sub.subject_filter) return false;
  if (subject.subscription_id) {
    // subscription.cancelled goes to the ended subscription's owner's
    // OTHER live subscriptions — never to the ended one itself.
    if (sub.subscription_id === subject.subscription_id) return false;
    const ended = t.subscriptions.get(subject.subscription_id);
    return Boolean(ended &&
      ended.subscriber.pseudonymous_id === sub.subscriber.pseudonymous_id &&
      ended.subscriber.platform === sub.subscriber.platform &&
      ended.agent_signing_key.public_key === sub.agent_signing_key.public_key);
  }
  if (subject.quote_id) {
    return quoteMatchesSubscriber(t, subject.quote_id, sub.subscriber, sub.agent_signing_key.public_key);
  }
  if (subject.grant_id) return false; // grant events are not delivered here
  return true; // business subject: public tenant events, every live sub
}
function persistDeliveryOutcome(t, entry) {
  try {
    persistState({
      type: "event_subscription_delivery_outcome", domain: t.domain,
      recorded_at: new Date().toISOString(), delivery: cloneJson(entry),
    });
  } catch (err) {
    // No response left to fail: a restart reverts to the last persisted
    // state and redelivers (at-least-once; receiver dedups by event_id).
    console.error(`[gateway] WARNING: failed to persist subscription delivery outcome for ${t.domain}: ${err.message}`);
  }
}
function createDeliveryIfMissing(t, sub, event) {
  const key = deliveryKey(sub.subscription_id, event.event_id);
  if (t.deliveries.has(key)) return null;
  if (t.deliveries.size >= STATE_CAPS.deliveries) {
    console.error(`[gateway] delivery state at capacity (${STATE_CAPS.deliveries}) for ${t.domain}; ` +
      `skipping delivery enqueue for subscription ${sub.subscription_id}`);
    return null;
  }
  const now = new Date().toISOString();
  const entry = {
    delivery_id: `del_${randomUUID()}`,
    subscription_id: sub.subscription_id,
    event_id: event.event_id,
    event_type: event.event_type,
    receipt_id: event.subject?.receipt_id ?? null,
    sequence: event.sequence,
    // pending (awaiting first attempt or retry) | delivered |
    // dead_letter (attempts exhausted or subscription deleted)
    status: "pending",
    attempts: 0,
    max_attempts: EVENT_DELIVERY_MAX_ATTEMPTS,
    response_status: null,
    error: null,
    last_error: null,
    created_at: now,
    first_attempt_at: null,
    last_attempt_at: null,
    delivered_at: null,
    next_attempt_at: now,
    dead_lettered_at: null,
    dead_letter_reason: null,
    deferrals: 0, // rate-limit deferrals; never consume retry attempts
    last_deferred_at: null,
    deferral_reason: null,
    attempt_history: [],
    event: cloneJson(event), // signed envelope as-is, byte-identical on retry
  };
  t.deliveries.set(key, entry);
  try {
    persistState({
      type: "event_subscription_delivery_created", domain: t.domain,
      recorded_at: now, delivery: cloneJson(entry),
    });
  } catch (err) {
    // Delivery proceeds in memory; the startup scan recreates any
    // delivery record a crash kept from the log. Never fail the
    // execute/cancel that produced the event.
    console.error(`[gateway] WARNING: failed to persist subscription delivery for ${t.domain}: ${err.message}`);
  }
  return entry;
}
// Called after an execution/cancellation commit has been applied in
// memory. Synchronous bookkeeping only — attempts run on timers — and
// every failure is contained here so it cannot block or fail the
// transaction response.
function enqueueEventSubscriptionDeliveries(t, events) {
  try {
    for (const sub of t.subscriptions.values()) {
      for (const event of events) {
        if (!subscriptionMatchesEvent(t, sub, event)) continue;
        const entry = createDeliveryIfMissing(t, sub, event);
        if (entry && Date.parse(sub.expires_at) > Date.now()) {
          scheduleEventDelivery(t, entry, 0);
        }
      }
    }
  } catch (err) {
    console.error(`[gateway] WARNING: subscription delivery enqueue failed for ${t.domain}: ${err.message}`);
  }
}
function scheduleEventDelivery(t, entry, delayMs) {
  if (entry.status !== "pending") return;
  const key = subscriptionTimerKey(t, entry);
  const existing = subscriptionTimers.get(key);
  if (existing) clearTimeout(existing);
  const due = delayMs !== undefined
    ? delayMs
    : Math.max(0, Date.parse(entry.next_attempt_at ?? "") - Date.now() || 0);
  const timer = setTimeout(() => {
    subscriptionTimers.delete(key);
    void attemptEventDelivery(t, entry);
  }, Math.min(due, 2_147_483_647)); // setTimeout ceiling; re-armed on fire if still future
  timer.unref?.();
  subscriptionTimers.set(key, timer);
}
function cancelSubscriptionDeliveryTimers(t, subscriptionId) {
  const prefix = `${t.domain}:${subscriptionId}:`;
  for (const [key, timer] of subscriptionTimers) {
    if (key.startsWith(prefix)) {
      clearTimeout(timer);
      subscriptionTimers.delete(key);
    }
  }
}
function markDeliveryDeadLetter(t, entry, reason) {
  entry.status = "dead_letter";
  entry.dead_lettered_at = new Date().toISOString();
  entry.dead_letter_reason = reason;
  entry.next_attempt_at = null;
  persistDeliveryOutcome(t, entry);
}
async function attemptEventDelivery(t, entry) {
  const key = subscriptionTimerKey(t, entry);
  if (entry.status !== "pending" || subscriptionInFlight.has(key)) return;
  // A grant-revocation cascade may have replaced this entry with a
  // cancelled snapshot while a timer was armed; never deliver or
  // overwrite that cancellation.
  const currentEntry = t.deliveries.get(deliveryKey(entry.subscription_id, entry.event_id));
  if (currentEntry && currentEntry !== entry && currentEntry.status === "cancelled") return;
  const sub = t.subscriptions.get(entry.subscription_id);
  if (!sub || sub.status !== "active") {
    return markDeliveryDeadLetter(t, entry,
      `subscription_${sub?.status ?? "missing"}: delivery cancelled`);
  }
  if (Date.parse(sub.expires_at) <= Date.now()) {
    // Expired mid-retry: leave pending without a timer. A successful
    // renew (which re-challenges) resumes it; expiry alone never
    // delivers and never dead-letters an eligible event.
    return;
  }
  if (sub.grant_id) {
    // Delivery requires the bound grant to still be active/unexpired.
    // (Revocation normally cancels pending deliveries in the cascade;
    // this covers expiry and any entry the cascade did not stage.)
    const grant = t.grants.get(sub.grant_id);
    if (!grant || grant.status === "revoked") {
      return markDeliveryDeadLetter(t, entry, "grant_revoked: delivery cancelled");
    }
    if (Date.parse(grant.expires_at) <= Date.now()) {
      return markDeliveryDeadLetter(t, entry, "grant_expired: delivery cancelled");
    }
  }
  if (entry.attempts >= EVENT_DELIVERY_MAX_ATTEMPTS) {
    return markDeliveryDeadLetter(t, entry,
      `max_attempts_exceeded (${EVENT_DELIVERY_MAX_ATTEMPTS}): ${entry.error ?? "attempts exhausted"}`);
  }
  const waitMs = Date.parse(entry.next_attempt_at ?? "") - Date.now();
  if (waitMs > 25) return scheduleEventDelivery(t, entry, waitMs);
  const grant = subscriptionEndpointLimiter.acquire(endpointRateLimitKey(sub.endpoint));
  if (!grant.allowed) {
    entry.deferrals = (entry.deferrals ?? 0) + 1;
    entry.last_deferred_at = new Date().toISOString();
    entry.deferral_reason = `rate_limited (${grant.reason})`;
    entry.next_attempt_at = new Date(Date.now() + Math.max(grant.retryAfterMs, 10)).toISOString();
    // Not persisted (cycle 22, same disk-fill bound as brand webhooks):
    // a restart reverts to the last persisted schedule and re-defers.
    scheduleEventDelivery(t, entry, Math.max(grant.retryAfterMs, 10));
    return;
  }
  subscriptionInFlight.add(key);
  const attemptedAt = new Date().toISOString();
  let responseStatus = null;
  let error = null;
  let retryAfterMs = null;
  try {
    const res = await postSubscriptionJson(sub.endpoint, {
      headers: subscriptionHeaders(sub, entry.event),
      body: JSON.stringify(entry.event),
      timeoutMs: EVENT_DELIVERY_TIMEOUT_MS,
      maxResponseBytes: 64 * 1024,
    });
    responseStatus = res.status;
    if (res.status === 429) retryAfterMs = parseRetryAfterMs(res.headers["retry-after"]);
    if (res.status >= 300 && res.status < 400) {
      error = `subscription endpoint redirect rejected (${res.status}); re-register the final URL`;
    } else if (res.status < 200 || res.status >= 300) {
      error = `subscription endpoint returned ${res.status}`;
    }
  } catch (err) {
    error = err instanceof OutboundUrlError
      ? `ssrf_blocked: ${err.code}: ${err.message}`
      : err instanceof Error ? err.message : String(err);
  } finally {
    subscriptionInFlight.delete(key);
    grant.release();
  }
  const latestEntry = t.deliveries.get(deliveryKey(entry.subscription_id, entry.event_id));
  if (latestEntry && latestEntry !== entry && latestEntry.status === "cancelled") {
    return; // cascade cancelled it mid-attempt; keep the cancellation
  }
  entry.attempts += 1;
  entry.first_attempt_at ??= attemptedAt;
  entry.last_attempt_at = attemptedAt;
  entry.response_status = responseStatus;
  entry.error = error;
  entry.last_error = error;
  const history = { attempt: entry.attempts, attempted_at: attemptedAt, response_status: responseStatus, error };
  const current = t.subscriptions.get(entry.subscription_id);
  if (error === null) {
    entry.status = "delivered";
    entry.delivered_at = new Date().toISOString();
    entry.next_attempt_at = null;
  } else if (!current || current.status !== "active") {
    entry.attempt_history = [...(entry.attempt_history ?? []), history];
    return markDeliveryDeadLetter(t, entry,
      `subscription_${current?.status ?? "missing"}: delivery cancelled`);
  } else if (entry.attempts >= EVENT_DELIVERY_MAX_ATTEMPTS) {
    entry.status = "dead_letter";
    entry.dead_lettered_at = new Date().toISOString();
    entry.dead_letter_reason = `max_attempts_exceeded (${EVENT_DELIVERY_MAX_ATTEMPTS}): ${error}`;
    entry.next_attempt_at = null;
    console.error(`[gateway] subscription delivery dead-lettered for ${t.domain} subscription ${entry.subscription_id} event ${entry.event_id} after ${entry.attempts} attempts: ${error}`);
  } else {
    const base = EVENT_DELIVERY_RETRY_DELAYS_MS[
      Math.min(entry.attempts - 1, EVENT_DELIVERY_RETRY_DELAYS_MS.length - 1)];
    // 429 + Retry-After is a floor, never shortened by our schedule (§5).
    const delayMs = retryAfterMs !== null && retryAfterMs > base ? retryAfterMs : base;
    history.next_delay_ms = delayMs;
    entry.status = "pending";
    entry.next_attempt_at = new Date(Date.now() + delayMs).toISOString();
  }
  entry.attempt_history = [...(entry.attempt_history ?? []), history];
  persistDeliveryOutcome(t, entry);
  if (entry.status === "pending" && current &&
      Date.parse(current.expires_at) > Date.now()) {
    scheduleEventDelivery(t, entry);
  }
}
function resumePendingDeliveryEntry(t, entry) {
  entry.last_error ??= entry.error ?? null;
  entry.attempt_history ??= [];
  entry.deferrals ??= 0;
  entry.last_deferred_at ??= null;
  entry.deferral_reason ??= null;
  entry.max_attempts = EVENT_DELIVERY_MAX_ATTEMPTS;
  if (entry.status !== "pending") return false;
  const sub = t.subscriptions.get(entry.subscription_id);
  if (!sub || sub.status !== "active") {
    markDeliveryDeadLetter(t, entry,
      `subscription_${sub?.status ?? "missing"}: delivery cancelled`);
    return false;
  }
  if (sub.grant_id) {
    const grant = t.grants.get(sub.grant_id);
    if (!grant || grant.status === "revoked" ||
        Date.parse(grant.expires_at) <= Date.now()) {
      markDeliveryDeadLetter(t, entry,
        `${!grant || grant.status === "revoked" ? "grant_revoked" : "grant_expired"}: delivery cancelled`);
      return false;
    }
  }
  if (entry.attempts >= EVENT_DELIVERY_MAX_ATTEMPTS) {
    markDeliveryDeadLetter(t, entry,
      `max_attempts_exceeded (${EVENT_DELIVERY_MAX_ATTEMPTS}): ${entry.error ?? "attempts exhausted before restart"}`);
    return false;
  }
  if (Date.parse(sub.expires_at) <= Date.now()) return false; // renew resumes
  scheduleEventDelivery(t, entry);
  return true;
}
function resumeSubscriptionDeliveries(t, sub) {
  for (const entry of t.deliveries.values()) {
    if (entry.subscription_id === sub.subscription_id) {
      resumePendingDeliveryEntry(t, entry);
    }
  }
}
// Startup: scan for post-activation events with no delivery record
// (crash between the execution/cancellation commit and the delivery
// record), then re-arm timers for pending entries restored from state.
// Pre-activation and expired-gap events are excluded by
// subscriptionMatchesEvent; dead-lettered entries stay parked.
function resumeEventSubscriptionDeliveries() {
  let resumed = 0;
  for (const t of tenants.values()) {
    const events = [...t.eventsByReceipt.values(), ...t.eventsByQuote.values(),
      ...t.eventsBySubscription.values(), t.businessEvents].flat()
      .sort((a, b) => a.sequence - b.sequence);
    for (const sub of t.subscriptions.values()) {
      if (sub.status !== "active") continue;
      for (const event of events) {
        // Retention-expired events are never (re)created (cycle 22):
        // a terminal delivery swept past retention (and folded out of
        // a compaction snapshot) must not be recreated from the
        // longer-retained receipt events and redelivered on restart.
        // The crash-window this scan exists for is recent by
        // construction; older events are replay-gap territory (§8).
        if (EVENT_RETENTION_MS > 0 &&
            Date.now() - Date.parse(event.occurred_at) > EVENT_RETENTION_MS) {
          continue;
        }
        if (subscriptionMatchesEvent(t, sub, event)) {
          createDeliveryIfMissing(t, sub, event);
        }
      }
    }
    for (const entry of t.deliveries.values()) {
      if (resumePendingDeliveryEntry(t, entry)) resumed++;
    }
  }
  if (resumed) {
    console.error(`[gateway] rescheduled ${resumed} pending subscription deliver${resumed === 1 ? "y" : "ies"} from state`);
  }
  return resumed;
}

// ------------------------------------------------- grants + revocation
// Standing consent grants (schemas/grant.schema.json): a user, via their
// personal agent, issues a scoped, expiring, revocable grant to one brand
// tenant. A grant bounds standing permission — scopes, capabilities, data
// fields, cumulative spending cap, purpose — and never replaces hash-bound
// per-transaction approval. Approvals, payment authorizations, and PA
// event subscriptions may bind to a grant (grant_id); revoking the grant
// cascades in one atomic state record: bound PA subscriptions are deleted
// (timers cancelled), their pending deliveries cancelled, pending bound
// approvals invalidated, and those approvals' uncaptured payment
// authorizations voided, with signed business.grant_* events (global
// tenant sequence, hash-chained per grant) and a persisted audit log.
//
// The brand's own order webhooks (tenant webhook_url) are brand-configured
// infrastructure, NOT grant-bound: revocation never stops them. Only
// PA event subscriptions cascade.
//
// Grants are tenant-scoped like every other silo state: a grant issued at
// brand A is invisible and unusable at brand B, management tokens are
// stored only as SHA-256 hashes, and issuance nonces are single-use per
// tenant + grantor + agent key.
const GRANT_FIELDS = new Set([
  "grantor", "business", "scopes", "capability_ids", "data_fields", "spending_cap",
  "purpose", "expires_at", "nonce", "requested_at", "signature", "extensions", "consent", "signer", "protocol_version",
]);
const GRANT_SCOPES = new Set([
  "orders.read", "orders.create", "orders.cancel", "messages.send",
  "events.read", "receipts.read", "payments.authorize",
]);
const GRANT_ID_RE = /^grant_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function grantComputedStatus(grant, now = Date.now()) {
  if (grant.status === "revoked") return "revoked";
  if (Date.parse(grant.expires_at) <= now) return "expired";
  return "active";
}
// The grant an approval is bound to, whichever side named it.
const approvalGrantId = (approval) =>
  approval?.grant_id ?? approval?.payment_authorization?.grant_id ?? null;

// Spending-cap accounting at the effective cap (approval payment cap ??
// quote payment cap ?? price): executed bound approvals count as spent at
// cap; pending (recorded, unconsumed, uninvalidated, unexpired) bound
// approvals reserve their cap. Cancellation does not restore cap
// headroom in this prototype (conservative).
function grantUsage(t, grant, now = Date.now(), excludeApprovalId = null) {
  const cap = grant.spending_cap ?? null;
  let spent = 0;
  let reserved = 0;
  for (const approval of t.approvals.values()) {
    if (approvalGrantId(approval) !== grant.grant_id) continue;
    const quote = t.quotes.get(approval.quote_id);
    const effective = effectiveCap(approval, quote);
    if (!effective || (cap && effective.currency !== cap.currency)) continue;
    if (t.consumedApprovals.has(String(approval.approval_id))) {
      spent += effective.amount_minor;
    } else if (String(approval.approval_id) !== excludeApprovalId &&
        !t.invalidatedApprovals.has(String(approval.approval_id)) &&
        Date.parse(approval.expires_at) > now) {
      reserved += effective.amount_minor;
    }
  }
  return {
    spent_minor: spent,
    reserved_minor: reserved,
    remaining_minor: cap ? Math.max(0, cap.amount_minor - spent - reserved) : null,
    currency: cap ? cap.currency : null,
  };
}
// Public grant document (schemas/grant.schema.json), signed with the
// tenant's delegated key at issuance and re-signed whenever status/usage
// is reported, so a presented document is always current.
function publicGrantDoc(t, grant) {
  return signDoc(t, {
    protocol_version: PROTOCOL_VERSION,
    grant_id: grant.grant_id,
    status: grantComputedStatus(grant),
    grantor: { ...grant.grantor },
    business: businessRef(t),
    scopes: [...grant.scopes],
    capability_ids: [...grant.capability_ids],
    data_fields: [...grant.data_fields],
    spending_cap: grant.spending_cap ? { ...grant.spending_cap } : null,
    purpose: grant.purpose,
    issued_at: grant.issued_at,
    expires_at: grant.expires_at,
    revoked_at: grant.revoked_at ?? null,
    revocation_reason: grant.revocation_reason ?? null,
    agent_key_id: grant.agent_signing_key.key_id,
    ...(grant.consent ? { consent: grant.consent } : {}),
    ...(grant.signer ? { signer: grant.signer } : {}),
    usage: grantUsage(t, grant),
  });
}
function grantAuditEntry(grant, action, actor, details, occurredAt = new Date().toISOString()) {
  return {
    audit_id: `audit_${randomUUID()}`,
    grant_id: grant.grant_id,
    action,
    actor,
    occurred_at: occurredAt,
    details,
  };
}
// Build (but do not record) grant lifecycle events: subject
// {business, grant_id}, consecutive global tenant sequences, hash-chained
// onto this grant's prior events. Caller persists them inside its state
// record, then applyGrantEvents commits them.
function buildGrantEvents(t, grant, specs) {
  const prior = [...(t.grantEvents.get(grant.grant_id) ?? [])];
  return specs.map(([eventType, payload], i) => {
    const previous = prior[prior.length - 1];
    const unsigned = {
      protocol_version: PROTOCOL_VERSION,
      event_id: randomUUID(),
      event_type: eventType,
      occurred_at: new Date().toISOString(),
      sequence: t.eventSequence + i,
      actor: { type: "business", id: t.domain },
      subject: { business: businessRef(t), grant_id: grant.grant_id },
      previous_event_hash: previous ? previous.event_hash : null,
      payload,
    };
    unsigned.event_hash = sha256Hash(unsigned);
    const event = signDoc(t, unsigned);
    prior.push(event);
    return event;
  });
}
function applyGrantEvents(t, grantId, events) {
  const prior = t.grantEvents.get(grantId) ?? [];
  for (const event of events ?? []) {
    prior.push(event);
    if (Number.isInteger(event.sequence)) {
      t.eventSequence = Math.max(t.eventSequence, event.sequence + 1);
    }
  }
  t.grantEvents.set(grantId, prior);
}
function validateGrantSnapshot(record) {
  const grant = record.grant;
  if (!isPlainObject(grant) || typeof grant.grant_id !== "string" ||
      !["active", "revoked"].includes(grant.status) ||
      !isPlainObject(grant.grantor) || !Array.isArray(grant.scopes) ||
      !Array.isArray(grant.capability_ids) || !Array.isArray(grant.data_fields) ||
      typeof grant.purpose !== "string" || typeof grant.issued_at !== "string" ||
      typeof grant.expires_at !== "string" || typeof grant.nonce !== "string" ||
      !isPlainObject(grant.agent_signing_key) || !Array.isArray(grant.audit)) {
    throw new Error(`corrupt state record for ${record.domain}: bad grant`);
  }
  return grant;
}
// Existence/status gate shared by every grant-bound operation.
function grantActiveProblem(t, grantId) {
  const grant = t.grants.get(grantId);
  if (!grant) {
    return { grant: null, issue: problem(404, "consent", "grant_not_found",
      "grant_id not found for this brand.") };
  }
  if (grant.status === "revoked") {
    return { grant, issue: problem(403, "consent", "grant_revoked",
      "This grant has been revoked; bound approvals, subscriptions, and " +
      "payment authorizations no longer authorize anything.") };
  }
  if (Date.parse(grant.expires_at) <= Date.now()) {
    return { grant, issue: problem(410, "consent", "grant_expired",
      "This grant has expired; issue a new grant to continue.") };
  }
  return { grant, issue: null };
}
// Identity/key/scope binding for a PA event subscription under a grant.
function validateSubscriptionGrant(t, grantId, subscriber, agentPublicKey, scopes) {
  const { grant, issue } = grantActiveProblem(t, grantId);
  if (issue) return issue;
  if (grant.grantor.pseudonymous_id !== subscriber.pseudonymous_id ||
      grant.grantor.platform !== subscriber.platform) {
    return problem(403, "consent", "grant_grantor_mismatch",
      "Subscription subscriber must be the grant's grantor.");
  }
  if (grant.agent_signing_key.public_key !== agentPublicKey) {
    return problem(403, "consent", "grant_agent_key_mismatch",
      "Subscription must be signed by the agent key the grant is bound to.");
  }
  if (scopes.some((s) => !grant.scopes.includes(s))) {
    return problem(403, "policy", "grant_scope_exceeded",
      "Subscription scopes must be a subset of the grant's scopes.");
  }
  return null;
}
// Grant enforcement for a hash-bound approval (called from
// validateApproval after the base consent/payment checks pass). A grant
// bounds the approval; it never replaces it.
function validateGrantForApproval(t, body, quote, excludeApprovalId = null) {
  const payment = isPlainObject(body.payment_authorization) ? body.payment_authorization : null;
  const approvalGrantIdValue = body.grant_id ?? null;
  const paymentGrantIdValue = payment?.grant_id ?? null;
  for (const value of [approvalGrantIdValue, paymentGrantIdValue]) {
    if (value !== null && (typeof value !== "string" || !GRANT_ID_RE.test(value))) {
      return problem(400, "validation", "invalid_grant_id",
        "grant_id must be a grant identifier issued by this brand.");
    }
  }
  if (approvalGrantIdValue !== null && paymentGrantIdValue !== null &&
      approvalGrantIdValue !== paymentGrantIdValue) {
    return problem(403, "consent", "grant_mismatch",
      "approval grant_id and payment_authorization grant_id must match when either is present.");
  }
  const grantId = approvalGrantIdValue ?? paymentGrantIdValue;
  if (grantId !== null) {
    const { grant, issue } = grantActiveProblem(t, grantId);
    if (issue) return issue;
    if (grant.grantor.pseudonymous_id !== body.approver.pseudonymous_id ||
        grant.grantor.platform !== body.approver.platform) {
      return problem(403, "consent", "grant_grantor_mismatch",
        "Approval approver must be the grant's grantor.");
    }
    if (grant.agent_signing_key.public_key !== approvalAgentPublicKey(body)) {
      return problem(403, "consent", "grant_agent_key_mismatch",
        "Approval must be signed by the agent key the grant is bound to.");
    }
    if (grant.capability_ids.length &&
        !grant.capability_ids.includes(body.capability_id)) {
      return problem(403, "policy", "grant_scope_exceeded",
        `Capability ${body.capability_id} is not covered by this grant.`);
    }
    const capability = capabilities(t).capabilities
      .find((c) => c.capability_id === body.capability_id);
    const requiredScopes = (capability?.scopes ?? []).map((s) => s.id);
    if (requiredScopes.some((s) => !grant.scopes.includes(s))) {
      return problem(403, "policy", "grant_scope_exceeded",
        `Capability ${body.capability_id} requires scope(s) ${requiredScopes.join(", ")}; ` +
        "the grant does not cover them.");
    }
    const consented = body.scope?.data_fields_consented ?? [];
    if (consented.some((f) => !grant.data_fields.includes(f))) {
      return problem(403, "policy", "grant_scope_exceeded",
        "scope.data_fields_consented must be a subset of the grant's data_fields.");
    }
    if (payment && !grant.scopes.includes("payments.authorize")) {
      return problem(403, "policy", "grant_scope_exceeded",
        "A payment authorization under a grant requires the payments.authorize scope.");
    }
    if (grant.spending_cap || payment) {
      const cap = grant.spending_cap;
      const usage = grantUsage(t, grant, Date.now(), excludeApprovalId);
      // The effective cap (payment cap ?? quote cap ?? price) must fit
      // the remaining grant cap, in the grant cap's currency. A payment
      // under a capless grant fails closed.
      const effective = isMoney(payment?.amount_cap)
        ? payment.amount_cap : (canonicalCap(quote) ?? quote.price);
      if (!cap || cap.currency !== effective.currency ||
          effective.amount_minor > (usage.remaining_minor ?? 0)) {
        return problem(403, "consent", "grant_spending_cap_exceeded",
          "Effective cap (payment/quote amount_cap) exceeds the grant's " +
          "remaining spending cap (cap - spent - reserved) or the cap currency differs.");
      }
    }
  }
  if (payment?.authorization_id &&
      t.voidedPaymentAuthorizations.has(String(payment.authorization_id))) {
    return problem(402, "payment", "payment_authorization_voided",
      "This payment authorization was voided by a grant revocation and cannot be reused.");
  }
  return null;
}

async function handleCreateGrant(t, req, res) {
  const body = await readJson(req);
  const grantVersionFirst = protocolVersionIssue(body);
  if (grantVersionFirst) return fail(res, grantVersionFirst.status, grantVersionFirst.category, grantVersionFirst.code, grantVersionFirst.message);
  for (const field of Object.keys(body)) {
    if (!GRANT_FIELDS.has(field)) {
      return fail(res, 400, "validation", "unknown_critical_field",
        `Unknown grant field: ${field}`);
    }
  }
  const grantVersionIssue = protocolVersionIssue(body);
  if (grantVersionIssue) return fail(res, grantVersionIssue.status, grantVersionIssue.category, grantVersionIssue.code, grantVersionIssue.message);
  const grantExtIssue = extensionsIssue(body.extensions);
  if (grantExtIssue) return fail(res, grantExtIssue.status, grantExtIssue.category, grantExtIssue.code, grantExtIssue.message);
  const grantSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (grantSigIssue) return fail(res, grantSigIssue.status, grantSigIssue.category, grantSigIssue.code, grantSigIssue.message);
  const grantCanonicalIssue = canonicalSafeIssue(body);
  if (grantCanonicalIssue) return fail(res, grantCanonicalIssue.status, grantCanonicalIssue.category, grantCanonicalIssue.code, grantCanonicalIssue.message);
  // Signed like event-subscription registration: the agent signing key
  // travels in the reference extension and the signature covers the
  // canonical body minus signature, with signed requested_at within
  // ±5 minutes (cycle 21; signature.signed_at advisory only).
  const agentKey = isPlainObject(body.extensions)
    ? body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key
    : null;
  const signature = body.signature;
  // Cycle 21: freshness from SIGNED body requested_at (required, ±5m);
  // signature.signed_at is unauthenticated advisory, never consulted.
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!isPlainObject(agentKey) || !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.key_id !== "string" || !agentKey.key_id || agentKey.key_id.length > 256 ||
      typeof agentKey.public_key !== "string" ||
      !isPlainObject(signature) || signature.algorithm !== agentKey.algorithm ||
      signature.key_id !== agentKey.key_id ||
      typeof signature.value !== "string" || !signature.value ||
      typeof body.signature?.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKey)) {
    return fail(res, 403, "consent", "invalid_grant_signature",
      "Grant signature does not verify against the agent signing key " +
      "(extensions[\"io.github.jingyao1991.merchant-agent-protocol.reference\"].agent_signing_key), " +
      "or signed requested_at is missing/outside ±5 minutes (signature.signed_at is advisory only).");
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return fail(res, 400, "validation", "invalid_nonce",
      "nonce must be a replay-protection string of 16-256 characters.");
  }
  const grantor = body.grantor;
  if (isPlainObject(grantor)) {
    for (const field of Object.keys(grantor)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return fail(res, 400, "validation", "unknown_critical_field",
          `Unknown grantor field: ${field}`);
      }
    }
  }
  if (!isPlainObject(grantor) ||
      typeof grantor.pseudonymous_id !== "string" ||
      !grantor.pseudonymous_id.trim() || grantor.pseudonymous_id.length > 256 ||
      typeof grantor.platform !== "string" ||
      !grantor.platform.trim() || grantor.platform.length > 256) {
    return fail(res, 400, "validation", "invalid_grantor",
      "grantor.pseudonymous_id and grantor.platform are required strings.");
  }
  // Replay protection per tenant + grantor + agent key, persisted via the
  // grant snapshot (revoked/expired grants still burn their nonce).
  // Issuance is synchronous after the body read, so no reservation race.
  if ([...t.grants.values()].some((g) =>
      g.nonce === body.nonce &&
      g.grantor.pseudonymous_id === grantor.pseudonymous_id &&
      g.grantor.platform === grantor.platform &&
      g.agent_signing_key.public_key === agentKey.public_key)) {
    return fail(res, 409, "consent", "grant_replay",
      "Grant nonce was already recorded for this grantor and agent key at " +
      "this brand; grant issuance is single-use.");
  }
  if (agentRateLimited(req, res, agentKey.public_key)) return;
  sweepState();
  if (t.grants.size >= STATE_CAPS.grants) {
    return stateCapacityExceeded(res, "grants", STATE_CAPS.grants);
  }
  const scopes = body.scopes;
  if (!Array.isArray(scopes) || scopes.length === 0 ||
      scopes.some((s) => typeof s !== "string") ||
      new Set(scopes).size !== scopes.length) {
    return fail(res, 400, "validation", "invalid_scopes",
      "scopes must be a non-empty array of unique scope strings.");
  }
  if (scopes.some((s) => !GRANT_SCOPES.has(s))) {
    return fail(res, 403, "policy", "grant_scope_exceeded",
      `scopes must be a subset of: ${[...GRANT_SCOPES].join(", ")}.`);
  }
  const capabilityIds = body.capability_ids ?? [];
  if (!Array.isArray(capabilityIds) ||
      capabilityIds.some((id) => typeof id !== "string") ||
      new Set(capabilityIds).size !== capabilityIds.length) {
    return fail(res, 400, "validation", "invalid_capability_ids",
      "capability_ids must be an array of unique capability id strings.");
  }
  const knownCapabilities =
    new Set(capabilities(t).capabilities.map((c) => c.capability_id));
  if (capabilityIds.some((id) => !knownCapabilities.has(id))) {
    return fail(res, 400, "validation", "invalid_capability_ids",
      "capability_ids must be a subset of this brand's capabilities: " +
      [...knownCapabilities].join(", ") + ".");
  }
  const dataFields = body.data_fields ?? [];
  if (!Array.isArray(dataFields) ||
      dataFields.some((f) => typeof f !== "string" ||
        !/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/.test(f)) ||
      new Set(dataFields).size !== dataFields.length) {
    return fail(res, 400, "validation", "invalid_data_fields",
      "data_fields must be an array of unique data field names.");
  }
  if (typeof body.purpose !== "string" || !body.purpose.trim() ||
      body.purpose.length > 1000) {
    return fail(res, 400, "validation", "invalid_purpose",
      "purpose is required (human-readable, at most 1000 characters).");
  }
  let spendingCap = null;
  if (body.spending_cap !== undefined && body.spending_cap !== null) {
    const cap = body.spending_cap;
    if (!isMoney(cap) ||
        Object.keys(cap).some((f) => !["amount_minor", "currency"].includes(f))) {
      return fail(res, 400, "validation", "invalid_spending_cap",
        "spending_cap must be money {amount_minor, currency} or null.");
    }
    spendingCap = { amount_minor: cap.amount_minor, currency: cap.currency };
  }
  if (scopes.includes("payments.authorize") && !spendingCap) {
    return fail(res, 400, "validation", "invalid_spending_cap",
      "spending_cap is required when scopes include payments.authorize.");
  }
  const nowMs = Date.now();
  const expiresMs = parseSubscriptionExpiry(body.expires_at, nowMs);
  if (expiresMs === null) {
    return fail(res, 400, "validation", "invalid_expires_at",
      "expires_at must be a future date-time at most 90 days from now (default: 30 days).");
  }
  // Consent proof (cycle 3): explicit user consent bound to exact terms
  // and this business; the agent signature alone is not consent evidence.
  const grantBusinessIssue = businessRefIssue(body.business, t.domain, "business",
    problem(403, "consent", "business_mismatch", "grant.business.domain must equal this business domain."));
  if (grantBusinessIssue) return fail(res, grantBusinessIssue.status, grantBusinessIssue.category, grantBusinessIssue.code, grantBusinessIssue.message);
  const consent = isPlainObject(body.consent) ? body.consent : undefined;
  const consentClosed = closedKeysIssue(body.consent, ["method", "consented_at", "terms_hash"], "consent");
  if (consentClosed) return fail(res, consentClosed.status, consentClosed.category, consentClosed.code, consentClosed.message);
  const consentedAt = Date.parse(String(consent?.consented_at ?? ""));
  const expectedTermsHash = sha256Hash({
    business: body.business,
    grantor: { pseudonymous_id: grantor.pseudonymous_id, platform: grantor.platform },
    scopes: [...scopes], capability_ids: capabilityIds, data_fields: dataFields,
    spending_cap: spendingCap, purpose: body.purpose,
    expires_at: new Date(expiresMs).toISOString(),
  });
  if (!consent || !["explicit_confirmation", "biometric", "passkey"].includes(String(consent.method)) ||
      !Number.isFinite(consentedAt) || Math.abs(nowMs - consentedAt) > 5 * 60_000 ||
      !hashesEqual(consent.terms_hash, expectedTermsHash)) {
    return fail(res, 403, "consent", "grant_consent_invalid",
      "Grant issuance requires consent {method, consented_at within 5 minutes, terms_hash over the exact grant terms including business}.");
  }
  const grantSignerIssue = signerAuthorityIssue(body, grantor.platform, nowMs);
  if (grantSignerIssue) return fail(res, grantSignerIssue.status, grantSignerIssue.category, grantSignerIssue.code, grantSignerIssue.message);
  const managementTokenValue = randomBytes(32).toString("base64url");
  const grant = {
    grant_id: `grant_${randomUUID()}`,
    status: "active",
    grantor: {
      pseudonymous_id: grantor.pseudonymous_id, platform: grantor.platform,
    },
    scopes: [...scopes],
    capability_ids: [...capabilityIds],
    data_fields: [...dataFields],
    spending_cap: spendingCap,
    purpose: body.purpose,
    issued_at: new Date(nowMs).toISOString(),
    expires_at: new Date(expiresMs).toISOString(),
    revoked_at: null,
    revocation_reason: null,
    agent_signing_key: {
      algorithm: agentKey.algorithm, key_id: agentKey.key_id, public_key: agentKey.public_key,
    },
    consent: body.consent,
    ...(isPlainObject(body.signer) ? { signer: body.signer } : {}),
    nonce: body.nonce,
    management_token_hash: sha256Hex(managementTokenValue),
    audit: [],
    cascade: null,
  };
  grant.audit.push(grantAuditEntry(grant, "grant.issued",
    grant.grantor.pseudonymous_id, {
      scopes: [...scopes], capability_ids: [...capabilityIds],
      data_fields: [...dataFields], spending_cap: spendingCap,
      purpose: body.purpose, expires_at: grant.expires_at,
      agent_key_id: agentKey.key_id,
    }, grant.issued_at));
  const events = buildGrantEvents(t, grant, [[
    "business.grant_issued",
    {
      grant_id: grant.grant_id,
      grantor: { ...grant.grantor },
      scopes: [...scopes],
      capability_ids: [...capabilityIds],
      data_fields: [...dataFields],
      spending_cap: spendingCap,
      purpose: body.purpose,
      issued_at: grant.issued_at,
      expires_at: grant.expires_at,
      agent_key_id: agentKey.key_id,
    },
  ]]);
  persistState({
    type: "grant_issued", domain: t.domain, recorded_at: grant.issued_at,
    grant: cloneJson(grant), events,
  });
  t.grants.set(grant.grant_id, grant);
  applyGrantEvents(t, grant.grant_id, events);
  return send(res, 201, {
    grant: publicGrantDoc(t, grant),
    management_token: managementTokenValue, // shown once; only its hash is stored
  });
}

function handleListGrants(t, req, res, url) {
  const grantorId = url.searchParams.get("grantor_id");
  const platform = url.searchParams.get("platform");
  if (!grantorId || !platform) {
    return fail(res, 400, "validation", "invalid_grantor_query",
      "grantor_id and platform query parameters are required.");
  }
  const presented = managementToken(req);
  const mine = [...t.grants.values()].filter((g) =>
    g.grantor.pseudonymous_id === grantorId && g.grantor.platform === platform);
  // Any one of this grantor's grants in this tenant authenticates the
  // list (active, expired, or revoked — the audit trail stays readable).
  if (!presented || !mine.some((g) => tokenHashMatches(g.management_token_hash, presented))) {
    return invalidManagementToken(res);
  }
  const grants = mine
    .sort((a, b) => a.issued_at.localeCompare(b.issued_at) ||
      a.grant_id.localeCompare(b.grant_id))
    .map((g) => publicGrantDoc(t, g));
  return send(res, 200, { grants });
}
// Unknown id, another tenant's id, and a wrong token are
// indistinguishable — all 403 invalid_management_token, no existence leak.
function grantForToken(t, grantId, presentedToken) {
  const grant = t.grants.get(grantId);
  if (!grant || !presentedToken ||
      !tokenHashMatches(grant.management_token_hash, presentedToken)) {
    return null;
  }
  return grant;
}
function handleGrantAudit(t, req, res, grantId) {
  const grant = grantForToken(t, grantId, managementToken(req));
  if (!grant) return invalidManagementToken(res);
  return send(res, 200, { grant_id: grant.grant_id, audit: cloneJson(grant.audit) });
}

async function handleRevokeGrant(t, req, res, grantId) {
  const body = await readJson(req);
  const grant = grantForToken(t, grantId, managementToken(req));
  if (!grant) return invalidManagementToken(res);
  for (const field of Object.keys(body)) {
    if (field !== "reason") {
      return fail(res, 400, "validation", "unknown_field",
        `Unknown revoke field: ${field}`);
    }
  }
  if (body.reason !== undefined &&
      (typeof body.reason !== "string" || body.reason.length > 1000)) {
    return fail(res, 400, "validation", "invalid_reason",
      "reason must be a string of at most 1000 characters when present.");
  }
  if (grant.status === "revoked") {
    // Idempotent: revoking twice returns the recorded cascade, unchanged.
    return send(res, 200, {
      grant: publicGrantDoc(t, grant),
      cascade: grant.cascade ?? {
        subscriptions_stopped: [], pending_deliveries_cancelled: [],
        approvals_invalidated: [], payment_authorizations_voided: [], events: [],
      },
      audit: cloneJson(grant.audit),
    });
  }
  const now = new Date();
  const nowIso = now.toISOString();
  const reason = body.reason ?? null;
  // Stage the whole cascade; one atomic grant_revoked state record
  // (grant snapshot incl. audit + recorded cascade, subscription/delivery
  // snapshots, invalidations, voids, signed events) is appended before
  // anything changes in memory, so a failed append revokes nothing.
  // Brand order webhooks (t.webhook_url) are brand-configured and NOT
  // grant-bound: they are deliberately untouched here.
  const boundSubs = [...t.subscriptions.values()].filter((sub) =>
    sub.grant_id === grantId && sub.status !== "deleted");
  const boundSubIds = new Set(boundSubs.map((sub) => sub.subscription_id));
  const stagedSubs = boundSubs.map((sub) => ({
    ...sub, status: "deleted", deleted_at: nowIso,
  }));
  const stagedDeliveries = [...t.deliveries.values()]
    .filter((entry) =>
      boundSubIds.has(entry.subscription_id) && entry.status === "pending")
    .map((entry) => ({
      ...entry, status: "cancelled", error: "grant_revoked",
      last_error: "grant_revoked", next_attempt_at: null,
      cancelled_at: nowIso, cancellation_reason: "grant_revoked",
    }));
  const boundApprovals = [...t.approvals.values()]
    .filter((approval) => approvalGrantId(approval) === grantId);
  const invalidatedIds = boundApprovals
    .filter((approval) =>
      !t.consumedApprovals.has(String(approval.approval_id)) &&
      !t.invalidatedApprovals.has(String(approval.approval_id)) &&
      Date.parse(approval.expires_at) > now.getTime())
    .map((approval) => String(approval.approval_id));
  // Void every uncaptured bound authorization (pending or expired
  // approval); executed/captured ones are untouched.
  const voidedIds = [...new Set(boundApprovals
    .filter((approval) => !t.consumedApprovals.has(String(approval.approval_id)))
    .map((approval) => approval.payment_authorization?.authorization_id)
    .filter((id) => typeof id === "string" && id &&
      !t.voidedPaymentAuthorizations.has(id)))];
  const cascadeCounts = {
    subscriptions_stopped: stagedSubs.length,
    pending_deliveries_cancelled: stagedDeliveries.length,
    approvals_invalidated: invalidatedIds.length,
    payment_authorizations_voided: voidedIds.length,
  };
  const cascadeIds = {
    subscriptions_stopped: stagedSubs.map((s) => s.subscription_id),
    pending_deliveries_cancelled: stagedDeliveries.map((d) => d.delivery_id),
    approvals_invalidated: invalidatedIds,
    payment_authorizations_voided: voidedIds,
  };
  const events = buildGrantEvents(t, grant, [
    ["business.grant_revoked", {
      grant_id: grantId, revoked_at: nowIso, reason,
      grantor: { ...grant.grantor },
    }],
    ["business.grant_cascade_completed", { grant_id: grantId, ...cascadeCounts }],
  ]);
  // One subscription.cancelled per stopped subscription, sequenced after
  // the grant events, riding in the same atomic cascade record.
  const subscriptionEvents = stagedSubs.map((sub, i) =>
    buildSubscriptionCancelledEvent(t, sub, "grant_revocation", nowIso,
      t.eventSequence + events.length + i, { grant_id: grantId }));
  const stagedGrant = {
    ...grant,
    status: "revoked",
    revoked_at: nowIso,
    revocation_reason: reason,
    audit: [
      ...grant.audit,
      grantAuditEntry(grant, "grant.revoked", grant.grantor.pseudonymous_id,
        { reason }, nowIso),
      ...cascadeIds.subscriptions_stopped.map((id) =>
        grantAuditEntry(grant, "subscription.stopped", t.domain,
          { subscription_id: id }, nowIso)),
      ...cascadeIds.pending_deliveries_cancelled.map((id) =>
        grantAuditEntry(grant, "delivery.cancelled", t.domain,
          { delivery_id: id }, nowIso)),
      ...cascadeIds.approvals_invalidated.map((id) =>
        grantAuditEntry(grant, "approval.invalidated", t.domain,
          { approval_id: id }, nowIso)),
      ...cascadeIds.payment_authorizations_voided.map((id) =>
        grantAuditEntry(grant, "payment_authorization.voided", t.domain,
          { authorization_id: id }, nowIso)),
      grantAuditEntry(grant, "cascade.completed", t.domain,
        { ...cascadeCounts }, nowIso),
    ],
    cascade: { ...cascadeIds, events },
  };
  persistState({
    type: "grant_revoked", domain: t.domain, recorded_at: nowIso,
    grant: cloneJson(stagedGrant),
    subscriptions: cloneJson(stagedSubs),
    deliveries: cloneJson(stagedDeliveries),
    invalidated_approval_ids: invalidatedIds,
    voided_payment_authorization_ids: voidedIds,
    events,
    subscription_events: subscriptionEvents,
  });
  // Durable: apply in memory, cancel delivery timers, respond.
  t.grants.set(grantId, stagedGrant);
  for (const sub of stagedSubs) {
    t.subscriptions.set(sub.subscription_id, sub);
    cancelSubscriptionDeliveryTimers(t, sub.subscription_id);
  }
  for (const entry of stagedDeliveries) {
    t.deliveries.set(deliveryKey(entry.subscription_id, entry.event_id), entry);
  }
  for (const id of invalidatedIds) t.invalidatedApprovals.add(id);
  for (const id of voidedIds) t.voidedPaymentAuthorizations.add(id);
  applyGrantEvents(t, grantId, events);
  for (const event of subscriptionEvents) {
    commitSubjectEvents(t, t.eventsBySubscription, event.subject.subscription_id, [event]);
  }
  enqueueEventSubscriptionDeliveries(t, subscriptionEvents);
  return send(res, 200, {
    grant: publicGrantDoc(t, stagedGrant),
    cascade: stagedGrant.cascade,
    audit: cloneJson(stagedGrant.audit),
  });
}

// ---------------------------------------------------------------- plumbing


// --- Event replay (spec/EVENTS-AND-LIFECYCLE.md §8) -----------------------
// GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?subject=quote:<id> | subscription:<id> | business
// GET /merchant-agent-protocol/events?subject=grant:<id>   (Bearer grant token, or events auth)
// GET /merchant-agent-protocol/events?since=<RFC3339>&limit=100   (cross-subject catch-up,
//                                               includes grant events)
// Returns the same signed envelopes as status/webhook delivery, in global
// sequence order (sequences are global monotonic from 0 in this
// implementation; per-subject order is the subsequence, hash-chained via
// previous_event_hash). after_sequence is exclusive. Pagination is by
// opaque next_cursor bound to the query; pass it back as ?cursor=.
// Auth/scope (§6.4): event history is personal data. When MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN
// is set, every replay requires `Authorization: Bearer <token>` plus an
// `events.read` scope in the Merchant-Agent-Protocol-Scopes header. Without a token configured,
// subject-scoped replay treats the unguessable receipt_id as a capability
// (same model as status polling), but cross-subject `since` replay fails
// closed (401) — it would otherwise leak every customer's events.
// Production deployments bind this to the grant/OAuth session instead.
// Retention: events older than the window (default 30 days,
// MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_DAYS; MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS overrides for tests)
// are not returned; the response flags the truncation as a gap so the PA
// falls back to status polling (§9) instead of assuming completeness.
const EVENT_RETENTION_DAYS = Math.max(0, Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_DAYS ?? 30) || 0);
const EVENT_RETENTION_MS = Math.max(0,
  Number(process.env.MERCHANT_AGENT_PROTOCOL_EVENT_RETENTION_MS ?? EVENT_RETENTION_DAYS * 86400_000) || 0);
const EVENTS_TOKEN = process.env.MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN || null;
function replayAuthError(req, crossSubject) {
  const scopes = String(req.headers["merchant-agent-protocol-scopes"] ?? "").split(/[,\s]+/).filter(Boolean);
  if (EVENTS_TOKEN) {
    const presented = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
    const a = createHash("sha256").update(presented).digest();
    const b = createHash("sha256").update(EVENTS_TOKEN).digest();
    if (!presented || !timingSafeEqual(a, b)) {
      return [401, "consent", "event_replay_unauthorized",
        "Event replay requires Authorization: Bearer <token> (grant-bound in production)."];
    }
    if (!scopes.includes("events.read")) {
      return [403, "consent", "event_replay_scope_required",
        "Event replay requires the events.read scope (Merchant-Agent-Protocol-Scopes header)."];
    }
    return null;
  }
  if (crossSubject) {
    return [401, "consent", "event_replay_unauthorized",
      "Cross-subject event replay requires MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN + events.read scope; " +
      "subject-scoped replay (subject=receipt:<id>) is available without it."];
  }
  return null;
}
function handleEventReplay(t, req, res, url) {
  const allEvents = [
    ...[...t.eventsByReceipt.values()].flat(),
    ...[...t.grantEvents.values()].flat(),
    ...[...t.eventsByQuote.values()].flat(),
    ...[...t.eventsBySubscription.values()].flat(),
    ...t.businessEvents,
  ];
  const subjectParam = url.searchParams.get("subject");
  const receiptParam = url.searchParams.get("receipt_id");
  const sinceParam = url.searchParams.get("since");
  let subjectType = null; // "receipt" | "grant" | "quote" | "subscription" | "business"
  let subjectId = null;
  if (subjectParam === "business") {
    subjectType = "business";
    subjectId = "business";
  } else if (subjectParam) {
    const m = subjectParam.match(/^(receipt|grant|quote|subscription):(.+)$/);
    if (!m) return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id>, quote:<quote_id>, " +
      "subscription:<subscription_id>, grant:<grant_id>, or business.");
    subjectType = m[1];
    subjectId = m[2];
  } else if (receiptParam) {
    subjectType = "receipt";
    subjectId = receiptParam;
  }
  if (!subjectId && !sinceParam) {
    return fail(res, 400, "validation", "missing_replay_query",
      "Provide subject=receipt:<id>, subject=quote:<id>, subject=subscription:<id>, " +
      "subject=grant:<id>, or subject=business (optionally after_sequence) or since=<RFC3339>.");
  }
  // Grant-subject replay requires the grant's Bearer management token,
  // or the events auth (MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN + events.read) when configured.
  const grantTokenOk = subjectType === "grant" &&
    Boolean(grantForToken(t, subjectId, managementToken(req)));
  // Subscription replay: the ended subscription's own management token
  // (tombstone retained), or events auth — same shape as grant replay.
  const subRecord = subjectType === "subscription" ? t.subscriptions.get(subjectId) : null;
  const subTokenOk = Boolean(subRecord &&
    tokenHashMatches(subRecord.management_token_hash, managementToken(req)));
  if (!grantTokenOk && !subTokenOk) {
    const crossSubject = !subjectId || subjectType === "grant" ||
      subjectType === "subscription";
    const authError = replayAuthError(req, crossSubject);
    if (authError) {
      // Wrong management token on a known subscription, with no events
      // token configured, is a 403 (not the cross-subject 401).
      if (subjectType === "subscription" && subRecord && !EVENTS_TOKEN) {
        return fail(res, 403, "policy", "invalid_management_token",
          "Subscription event replay requires the subscription management token.");
      }
      return fail(res, ...authError);
    }
  }
  // Cycle 20: authenticated reads must not be bypassable via event
  // replay (signed read proof, action "events.read", before existence).
  if (subjectType === "receipt" && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const readIssue = authenticatedReadIssue(req, t.receipts.get(subjectId), "events.read", t.approvals);
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  // Cycle 21: quote-subject replay is not a quote-UUID capability under
  // authenticated reads either (signed owner proof, before existence).
  if (subjectType === "quote" && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const approvalId = t.approvalByQuote.get(subjectId);
    const readIssue = signedOwnerProofIssue(req, { action: "events.read",
      fields: { quote_id: subjectId },
      approval: approvalId ? t.approvals.get(approvalId) : undefined,
      ownerKeyHash: quoteOwnerAgent.get(`${t.domain}:${subjectId}`) });
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  if (subjectType === "receipt" && !t.receipts.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
  if (subjectType === "grant" && !t.grants.has(subjectId)) {
    return fail(res, 404, "consent", "grant_not_found", "grant_id not found.");
  }
  if (subjectType === "quote" && !t.quotes.has(subjectId) && !t.eventsByQuote.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  }
  if (subjectType === "subscription" && !subRecord && !t.eventsBySubscription.has(subjectId)) {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  const subjectMatches = (e) => !subjectId ||
    (subjectType === "receipt" ? e.subject?.receipt_id === subjectId
    : subjectType === "grant" ? e.subject?.grant_id === subjectId
    : subjectType === "quote"
      ? e.subject?.quote_id === subjectId && !e.subject?.receipt_id
    : subjectType === "subscription"
      ? e.subject?.subscription_id === subjectId
    : !e.subject?.receipt_id && !e.subject?.grant_id &&
      !e.subject?.quote_id && !e.subject?.subscription_id);
  let sinceMs = null;
  if (sinceParam) {
    sinceMs = Date.parse(sinceParam);
    if (!Number.isFinite(sinceMs)) {
      return fail(res, 400, "validation", "invalid_since", "since must be an RFC3339 timestamp.");
    }
  }
  let afterSequence = -1;
  const afterParam = url.searchParams.get("after_sequence");
  if (afterParam !== null) {
    if (!/^-?\d+$/.test(afterParam)) {
      return fail(res, 400, "validation", "invalid_after_sequence",
        "after_sequence must be an integer (exclusive).");
    }
    afterSequence = Number(afterParam);
  }
  let limit = 100;
  const limitParam = url.searchParams.get("limit");
  if (limitParam !== null) {
    if (!/^\d+$/.test(limitParam) || Number(limitParam) < 1 || Number(limitParam) > 500) {
      return fail(res, 400, "validation", "invalid_limit", "limit must be an integer 1-500.");
    }
    limit = Number(limitParam);
  }
  const subjectLabel = subjectType === "business" ? "business"
    : subjectId ? `${subjectType}:${subjectId}` : null;
  const fingerprint = subjectLabel ?? `since:${new Date(sinceMs).toISOString()}`;
  const cursorParam = url.searchParams.get("cursor");
  if (cursorParam) {
    let cursor;
    try { cursor = parseJsonStrict(Buffer.from(cursorParam, "base64url").toString("utf8")); }
    catch { cursor = null; }
    if (!cursor || cursor.v !== 1 || !Number.isSafeInteger(cursor.after)) {
      return fail(res, 400, "validation", "invalid_cursor", "cursor is not a valid replay cursor.");
    }
    if (cursor.f !== fingerprint) {
      return fail(res, 400, "validation", "cursor_query_mismatch",
        "cursor was issued for a different replay query; restart pagination without it.");
    }
    afterSequence = Math.max(afterSequence, cursor.after);
  }
  const sorted = [...allEvents].sort((x, y) => x.sequence - y.sequence);
  const cutoffMs = Date.now() - EVENT_RETENTION_MS;
  const retained = sorted.filter((e) => Date.parse(e.occurred_at) >= cutoffMs);
  const earliestAvailable = retained.length ? retained[0].sequence : null;
  const latestSequence = sorted.length ? sorted[sorted.length - 1].sequence : null;
  const matching = retained.filter((e) =>
    e.sequence > afterSequence && subjectMatches(e) &&
    (sinceMs === null || Date.parse(e.occurred_at) >= sinceMs));
  const page = matching.slice(0, limit);
  const hasMore = matching.length > page.length;
  const nextCursor = hasMore
    ? Buffer.from(JSON.stringify({ v: 1, after: page[page.length - 1].sequence, f: fingerprint }), "utf8")
        .toString("base64url")
    : null;
  // Gap detection: anything the caller asked for that retention has already
  // dropped. Global-sequence gap (subject sequences are a sparse
  // subsequence); the per-subject hash chain is the precise check.
  let gap = { detected: false };
  const pruned = sorted.filter((e) =>
    e.sequence > afterSequence && Date.parse(e.occurred_at) < cutoffMs &&
    subjectMatches(e) &&
    (sinceMs === null || Date.parse(e.occurred_at) >= sinceMs));
  if (pruned.length) {
    gap = { detected: true, reason: "retention_window", scope: "global_sequence",
      missing_from_sequence: pruned[0].sequence,
      missing_to_sequence: pruned[pruned.length - 1].sequence,
      pruned_event_count: pruned.length,
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Poll status (GET /merchant-agent-protocol/actions/status/:receiptId) for authoritative state, " +
        "then resume replay from earliest_available_sequence." };
  } else if (sinceMs !== null && sinceMs < cutoffMs) {
    gap = { detected: true, reason: "retention_window", scope: "time",
      requested_since: new Date(sinceMs).toISOString(),
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Events before retained_from are no longer replayable; poll status per receipt." };
  }
  const subjectKey = (e) => e.subject?.receipt_id
    ? `receipt:${e.subject.receipt_id}`
    : e.subject?.subscription_id ? `subscription:${e.subject.subscription_id}`
    : e.subject?.grant_id ? `grant:${e.subject.grant_id}`
    : e.subject?.quote_id ? `quote:${e.subject.quote_id}` : "business";
  const chainLinked = page.every((e, i) => i === 0 ||
    (e.previous_event_hash?.value ?? null) === (page[i - 1].event_hash?.value ?? null) ||
    // Cross-subject pages interleave subjects; linkage is per subject.
    subjectKey(e) !== subjectKey(page[i - 1]));
  return send(res, 200, {
    events: page,
    count: page.length,
    has_more: hasMore,
    next_cursor: nextCursor,
    query: { subject: subjectLabel,
      since: sinceMs === null ? null : new Date(sinceMs).toISOString(),
      after_sequence: afterSequence, limit },
    retention: {
      event_retention_days: EVENT_RETENTION_DAYS,
      retained_from: new Date(cutoffMs).toISOString(),
      earliest_available_sequence: earliestAvailable,
      latest_sequence: latestSequence,
    },
    gap,
    hash_chain_linked_within_page: chainLinked,
    dedup: {
      key: "event_id",
      also: "(subject id, sequence)",
      guidance: "Replay returns byte-identical signed envelopes; deduplicate on event_id " +
        "(second line: subject+sequence), apply in sequence order per subject, and treat " +
        "sequence <= last_applied as already applied. A detected gap means: poll status, " +
        "mark sequences up to the fetched state applied, then resume replay.",
    },
  });
}

// Extension negotiation (spec/MUST-IGNORE-AND-VERSIONING.md): unknown
// optional extensions ignored; unknown required extensions refused.
const SUPPORTED_EXTENSIONS = ["io.github.jingyao1991.merchant-agent-protocol.reference"];
function negotiateExtensions(req, res) {
  res.setHeader("merchant-agent-protocol-protocol-version", PROTOCOL_VERSION);
  // Cycle 18 (KNOWN-ISSUES #11): the request version header is read,
  // never silently downgraded. A present unsupported value refuses
  // before any route/state handling; absent means 0.1 in Draft 0.1.
  const versionHeader = req.headers["merchant-agent-protocol-protocol-version"];
  if (versionHeader !== undefined && String(versionHeader).trim() !== PROTOCOL_VERSION) {
    fail(res, 400, "validation", "unsupported_version",
      `Unsupported Merchant-Agent-Protocol-Protocol-Version; this business speaks ${PROTOCOL_VERSION}.`);
    return false;
  }
  const raw = req.headers["merchant-agent-protocol-extensions"];
  if (!raw) return true;
  const accepted = [];
  for (const part of String(raw).split(",")) {
    const [id, ...params] = part.trim().split(";").map((x) => x.trim());
    if (!id) continue;
    // Extension version params are checked (cycle 18): a known id at
    // an unsupported ;v= is treated as unknown — refused when
    // ;required, ignored (not accepted) otherwise.
    const versionParam = params.find((x) => x.startsWith("v="));
    if (SUPPORTED_EXTENSIONS.includes(id) &&
        (versionParam === undefined || versionParam === "v=1")) {
      accepted.push(id); continue;
    }
    if (params.includes("required")) {
      fail(res, 400, "validation", "unsupported_extension",
        `Required extension ${id} is not supported. Supported: ${SUPPORTED_EXTENSIONS.join(", ")}`);
      return false;
    }
  }
  if (accepted.length) res.setHeader("merchant-agent-protocol-extensions-accepted", accepted.join(", "));
  return true;
}

const NO_STORE_HEADERS = { "cache-control": "no-store", "referrer-policy": "no-referrer" };
function send(res, status, body, contentType = "application/json", headers = {}) {
  res.writeHead(status, { "content-type": contentType,
    "cache-control": "no-store", "referrer-policy": "no-referrer", ...headers });
  res.end(contentType === "application/json" ? JSON.stringify(body, null, 2) : body);
}
function fail(res, status, category, code, message, fieldErrors, details, headers) {
  send(res, status, {
    code: `merchant-agent-protocol.${category}.${code}`,
    category,
    message,
    retryable: category === "transient" || category === "capacity",
    http_status: status,
    ...(fieldErrors ? { field_errors: fieldErrors } : {}),
    ...(details ? { details } : {}),
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, "application/json", headers);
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
// --- Cycle-4 track A: inbound rate limiting + bounded state -------------
// (docs/reviews/cycle-4-track-a.md). Discovery declared rate_limits that
// nothing enforced: quote-hold farming, approval/subscription spam, and
// unbounded in-memory maps + JSONL growth were all free. Now:
//   * per-IP token buckets by route class (read / quote / write), checked
//     in the router before any handler work;
//   * per-agent buckets for signed writes (approve / grant / subscription),
//     checked AFTER signature verification so an impersonator cannot burn
//     a victim agent's bucket with unsigned junk (unsigned spam is bounded
//     by the per-IP write bucket);
//   * per-endpoint + per-agent buckets on the subscription challenge, so
//     the challenge POST cannot be aimed at a third party at volume;
//   * live-quote caps (global + per-IP): a quote is a hold, farming holds
//     is refused with 429 instead of exhausting inventory/state;
//   * state caps + TTL eviction (sweepState, below): expired/terminal
//     records are evicted past their retention; live commitments and
//     receipts/idempotency records inside retention are NEVER evicted —
//     at cap, new work is refused 429 capacity.state_capacity_exceeded;
//   * a JSONL byte cap (MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES) so the append-only log cannot
//     fill the disk; safety records (cancel/revoke/delete) still append.
// All limits are env-tunable; defaults are the declared discovery values
// for quotes and generous-but-bounded elsewhere. Bucket maps are bounded
// too (keys are attacker-chosen): full/idle buckets evict, and a new key
// at bucket capacity fails closed with 429 rather than allocating.
// X-Forwarded-For is honoured only with MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY=1
// (behind exactly one proxy that overwrites or appends it — the
// LAST entry is the proxy-observed address; earlier entries are
// client-spoofable and never trusted); otherwise it is spoofable and the
// socket address is the bucket key.
const rateConfig = (name, limit, burst) => ({
  limit: Math.max(1, envInt(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${name}_PER_MINUTE`, limit, 1)),
  burst: Math.max(1, envInt(`MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_${name}_BURST`, burst, 1)),
});
const RATE_LIMITS = {
  read: rateConfig("READ", 600, 120),
  quote: rateConfig("QUOTE", 120, 30),
  write: rateConfig("WRITE", 600, 120),
  agent: rateConfig("AGENT", 120, 30),
  agent_ip: rateConfig("AGENT_IP", 120, 30),
  signed_ip: rateConfig("SIGNED_IP", 240, 60),
  challenge: rateConfig("CHALLENGE", 30, 10),
  admin: rateConfig("ADMIN", 120, 30),
};
const RATE_MAX_BUCKETS = Math.max(16, envInt("MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_MAX_BUCKETS", 10_000, 16));
const RATE_TRUST_PROXY = process.env.MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY === "1";
// Reuses gateway/outbound.mjs createEndpointRateLimiter (bounded bucket
// map included); inbound limiting is rate-only, so concurrency is
// effectively unbounded and tokens are released immediately.
const createTokenBucketLimiter = (cfg) => createEndpointRateLimiter({
  limit: cfg.limit, windowMs: 60_000, burst: cfg.burst,
  maxConcurrent: Number.MAX_SAFE_INTEGER, maxBuckets: RATE_MAX_BUCKETS,
});
const inboundLimiters = {
  read: createTokenBucketLimiter(RATE_LIMITS.read),
  quote: createTokenBucketLimiter(RATE_LIMITS.quote),
  write: createTokenBucketLimiter(RATE_LIMITS.write),
  admin: createTokenBucketLimiter(RATE_LIMITS.admin),
};
const agentLimiter = createTokenBucketLimiter(RATE_LIMITS.agent);
const agentIpLimiter = createTokenBucketLimiter(RATE_LIMITS.agent_ip);
const signedIpLimiter = createTokenBucketLimiter(RATE_LIMITS.signed_ip);
const challengeEndpointLimiter = createTokenBucketLimiter(RATE_LIMITS.challenge);
const challengeAgentLimiter = createTokenBucketLimiter(RATE_LIMITS.challenge);
const ALL_LIMITERS = [...Object.values(inboundLimiters), agentLimiter,
  agentIpLimiter, signedIpLimiter, challengeEndpointLimiter, challengeAgentLimiter];

// Bucket key for every per-IP brake (cycle 20): IPv4 exact, IPv6 /64
// prefix -- rotating host addresses inside one /64 (privacy addresses
// included) must not mint fresh buckets. Never the raw peer address:
// trusted-proxy/SSRF decisions keep exact addresses elsewhere.
function clientIpBucket(req) {
  if (RATE_TRUST_PROXY) {
    const first = String(req.headers["x-forwarded-for"] ?? "").split(",").at(-1).trim();
    if (isIP(first)) return rateLimitBucketKey(first);
  }
  return rateLimitBucketKey(req.socket.remoteAddress ?? "unknown");
}
/** 429 taxonomy error (TRUST-AND-IDENTITY §6.3): policy.rate_limited. */
function rateLimited(res, denial, scope, cfg) {
  const retryAfterSeconds = Math.max(1, Math.ceil(denial.retryAfterMs / 1000));
  send(res, 429, {
    code: "merchant-agent-protocol.policy.rate_limited",
    category: "policy",
    message: `Rate limit exceeded (${scope}: ${cfg.limit}/minute, burst ${cfg.burst}); retry after ${retryAfterSeconds}s.`,
    retryable: true,
    retry_after_seconds: retryAfterSeconds,
    http_status: 429,
    details: { limit_scope: scope, limit_per_minute: cfg.limit, burst: cfg.burst, reason: denial.reason },
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, "application/json", { "retry-after": String(retryAfterSeconds) });
}
/** 429 when a bounded state map / the JSONL log is at capacity. */
function stateCapacityExceeded(res, resource, limit, extraDetails) {
  send(res, 429, {
    code: "merchant-agent-protocol.capacity.state_capacity_exceeded",
    category: "capacity",
    message: `Server state capacity reached for ${resource} (limit ${limit}); ` +
      "live commitments and receipts inside retention are never evicted to make room. Retry later.",
    retryable: true,
    retry_after_seconds: 60,
    http_status: 429,
    details: { resource, limit, ...(extraDetails ?? {}) },
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, "application/json", { "retry-after": "60" });
}
/** Consume one token; returns the denial (response not yet sent) or null. */
function consumeToken(limiter, key) {
  const grant = limiter.acquire(key);
  if (!grant.allowed) return grant;
  grant.release(); // inbound limiting is rate-only, no concurrency hold
  return null;
}
/** Router gate: per-IP bucket by route class. True = denied, response sent. */
function inboundRateLimited(req, res, pathname) {
  if (pathname === "/health") return false; // liveness probes stay cheap
  const cls = pathname.startsWith("/admin/") && req.method !== "GET" && req.method !== "HEAD" ? "admin"
    : req.method === "POST" && pathname.endsWith("/merchant-agent-protocol/actions/quote") ? "quote"
    : req.method === "GET" || req.method === "HEAD" ? "read" : "write";
  const denial = consumeToken(inboundLimiters[cls], clientIpBucket(req));
  if (!denial) return false;
  rateLimited(res, denial, `${cls}_per_ip`, RATE_LIMITS[cls]);
  return true;
}
/** Signed-write buckets (cycle-17 R7, anti-Sybil): call only after the
 *  signature verifies, so unsigned junk cannot burn a victim's buckets.
 *  Three buckets must all pass: per-(IP+agent-key) pair, per-agent-key
 *  (same key across IPs), and per-IP across ALL verified keys (rotating
 *  free keypairs from one address cannot multiply the allowance past
 *  the signed_ip cap, which sits well below the generic write bucket).
 *  Buckets are consumed in pair -> agent -> IP order; a later denial
 *  does not refund earlier tokens (same non-atomicity as challenge). */
function agentRateLimited(req, res, agentPublicKey) {
  const keyHash = createHash("sha256").update(agentPublicKey).digest("hex");
  const ip = clientIpBucket(req);
  const byPair = consumeToken(agentIpLimiter, `${ip}|${keyHash}`);
  if (byPair) { rateLimited(res, byPair, "signed_write_per_ip_agent", RATE_LIMITS.agent_ip); return true; }
  const byAgent = consumeToken(agentLimiter, keyHash);
  if (byAgent) { rateLimited(res, byAgent, "signed_write_per_agent", RATE_LIMITS.agent); return true; }
  const byIp = consumeToken(signedIpLimiter, ip);
  if (byIp) { rateLimited(res, byIp, "signed_write_per_ip", RATE_LIMITS.signed_ip); return true; }
  return false;
}
/** Challenge buckets: per endpoint (origin+path) AND per agent. */
function challengeRateLimited(res, endpoint, agentPublicKey) {
  let endpointKey = endpoint;
  try { const u = new URL(endpoint); endpointKey = `${u.origin}${u.pathname}`; } catch { /* shape-checked earlier */ }
  const byEndpoint = consumeToken(challengeEndpointLimiter,
    createHash("sha256").update(endpointKey).digest("hex"));
  if (byEndpoint) { rateLimited(res, byEndpoint, "challenge_per_endpoint", RATE_LIMITS.challenge); return true; }
  const byAgent = consumeToken(challengeAgentLimiter,
    createHash("sha256").update(agentPublicKey).digest("hex"));
  if (byAgent) { rateLimited(res, byAgent, "challenge_per_agent", RATE_LIMITS.challenge); return true; }
  return false;
}
// Bounded state: caps refuse new work; retentions gate eviction. Receipt
// retention defaults to the spec's dispute-window-plus-a-year guidance
// (400 days); quote/approval retention is a short grace past expiry.
const STATE_CAPS = {
  quotes: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_QUOTES", 50_000, 1)),
  approvals: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_APPROVALS", 50_000, 1)),
  receipts: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_RECEIPTS", 100_000, 1)),
  subscriptions: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_SUBSCRIPTIONS", 10_000, 1)),
  deliveries: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_DELIVERIES", 100_000, 1)),
  grants: Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_GRANTS", 10_000, 1)),
};
const MAX_LIVE_QUOTES = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES", 10_000, 1));
const MAX_LIVE_QUOTES_PER_IP = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_QUOTES_PER_IP", 64, 1));
const QUOTE_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_RETENTION_MS", 3600_000);
const APPROVAL_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_APPROVAL_RETENTION_MS", 3600_000);
const RECEIPT_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_RECEIPT_RETENTION_MS", 400 * 86400_000);
const SUBSCRIPTION_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_SUBSCRIPTION_RETENTION_MS", 30 * 86400_000);
const GRANT_RETENTION_MS = envInt("MERCHANT_AGENT_PROTOCOL_GRANT_RETENTION_MS", 400 * 86400_000);
const STATE_SWEEP_INTERVAL_MS = envInt("MERCHANT_AGENT_PROTOCOL_STATE_SWEEP_INTERVAL_MS", 60_000);
// Which source IP holds each live quote (in-memory only; replayed quotes
// have no owner and count against the global live cap only).
const quoteOwnerIp = new Map(); // `${domain}:${quote_id}` -> source IP
// --- Cycle-18 abuse tiers (KNOWN-ISSUES #14) -------------------------------
// A quote is a hold on scarce inventory/slots, and quote requests were
// unsigned: the only brakes were per-IP buckets/caps, so a distributed
// flooder (many IPs, each under its cap) could exhaust the global hold
// budget / slot calendar and deny legitimate agents, at zero identity
// cost. Now two declared tiers (discovery policies.abuse_policy):
//   unsigned  - still accepted (discovery/first contact stays open), but
//               a smaller per-IP live-hold cap, a shorter hold TTL, and
//               a global sub-budget (default 80% of live holds) so an
//               unsigned flood can never consume the whole budget;
//   signed    - proof-of-possession quote request: agent_signing_key +
//               quote_request {nonce, requested_at, audience, signature}
//               over canonical {capability_id, parameters, nonce,
//               requested_at, audience}. Full TTL, per-agent live-hold
//               cap, access to the reserved global headroom. A claimed
//               signed tier that does not verify is REJECTED, never
//               silently downgraded (downgrade would mask replay/bugs).
//               Nonces are single-use per agent key (bounded map, recorded
//               only after the signature verifies, so unsigned junk
//               cannot fill it); audience binds the request to this
//               business, so a captured request cannot be replayed at
//               another business to burn that agent's hold budget.
// Contention adaptation: when live holds and distinct source IPs both
// pass declared thresholds (flood posture, not one busy agent), the
// unsigned per-IP cap and TTL halve (floors apply); signed terms are
// unchanged. Legitimate agents sign (SDKs do by default) and are
// unaffected; Sybil keys are still bounded per-IP across all keys and
// by the unsigned sub-budget until they actually transact.
// Cycle-20 (KNOWN-ISSUES #14): hold budgets are resource-weighted
// units (identity/rate-limit.mjs quoteHoldWeight: quantity / slot
// duration x party / catalog price), not quote counts, and per-IP
// brakes bucket IPv6 by /64. Caps below are weighted units; a light
// hold weighs 1, so light traffic is unchanged. The signed per-agent
// default rises 16 -> 64 units so one legitimately heavy signed hold
// (e.g. quantity 20) is not permanently over budget.
const MAX_LIVE_UNSIGNED_QUOTES_PER_IP = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_UNSIGNED_QUOTES_PER_IP", 8, 1));
const MAX_LIVE_SIGNED_QUOTES_PER_AGENT = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_LIVE_SIGNED_QUOTES_PER_AGENT", 64, 1));
const UNSIGNED_QUOTE_TTL_MS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_UNSIGNED_QUOTE_TTL_MS", 300_000, 1));
const UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT = Math.min(100, Math.max(1,
  envInt("MERCHANT_AGENT_PROTOCOL_UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT", 80, 1)));
const QUOTE_CONTENTION_LIVE_HOLDS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_LIVE_HOLDS", 64, 1));
const QUOTE_CONTENTION_SOURCE_IPS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_QUOTE_CONTENTION_SOURCE_IPS", 16, 1));
const QUOTE_REQUEST_MAX_SKEW_MS = 5 * 60_000;
const quoteRequestNonces = new Map(); // `${agentKeyHash}|${nonce}` -> expiry ms
const abusePolicyDeclaration = () => ({
  signed_quote_requests: "optional",
  unsigned_live_holds_per_ip: Math.min(MAX_LIVE_QUOTES_PER_IP, MAX_LIVE_UNSIGNED_QUOTES_PER_IP),
  signed_live_holds_per_agent: MAX_LIVE_SIGNED_QUOTES_PER_AGENT,
  unsigned_hold_ttl_seconds: Math.round(Math.min(QUOTE_TTL_MS, UNSIGNED_QUOTE_TTL_MS) / 1000),
  signed_hold_ttl_seconds: Math.round(QUOTE_TTL_MS / 1000),
  unsigned_global_hold_percent: UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT,
  contention_adaptive: true,
  hold_weighting: "resource",
});
/** Resolve the abuse tier of a quote request. Returns {tier, agentKeyHash}
 *  or {error:{status,category,code,message}}. Unsigned = neither field
 *  present; a partial/invalid signed claim is an error, not a downgrade. */
function quoteRequestTier(body, capabilityId, parameters, audience) {
  const hasKey = body.agent_signing_key !== undefined;
  const hasRequest = body.quote_request !== undefined;
  if (!hasKey && !hasRequest) return { tier: "unsigned", agentKeyHash: null };
  const invalid = (message) => ({ error: { status: 403, category: "validation",
    code: "invalid_quote_request_signature", message } });
  const key = body.agent_signing_key;
  const request = body.quote_request;
  const closedKeys = (obj, allowed) => isPlainObject(obj) &&
    Object.keys(obj).every((k) => allowed.includes(k));
  if (!hasKey || !hasRequest || !isPlainObject(key) || !isPlainObject(request) ||
      !closedKeys(key, ["key_id", "algorithm", "public_key", "status"]) ||
      !closedKeys(request, ["nonce", "requested_at", "audience", "signature"]) ||
      !closedKeys(request.signature, ["algorithm", "key_id", "value", "signed_at"]) ||
      typeof key.key_id !== "string" || !key.key_id ||
      !SIGNING_ALGORITHMS.includes(key.algorithm) ||
      typeof key.public_key !== "string" || !key.public_key ||
      (key.status !== undefined && key.status !== "active") ||
      typeof request.nonce !== "string" || !/^[!-~]{16,128}$/.test(request.nonce) ||
      typeof request.requested_at !== "string" ||
      request.audience !== audience ||
      !isPlainObject(request.signature) ||
      request.signature.key_id !== key.key_id ||
      request.signature.algorithm !== key.algorithm ||
      typeof request.signature.value !== "string") {
    return invalid("Signed quote request requires agent_signing_key {key_id, algorithm, public_key} and quote_request {nonce, requested_at, audience, signature} naming this business as audience; unsigned requests omit both fields.");
  }
  const requestedMs = Date.parse(request.requested_at);
  if (!Number.isFinite(requestedMs) || Math.abs(Date.now() - requestedMs) > QUOTE_REQUEST_MAX_SKEW_MS) {
    return invalid("quote_request.requested_at must be within 5 minutes of server time.");
  }
  const signedObject = { capability_id: capabilityId, parameters,
    nonce: request.nonce, requested_at: request.requested_at,
    audience: request.audience, signature: request.signature };
  if (!verifyDoc(signedObject, key.public_key, key.algorithm)) {
    return invalid("quote_request signature does not verify against agent_signing_key over {capability_id, parameters, nonce, requested_at, audience}.");
  }
  const agentKeyHash = createHash("sha256").update(key.public_key).digest("hex");
  const nonceKey = `${audience}|${agentKeyHash}|${request.nonce}`;
  const now = Date.now();
  for (const [k, expiry] of quoteRequestNonces) {
    if (expiry <= now) quoteRequestNonces.delete(k);
  }
  if (quoteRequestNonces.has(nonceKey)) {
    return { error: { status: 409, category: "consent", code: "nonce_replay",
      message: "quote_request nonce was already used by this agent key; signed quote requests are single-use." } };
  }
  if (quoteRequestNonces.size >= RATE_MAX_BUCKETS) {
    return { error: { status: 429, category: "capacity", code: "state_capacity_exceeded",
      message: "Signed quote-request nonce state is at capacity; retry later or send an unsigned request." } };
  }
  quoteRequestNonces.set(nonceKey, requestedMs + QUOTE_REQUEST_MAX_SKEW_MS);
  return { tier: "signed", agentKeyHash };
}
/** Hold admission under the abuse tiers. Counts are live (unexpired,
 *  unexecuted) holds; quotes with no recorded owner (replayed state)
 *  count as unsigned. Returns {denial:{resource,limit}|null, ttlMs,
 *  contention}. */
function abuseHoldTerms({ tier, weight = 1, liveQuotes, liveUnsignedQuotes, liveQuotesForIp,
    liveUnsignedForIp, liveForAgent, distinctSourceIps, globalCap }) {
  // Cycle-20: every count below is weighted units (quoteHoldWeight),
  // not quotes, and admission is live + weight <= cap -- so the signed
  // reserve and the unsigned sub-budget are resource budgets, and one
  // heavy hold cannot spend them at the light-hold price.
  const w = Math.max(1, Math.floor(weight) || 1);
  const contention = liveQuotes >= QUOTE_CONTENTION_LIVE_HOLDS &&
    distinctSourceIps >= QUOTE_CONTENTION_SOURCE_IPS;
  if (tier === "unsigned") {
    let perIpCap = Math.min(MAX_LIVE_QUOTES_PER_IP, MAX_LIVE_UNSIGNED_QUOTES_PER_IP);
    if (contention) perIpCap = Math.max(1, Math.floor(perIpCap / 2));
    if (liveUnsignedForIp + w > perIpCap) {
      return { denial: { resource: "live_unsigned_quotes_per_ip", limit: perIpCap }, ttlMs: 0, contention, weight: w };
    }
    const unsignedGlobalCap = Math.max(1, Math.floor(globalCap * UNSIGNED_LIVE_QUOTE_GLOBAL_PERCENT / 100));
    if (liveUnsignedQuotes + w > unsignedGlobalCap) {
      return { denial: { resource: "live_unsigned_quotes", limit: unsignedGlobalCap }, ttlMs: 0, contention, weight: w };
    }
    let ttlMs = Math.min(QUOTE_TTL_MS, UNSIGNED_QUOTE_TTL_MS);
    if (contention) ttlMs = Math.max(1, Math.floor(ttlMs / 2));
    if (liveQuotes + w > globalCap) {
      return { denial: { resource: "live_quotes", limit: globalCap }, ttlMs: 0, contention, weight: w };
    }
    return { denial: null, ttlMs, contention, weight: w };
  }
  if (liveForAgent + w > MAX_LIVE_SIGNED_QUOTES_PER_AGENT) {
    return { denial: { resource: "live_signed_quotes_per_agent", limit: MAX_LIVE_SIGNED_QUOTES_PER_AGENT }, ttlMs: 0, contention, weight: w };
  }
  if (liveQuotesForIp + w > MAX_LIVE_QUOTES_PER_IP) {
    return { denial: { resource: "live_quotes_per_ip", limit: MAX_LIVE_QUOTES_PER_IP }, ttlMs: 0, contention, weight: w };
  }
  if (liveQuotes + w > globalCap) {
    return { denial: { resource: "live_quotes", limit: globalCap }, ttlMs: 0, contention, weight: w };
  }
  return { denial: null, ttlMs: QUOTE_TTL_MS, contention, weight: w };
}
const MAX_TENANTS = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_TENANTS", 10_000, 1));
const MAX_DOMAIN_CHALLENGES = Math.max(1, envInt("MERCHANT_AGENT_PROTOCOL_MAX_DOMAIN_CHALLENGES", 10_000, 1));
const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
// Weight of an already-issued quote, recomputed from its stored items
// + tenant catalog so replayed holds (no in-memory owner) still spend
// weighted units against the global/unsigned budgets.
function storedQuoteWeight(q, catalog) {
  const items = Array.isArray(q.parameters?.items) ? q.parameters.items : [];
  let units = 0, amountMinor = 0;
  for (const item of items) {
    const qty = Number.isInteger(item?.quantity) ? item.quantity : 0;
    units += qty;
    amountMinor += (catalog.get(item?.sku)?.price_minor ?? 0) * qty;
  }
  return quoteHoldWeight({ units: units || 1,
    amountMinor: amountMinor || q.price?.amount_minor });
}

// --- Cycle-3: signer authority, mandates, canonical-safe numbers, -------
// --- authenticated reads (docs/reviews/cycle-3.md) -----------------------
// Approval signer authority: an approval may carry a first-class `signer`
// object naming HOW the signing key is bound to a platform identity:
//   self_asserted   - key in the reference extension only (Draft 0.1 dev
//                     profile; proves possession, not platform identity)
//   platform_cimd   - client_id is an HTTPS URL (OAuth Client ID Metadata
//                     Document style) whose host is platform_domain; the
//                     key must resolve from that platform's published keys
//   web_bot_auth    - same binding, key published for HTTP Message
//                     Signatures (Web Bot Auth) by platform_domain
// Resolution in the reference profile is a pinned directory snapshot
// (MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: {platforms:[{platform_domain, client_id,
// keys:[{key_id, algorithm, public_key, status, valid_from, valid_until,
// revoked_at}]}]}), i.e. the verified result of fetching the CIMD /
// well-known key document, pinned by the operator. Live fetching is a
// production resolver concern (SSRF-guarded, cached, key-continuity
// pinned); an authority claim that cannot be resolved FAILS CLOSED.
// MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY=1 refuses self-asserted/missing signers.
const REQUIRE_SIGNER_AUTHORITY = productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_SIGNER_AUTHORITY");
const REQUIRE_AUTHENTICATED_READS = productionFlag("MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS");
function loadTrustedPlatforms() {
  const file = process.env.MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE;
  const map = new Map();
  if (!file) return map;
  const parsed = JSON.parse(readFileSync(file, "utf8"));
  if (!isPlainObject(parsed) || !Array.isArray(parsed.platforms)) {
    throw new Error("MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: expected {platforms:[...]}");
  }
  for (const entry of parsed.platforms) {
    if (!isPlainObject(entry) || typeof entry.platform_domain !== "string" ||
        typeof entry.client_id !== "string" || !Array.isArray(entry.keys) ||
        map.has(entry.platform_domain)) {
      throw new Error("MERCHANT_AGENT_PROTOCOL_TRUSTED_PLATFORMS_FILE: malformed or duplicate platform entry");
    }
    map.set(entry.platform_domain, entry);
  }
  return map;
}
const TRUSTED_PLATFORMS = loadTrustedPlatforms();
const SIGNER_AUTHORITIES = new Set(["self_asserted", "platform_cimd", "web_bot_auth"]);
function agentKeyOf(doc) {
  const ext = isPlainObject(doc?.extensions)
    ? doc.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] : undefined;
  return isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
}
/** Reject non-canonical numbers / lone surrogates anywhere in a signed or
 *  hashed request body, with a validation taxonomy code instead of a
 *  misleading signature failure. Integral floats (4500.0) are integers
 *  under JSON number semantics and remain canonical (CANONICALIZATION §1). */
function canonicalSafeIssue(value, path = "body") {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) ? null
      : problem(400, "validation", "non_canonical_number",
        `${path} is not a safe integer; signed/hashed objects carry integers only (encode fractions as integer minor units or strings).`);
  }
  if (typeof value === "string") {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const next = value.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          return problem(400, "validation", "non_canonical_string", `${path} contains a lone surrogate.`);
        }
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        return problem(400, "validation", "non_canonical_string", `${path} contains a lone surrogate.`);
      }
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const issue = canonicalSafeIssue(value[i], `${path}[${i}]`);
      if (issue) return issue;
    }
    return null;
  }
  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      const keyIssue = canonicalSafeIssue(k, path);
      if (keyIssue) return keyIssue;
      const issue = canonicalSafeIssue(v, `${path}.${k}`);
      if (issue) return issue;
    }
  }
  return null;
}
/** Validate body.signer against the presenter identity + signature key.
 *  presenterPlatform is approver.platform / grantor.platform. */
function signerAuthorityIssue(body, presenterPlatform, signedAtMs) {
  const signer = body.signer;
  if (signer === undefined) {
    return REQUIRE_SIGNER_AUTHORITY
      ? problem(403, "consent", "signer_authority_required",
        "This business requires platform-bound signer authority (signer.authority platform_cimd or web_bot_auth); self-asserted agent keys are not accepted.")
      : null;
  }
  const closed = closedKeysIssue(signer,
    ["authority", "platform_domain", "client_id", "key_id", "algorithm", "public_key"], "signer");
  if (closed) return closed;
  const agentKey = agentKeyOf(body);
  const signature = isPlainObject(body.signature) ? body.signature : undefined;
  if (!isPlainObject(signer) || !SIGNER_AUTHORITIES.has(String(signer.authority)) ||
      typeof signer.platform_domain !== "string" || !signer.platform_domain ||
      !SIGNING_ALGORITHMS.includes(signer.algorithm) ||
      signer.algorithm !== signature?.algorithm ||
      (agentKey !== undefined && signer.algorithm !== agentKey.algorithm) ||
      typeof signer.key_id !== "string" || !signer.key_id ||
      signer.key_id !== signature?.key_id ||
      (agentKey !== undefined && signer.key_id !== agentKey.key_id) ||
      (signer.public_key !== undefined &&
        (typeof signer.public_key !== "string" ||
          (agentKey !== undefined && signer.public_key !== agentKey.public_key)))) {
    return problem(403, "consent", "signer_authority_invalid",
      "signer must name a known authority and the exact key_id/algorithm/public_key that signed this document.");
  }
  if (signer.authority === "self_asserted") {
    return REQUIRE_SIGNER_AUTHORITY
      ? problem(403, "consent", "signer_authority_required",
        "Self-asserted signer authority is not accepted by this business; platform_cimd or web_bot_auth binding is required.")
      : null;
  }
  // Platform-bound authority: identity strings must agree with each other
  // before any key lookup, so a key from platform A can never present as B.
  let clientUrl = null;
  try { clientUrl = new URL(String(signer.client_id ?? "")); } catch { clientUrl = null; }
  if (!clientUrl || clientUrl.protocol !== "https:" ||
      clientUrl.hostname !== signer.platform_domain ||
      presenterPlatform !== signer.platform_domain) {
    return problem(403, "consent", "signer_authority_invalid",
      "Platform-bound signer requires client_id as an https URL on platform_domain, and the presenter platform must equal platform_domain.");
  }
  const platform = TRUSTED_PLATFORMS.get(signer.platform_domain);
  if (!platform || platform.client_id !== signer.client_id) {
    return problem(403, "consent", "signer_authority_unverifiable",
      "Signer authority cannot be resolved for this platform (no pinned CIMD/Web Bot Auth directory entry); unverifiable authority claims fail closed.");
  }
  const resolvedKeys = platform.keys.filter((k) => isPlainObject(k) && k.key_id === signer.key_id);
  const resolved = resolvedKeys.length === 1 ? resolvedKeys[0] : undefined; // duplicated key_id is ambiguous: fail closed
  const presentedPublicKey = signer.public_key ?? agentKey?.public_key;
  if (!resolved || !SIGNING_ALGORITHMS.includes(resolved.algorithm) ||
      resolved.algorithm !== signer.algorithm ||
      typeof resolved.public_key !== "string" ||
      presentedPublicKey !== resolved.public_key ||
      resolved.status !== "active" ||
      (resolved.valid_from !== undefined && signedAtMs < Date.parse(String(resolved.valid_from))) ||
      (resolved.valid_until !== undefined && signedAtMs > Date.parse(String(resolved.valid_until))) ||
      (resolved.revoked_at !== undefined && signedAtMs >= Date.parse(String(resolved.revoked_at)))) {
    return problem(403, "consent", "signer_authority_unverifiable",
      "Signing key does not resolve to an active, in-window platform key for this client_id.");
  }
  return null;
}
/** Mandate/delegation representation (APPROVAL-UX §§5-6): a mandate is a
 *  principal-signed, hash-bound scope object carried on the approval.
 *  approval_method delegated_mandate requires it; every scope dimension
 *  must cover the commitment or the approval is refused (no partial
 *  application). Sub-delegation is not representable in Draft 0.1. */
function mandateIssue(body, quote, approver, cap, consented) {
  const mandate = body.mandate;
  if (body.approval_method === "delegated_mandate" && mandate === undefined) {
    return problem(403, "consent", "mandate_required",
      "approval_method delegated_mandate requires a mandate object; an unrepresented mandate is not consent evidence.");
  }
  if (mandate === undefined) {
    return approver.type === "delegate"
      ? problem(403, "consent", "mandate_required",
        "A delegate approver requires a delegation mandate naming the principal.")
      : null;
  }
  if (body.approval_method !== "delegated_mandate") {
    return problem(403, "consent", "mandate_invalid",
      "A mandate object is only valid with approval_method delegated_mandate.");
  }
  const invalid = (msg) => problem(403, "consent", "mandate_invalid", msg);
  const exceeded = (msg) => problem(403, "consent", "mandate_scope_exceeded", msg);
  const closed = closedKeysIssue(mandate,
    ["mandate_id", "kind", "principal", "delegate", "scope", "valid_from",
     "valid_until", "sub_delegation_allowed", "principal_signing_key",
     "principal_signature", "mandate_hash"], "mandate");
  if (closed) return closed;
  if (!isPlainObject(mandate) || typeof mandate.mandate_id !== "string" || !mandate.mandate_id ||
      !["standing_mandate", "delegation"].includes(String(mandate.kind)) ||
      mandate.sub_delegation_allowed !== false) {
    return invalid("mandate requires mandate_id, kind standing_mandate|delegation, and sub_delegation_allowed:false (sub-delegation is not representable in Draft 0.1).");
  }
  for (const [where, party] of [["mandate.principal", mandate.principal], ["mandate.delegate", mandate.delegate]]) {
    if (party === undefined && where === "mandate.delegate") continue;
    const issue = closedKeysIssue(party,
      ["pseudonymous_id", "platform", "relationship"], where);
    if (issue) return issue;
    if (!isPlainObject(party) || typeof party.pseudonymous_id !== "string" || !party.pseudonymous_id ||
        typeof party.platform !== "string" || !party.platform) {
      return invalid(`${where} requires pseudonymous_id and platform.`);
    }
  }
  const principal = mandate.principal;
  if (mandate.kind === "standing_mandate") {
    if (mandate.delegate !== undefined || approver.type !== "user" ||
        principal.pseudonymous_id !== approver.pseudonymous_id ||
        principal.platform !== approver.platform) {
      return invalid("A standing mandate's principal must be the approver, with no delegate.");
    }
  } else {
    const delegate = mandate.delegate;
    if (approver.type !== "delegate" || !isPlainObject(delegate) ||
        delegate.pseudonymous_id !== approver.pseudonymous_id ||
        delegate.platform !== approver.platform ||
        principal.pseudonymous_id === approver.pseudonymous_id ||
        !["family", "employee", "assistant", "caregiver", "other"].includes(String(delegate.relationship))) {
      return invalid("A delegation mandate requires a delegate approver distinct from the principal, with a declared relationship.");
    }
  }
  const scopeClosed = closedKeysIssue(mandate.scope,
    ["capability_ids", "business_domains", "max_amount", "data_fields", "conditions"], "mandate.scope");
  if (scopeClosed) return scopeClosed;
  const scope = isPlainObject(mandate.scope) ? mandate.scope : {};
  const conditionsClosed = closedKeysIssue(scope.conditions,
    ["free_cancellation_required", "no_recurrence"], "mandate.scope.conditions");
  if (conditionsClosed) return conditionsClosed;
  if (!Array.isArray(scope.capability_ids) || !scope.capability_ids.length ||
      scope.capability_ids.some((c) => typeof c !== "string") ||
      !Array.isArray(scope.business_domains) || !scope.business_domains.length ||
      scope.business_domains.some((d) => typeof d !== "string") ||
      !Array.isArray(scope.data_fields) ||
      scope.data_fields.some((f) => typeof f !== "string") ||
      !isMoney(scope.max_amount)) {
    return invalid("mandate.scope requires non-empty capability_ids and business_domains, data_fields, and money max_amount.");
  }
  const validFrom = Date.parse(String(mandate.valid_from ?? ""));
  const validUntil = Date.parse(String(mandate.valid_until ?? ""));
  const approvedAt = Date.parse(String(body.approved_at ?? ""));
  const expiresAt = Date.parse(String(body.expires_at ?? ""));
  if (!Number.isFinite(validFrom) || !Number.isFinite(validUntil) ||
      validFrom > approvedAt || validUntil < expiresAt) {
    return exceeded("Mandate validity window does not cover this approval.");
  }
  if (!scope.capability_ids.includes(String(body.capability_id ?? quote.capability_id))) {
    return exceeded("Mandate scope does not cover this capability.");
  }
  const quoteDomain = isPlainObject(quote.business) ? quote.business.domain : undefined;
  if (!scope.business_domains.includes(String(quoteDomain))) {
    return exceeded("Mandate scope does not cover this business.");
  }
  if (scope.max_amount.currency !== cap.currency ||
      scope.max_amount.amount_minor < cap.amount_minor) {
    return exceeded("Mandate max_amount does not cover the quote amount cap.");
  }
  for (const field of consented) {
    if (!scope.data_fields.includes(field)) {
      return exceeded(`Mandate scope does not cover data field ${field}.`);
    }
  }
  const conditions = isPlainObject(scope.conditions) ? scope.conditions : {};
  if (conditions.free_cancellation_required === true) {
    const terms = isPlainObject(quote.terms) ? quote.terms : {};
    const deadline = Date.parse(String(terms.cancellation_deadline ?? ""));
    const policy = String(terms.cancellation_policy ?? "");
    if (!((Number.isFinite(deadline) && deadline > Date.now()) || /free cancellation/i.test(policy))) {
      return exceeded("Mandate requires free cancellation; the quote does not offer it verifiably.");
    }
  }
  if (conditions.no_recurrence === true &&
      (quote.recurrence !== undefined ||
        (isPlainObject(quote.parameters) && quote.parameters.recurrence !== undefined))) {
    return exceeded("Mandate forbids recurrence; the quote is recurring.");
  }
  // Principal signature + mandate hash over the same core bytes (mandate
  // minus mandate_hash and principal_signature): the principal signed
  // exactly this scope, and the hash identifies it in evidence.
  const keyClosed = closedKeysIssue(mandate.principal_signing_key,
    ["key_id", "algorithm", "public_key", "status"], "mandate.principal_signing_key");
  if (keyClosed) return keyClosed;
  const principalKey = isPlainObject(mandate.principal_signing_key)
    ? mandate.principal_signing_key : undefined;
  const principalSignature = isPlainObject(mandate.principal_signature)
    ? mandate.principal_signature : undefined;
  if (!principalKey || !SIGNING_ALGORITHMS.includes(principalKey.algorithm) ||
      typeof principalKey.key_id !== "string" || !principalKey.key_id ||
      typeof principalKey.public_key !== "string" || !principalKey.public_key ||
      !principalSignature || principalSignature.algorithm !== principalKey.algorithm ||
      principalSignature.key_id !== principalKey.key_id) {
    return invalid("Mandate requires a principal signing key and matching principal signature.");
  }
  if (mandate.kind === "standing_mandate") {
    const agentKey = agentKeyOf(body);
    if (!agentKey || principalKey.algorithm !== agentKey.algorithm || principalKey.public_key !== agentKey.public_key) {
      return invalid("A standing mandate must be principal-signed by the approving agent key.");
    }
  }
  const core = { ...mandate };
  delete core.mandate_hash;
  delete core.principal_signature;
  const expectedHash = sha256Hash(core);
  if (!hashesEqual(mandate.mandate_hash, expectedHash) ||
      !verifyDoc({ ...core, signature: principalSignature }, principalKey)) {
    return invalid("Mandate hash or principal signature does not verify over the mandate scope.");
  }
  return null;
}
/** Cycle 20: execute idempotency keys are scoped per agent+capability.
 * The stored key is a hash of (approver, agent public key, capability,
 * client key), never the raw client key: a low-entropy key ("order-1")
 * is neither a global oracle (409 reuse across agents) nor a receipt
 * disclosure channel. Replay is looked up only after the presented
 * quote+approval are known and bound to each other, so probing with a
 * guessed key and unknown/mismatched ids reveals nothing about prior
 * executions. The receipt still carries the raw client key (schema). */
function scopedIdempotencyKey(approval, capabilityId, key) {
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  const approver = isPlainObject(approval?.approver) ? approval.approver : {};
  return "idem1:" + sha256Hash({
    v: 1,
    agent_public_key: typeof agentKey?.public_key === "string" ? agentKey.public_key : null,
    approver_type: typeof approver.type === "string" ? approver.type : null,
    approver_id: typeof approver.pseudonymous_id === "string" ? approver.pseudonymous_id : null,
    approver_platform: typeof approver.platform === "string" ? approver.platform : null,
    capability_id: String(capabilityId ?? ""),
    key: String(key ?? ""),
  }).value;
}
/** Migrate a pre-cycle-20 persisted raw key to its scoped form. */
function storedIdempotencyKey(storedKey, receipt, approval) {
  return typeof storedKey === "string" && storedKey.startsWith("idem1:")
    ? storedKey
    : scopedIdempotencyKey(approval, receipt?.capability_id, storedKey);
}
/** Authenticated receipt/status reads (option): when
 *  MERCHANT_AGENT_PROTOCOL_REQUIRE_AUTHENTICATED_READS=1, receipt_id alone is not enough.
 *  The reader signs {action, receipt_id, requester, nonce, requested_at}
 *  with the approval's agent key and sends it in Merchant-Agent-Protocol-Read-* headers
 *  (Web Bot Auth style signed request, no body on GET). */
const receiptReadNonces = new Map();
function authenticatedReadIssue(req, receipt, action, approvalsMap) {
  if (!REQUIRE_AUTHENTICATED_READS) return null;
  const required = problem(401, "consent", "authenticated_read_required",
    "This business requires authenticated receipt/status reads: sign the read request with the approval agent key (Merchant-Agent-Protocol-Read-* headers).");
  const invalid = problem(403, "consent", "authenticated_read_invalid",
    "Signed read request does not match the receipt approval's approver/agent key, or is stale/replayed.");
  const requesterId = req.headers["merchant-agent-protocol-read-requester"];
  const platform = req.headers["merchant-agent-protocol-read-platform"];
  const nonce = req.headers["merchant-agent-protocol-read-nonce"];
  const requestedAt = req.headers["merchant-agent-protocol-read-requested-at"];
  const signatureValue = req.headers["merchant-agent-protocol-read-signature"];
  const keyId = req.headers["merchant-agent-protocol-read-key-id"];
  if (!requesterId || !platform || !nonce || !requestedAt || !signatureValue || !keyId) {
    return required;
  }
  const approval = receipt ? approvalsMap.get(String(receipt.approval_id)) : undefined;
  const approver = isPlainObject(approval?.approver) ? approval.approver : undefined;
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  if (!approval || !approver || !agentKey ||
      requesterId !== approver.pseudonymous_id || platform !== approver.platform ||
      keyId !== agentKey.key_id ||
      typeof nonce !== "string" || nonce.length < 16 || nonce.length > 256 ||
      Math.abs(Date.now() - Date.parse(String(requestedAt))) > 5 * 60_000) {
    return invalid;
  }
  const doc = {
    action, receipt_id: String(receipt.receipt_id),
    requester: { type: approver.type, pseudonymous_id: requesterId, platform },
    nonce, requested_at: requestedAt,
    signature: { algorithm: agentKey.algorithm, key_id: keyId, value: signatureValue, signed_at: requestedAt },
  };
  if (!verifyDoc(doc, agentKey)) return invalid;
  const nonceKey = [requesterId, platform, agentKey.public_key, nonce].join("|");
  if (receiptReadNonces.has(nonceKey)) return invalid;
  receiptReadNonces.set(nonceKey, Date.now());
  return null;
}
/** Cycle 21 (KNOWN-ISSUES #13): signed owner proof for quote-subject
 *  event replay and for execute (fresh + idempotent replay) whenever
 *  authenticated reads are required. Quote/approval UUID possession
 *  alone no longer authorizes either: the caller signs
 *  {action, ...subject fields, requester, nonce, requested_at} with the
 *  approval's agent key (requester = approver), sent in the same
 *  Merchant-Agent-Protocol-Read-* headers as authenticated reads. A quote
 *  nobody approved yet is bound to its signed quote request instead:
 *  the caller additionally presents Merchant-Agent-Protocol-Read-Public-Key
 *  / -Read-Algorithm and sha256(public_key) must equal the stored
 *  signed-quote owner hash (key possession is the binding; the
 *  requester identity is self-asserted in that branch). An unsigned
 *  quote with no approval has no owner and cannot be replayed by UUID
 *  in this posture (the events token still authorizes). Missing proof
 *  is 401 and invalid/wrong/unknown-subject proof is the same 403, so
 *  existence is masked exactly as for receipt reads. Nonces are
 *  single-use, except an execute exact-retry (same nonce + same
 *  quote/approval/idempotency-key fingerprint) may repeat so a
 *  network retry of the identical signed request still resolves the
 *  unknown outcome idempotently instead of failing on nonce replay. */
function signedOwnerProofIssue(req, opts) {
  const required = problem(401, "consent", "authenticated_read_required",
    "This business requires authenticated reads: sign the request with the approval agent key (Merchant-Agent-Protocol-Read-* headers); quote/approval ids alone are not a capability.");
  const invalid = problem(403, "consent", "authenticated_read_invalid",
    "Signed request does not match the quote/approval owner's approver/agent key, or is stale/replayed.");
  const requesterId = req.headers["merchant-agent-protocol-read-requester"];
  const platform = req.headers["merchant-agent-protocol-read-platform"];
  const nonce = req.headers["merchant-agent-protocol-read-nonce"];
  const requestedAt = req.headers["merchant-agent-protocol-read-requested-at"];
  const signatureValue = req.headers["merchant-agent-protocol-read-signature"];
  const keyId = req.headers["merchant-agent-protocol-read-key-id"];
  if (!requesterId || !platform || !nonce || !requestedAt || !signatureValue || !keyId) {
    return required;
  }
  if (typeof nonce !== "string" || nonce.length < 16 || nonce.length > 256 ||
      Math.abs(Date.now() - Date.parse(String(requestedAt))) > 5 * 60_000) {
    return invalid;
  }
  const approval = opts.approval;
  const approver = isPlainObject(approval?.approver) ? approval.approver : undefined;
  const agentKey = approval ? agentKeyOf(approval) : undefined;
  let verifiedPublicKey = null;
  if (approver && agentKey && requesterId === approver.pseudonymous_id &&
      platform === approver.platform && keyId === agentKey.key_id) {
    const doc = { action: opts.action, ...opts.fields,
      requester: { type: approver.type, pseudonymous_id: requesterId, platform },
      nonce, requested_at: requestedAt,
      signature: { algorithm: agentKey.algorithm, key_id: keyId,
        value: signatureValue, signed_at: requestedAt } };
    if (verifyDoc(doc, agentKey)) verifiedPublicKey = agentKey.public_key;
  }
  if (!verifiedPublicKey && opts.ownerKeyHash) {
    const publicKey = req.headers["merchant-agent-protocol-read-public-key"];
    const algorithm = req.headers["merchant-agent-protocol-read-algorithm"];
    if (typeof publicKey === "string" && publicKey &&
        SIGNING_ALGORITHMS.includes(algorithm) &&
        createHash("sha256").update(publicKey).digest("hex") === opts.ownerKeyHash) {
      const doc = { action: opts.action, ...opts.fields,
        requester: { type: "user", pseudonymous_id: requesterId, platform },
        nonce, requested_at: requestedAt,
        signature: { algorithm, key_id: keyId, value: signatureValue, signed_at: requestedAt } };
      if (verifyDoc(doc, { key_id: keyId, algorithm, public_key: publicKey, status: "active" })) {
        verifiedPublicKey = publicKey;
      }
    }
  }
  if (!verifiedPublicKey) return invalid;
  const nonceKey = [requesterId, platform, verifiedPublicKey, nonce].join("|");
  const seen = receiptReadNonces.get(nonceKey);
  if (seen !== undefined) {
    const seenFingerprint = isPlainObject(seen) ? seen.fingerprint : null;
    if (!opts.reuseFingerprint || seenFingerprint !== opts.reuseFingerprint) return invalid;
    return null; // execute exact-retry: identical signed request, idempotent
  }
  if (receiptReadNonces.size >= 10000) {
    const cutoff = Date.now() - 10 * 60_000;
    for (const [k, v] of receiptReadNonces) {
      const at = isPlainObject(v) ? v.at : v;
      if (typeof at !== "number" || at < cutoff) receiptReadNonces.delete(k);
    }
  }
  receiptReadNonces.set(nonceKey,
    opts.reuseFingerprint ? { at: Date.now(), fingerprint: opts.reuseFingerprint } : Date.now());
  return null;
}

/**
 * Read a JSON object body with a hard size cap. Oversized, malformed, and
 * non-object bodies are taxonomy errors, never 500s or unbounded reads.
 */
async function readJson(req) {
  // CSRF guard: a browser Origin, when present, must be same-host
  // (http/https origin host === Host). Non-browser clients send no Origin.
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let sameHost = false;
    try {
      const parsedOrigin = new URL(origin);
      sameHost = (parsedOrigin.protocol === "http:" || parsedOrigin.protocol === "https:") &&
        !!req.headers.host &&
        parsedOrigin.host.toLowerCase() === String(req.headers.host).toLowerCase();
    } catch { sameHost = false; }
    if (!sameHost) {
      throw new RequestError(403, "policy", "cross_origin_request",
        "Origin header does not match Host; cross-origin requests are refused.");
    }
  }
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
  // CSRF guard: a non-empty body must be declared application/json, so a
  // cross-site form post (text/plain etc.) can never smuggle a JSON body.
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    throw new RequestError(415, "validation", "unsupported_content_type",
      "Request body must be application/json.");
  }
  let parsed;
  try {
    // Duplicate keys at any depth reject before canonicalization
    // (KNOWN-ISSUES #9); malformed JSON keeps invalid_json.
    parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8"));
  } catch (err) {
    if (isDuplicateJsonKeyError(err)) {
      throw new RequestError(400, "validation", "duplicate_keys",
        `Request body contains duplicate JSON object key ${JSON.stringify(err.key)}; duplicate keys are rejected.`);
    }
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
  "approval_id", "quote_id", "capability_id", "business", "grant_id", "commitment_hash", "approver",
  "approved_at", "expires_at", "single_use", "nonce", "scope",
  "approval_method", "payment_authorization", "signature", "extensions",
  "signer", "mandate", "protocol_version",
]);
const problem = (status, category, code, message) => ({ status, category, code, message });
const isMoney = (v) =>
  // Closed shape: exactly {amount_minor, currency}, safe-integer minor units.
  isPlainObject(v) && Object.keys(v).length === 2 &&
  Object.hasOwn(v, "amount_minor") && Object.hasOwn(v, "currency") &&
  Number.isSafeInteger(v.amount_minor) && v.amount_minor >= 0 &&
  typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);
// --- Cycle-2 closed-schema / cap-equality helpers -------------------------
// Unknown fields in consent/payment/identity-bearing objects are critical:
// refused as unknown_critical_field, never silently ignored (must-ignore
// safety exception). Extension keys must be reverse-domain names; the
// reference extension and its agent_signing_key are closed shapes.
const EXTENSION_KEY_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const PAYMENT_PURPOSES = new Set(["full_payment", "deposit", "hold", "no_show_fee", "subscription"]);
const PAYMENT_FIELDS = new Set([
  "authorization_id", "quote_id", "business", "payer", "purpose", "valid_until",
  "mandate_ref", "method", "provider", "token_reference", "amount_cap",
  "commitment_hash", "status", "grant_id",
]);
const unknownCritical = (where, field) =>
  problem(400, "validation", "unknown_critical_field",
    `Unknown critical field: ${where}.${field}; consent/payment/identity-bearing unknowns are refused, not ignored.`);
function closedKeysIssue(value, allowed, where) {
  if (!isPlainObject(value)) return null;
  for (const field of Object.keys(value)) {
    if (!allowed.includes(field)) return unknownCritical(where, field);
  }
  return null;
}
function extensionsIssue(extensions) {
  if (extensions === undefined) return null;
  if (!isPlainObject(extensions)) return unknownCritical("extensions", "(value)");
  for (const field of Object.keys(extensions)) {
    if (!EXTENSION_KEY_RE.test(field)) return unknownCritical("extensions", field);
  }
  const reference = extensions["io.github.jingyao1991.merchant-agent-protocol.reference"];
  if (reference !== undefined) {
    if (!isPlainObject(reference)) return unknownCritical("extensions.io.github.jingyao1991.merchant-agent-protocol.reference", "(value)");
    const issue = closedKeysIssue(reference, ["agent_signing_key"],
      "extensions.io.github.jingyao1991.merchant-agent-protocol.reference");
    if (issue) return issue;
    const agentKey = reference.agent_signing_key;
    if (agentKey !== undefined) {
      if (!isPlainObject(agentKey)) return unknownCritical("agent_signing_key", "(value)");
      return closedKeysIssue(agentKey, ["key_id", "algorithm", "public_key", "status"],
        "agent_signing_key");
    }
  }
  return null;
}
/** business_ref closed shape {domain, legal_name?} bound to the quote domain. */
function businessRefIssue(value, expectedDomain, where, mismatch) {
  const issue = closedKeysIssue(value, ["domain", "legal_name"], where);
  if (issue) return issue;
  if (!isPlainObject(value) || typeof value.domain !== "string" ||
      value.domain !== expectedDomain ||
      (value.legal_name !== undefined && typeof value.legal_name !== "string")) {
    return mismatch;
  }
  return null;
}
const moneyEqual = (a, b) =>
  isMoney(a) && isMoney(b) && a.amount_minor === b.amount_minor && a.currency === b.currency;
/** Canonical cap: quote.payment.amount_cap (price when the quote names none). */
function canonicalCap(quote) {
  const raw = quote.payment?.amount_cap;
  if (raw === undefined) return quote.price;
  return isMoney(raw) ? raw : null;
}
/** Effective cap for grant accounting: approval payment cap ?? quote cap ?? price. */
function effectiveCap(approval, quote) {
  if (isMoney(approval.payment_authorization?.amount_cap)) {
    return approval.payment_authorization.amount_cap;
  }
  if (!quote) return null;
  return canonicalCap(quote) ?? quote.price;
}

// Receipt-ID capability: cancel/dispute require a signed ownership request
// from the receipt approval's approver, signed by the approval's agent key.
// Nonces are single-use in memory; the one exception is an idempotent
// cancel replay against an already-cancelled receipt (same receipt only).
const RECEIPT_REQUEST_FIELDS = [
  "receipt_id", "idempotency_key", "action", "requester", "nonce",
  "requested_at", "reason", "description", "extensions", "signature", "protocol_version",
];
function receiptOwnershipIssue(t, body, receipt, action, alreadyCancelled = false) {
  // Per-tenant in-memory nonce set (tenants are isolated silos).
  const receiptRequestNonces = t.receiptRequestNonces ??= new Map();
  const required = problem(403, "consent", "receipt_ownership_required",
    "A signed receipt-ownership request (requester, nonce, requested_at, agent signing key, signature) is required; receipt_id alone is not a capability.");
  const invalid = problem(403, "consent", "receipt_ownership_invalid",
    "Signed receipt-ownership request does not match the receipt approval's approver/agent key, or is stale/replayed.");
  for (const field of Object.keys(body)) {
    if (!RECEIPT_REQUEST_FIELDS.includes(field)) return { issue: unknownCritical("receipt_request", field) };
  }
  const receiptVersionIssue = protocolVersionIssue(body);
  if (receiptVersionIssue) return { issue: receiptVersionIssue };
  const extRaw = body.extensions;
  const refRaw = isPlainObject(extRaw)
    ? extRaw["io.github.jingyao1991.merchant-agent-protocol.reference"] : undefined;
  const agentRaw = isPlainObject(refRaw) ? refRaw.agent_signing_key : undefined;
  if ((extRaw !== undefined && !isPlainObject(extRaw)) ||
      (refRaw !== undefined && !isPlainObject(refRaw)) ||
      (agentRaw !== undefined && !isPlainObject(agentRaw))) {
    return { issue: invalid };
  }
  const extIssue = extensionsIssue(body.extensions);
  if (extIssue) return { issue: extIssue };
  const requesterIssue = closedKeysIssue(body.requester,
    ["type", "pseudonymous_id", "platform"], "requester");
  if (requesterIssue) return { issue: requesterIssue };
  const signatureIssue = closedKeysIssue(body.signature,
    ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (signatureIssue) return { issue: signatureIssue };
  const agentKey = isPlainObject(body.extensions)
    ? body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key
    : undefined;
  if (body.action === undefined || !isPlainObject(body.requester) ||
      typeof body.nonce !== "string" || typeof body.requested_at !== "string" ||
      !isPlainObject(agentKey) || !isPlainObject(body.signature)) {
    return { issue: required };
  }
  const approval = t.approvals.get(String(receipt.approval_id));
  const approver = approval?.approver;
  const approvalAgentKey =
    approval?.extensions?.["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key;
  const requester = body.requester;
  if (!approval || !isPlainObject(approver) || !isPlainObject(approvalAgentKey) ||
      body.action !== action ||
      requester.type !== approver.type ||
      requester.pseudonymous_id !== approver.pseudonymous_id ||
      requester.platform !== approver.platform ||
      !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
      typeof agentKey.public_key !== "string" ||
      agentKey.algorithm !== approvalAgentKey.algorithm ||
      agentKey.public_key !== approvalAgentKey.public_key ||
      (approvalAgentKey.key_id !== undefined && agentKey.key_id !== approvalAgentKey.key_id) ||
      body.signature.algorithm !== agentKey.algorithm ||
      body.signature.key_id !== agentKey.key_id ||
      typeof body.signature.value !== "string" ||
      body.nonce.length < 16 || body.nonce.length > 256 ||
      !verifyDoc(body, agentKey)) {
    return { issue: invalid };
  }
  if ((body.reason !== undefined && typeof body.reason !== "string") ||
      (body.description !== undefined &&
        (typeof body.description !== "string" || body.description.length > 4000))) {
    return { issue: problem(400, "validation", "invalid_receipt_request",
      "reason/description must be strings (description max 4000 chars).") };
  }
  const nonceKey = [requester.pseudonymous_id, requester.platform,
    agentKey.public_key, body.nonce].join("|");
  const seen = receiptRequestNonces.get(nonceKey);
  // Cycle 22: exact signed replay is idempotent for cancel AND
  // dispute (same action + receipt, already resolved) — the SDK
  // resends the cached signed body byte-identically on retry.
  const replay = alreadyCancelled && seen?.action === action &&
    seen.receipt_id === String(receipt.receipt_id);
  if (seen && !replay) {
    return { issue: problem(409, "consent", "nonce_replay",
      "Receipt-request nonce was already used; signed requests are single-use.") };
  }
  const requestedAt = Date.parse(body.requested_at);
  // A verified idempotent cancel replay returns the existing cancellation
  // and has no new effect, so its original requested_at may be stale.
  if (!replay && (Number.isNaN(requestedAt) || Math.abs(Date.now() - requestedAt) > 5 * 60_000)) {
    return { issue: invalid };
  }
  return { issue: null, nonceKey, replay };
}


/**
 * Validate an approval against its quote (schemas/approval.schema.json +
 * consent rules), per tenant. Returns the first problem found, or null.
 * Recording (nonce/id/quote binding) happens only after this passes, so a
 * rejected approval never burns the quote for the legitimate approver.
 */
function validateApproval(t, body, quote) {
  const price = quote.price;
  // Cycle 18: version first, so a 0.2 peer learns unsupported_version
  // (the negotiation signal), not unknown_critical_field for its new
  // fields. Signature object is closed: it is excluded from the signed
  // canonical form, so extras would be unsigned mutable terms.
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return versionIssue;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) return unknownCritical("approval", field);
  }
  const signatureIssue = closedKeysIssue(body.signature,
    ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (signatureIssue) return signatureIssue;
  const hashIssue = closedKeysIssue(body.commitment_hash,
    ["algorithm", "value"], "commitment_hash") ||
    closedKeysIssue(body.scope?.max_amount, ["amount_minor", "currency"], "scope.max_amount") ||
    closedKeysIssue(body.payment_authorization?.amount_cap,
      ["amount_minor", "currency"], "payment_authorization.amount_cap") ||
    closedKeysIssue(body.payment_authorization?.commitment_hash,
      ["algorithm", "value"], "payment_authorization.commitment_hash");
  if (hashIssue) return hashIssue;
  const extIssue = extensionsIssue(body.extensions);
  if (extIssue) return extIssue;
  const canonicalIssue = canonicalSafeIssue(body);
  if (canonicalIssue) return canonicalIssue;
  // Silent-commitment closure: a none quote is non-committing and can
  // never be approved (or executed); it is not a shortcut around consent.
  if (quote.approval_requirement === "none") {
    return problem(403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (t.approvals.has(body.approval_id) || (typeof body.nonce === "string" && t.approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  const priorApproval = t.approvals.get(t.approvalByQuote.get(quote.quote_id));
  if (priorApproval && Date.parse(priorApproval.expires_at) > Date.now() &&
      !t.invalidatedApprovals.has(String(priorApproval.approval_id))) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) return problem(400, "validation", "invalid_approver", "approver is required.");
  for (const field of Object.keys(approver)) {
    if (!["type", "pseudonymous_id", "platform"].includes(field)) {
      return unknownCritical("approver", field);
    }
  }
  if (!["user", "delegate"].includes(approver.type) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  const businessIssue = businessRefIssue(body.business, quote.business?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return businessIssue;
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(body.approved_at ?? "");
  const expiresAt = Date.parse(body.expires_at ?? "");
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
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(body.approval_method)) {
    return problem(403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  const scope = body.scope;
  const scopeIssue = closedKeysIssue(scope,
    ["max_amount", "data_fields_consented", "purpose"], "scope");
  if (scopeIssue) return scopeIssue;
  if (isPlainObject(scope) && scope.purpose !== undefined && typeof scope.purpose !== "string") {
    return problem(400, "validation", "invalid_scope", "scope.purpose must be a string.");
  }
  // Cap equality: canonical cap is quote.payment.amount_cap; it must be in
  // the price currency and cover the price, and scope.max_amount must
  // equal it exactly (amount and currency) — no broader consent than quoted.
  const cap = canonicalCap(quote);
  if (!cap || cap.currency !== price.currency || cap.amount_minor < price.amount_minor) {
    return problem(403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  const scopeCapIssue = isPlainObject(scope)
    ? closedKeysIssue(scope.max_amount, ["amount_minor", "currency"], "scope.max_amount")
    : null;
  if (scopeCapIssue) return scopeCapIssue;
  if (!isPlainObject(scope) || !moneyEqual(scope.max_amount, cap)) {
    return problem(403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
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
      if (!PAYMENT_FIELDS.has(field)) return unknownCritical("payment_authorization", field);
    }
    const token = payment.token_reference;
    if (typeof token !== "string" || !token || token.length > 256 || /^[0-9][0-9 -]{11,}[0-9]$/.test(token)) {
      return problem(403, "policy", "data_overcollection", "token_reference must be an opaque provider token, never a card/account number.");
    }
    // Cycle-17 R3: sandbox-token rules enforced by environment
    // (CORE-PROFILE): test accepts only tok_test_*/tok_sandbox_*,
    // production refuses them; arbitrary tokens are refused in test.
    const sandboxToken = SANDBOX_TOKEN_RE.test(token);
    if (IS_PRODUCTION && sandboxToken) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Sandbox payment tokens (tok_test_*/tok_sandbox_*) are refused in production environment.");
    }
    if (!IS_PRODUCTION && !sandboxToken) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Test environment accepts only sandbox payment tokens matching ^tok_(test|sandbox)_[A-Za-z0-9_-]+$; arbitrary tokens are refused.");
    }
    // status is a claim only: it must claim "authorized"; the business
    // records authoritative state (voided/captured) itself.
    // Cycle 22: purpose and rail are bound to THIS quote — a hold /
    // no_show_fee / subscription authorization, or a method the quote
    // never offered (invoice/escrow/bank), must not fund a capture.
    const expectedPurpose = quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    const offeredMethods = Array.isArray(quote.payment?.methods) ? quote.payment.methods : [];
    if (!PAYMENT_METHODS.has(payment.method) ||
        (paymentRequired && !offeredMethods.includes(payment.method)) ||
        payment.status !== "authorized" ||
        typeof payment.authorization_id !== "string" || !payment.authorization_id ||
        !hashesEqual(payment.commitment_hash, quote.commitment_hash)) {
      return problem(402, "payment", "payment_authorization_invalid",
        "Payment authorization must claim authorized status and be bound to the commitment hash.");
    }
    const capKeysIssue = closedKeysIssue(payment.amount_cap,
      ["amount_minor", "currency"], "payment_authorization.amount_cap");
    if (capKeysIssue) return capKeysIssue;
    if (!moneyEqual(payment.amount_cap, cap)) {
      return problem(402, "payment", "cap_mismatch",
        "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
    }
    const validUntil = Date.parse(payment.valid_until ?? "");
    if (!PAYMENT_PURPOSES.has(payment.purpose) || payment.purpose !== expectedPurpose ||
        Number.isNaN(validUntil) || validUntil <= now ||
        validUntil > expiresAt || validUntil > Date.parse(quote.expires_at)) {
      return problem(402, "payment", "payment_authorization_invalid",
        `payment_authorization.purpose must be ${expectedPurpose} for this quote and valid_until must be in the future, no later than the approval and quote expiries.`);
    }
    if (payment.quote_id !== undefined && payment.quote_id !== quote.quote_id) {
      return problem(402, "payment", "payment_authorization_invalid",
        "payment_authorization.quote_id must equal the quote_id when present.");
    }
    if (payment.business !== undefined) {
      const issue = businessRefIssue(payment.business,
        quote.business?.domain,
        "payment_authorization.business",
        problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.business.domain must equal the quote business domain when present."));
      if (issue) return issue;
    }
    if (payment.payer !== undefined) {
      const payerIssue = closedKeysIssue(payment.payer,
        ["pseudonymous_id", "platform"], "payment_authorization.payer");
      if (payerIssue) return payerIssue;
      if (!isPlainObject(payment.payer) ||
          payment.payer.pseudonymous_id !== approver.pseudonymous_id ||
          (payment.payer.platform !== undefined &&
            payment.payer.platform !== approver.platform)) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.payer must match the approver when present.");
      }
    }
    if (payment.mandate_ref !== undefined) {
      const mandateIssue = closedKeysIssue(payment.mandate_ref,
        ["type", "mandate_id", "mandate_hash"], "payment_authorization.mandate_ref");
      if (mandateIssue) return mandateIssue;
      const mandate = payment.mandate_ref;
      const mandateHashIssue = isPlainObject(mandate)
        ? closedKeysIssue(mandate.mandate_hash, ["algorithm", "value"],
            "payment_authorization.mandate_ref.mandate_hash")
        : null;
      if (mandateHashIssue) return mandateHashIssue;
      const mandateHash = isPlainObject(mandate) && isPlainObject(mandate.mandate_hash)
        ? mandate.mandate_hash : undefined;
      if (!isPlainObject(mandate) ||
          typeof mandate.type !== "string" || !mandate.type ||
          typeof mandate.mandate_id !== "string" || !mandate.mandate_id ||
          mandateHash?.algorithm !== "sha-256" ||
          typeof mandateHash.value !== "string" || !/^[a-f0-9]{64}$/.test(mandateHash.value)) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.mandate_ref must be {type, mandate_id, mandate_hash:{algorithm:'sha-256',value}} with non-empty string type/mandate_id.");
      }
    }
  }
  const signerIssue = signerAuthorityIssue(body, approver.platform, approvedAt);
  if (signerIssue) return signerIssue;
  const mandateProblem = mandateIssue(body, quote, approver, cap, consented);
  if (mandateProblem) return mandateProblem;
  // Standing-grant enforcement (when grant_id is named on either side)
  // plus voided-authorization reuse, which applies with or without one.
  return validateGrantForApproval(t, body, quote);
}

function requireAdmin(req, res) {
  if (!ADMIN_TOKEN) return true;
  const presented = req.headers["x-admin-token"];
  if (typeof presented === "string" &&
      timingSafeEqual(createHash("sha256").update(presented).digest(),
        createHash("sha256").update(ADMIN_TOKEN).digest())) return true;
  fail(res, 401, "consent", "admin_unauthorized", "x-admin-token header required for /admin/*.");
  return false;
}
function requireActiveTenant(res, domain, { revocationManagement = false } = {}) {
  const t = tenants.get(domain);
  if (!t) {
    fail(res, 404, "validation", "unknown_brand", `No onboarded brand for domain: ${domain}`);
    return null;
  }
  // Revocation management (cycle 22): token-authenticated grant
  // revoke/list/audit and subscription delete/list stay available on
  // a suspended tenant or one whose domain proof lapsed. Suspension
  // must stop transacting, never the user's ability to withdraw
  // consent — deliveries otherwise keep running with no off switch.
  // Create/renew/transact/discovery remain gated below.
  if (revocationManagement) return t;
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

// --- Cycle-4 versioning: signed instances + capability semantics hash -----
function protocolVersionIssue(body) {
  if (body.protocol_version !== undefined && body.protocol_version !== PROTOCOL_VERSION)
    return problem(400, "validation", "unsupported_version",
      `protocol_version ${String(body.protocol_version)} is not supported; this business speaks ${PROTOCOL_VERSION}.`);
  return null;
}
const CAPABILITY_SEMANTIC_FIELDS = [
  "capability_id", "version", "action_type", "business", "input_schema",
  "output_schema", "pricing", "commitment", "approval_requirement",
  "data_required", "idempotency", "scopes", "vertical_profiles",
  "error_codes", "deprecated", "deprecation_date",
];
function capabilityHash(capability) {
  const projection = Object.fromEntries(
    CAPABILITY_SEMANTIC_FIELDS.filter((k) => capability[k] !== undefined)
      .map((k) => [k, capability[k]]));
  return sha256Hash(projection);
}
function capabilityBinding(t, capabilityId) {
  const cap = capabilities(t).capabilities.find((c) => c.capability_id === capabilityId);
  return { capability_version: String(cap?.version ?? "1.0.0"),
    capability_hash: cap?.capability_hash ?? capabilityHash(cap ?? {}) };
}
function discoveryCapabilities(t) {
  return capabilities(t).capabilities.map((c) => ({
    capability_id: c.capability_id, version: c.version, capability_hash: c.capability_hash,
  }));
}

function discoveryDoc(t) {
  const origin = brandOrigin(t);
  return signDoc(t, {
    merchant_agent_protocol_version: PROTOCOL_VERSION,
    protocol_versions: [PROTOCOL_VERSION],
    environment: MERCHANT_AGENT_PROTOCOL_ENVIRONMENT,
    business: {
      legal_name: t.legal_name,
      display_name: t.name,
      domain: t.domain,
      service_areas: ["US"],
    },
    signing_keys: publicSigningKeys(t.keys, "discovery"),
    endpoints: {
      capabilities: `${origin}/merchant-agent-protocol/capabilities`,
      actions: `${origin}/merchant-agent-protocol/actions`,
      conversation: `${origin}/merchant-agent-protocol/actions/support`,
      events: `${origin}/merchant-agent-protocol/events`,
      webhooks: `${origin}/merchant-agent-protocol/events/subscriptions`,
      grants: `${origin}/merchant-agent-protocol/grants`,
      openapi: `${origin}/merchant-agent-protocol/openapi.json`,
    },
    capabilities: discoveryCapabilities(t),
    supported_action_types: ["search", "order", "cancel", "support"],
    vertical_profiles: t.vertical_profiles,
    conformance_level: "L4",
    policies: {
      data_use_url: `${origin}/privacy`,
      agent_conduct_url: `${origin}/agent-policy`,
      terms_url: `${origin}/terms`,
      retention_days: 365,
      event_retention_days: EVENT_RETENTION_DAYS,
      authenticated_reads: REQUIRE_AUTHENTICATED_READS,
      signer_authority_required: REQUIRE_SIGNER_AUTHORITY,
      rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
      abuse_policy: abusePolicyDeclaration(),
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
      { id: "orders.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "orders.create", change: "write", reversibility: "reversible_with_fee", personal_data: "contact" },
      { id: "orders.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
      { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
      { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "receipts.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      { id: "payments.authorize", change: "write", reversibility: "time_limited", personal_data: "sensitive" },
    ],
    extensions_supported: [{ id: "io.github.jingyao1991.merchant-agent-protocol.reference", version: "1", required: false }],
    graceful_gaps: t.graceful_gaps ?? {
      unsupported: [{ action: "in_person_services", reason: "Not offered via agents", alternative: `${origin}/` }],
      feedback_endpoint: `${origin}/merchant-agent-protocol/feedback`,
    },
    conversation_policy: {
      ai_disclosure_required: true, human_handoff_available: true,
      participant: { kind: "ai_agent", role: "business_agent", display_name: `${t.name} assistant`, disclosure: `AI assistant for ${t.name}` },
    },
    updated_at: new Date().toISOString(),
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.gateway": {
        hosted_by: GATEWAY_DOMAIN,
        // Public: status/method/dates only, never challenge_id/evidence (cycle 19).
        domain_control: { status: t.domain_control.status,
          ...(t.domain_control.method ? { method: t.domain_control.method } : {}),
          ...(t.domain_control.verified_at ? { verified_at: t.domain_control.verified_at } : {}),
          ...(t.domain_control.reverify_by ? { reverify_by: t.domain_control.reverify_by } : {}) },
        gateway_discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/merchant-agent-protocol.json`,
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
          "Hosted Merchant Agent Protocol: the gateway operates this endpoint under the brand's delegation. " +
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

function capabilityDefinitions(t) {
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
    rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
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
        commitment: { binding_quote: true, hold_duration_seconds: Math.round(QUOTE_TTL_MS / 1000), cancellation_policy: t.cancellation_policy },
        approval_requirement: "user_approval",
        data_required: DATA_REQUIRED_ORDER,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        error_codes: [
          "merchant-agent-protocol.validation.unknown_capability", "merchant-agent-protocol.validation.unknown_sku",
          "merchant-agent-protocol.capacity.insufficient_inventory", "merchant-agent-protocol.consent.commitment_hash_mismatch",
          "merchant-agent-protocol.payment.payment_authorization_invalid",
        ],
        extensions: {
          "io.github.jingyao1991.merchant-agent-protocol.reference": {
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
        error_codes: ["merchant-agent-protocol.validation.unknown_capability"],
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
        error_codes: ["merchant-agent-protocol.validation.unknown_receipt"],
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
        error_codes: ["merchant-agent-protocol.validation.unknown_receipt"],
      },
      {
        ...base("shop.support", "support", `Message ${t.name}`,
          "Support conversation with the brand's Merchant Agent Protocol; a human can join. Conversation never expands consent."),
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
        error_codes: ["merchant-agent-protocol.validation.invalid_message"],
      },
    ],
  };
}

function capabilities(t) {
  return { capabilities: capabilityDefinitions(t).capabilities
    .map((c) => ({ ...c, capability_hash: capabilityHash(c) })) };
}

/**
 * Live OpenAPI document from this tenant's actual capabilities(); base =
 * brand origin (canonical deployment), so paths stay /merchant-agent-protocol/... regardless
 * of the /brands/:domain routing prefix used to fetch it here. Tenant
 * isolation is structural: caps come only from capabilities(t).
 */
function openApiDoc(t) {
  const caps = capabilities(t).capabilities;
  const origin = brandOrigin(t);
  return buildOpenApi(null, caps, {
    base: origin,
    ep: { openapi: `${origin}/merchant-agent-protocol/openapi.json` },
    displayName: t.name,
    capHashes: new Map(caps.map((c) => [c.capability_id, c.capability_hash])),
  });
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
const DOMAIN_CHALLENGE_PREFIX = "merchant-agent-protocol-domain-verification";
const DOMAIN_PROOF_TTL_MS = 90 * 86400_000; // re-prove quarterly, like badges
const isDomainVerified = (t, now = Date.now()) =>
  t?.domain_control?.status === "verified" &&
  (!t.domain_control.reverify_by || Date.parse(t.domain_control.reverify_by) > now);
const domainChallengeHost = (domain) => `_merchant-agent-protocol-challenge.${domain}`;
const domainChallengeUrl = (domain) => `https://${domain}/.well-known/merchant-agent-protocol-challenge.txt`;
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
    // Time-bounded (cycle 22): a hanging resolver must not park the
    // verify request (and its admin rate-limit slot) indefinitely.
    const records = await withTimeout(resolveTxt(host), 5_000,
      `DNS TXT lookup for ${host} timed out`);
    return records.map((chunks) => chunks.join(""));
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    throw err;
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
  // Pinned fetch (cycle 22): DNS is resolved by the gateway, every
  // answer must be globally routable, and the socket is pinned to
  // exactly those addresses with SNI/cert verification against the
  // claimed domain. The previous check-then-fetch shape re-resolved
  // inside fetch(), so a rebinding domain could steer the proof
  // fetch to a private/metadata address after passing the check.
  // Redirects are returned, never followed: proof must be served by
  // the claimed domain itself.
  const res = await guardedFetch(url, {
    mode: "public",
    label: "well-known challenge",
    headers: { accept: "text/plain" },
    timeoutMs: 5_000,
    maxBytes: 16 * 1024,
    userAgent: `merchant-agent-protocol-gateway/${PROTOCOL_VERSION}`,
  }).catch((err) => {
    throw new Error(err?.code === "response_too_large"
      ? "well-known challenge body exceeds 16 KiB"
      : err?.code ? `${err.code}: ${err.message}` : err.message);
  });
  if (res.status !== 200) {
    throw new Error(`well-known challenge returned HTTP ${res.status}`);
  }
  return [res.body.toString("utf8")];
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
        if (/^merchant_agent_protocol_dcv_[A-Za-z0-9_-]+$/.test(trimmed)) candidates.push(trimmed);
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
  sweepState();
  if (domainChallenges.size >= MAX_DOMAIN_CHALLENGES) {
    return stateCapacityExceeded(res, "domain_challenges", MAX_DOMAIN_CHALLENGES);
  }
  const now = new Date();
  const token = `merchant_agent_protocol_dcv_${randomBytes(32).toString("base64url")}`;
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
  await readJson(req).catch((err) => { // body optional; drain if present
    if (err instanceof RequestError &&
        (err.code === "cross_origin_request" || err.code === "unsupported_content_type")) throw err;
    return {};
  });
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
  // webhook_url is validated asynchronously in handleOnboard (shape +
  // DNS answers, SSRF guard) so failures carry a stable
  // invalid_webhook_url code; it is re-checked before every delivery.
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
    discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/merchant-agent-protocol.json`,
    canonical_discovery_url: `${brandOrigin(t)}/.well-known/merchant-agent-protocol.json`,
    endpoints: {
      capabilities: `${brandOrigin(t)}/merchant-agent-protocol/capabilities`,
      actions: `${brandOrigin(t)}/merchant-agent-protocol/actions`,
      openapi: `${brandOrigin(t)}/merchant-agent-protocol/openapi.json`,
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
  if (body.webhook_url !== undefined && body.webhook_url !== null) {
    // SSRF guard at registration: https + public DNS answers in
    // production. Runs before the domain-control challenge is consumed,
    // so a rejected webhook_url does not burn the brand's proof.
    try {
      const validated = await validateOutboundUrl(
        String(body.webhook_url), outboundOptions("webhook_url"));
      body.webhook_url = validated.url.href; // normalized form is stored
    } catch (err) {
      return fail(res, 400, "validation", "invalid_webhook_url",
        "webhook_url failed outbound-callback validation.",
        [{ field: "webhook_url", code: err.code ?? "invalid_url", issue: err.message }]);
    }
  }
  // Re-check after the webhook-validation await (cycle 22): a
  // concurrent onboarding of the same domain may have registered
  // while DNS was resolving. Without this, both persisted
  // tenant_onboarded records (restart then failed on the duplicate)
  // and the second silently overwrote the first tenant + keys. From
  // here to tenants.set there is no await, so check-and-register is
  // atomic within the event loop.
  if (tenants.has(domain)) {
    return fail(res, 409, "validation", "brand_already_onboarded", `${domain} is already onboarded on this gateway.`);
  }
  sweepState();
  if (tenants.size >= MAX_TENANTS) {
    return stateCapacityExceeded(res, "tenants", MAX_TENANTS);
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
      `Point https://${t.domain}/.well-known/merchant-agent-protocol.json and https://${t.domain}/merchant-agent-protocol/* at this gateway (CNAME/reverse proxy), or link agents to the gateway discovery_url.`,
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
        discovery_url: `${GATEWAY_ORIGIN}/brands/${t.domain}/.well-known/merchant-agent-protocol.json`,
        canonical_discovery_url: `${brandOrigin(t)}/.well-known/merchant-agent-protocol.json`,
        capabilities: caps.map((c) => ({ capability_id: c.capability_id, action_type: c.action_type, title: c.title })),
        hosted_by: GATEWAY_DOMAIN,
        // Public listing: status/method/dates only — never challenge_id
        // or verification evidence (cycle-18 privacy, #13).
        domain_control: {
          status: t.domain_control.status,
          ...(t.domain_control.method ? { method: t.domain_control.method } : {}),
          ...(t.domain_control.verified_at ? { verified_at: t.domain_control.verified_at } : {}),
          ...(t.domain_control.reverify_by ? { reverify_by: t.domain_control.reverify_by } : {}),
        },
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

// ------------------------------------------------------------- Merchant Agent Protocol actions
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
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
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
  const quoteVersionIssue = protocolVersionIssue(body);
  if (quoteVersionIssue) return fail(res, quoteVersionIssue.status, quoteVersionIssue.category, quoteVersionIssue.code, quoteVersionIssue.message);
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const params = body.parameters ?? {};
  const quoteCanonicalIssue = canonicalSafeIssue(params);
  if (quoteCanonicalIssue) return fail(res, quoteCanonicalIssue.status, quoteCanonicalIssue.category, quoteCanonicalIssue.code, quoteCanonicalIssue.message);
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
  // Object.hasOwn: inherited names ("constructor", "toString", "__proto__")
  // are not shipping methods — a bare lookup would find them defined.
  if (params.shipping_method !== undefined &&
      !(typeof params.shipping_method === "string" && Object.hasOwn(t.shipping_minor, params.shipping_method))) {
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
  const tier = quoteRequestTier(body, "product.order", params, t.domain);
  if (tier.error) return fail(res, tier.error.status, tier.error.category, tier.error.code, tier.error.message);
  for (const { sku, quantity } of items) {
    const available = availableUnits(t, t.bySku.get(sku));
    if (quantity > available) {
      return fail(res, 409, "capacity", "insufficient_inventory",
        available === 0 ? `${t.bySku.get(sku).name} is sold out.` : `Only ${available} × ${t.bySku.get(sku).name} available; ${quantity} requested.`,
        [{ field: "parameters.items", issue: `insufficient inventory for ${sku}` }],
        { sku, requested: quantity, available });
    }
  }
  // Cycle-4 quote-hold farming caps (live holds per IP + per tenant + total).
  sweepState();
  const ip = clientIpBucket(req);
  // Weighted units, not quote counts (cycle 20).
  let liveQuotes = 0, liveUnsignedQuotes = 0, liveQuotesForIp = 0, liveUnsignedForIp = 0, liveForAgent = 0;
  const sourceIps = new Set();
  for (const q of t.quotes.values()) {
    if (q.executed || Date.parse(q.expires_at) <= Date.now()) continue;
    const w = storedQuoteWeight(q, t.bySku);
    liveQuotes += w;
    const ownerIp = quoteOwnerIp.get(`${t.domain}:${q.quote_id}`);
    const ownerAgent = quoteOwnerAgent.get(`${t.domain}:${q.quote_id}`);
    if (ownerIp) sourceIps.add(ownerIp);
    if (!ownerAgent) liveUnsignedQuotes += w;
    if (ownerIp === ip) {
      liveQuotesForIp += w;
      if (!ownerAgent) liveUnsignedForIp += w;
    }
    if (tier.agentKeyHash && ownerAgent === tier.agentKeyHash) liveForAgent += w;
  }
  const holdWeight = quoteHoldWeight({
    units: items.reduce((sum, i) => sum + i.quantity, 0),
    amountMinor: items.reduce((sum, i) => sum + t.bySku.get(i.sku).price_minor * i.quantity, 0) });
  const holdTerms = abuseHoldTerms({ tier: tier.tier, weight: holdWeight, liveQuotes, liveUnsignedQuotes,
    liveQuotesForIp, liveUnsignedForIp, liveForAgent,
    distinctSourceIps: sourceIps.size, globalCap: MAX_LIVE_QUOTES });
  if (holdTerms.denial) {
    return stateCapacityExceeded(res, holdTerms.denial.resource, holdTerms.denial.limit,
      { tier: tier.tier, contention: holdTerms.contention, hold_weight: holdTerms.weight,
        ...(tier.tier === "unsigned"
          ? { hint: "Unsigned quote requests have a smaller hold budget; sign the quote request (agent_signing_key + quote_request, see discovery policies.abuse_policy) for the signed tier." }
          : {}) });
  }
  if (t.quotes.size >= STATE_CAPS.quotes) {
    return stateCapacityExceeded(res, "quotes", STATE_CAPS.quotes);
  }
  const shippingRegion = String(params.shipping_region ?? "CA").toUpperCase();
  const shippingMethod = typeof params.shipping_method === "string" && Object.hasOwn(t.shipping_minor, params.shipping_method)
    ? params.shipping_method : "standard";
  const paymentPlan = params.payment_plan === "deposit" ? "deposit" : "full";

  const lineItems = items.map(({ sku, quantity }) => {
    const p = t.bySku.get(sku);
    return { description: p.name, quantity, unit_amount: money(p.price_minor, t.currency), amount: money(p.price_minor * quantity, t.currency) };
  });
  const subtotal = lineItems.reduce((sum, li) => sum + li.amount.amount_minor, 0);
  const shipping = shippingMethod === "standard" && subtotal >= t.free_shipping_threshold_minor
    ? 0
    : t.shipping_minor[shippingMethod];
  const taxBps = Object.hasOwn(TAX_BPS, shippingRegion) ? TAX_BPS[shippingRegion] : DEFAULT_TAX_BPS;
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
    protocol_version: PROTOCOL_VERSION,
    quote_id: randomUUID(),
    capability_id: "product.order",
    ...capabilityBinding(t, "product.order"),
    business: businessRef(t),
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + holdTerms.ttlMs).toISOString(),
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
    hold: { hold_id: `hold_${randomUUID()}`, expires_at: new Date(now + holdTerms.ttlMs).toISOString() },
    data_required: DATA_REQUIRED_ORDER,
    payment: {
      required: true,
      methods: ["card_wallet", "card"],
      amount_cap: money(total, t.currency),
      timing: paymentPlan === "deposit" ? "deposit_then_balance" : "on_execute",
      amount_due_on_execute: money(depositDue, t.currency),
      balance_due_on_fulfillment: money(total - depositDue, t.currency),
    },
    approval_requirement: "user_approval",
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.gateway": {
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
    ...(tier.agentKeyHash ? { owner_agent_key_hash: tier.agentKeyHash } : {}),
  });
  t.quotes.set(signed.quote_id, signed);
  quoteOwnerIp.set(`${t.domain}:${signed.quote_id}`, ip);
  if (tier.agentKeyHash) quoteOwnerAgent.set(`${t.domain}:${signed.quote_id}`, tier.agentKeyHash);
  send(res, 200, signed);
}

async function handleApprove(t, req, res) {
  const body = await readJson(req);
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  if (Date.parse(quote.expires_at) < Date.now()) {
    emitQuoteExpired(t, quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  if (body.capability_id !== "product.order") {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Schema + consent validation (hash binding, replay, expiry, scope,
  // data minimization, payment binding). Nothing is recorded on failure.
  const issue = validateApproval(t, body, quote);
  if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
  const agentKey = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]?.agent_signing_key ?? {})
    : {};
  if (
    !SIGNING_ALGORITHMS.includes(agentKey.algorithm) ||
    typeof agentKey.public_key !== "string" ||
    body.signature?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  if (agentRateLimited(req, res, agentKey.public_key)) return;
  sweepState();
  if (t.approvals.size >= STATE_CAPS.approvals) {
    return stateCapacityExceeded(res, "approvals", STATE_CAPS.approvals);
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
  // Cycle 18: execute is commitment-class. Version first, then a
  // closed envelope — unknown price/timing fields (tip, partial
  // capture) are refused, never silently dropped, and a refused
  // execute consumes neither approval nor idempotency key.
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  for (const field of Object.keys(body)) {
    if (!["quote_id", "approval_id", "idempotency_key", "protocol_version"].includes(field)) {
      return fail(res, 400, "validation", "unknown_critical_field",
        `Unknown critical field: execute.${field}; execute unknowns are refused, not ignored.`);
    }
  }
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  // Cycle 21: under authenticated reads, execute (fresh and idempotent
  // replay alike) requires the signed owner proof; quote+approval UUID
  // possession must neither trigger the commitment nor disclose the
  // replayed receipt. Checked before replay/existence disclosure.
  if (REQUIRE_AUTHENTICATED_READS) {
    const proofApproval = t.approvals.get(String(body.approval_id));
    const proofIssue = signedOwnerProofIssue(req, { action: "execute",
      fields: { quote_id: String(body.quote_id), approval_id: String(body.approval_id),
        idempotency_key: idempotencyKey },
      approval: proofApproval && proofApproval.quote_id === String(body.quote_id)
        ? proofApproval : undefined,
      reuseFingerprint: sha256Hash({ action: "execute", quote_id: String(body.quote_id),
        approval_id: String(body.approval_id), idempotency_key: idempotencyKey }).value });
    if (proofIssue) return fail(res, proofIssue.status, proofIssue.category, proofIssue.code, proofIssue.message);
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const replayQuote = t.quotes.get(String(body.quote_id));
  const replayApproval = t.approvals.get(String(body.approval_id));
  const scopedKey = replayQuote && replayApproval && replayApproval.quote_id === replayQuote.quote_id
    ? scopedIdempotencyKey(replayApproval, replayQuote.capability_id, idempotencyKey) : null;
  const prior = scopedKey ? t.idempotency.get(scopedKey) : undefined;
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    return send(res, 200, t.receipts.get(prior.receipt_id));
  }
  const quote = t.quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found for this brand.");
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  // An approval invalidated by a grant revocation can never execute; say
  // so plainly before consumed/expiry checks (idempotent replay of an
  // already-executed approval returned its receipt above). This matters
  // when a fresh approval later executed the same quote: the invalidated
  // approval's verdict is still approval_invalidated, not already_used.
  const earlyApproval = t.approvals.get(String(body.approval_id));
  if (earlyApproval && earlyApproval.quote_id === quote.quote_id &&
      t.invalidatedApprovals.has(String(earlyApproval.approval_id))) {
    return fail(res, 403, "consent", "approval_invalidated",
      "This approval was invalidated by a grant revocation and can no longer execute.");
  }
  // Single-use enforcement: executed quote / consumed approval can never
  // execute again, even after cancellation restocks the inventory.
  if (quote.executed || t.consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(quote.expires_at) < Date.now()) {
    emitQuoteExpired(t, quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = t.approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  // Grant re-check at execute: revocation invalidates pending bound
  // approvals and voids their payment authorizations; expiry between
  // approve and execute also stops execution. (Idempotent replay of an
  // already-executed order returned above, before any of this.)
  if (t.invalidatedApprovals.has(String(approval.approval_id))) {
    return fail(res, 403, "consent", "approval_invalidated",
      "This approval was invalidated by a grant revocation and can no longer execute.");
  }
  sweepState();
  if (t.receipts.size >= STATE_CAPS.receipts) {
    return stateCapacityExceeded(res, "receipts", STATE_CAPS.receipts);
  }
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(approval.approval_method)) {
    return fail(res, 403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  const boundGrantId = approvalGrantId(approval);
  if (boundGrantId) {
    // Full grant re-check at execute (active, identity, key, scopes, data
    // fields, effective cap vs remaining excluding this approval's own
    // reservation): consent may have been revoked/exhausted since approval.
    const issue = validateGrantForApproval(t, approval, quote, String(approval.approval_id));
    if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
  }
  if (approval.payment_authorization?.authorization_id &&
      t.voidedPaymentAuthorizations.has(String(approval.payment_authorization.authorization_id))) {
    return fail(res, 402, "payment", "payment_authorization_voided",
      "This payment authorization was voided by a grant revocation.");
  }
  const payment = approval.payment_authorization ?? {};
  // Cap equality re-checked at execute (legacy/crafted approvals included):
  // canonical cap = quote payment amount_cap; scope and payment caps must
  // equal it exactly, and the approval must name this business.
  const cap = canonicalCap(quote);
  if (!cap || cap.currency !== quote.price.currency || cap.amount_minor < quote.price.amount_minor) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  const businessIssue = businessRefIssue(approval.business, quote.business?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return fail(res, businessIssue.status, businessIssue.category, businessIssue.code, businessIssue.message);
  if (!moneyEqual(approval.scope?.max_amount, cap)) {
    return fail(res, 403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const expectedPurpose = quote.payment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
  const offeredMethods = Array.isArray(quote.payment?.methods) ? quote.payment.methods : [];
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
      payment.status !== "authorized" ||
      !PAYMENT_PURPOSES.has(payment.purpose) || payment.purpose !== expectedPurpose ||
      (quote.payment?.required === true && !offeredMethods.includes(payment.method)) ||
      !(Date.parse(payment.valid_until ?? "") > Date.now()) ||
      Date.parse(payment.valid_until ?? "") > Date.parse(approval.expires_at) ||
      Date.parse(payment.valid_until ?? "") > Date.parse(quote.expires_at)) {
    return fail(res, 402, "payment", "payment_authorization_invalid",
      "Payment authorization must claim authorized status, be bound to the commitment hash, and carry a valid purpose/valid_until.");
  }
  if (!moneyEqual(payment.amount_cap, cap)) {
    return fail(res, 402, "payment", "cap_mismatch",
      "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
  }
  // Stage every mutation; nothing in t changes until the execution record
  // (receipt/order/idempotency/events/order counter/inventory/webhook
  // entry) is durably appended below.
  const ext = quote.extensions["io.github.jingyao1991.merchant-agent-protocol.gateway"];
  // Charge from core structured terms (cycle 18); the extension copy
  // is descriptive. Legacy persisted quotes without the core field
  // fall back to the extension value they were issued with.
  const charged = quote.payment.amount_due_on_execute ?? ext.amount_due_on_execute;
  if (!isMoney(charged) || charged.currency !== cap.currency ||
      charged.amount_minor > cap.amount_minor) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Quote payment.amount_due_on_execute must be money within the amount_cap.");
  }
  const receiptId = randomUUID();
  const prefix = t.name.replace(/[^A-Za-z]/g, "").slice(0, 2).toUpperCase() || "GW";
  const orderCounter = t.orderCounter + 1;
  const orderReference = `${prefix}-${orderCounter.toString().padStart(4, "0")}-${randomUUID().slice(0, 4).toUpperCase()}`;
  const executedAt = new Date();
  const estimatedShipDate = new Date(executedAt.getTime() + 2 * 86400_000).toISOString().slice(0, 10);
  const receipt = signDoc(t, {
    protocol_version: PROTOCOL_VERSION,
    receipt_id: receiptId,
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    ...(typeof payment.authorization_id === "string" && payment.authorization_id
      ? { payment_authorization_id: payment.authorization_id } : {}),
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
      route_url: `${brandOrigin(t)}/merchant-agent-protocol/actions/dispute`,
    },
    support: { url: `${brandOrigin(t)}/support`, email: t.support_email },
  });
  const order = { status: "processing", items: quote.parameters.items, estimated_ship_date: estimatedShipDate };
  const events = buildEvents(t, receiptId, [
    ["quote.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { price: quote.price }],
    ["approval.recorded", { quote_id: quote.quote_id, receipt_id: receiptId }, { approval_id: approval.approval_id }],
    ["execution.completed", { quote_id: quote.quote_id, receipt_id: receiptId }, { status: "processing", order_reference: orderReference }],
    ["payment.captured", { quote_id: quote.quote_id, receipt_id: receiptId }, { amount: charged, payment_ref: String(payment.authorization_id ?? "") }],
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
    receipt, order,
    idempotency_key: scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
    payload_hash: payloadHash,
    order_counter: orderCounter, inventory, events, webhook_entry: webhookEntry,
  });
  // Durable: now apply in memory, start webhook delivery, respond.
  for (const { sku, quantity } of quote.parameters.items) t.bySku.get(sku).inventory -= quantity;
  quote.executed = true;
  t.consumedApprovals.add(String(approval.approval_id));
  t.orderCounter = orderCounter;
  t.receipts.set(receiptId, receipt);
  t.orders.set(receiptId, order);
  t.idempotency.set(scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
    { payload_hash: payloadHash, receipt_id: receiptId });
  applyEvents(t, receiptId, events);
  t.webhookLog.push(webhookEntry);
  startOrderWebhookDelivery(t, webhookEntry);
  enqueueEventSubscriptionDeliveries(t, events); // PA subs; never blocks/fails execute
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
  const existing = receipt ? t.cancellations.get(receipt.receipt_id) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy receipt).
  const ownership = receiptOwnershipIssue(t, body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "cancel", !!existing);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt || !t.orders.has(String(body.receipt_id))) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  }
  if (existing) {
    if (ownership.nonceKey) {
      (t.receiptRequestNonces ??= new Map()).set(ownership.nonceKey,
        { action: "cancel", receipt_id: String(receipt.receipt_id) });
    }
    return send(res, 200, existing);
  }
  const order = t.orders.get(receipt.receipt_id);
  // Stage restock/status change until the cancellation record is durable.
  const executedAt = new Date();
  const cancelApproval = t.approvals.get(String(receipt.approval_id));
  const cancelPaymentAuthId =
    typeof cancelApproval?.payment_authorization?.authorization_id === "string"
      ? cancelApproval.payment_authorization.authorization_id
      : (typeof receipt.payment_authorization_id === "string" ? receipt.payment_authorization_id : undefined);
  const cancellation = signDoc(t, {
    protocol_version: PROTOCOL_VERSION,
    receipt_id: randomUUID(),
    quote_id: receipt.quote_id,
    approval_id: receipt.approval_id,
    ...(cancelPaymentAuthId ? { payment_authorization_id: cancelPaymentAuthId } : {}),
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
      route_url: `${brandOrigin(t)}/merchant-agent-protocol/actions/dispute`,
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
  if (ownership.nonceKey) {
    (t.receiptRequestNonces ??= new Map()).set(ownership.nonceKey,
      { action: "cancel", receipt_id: String(receipt.receipt_id) });
  }
  applyEvents(t, receipt.receipt_id, events);
  t.webhookLog.push(webhookEntry);
  startOrderWebhookDelivery(t, webhookEntry);
  enqueueEventSubscriptionDeliveries(t, events); // PA subs; never blocks/fails cancel
  send(res, 201, cancellation);
}

const DISPUTE_REASONS = new Set(["not_as_quoted", "not_fulfilled", "charged_incorrectly", "cancellation_refused", "data_misuse", "unauthorized", "other"]);
async function handleDispute(t, req, res) {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = t.receipts.get(String(body.receipt_id));
  const disputeKey = String(body.idempotency_key ?? `dispute_${String(body.receipt_id)}`);
  const existingDispute = receipt ? (t.disputes ??= new Map()).get(String(receipt.receipt_id)) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy receipt).
  const ownership = receiptOwnershipIssue(t, body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "dispute",
    !!existingDispute && existingDispute.idempotency_key === disputeKey);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.");
  const quote = t.quotes.get(String(receipt.quote_id));
  const approval = t.approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  if (ownership.nonceKey) {
    (t.receiptRequestNonces ??= new Map()).set(ownership.nonceKey,
      { action: "dispute", receipt_id: String(receipt.receipt_id) });
  }
  if (existingDispute) {
    if (existingDispute.idempotency_key === disputeKey) return send(res, 200, existingDispute.bundle);
    return fail(res, 409, "validation", "dispute_already_open",
      "A dispute is already open for this receipt; a second dispute (new idempotency_key) is refused.");
  }
  const { executed: _held, ...quoteEvidence } = quote;
  const discovery = discoveryDoc(t);
  const refundedMinor = t.cancellations.get(String(receipt.receipt_id))
    ?.outcome?.details?.refund?.amount_minor ?? 0;
  const claimAmount = { amount_minor: Math.max(0,
    receipt.amount_charged.amount_minor - refundedMinor),
    currency: receipt.amount_charged.currency };
  const bundle = {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason: DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other",
    description: String(body.description ?? "Dispute opened."),
    receipt_id: receipt.receipt_id,
    claim_amount: claimAmount,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        merchant_agent_protocol_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${brandOrigin(t)}/.well-known/merchant-agent-protocol.json`,
      },
      quote: quoteEvidence,
      approval,
      receipt,
      ...(isPlainObject(approval.payment_authorization)
        ? { payment_authorization: approval.payment_authorization } : {}),
      lifecycle_events: t.eventsByReceipt.get(receipt.receipt_id) ?? [],
      payment_references: [String(receipt.references?.payment_reference ?? "")].filter(Boolean),
    },
  };
  (t.disputes ??= new Map()).set(String(receipt.receipt_id), { idempotency_key: disputeKey, bundle });
  send(res, 201, bundle);
}

async function handleSupport(t, req, res) {
  const body = await readJson(req);
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message must be at most 4000 characters.");
  if (!message) return fail(res, 400, "validation", "invalid_message", "message is required.");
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
      // Cycle-18 privacy: unauthenticated support must not confirm a
      // receipt exists or disclose order status/ship date.
      (body.receipt_id
        ? "For order status, use the authenticated receipt/status read for that receipt. "
        : "") +
      "The brand's Merchant Agent Protocol has your message; a human can join this thread. " +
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
<title>${escapeHtml(t.name)} — hosted on the Merchant Agent Protocol gateway</title></head><body>
<h1>${escapeHtml(t.name)}</h1>
<p>Independent brand, own domain (<code>${escapeHtml(t.domain)}</code>), Merchant Agent Protocol hosted by
<code>${escapeHtml(GATEWAY_DOMAIN)}</code> under delegation. Humans shop here; personal agents
discover <a href="/brands/${escapeHtml(t.domain)}/.well-known/merchant-agent-protocol.json">/.well-known/merchant-agent-protocol.json</a>
and transact via the Merchant Agent Protocol — no marketplace in between.</p>
<ul>\n${items}\n</ul>
</body></html>`;
}

// ------------------------------------------------------------------ routes
// --- Cycle-4 state eviction ----------------------------------------------
// TTL sweep over every unbounded map (per tenant + gateway-global).
// Invariants (same as reference/seller): live commitments never evict;
// receipts/idempotency retained RECEIPT_RETENTION_MS then go together;
// nonces die with their record only after replay usefulness ends;
// terminal deliveries/webhook entries past event retention go, pending
// never; domain challenges evict once expired/consumed past retention.
// Tenants themselves are never evicted (cap refuses new onboarding).
// In-memory only; JSONL bounded by MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES, replay re-sweeps,
// and cycle-5 snapshot compaction folds the swept state into the next
// snapshot (per-tenant eventSequence is carried explicitly).
let lastSweepAt = 0;
/**
 * quote.expired (EVENTS §3): a quote that lapses unexecuted emits exactly
 * once — by the expiry sweep or on first approve/execute touch after
 * expires_at, whichever comes first. The persisted quote_expired record
 * (and its in-memory eventsByQuote entry) is the emitted marker, so a
 * restart never re-emits and a quote that lapses while the gateway is
 * down is emitted once by the startup sweep. occurred_at is the lapse
 * instant. A failed append emits nothing and is retried on the next
 * sweep; it never fails the touching request.
 */
function emitQuoteExpired(t, quote) {
  if (!quote || quote.executed || t.eventsByQuote.has(quote.quote_id)) return false;
  if (!(Date.parse(quote.expires_at) <= Date.now())) return false;
  const event = buildSubjectEvent(t, "quote.expired",
    { quote_id: quote.quote_id, capability_id: quote.capability_id },
    { quote_id: quote.quote_id, expired_at: quote.expires_at },
    [], t.eventSequence, quote.expires_at);
  try {
    persistState({
      type: "quote_expired", domain: t.domain,
      recorded_at: new Date().toISOString(), quote_id: quote.quote_id, event,
    });
  } catch (err) {
    console.error(`[gateway] WARNING: failed to persist quote.expired for ${t.domain}/${quote.quote_id}: ${err.message}`);
    return false;
  }
  commitSubjectEvents(t, t.eventsByQuote, quote.quote_id, [event]);
  enqueueEventSubscriptionDeliveries(t, [event]);
  return true;
}
function emitExpiredQuotes(t, now = Date.now()) {
  for (const quote of t.quotes.values()) {
    if (!quote.executed && Date.parse(quote.expires_at) <= now) emitQuoteExpired(t, quote);
  }
}
function sweepTenantState(t, now) {
  emitExpiredQuotes(t, now); // before any quote eviction below
  for (const [receiptId, receipt] of t.receipts) {
    const issuedMs = Date.parse(String(receipt.issued_at ?? receipt.executed_at ?? ""));
    if (!Number.isFinite(issuedMs) || now - issuedMs <= RECEIPT_RETENTION_MS) continue;
    t.receipts.delete(receiptId);
    t.orders.delete(receiptId);
    t.cancellations.delete(receiptId);
    t.eventsByReceipt.delete(receiptId);
    for (const [key, entry] of t.idempotency) {
      if (entry.receipt_id === receiptId) t.idempotency.delete(key);
    }
  }
  const receiptApprovalIds = new Set(
    [...t.receipts.values()].map((r) => String(r.approval_id)));
  for (const [approvalId, approval] of t.approvals) {
    const expiresMs = Date.parse(String(approval.expires_at));
    const consumed = t.consumedApprovals.has(approvalId);
    const receiptGone = consumed && !receiptApprovalIds.has(approvalId);
    if (!receiptGone && (consumed || !Number.isFinite(expiresMs) ||
        now - expiresMs <= APPROVAL_RETENTION_MS)) continue;
    t.approvals.delete(approvalId);
    t.approvalNonces.delete(String(approval.nonce));
    if (t.approvalByQuote.get(String(approval.quote_id)) === approvalId) {
      t.approvalByQuote.delete(String(approval.quote_id));
    }
    t.consumedApprovals.delete(approvalId);
    t.invalidatedApprovals.delete(approvalId);
    const payment = isPlainObject(approval.payment_authorization)
      ? approval.payment_authorization : undefined;
    if (typeof payment?.authorization_id === "string") {
      t.voidedPaymentAuthorizations.delete(payment.authorization_id);
    }
  }
  for (const [quoteId, quote] of t.quotes) {
    const expiresMs = Date.parse(String(quote.expires_at));
    if (!Number.isFinite(expiresMs) || now - expiresMs <= QUOTE_RETENTION_MS) continue;
    if (t.approvalByQuote.has(quoteId)) continue;
    t.quotes.delete(quoteId);
    quoteOwnerIp.delete(`${t.domain}:${quoteId}`);
    if (!t.eventsByQuote.has(quoteId)) quoteOwnerAgent.delete(`${t.domain}:${quoteId}`); // cycle 21
  }
  for (const [subId, sub] of t.subscriptions) {
    const expired = Date.parse(sub.expires_at) <= now;
    const terminal = sub.status === "deleted" || sub.status === "challenge_failed" || expired;
    if (!terminal) continue;
    const sinceMs = sub.status === "active" || sub.status === "pending"
      ? Date.parse(sub.expires_at)
      : Date.parse(sub.deleted_at ?? sub.challenge_failed_at ?? sub.created_at);
    if (!Number.isFinite(sinceMs) || now - sinceMs <= SUBSCRIPTION_RETENTION_MS) continue;
    t.subscriptions.delete(subId);
    cancelSubscriptionDeliveryTimers(t, subId);
    for (const [key, entry] of t.deliveries) {
      if (entry.subscription_id === subId && entry.status !== "pending") {
        t.deliveries.delete(key);
      }
    }
  }
  if (EVENT_RETENTION_MS > 0) {
    for (const [key, entry] of t.deliveries) {
      if (entry.status === "pending") continue;
      const updatedMs = Date.parse(entry.delivered_at ?? entry.dead_lettered_at ??
        entry.last_attempt_at ?? entry.created_at);
      if (Number.isFinite(updatedMs) && now - updatedMs > EVENT_RETENTION_MS) {
        t.deliveries.delete(key);
      }
    }
    // Brand webhook log: terminal/logged entries past retention go;
    // pending (awaiting retry/redrive) never.
    t.webhookLog = t.webhookLog.filter((entry) => {
      if (entry.status === "pending") return true;
      const atMs = Date.parse(entry.occurred_at);
      return !Number.isFinite(atMs) || now - atMs <= EVENT_RETENTION_MS;
    });
    // Quote/subscription/business-subject events past retention, once
    // their subject record is gone or terminal.
    for (const [quoteId, events] of t.eventsByQuote) {
      const quote = t.quotes.get(quoteId);
      if (quote && !quote.executed) continue;
      if (events.every((e) => now - Date.parse(e.occurred_at) > EVENT_RETENTION_MS)) {
        t.eventsByQuote.delete(quoteId);
        if (!t.quotes.has(quoteId)) quoteOwnerAgent.delete(`${t.domain}:${quoteId}`);
      }
    }
    for (const [subId, events] of t.eventsBySubscription) {
      const sub = t.subscriptions.get(subId);
      if (sub && sub.status !== "deleted") continue;
      if (events.every((e) => now - Date.parse(e.occurred_at) > EVENT_RETENTION_MS)) {
        t.eventsBySubscription.delete(subId);
      }
    }
    t.businessEvents = t.businessEvents.filter(
      (e) => now - Date.parse(e.occurred_at) <= EVENT_RETENTION_MS);
  }
  for (const [grantId, grant] of t.grants) {
    const terminalMs = grant.status === "revoked"
      ? Date.parse(String(grant.revoked_at ?? grant.expires_at))
      : Date.parse(grant.expires_at);
    if (grant.status === "active" && Date.parse(grant.expires_at) > now) continue;
    if (!Number.isFinite(terminalMs) || now - terminalMs <= GRANT_RETENTION_MS) continue;
    t.grants.delete(grantId);
    t.grantEvents.delete(grantId);
  }
}
function sweepState(force = false) {
  const now = Date.now();
  if (!force && now - lastSweepAt < 250) return;
  lastSweepAt = now;
  for (const limiter of ALL_LIMITERS) limiter.prune();
  webhookEndpointLimiter.prune();
  webhookTenantLimiter.prune();
  subscriptionEndpointLimiter.prune();
  for (const [nonceKey, seen] of receiptReadNonces) {
    const at = isPlainObject(seen) ? seen.at : seen;
    if (typeof at !== "number" || now - at > 10 * 60_000) receiptReadNonces.delete(nonceKey);
  }
  for (const [challengeId, challenge] of domainChallenges) {
    const expiresMs = Date.parse(challenge.expires_at);
    const terminal = challenge.status === "consumed" ||
      (Number.isFinite(expiresMs) && expiresMs <= now);
    if (!terminal) continue;
    const sinceMs = Date.parse(challenge.consumed_at ?? challenge.expires_at);
    if (Number.isFinite(sinceMs) && now - sinceMs > SUBSCRIPTION_RETENTION_MS) {
      domainChallenges.delete(challengeId);
    }
  }
  for (const t of tenants.values()) sweepTenantState(t, now);
  for (const key of quoteOwnerIp.keys()) {
    const sep = key.indexOf(":");
    const t = tenants.get(key.slice(0, sep));
    const quote = t?.quotes.get(key.slice(sep + 1));
    if (!quote || quote.executed || Date.parse(quote.expires_at) <= now) {
      quoteOwnerIp.delete(key); // owner-agent binding retained (cycle 21)
    }
  }
}
if (STATE_SWEEP_INTERVAL_MS > 0) {
  const sweepTimer = setInterval(() => {
    try { sweepState(true); } catch (err) {
      console.error(`[gateway] state sweep failed: ${err.message}`);
    }
  }, STATE_SWEEP_INTERVAL_MS);
  sweepTimer.unref?.();
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  void (async () => {
    try {
      if (inboundRateLimited(req, res, path)) return;
      if (req.method === "GET" && path === "/health") {
        return send(res, 200, { ok: true, brands: tenants.size, mode: DEV_MODE ? "development" : "production" });
      }
      if (req.method === "GET" && path === "/") {
        return send(res, 200, {
          gateway: GATEWAY_DOMAIN,
          protocol: "merchant-agent-protocol",
          merchant_agent_protocol_version: PROTOCOL_VERSION,
          description: "Hosted merchant-agent-protocol gateway: brands onboard once, personal agents discover and transact via Merchant Agent Protocol.",
          mode: DEV_MODE ? "development" : "production",
          domain_control_required: !DEV_MODE,
          webhook_ssrf_guard: DEV_MODE ? "dev-relaxed (redirects refused, rate-limited)"
            : "https-only, public addresses, pinned DNS, redirects refused, per-endpoint rate limit",
          endpoints: {
            domain_challenge: "POST /admin/domain-challenges",
            verify_domain_challenge: "POST /admin/domain-challenges/:challenge_id/verify",
            onboard_brand: "POST /admin/brands",
            discover: "GET /discover?capability=product.order&q=serum",
            brand_discovery: "GET /brands/:domain/.well-known/merchant-agent-protocol.json",
            brand_openapi: "GET /brands/:domain/merchant-agent-protocol/openapi.json",
            brand_actions: "POST /brands/:domain/merchant-agent-protocol/actions/{search,quote,approve,execute,cancel}",
            brand_event_subscriptions: "POST /brands/:domain/merchant-agent-protocol/events/subscriptions",
            brand_grants: "POST /brands/:domain/merchant-agent-protocol/grants",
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
          const body = await readJson(req).catch((err) => {
            if (err instanceof RequestError &&
                (err.code === "cross_origin_request" || err.code === "unsupported_content_type")) throw err;
            return {};
          });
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
          const body = await readJson(req).catch((err) => {
            if (err instanceof RequestError &&
                (err.code === "cross_origin_request" || err.code === "unsupported_content_type")) throw err;
            return {};
          });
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
        const revocationManagement =
          (req.method === "GET" && rest === "/merchant-agent-protocol/grants") ||
          (req.method === "GET" && rest === "/merchant-agent-protocol/events/subscriptions") ||
          ((req.method === "POST" || req.method === "DELETE") &&
            /^\/merchant-agent-protocol\/grants\/[^/]+(\/revoke)?$/.test(rest) &&
            !(req.method === "POST" && !rest.endsWith("/revoke"))) ||
          (req.method === "GET" &&
            /^\/merchant-agent-protocol\/grants\/[^/]+\/audit$/.test(rest)) ||
          (req.method === "DELETE" &&
            /^\/merchant-agent-protocol\/events\/subscriptions\/[^/]+$/.test(rest));
        const t = requireActiveTenant(res, domain, { revocationManagement });
        if (!t) return;
        const route = `${req.method} ${rest}`;
        if (!negotiateExtensions(req, res)) return;
        if (route === "GET /" || route === "GET ") return send(res, 200, storefrontHtml(t), "text/html; charset=utf-8");
        if (route === "GET /.well-known/merchant-agent-protocol.json") return send(res, 200, discoveryDoc(t));
        if (route === "GET /merchant-agent-protocol/capabilities") return send(res, 200, capabilities(t));
        // Read-bucket rate limited like every GET; requireActiveTenant
        // above already 404s unknown tenants / 410s suspended ones.
        if (route === "GET /merchant-agent-protocol/openapi.json") return send(res, 200, openApiDoc(t));
        if (route === "GET /merchant-agent-protocol/events") return handleEventReplay(t, req, res, url);
        if (route === "POST /merchant-agent-protocol/grants") return await handleCreateGrant(t, req, res);
        if (route === "GET /merchant-agent-protocol/grants") return handleListGrants(t, req, res, url);
        const grantMatch = rest.match(/^\/merchant-agent-protocol\/grants\/([^/]+)(\/revoke|\/audit)?$/);
        if (grantMatch && req.method === "GET" && grantMatch[2] === "/audit") {
          return handleGrantAudit(t, req, res, decodeURIComponent(grantMatch[1]));
        }
        if (grantMatch && ((req.method === "POST" && grantMatch[2] === "/revoke") ||
            (req.method === "DELETE" && grantMatch[2] !== "/audit"))) {
          return await handleRevokeGrant(t, req, res, decodeURIComponent(grantMatch[1]));
        }
        if (route === "POST /merchant-agent-protocol/events/subscriptions") {
          return await handleCreateEventSubscription(t, req, res);
        }
        if (route === "GET /merchant-agent-protocol/events/subscriptions") {
          return handleListEventSubscriptions(t, req, res, url);
        }
        const subscriptionMatch =
          rest.match(/^\/merchant-agent-protocol\/events\/subscriptions\/([^/]+)(\/renew)?$/);
        if (subscriptionMatch && req.method === "POST" && subscriptionMatch[2] === "/renew") {
          return await handleRenewEventSubscription(
            t, req, res, decodeURIComponent(subscriptionMatch[1]));
        }
        if (subscriptionMatch && req.method === "DELETE" && !subscriptionMatch[2]) {
          return await handleDeleteEventSubscription(
            t, req, res, decodeURIComponent(subscriptionMatch[1]));
        }
        if (route === "GET /health") return send(res, 200, { ok: true, brand: t.domain });
        if (route === "GET /api/products") return send(res, 200, { products: t.catalog.map((p) => publicProduct(t, p)) });
        if (route === "POST /merchant-agent-protocol/actions/search") return await handleSearch(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/quote") return await handleQuote(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/approve") return await handleApprove(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/execute") return await handleExecute(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/cancel") return await handleCancel(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/dispute") return await handleDispute(t, req, res);
        if (route === "POST /merchant-agent-protocol/actions/support") return await handleSupport(t, req, res);
        const receiptMatch = rest.match(/^\/merchant-agent-protocol\/actions\/receipts\/(.+)$/);
        if (req.method === "GET" && receiptMatch) {
          const receipt = t.receipts.get(decodeURIComponent(receiptMatch[1]));
          const readIssue = authenticatedReadIssue(req, receipt, "receipt.read", t.approvals);
          if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, undefined, NO_STORE_HEADERS);
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.", undefined, undefined, NO_STORE_HEADERS);
          return send(res, 200, receipt, "application/json", NO_STORE_HEADERS);
        }
        const statusMatch = rest.match(/^\/merchant-agent-protocol\/actions\/status\/(.+)$/);
        if (req.method === "GET" && statusMatch) {
          const id = decodeURIComponent(statusMatch[1]);
          const receipt = t.receipts.get(id);
          const readIssue = authenticatedReadIssue(req, receipt, "status.read", t.approvals);
          if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, undefined, NO_STORE_HEADERS);
          if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found for this brand.", undefined, undefined, NO_STORE_HEADERS);
          const order = t.orders.get(id);
          return send(res, 200, {
            receipt_id: id,
            status: t.cancellations.has(id) ? "cancelled" : receipt.status,
            order_status: order?.status,
            order_reference: receipt.references?.business_reference,
            estimated_ship_date: order?.estimated_ship_date,
            outcome: receipt.outcome,
            lifecycle_events: t.eventsByReceipt.get(id) ?? [],
            last_sequence: (t.eventsByReceipt.get(id) ?? []).at(-1)?.sequence ?? null,
          }, "application/json", NO_STORE_HEADERS);
        }
        return fail(res, 404, "validation", "unknown_route", `No route for ${route} on brand ${domain}`);
      }

      return fail(res, 404, "validation", "unknown_route", `No route for ${req.method} ${path}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      if (err instanceof StateCapacityError) return stateCapacityExceeded(res, err.resource, err.limit);
      console.error(`[internal_error] ${err instanceof Error ? err.message : err}`);
      return fail(res, 500, "business_fault", "internal_error", "Internal error; quote the correlation_id when reporting this.");
    }
  })();
});

// Replay durable state before accepting traffic; corruption (other than a
// torn final line, truncated in loadState) throws here and exits nonzero.
loadState();
resumePendingWebhooks(); // redeliver pending/retrying webhooks restored from state
resumeEventSubscriptionDeliveries(); // scan + redeliver PA subscription deliveries
sweepState(true); // evict replayed records already past retention

server.listen(PORT, HOST, () => {
  console.log(`Merchant Agent Protocol hosted gateway listening on http://${displayHost}:${server.address().port}`);
  if (STATE_FILE) console.log(`State persistence: append-only JSONL at ${STATE_FILE} (${tenants.size} tenant(s) restored)`);
  console.log(`Onboard a brand:  POST http://${displayHost}:${server.address().port}/admin/brands`);
  console.log(`Discover brands:  GET  http://${displayHost}:${server.address().port}/discover?capability=product.order`);
  if (DEV_MODE) {
    console.log("WARNING: GATEWAY_DEV_MODE=1 — domain-control proof bypassed; tenants carry no verification claim.");
  } else {
    console.log("Domain control:   production mode — verified DNS TXT / well-known challenge required to claim a domain.");
  }
  if (DOMAIN_MOCK_ENABLED) console.log("WARNING: mock domain resolver enabled (tests only).");
  if (!ADMIN_TOKEN) console.log("WARNING: GATEWAY_ADMIN_TOKEN unset — /admin/* is open (explicit dev mode only).");
});
