// Reference Merchant Agent Protocol business server.
// Example business: an appointment/reservation studio ("Northwind Studio").
// Zero dependencies: Node.js builtins only.
//
//   node src/server.ts            # listens on PORT (default 8787)
//
// State: in-memory by default. Set MERCHANT_AGENT_PROTOCOL_STATE_FILE=/path/to/state.jsonl to
// enable durable state: an append-only JSONL transaction log (parent
// directories are created, file mode 0600 — it contains the signing key).
// Every state mutation (quote issued, approval recorded, execution,
// cancellation, subscription snapshot, delivery snapshot, grant issued,
// grant revoked with its whole cascade) is appended as
// one JSON line and fsynced BEFORE the in-memory state changes and before
// the success response, so a failed append is a 500 with no state change
// (delivery snapshots are the one exception: a failed append is logged
// and delivery proceeds in memory, since execute/cancel already
// committed). On startup the log is replayed, rebuilding quotes,
// approvals/nonces, executions, receipts, idempotency keys, booked slots,
// cancellations, lifecycle events, event subscriptions, deliveries, grants
// (with audit logs and grant events), invalidated approvals, and voided
// payment authorizations.
// The first record is a meta record holding the signing key (PKCS8 PEM)
// and key_id,
// so a restart reuses the same key and earlier discovery/receipt
// signatures keep verifying (an explicitly configured MERCHANT_AGENT_PROTOCOL_KEY_FILE /
// MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM still wins for the active signer and supersedes the
// meta record). A torn final line (partial JSON, no trailing newline, as
// from a crash mid-append) is truncated and ignored on startup; a corrupt
// complete line fails startup loudly rather than serving partial state.
// Compaction (cycle 5): when the log reaches MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES
// (default 16 MiB, 0 disables) or MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS tail records
// since the last snapshot (default 10000, 0 disables), the file is
// atomically rewritten as meta + one checksummed "snapshot" record
// capturing the full durable state (every map/set, event sequence, and
// the meta key), via a 0600 tmp file in the same directory + fsync +
// rename + directory fsync; later records append as the tail. The check
// runs before an append (in-memory state then reflects exactly the
// records already in the log) and on startup after replay. A crash
// before the rename leaves the old log intact (stale tmp files are
// cleaned on startup); a torn/corrupt snapshot fails startup loudly —
// it is never truncated away like a torn append, since it may be the
// only copy of the state. Pre-compaction logs replay unchanged. The
// snapshot contains the signing key and subscription secrets: the file
// stays 0600, protect it like a secret. Single-process only.
//
// Every object on the wire is shaped exactly by the normative JSON Schemas
// in schemas/ (discovery, capability, quote, approval, receipt,
// lifecycle-event, error, dispute-evidence). tools/validate_live.py proves
// it against a running server.
//
// Endpoints (paths are the pathnames of the discovery document's
// endpoints.capabilities / endpoints.actions URLs):
//   GET  /.well-known/merchant-agent-protocol.json    signed discovery document  (L1)
//   GET  /merchant-agent-protocol/capabilities                   typed capabilities         (L2)
//   GET  /merchant-agent-protocol/openapi.json                   OpenAPI 3.1 wire API (live)
//   POST /merchant-agent-protocol/actions/quote                  signed, binding quote      (L2)
//   POST /merchant-agent-protocol/actions/approve                approval bound to hash     (L2)
//   POST /merchant-agent-protocol/actions/execute                idempotent execution       (L3)
//   GET  /merchant-agent-protocol/actions/receipts/:id           signed receipt             (L3)
//   GET  /merchant-agent-protocol/actions/status/:receiptId      follow-up status + events  (L4)
//   POST /merchant-agent-protocol/actions/cancel                 idempotent cancellation    (L4)
//   POST /merchant-agent-protocol/actions/dispute                dispute evidence bundle    (L4)
//   GET  /merchant-agent-protocol/events                         event replay (§8)          (L4)
//   POST /merchant-agent-protocol/events/subscriptions           PA event subscription (§4) (L4)
//   GET  /merchant-agent-protocol/events/subscriptions           list subscriptions         (L4)
//   POST /merchant-agent-protocol/events/subscriptions/:id/renew renew (+ re-challenge)     (L4)
//   DELETE /merchant-agent-protocol/events/subscriptions/:id     delete subscription        (L4)
//   POST /merchant-agent-protocol/grants                         issue standing grant       (L4)
//   GET  /merchant-agent-protocol/grants                         list grants for a grantor  (L4)
//   GET  /merchant-agent-protocol/grants/:id/audit               grant audit log            (L4)
//   POST /merchant-agent-protocol/grants/:id/revoke              revoke + cascade           (L4)
//   DELETE /merchant-agent-protocol/grants/:id                   revoke + cascade           (L4)
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import {
  closeSync,
  existsSync,
  fchmodSync,
  fsyncSync,
  fstatSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, dirname, resolve } from "node:path";
import {
  PROTOCOL_VERSION,
  CAPABILITY_ID,
  BUSINESS_DOMAIN,
  BUSINESS_LEGAL_NAME,
  PUBLIC_ORIGIN,
  generateKeyPair,
  loadKeySet,
  publicSigningKeys,
  exportPrivateKeyPem,
  keyPairFromPrivateKeyPem,
  commitmentHash,
  sha256Hash,
  hashesEqual,
  SIGNING_ALGORITHMS,
  signDoc,
  verifyDoc,
  DuplicateJsonKeyError,
  parseJsonStrict,
} from "./protocol.ts";
import type { ErrorCategory, Hash, KeyPair, Money, Signature, SigningAlgorithm } from "./protocol.ts";
// Cycle-5 track A: serve the OpenAPI 3.1 wire API live at
// GET /merchant-agent-protocol/openapi.json, generated from this server's actual
// capabilities() so x-merchant-agent-protocol capability_hash values match signed discovery
// exactly. Shared import of the manifest compiler's buildOpenApi (not a
// duplicated builder): one source of truth, so the served document can
// never drift from the compiler-emitted binding or drop approval
// semantics. Zero-dependency; verified to load under Node's native TS
// type stripping. Trade-off: this server now depends on the repo layout
// (tools/compile_manifest.mjs) — copying this directory standalone means
// copying that file too and adjusting the import path.
import { buildOpenApi } from "../../../tools/compile_manifest.mjs";
// Shared abuse brakes (cycle 20): IPv6 /64 rate-limit buckets +
// resource-weighted quote holds. Copying standalone means copying
// identity/rate-limit.mjs too and adjusting the import path.
import { quoteHoldWeight, rateLimitBucketKey } from "../../../identity/rate-limit.mjs";

const PORT = Number(process.env.PORT ?? 8787);
// MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL instance to exercise quote expiry); default 5 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.MERCHANT_AGENT_PROTOCOL_QUOTE_TTL_MS ?? 5 * 60 * 1000) || 5 * 60 * 1000);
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
function productionFlag(name: string): boolean {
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
  if (missing.length) {
    throw new Error(`MERCHANT_AGENT_PROTOCOL_ENVIRONMENT=production requires: ${missing.join("; ")}`);
  }
}

const MAX_BODY_BYTES = 256 * 1024;
// Cycle-4 bounded state (see the rate-limit block below fail()): defined
// early because the state store appends the meta record during startup.
function envInt(name: string, fallback: number, min = 0): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}
const STATE_MAX_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES", 256 * 1024 * 1024); // 0 = unlimited (operator opt-out)
// Cycle-5 compaction triggers (see header): rewrite meta+snapshot when the
// log is at least this many bytes, or this many records sit in the tail
// after the last snapshot. 0 disables that trigger.
const STATE_COMPACT_BYTES = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_BYTES", 16 * 1024 * 1024);
const STATE_COMPACT_RECORDS = envInt("MERCHANT_AGENT_PROTOCOL_STATE_COMPACT_RECORDS", 10_000);
class StateCapacityError extends Error {
  resource: string;
  limit: number;
  constructor(resource: string, limit: number) {
    super(`state capacity reached for ${resource} (limit ${limit})`);
    this.resource = resource;
    this.limit = limit;
  }
}
const CANCELLATION_POLICY = "Free cancellation until 2 hours before start; then 50% fee.";
const DATA_REQUIRED = [
  { field: "user.pseudonymous_id", purpose: "Identify the booking without raw user identity", required: true, retention_days: 90 },
];

const SERVICES: Record<string, { name: string; price: Money; duration_minutes: number }> = {
  haircut: { name: "Haircut", price: { amount_minor: 4500, currency: "USD" }, duration_minutes: 45 },
  consultation: { name: "Consultation", price: { amount_minor: 9000, currency: "USD" }, duration_minutes: 60 },
};

type Doc = Record<string, unknown> & { signature?: Signature };

const quotes = new Map<string, Doc>();
const quoteOwnerAgent = new Map<string, string>(); // quote_id -> sha256(agent public_key), signed tier only (cycle 21: persisted owner binding)
const approvals = new Map<string, Doc>();
const approvalNonces = new Set<string>(); // replay protection (recorded approvals only)
const approvalByQuote = new Map<string, string>(); // quote_id -> approval_id (one approval per quote)
const executedQuotes = new Set<string>(); // single-use: a quote executes at most once
const consumedApprovals = new Set<string>(); // single-use: an approval executes at most once
const receipts = new Map<string, Doc>();
const idempotency = new Map<string, { payload_hash: string; receipt_id: string }>();
const bookedSlots = new Set<string>(); // slotKey(service_id, starts_at)
/**
 * Slot identity is the instant, not its spelling: "2030-01-01T10:00:00Z",
 * "2030-01-01T10:00:00.000+00:00" and "2030-01-01T12:00:00+02:00" are the
 * same slot and must collide, or equivalent representations double-book.
 * Quotes store the normalized ISO instant; slotKey re-normalizes
 * defensively so persisted pre-normalization receipts still match.
 */
function slotKey(serviceId: unknown, startsAt: unknown): string {
  const ms = typeof startsAt === "string" ? Date.parse(startsAt) : Number.NaN;
  return `${String(serviceId)}@${Number.isNaN(ms) ? String(startsAt) : new Date(ms).toISOString()}`;
}
/** Normalize a persisted slot string (legacy spellings) to slotKey form. */
function normalizeSlot(slot: string): string {
  const at = slot.lastIndexOf("@");
  return at < 0 ? slot : slotKey(slot.slice(0, at), slot.slice(at + 1));
}
const cancellations = new Map<string, Doc>(); // receipt_id -> cancellation receipt
// Cycle 22: one open dispute per receipt, idempotent by key (in-memory;
// a restart forgets it — see KNOWN-ISSUES residual via coordinator).
const disputes = new Map<string, { idempotency_key: string; bundle: Doc }>();
const eventsByReceipt = new Map<string, Doc[]>(); // receipt_id -> lifecycle events
const eventsByQuote = new Map<string, Doc[]>(); // quote_id -> quote.expired events
const eventsBySubscription = new Map<string, Doc[]>(); // subscription_id -> subscription.cancelled
let eventSequence = 0;

// --- PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4-§5) ---
// A subscription is the PA-registered webhook endpoint for lifecycle
// events. Snapshots are upserted into the state log (subscription_upsert /
// delivery_upsert) so registrations, management-token hashes, delivery
// attempts, and dead letters survive restart; in-memory mode keeps the
// same maps without the log. The management token itself is never stored
// (only its SHA-256 hash); the optional subscription_secret must be stored
// to send the Merchant-Agent-Protocol-Subscription-Secret header after restart (state file is
// 0600). "expired" is a computed status (active/challenge_failed/pending
// past expires_at), never stored.
type SubscriptionStatus = "pending" | "active" | "challenge_failed" | "deleted";
interface SubscriptionRecord {
  subscription_id: string;
  status: SubscriptionStatus;
  endpoint: string;
  event_types: string[];
  scopes: string[];
  subject_filter: { receipt_ids: string[] } | null;
  subscriber: { pseudonymous_id: string; platform: string };
  expires_at: string;
  created_at: string;
  activated_at: string | null;
  signing_kid: string;
  management_token_hash: string; // sha256 hex of the one-time-returned token
  subscription_secret: string | null;
  nonce: string; // registration replay protection, persisted with the sub
  agent_key: { algorithm: SigningAlgorithm; key_id: string; public_key: string };
  grant_id?: string | null; // standing grant this subscription is bound to
  grant_revoked_at?: string | null; // set when the revocation cascade stops it
}
type DeliveryStatus = "pending" | "delivered" | "dead_letter" | "cancelled";
interface DeliveryRecord {
  delivery_id: string;
  subscription_id: string;
  event_id: string;
  event_type: string;
  receipt_id: string;
  status: DeliveryStatus;
  attempts: number;
  next_attempt_at: string | null;
  last_error: string | null;
  event: Doc; // the signed lifecycle event, delivered as-is
  created_at: string;
  updated_at: string;
  delivered_at: string | null;
}
const subscriptions = new Map<string, SubscriptionRecord>();
const deliveries = new Map<string, DeliveryRecord>();
const deliveryKeys = new Set<string>(); // `${subscription_id}:${event_id}` dedup index

// --- Standing grants + revocation cascade (spec/GRANTS-AND-REVOCATION.md) --
// A grant is scoped, expiring, revocable standing consent from a user (via
// their personal agent) to this business. It bounds approvals, payment
// authorizations, and event subscriptions that carry its grant_id; it never
// replaces hash-bound per-transaction approval. Issuance is a signed request
// like subscription registration (agent key in the reference extension,
// nonce replay-rejected per grantor + agent key); the business signs the
// public grant document (schemas/grant.schema.json) afresh on every return
// so status/usage attest current state. The management token is returned
// once and only its SHA-256 hash is stored. "expired" is computed from
// expires_at, never stored. Revocation is one atomic state record carrying
// the cascade: bound subscriptions stop, their pending deliveries cancel,
// pending bound approvals are invalidated, their uncaptured payment
// authorizations are voided, and signed grant events + audit entries record
// every effect.
interface GrantAuditEntry {
  audit_id: string;
  grant_id: string;
  action: string;
  actor: string;
  occurred_at: string;
  details: Record<string, unknown>;
}
interface GrantCascade {
  subscriptions_stopped: string[];
  pending_deliveries_cancelled: string[];
  approvals_invalidated: string[];
  payment_authorizations_voided: string[];
  events: string[]; // event_ids of business.grant_revoked + cascade_completed
}
interface GrantRecord {
  grant_id: string;
  status: "active" | "revoked"; // "expired" is computed, never stored
  grantor: { pseudonymous_id: string; platform: string };
  scopes: string[];
  capability_ids: string[]; // empty = every capability the scopes cover
  data_fields: string[];
  spending_cap: Money | null;
  purpose: string;
  issued_at: string;
  expires_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
  agent_key: { algorithm: SigningAlgorithm; key_id: string; public_key: string };
  consent?: Record<string, unknown>; // cycle-3 consent proof (method/consented_at/terms_hash)
  signer?: Record<string, unknown>; // cycle-3 signer authority as presented
  nonce: string; // issuance replay protection, persisted with the grant
  management_token_hash: string; // sha256 hex of the one-time-returned token
  cascade: GrantCascade | null; // set once, by the revocation that ran it
  audit: GrantAuditEntry[];
}
const grants = new Map<string, GrantRecord>();
const grantEvents = new Map<string, Doc[]>(); // grant_id -> signed grant events
const invalidatedApprovals = new Map<string, string>(); // approval_id -> grant_id
const voidedPaymentAuthorizations = new Map<string, string>(); // authorization_id -> grant_id

// --- Durable state: append-only JSONL transaction log (MERCHANT_AGENT_PROTOCOL_STATE_FILE) ---
// One record per state mutation. Handlers build the full record (signed
// docs and lifecycle events included), commit() appends + fsyncs it, and
// only then applyRecord() mutates the in-memory maps above — so a failed
// append surfaces as a 500 with no state change, and the success response
// is never sent for a mutation that is not durable. Startup replay runs
// the same applyRecord() over the log, rebuilding every map. Handlers are
// synchronous after the request body is read, so check -> append -> apply
// cannot interleave with another request.
type MetaRecord = { type: "meta"; version: 1; key_id: string; private_key_pem: string; created_at: string };
type StateRecord =
  | MetaRecord
  | { type: "snapshot"; version: 1; created_at: string; state: Record<string, unknown>; checksum: string }
  | { type: "quote_issued"; quote: Doc; owner_agent_key_hash?: string }
  | { type: "approval_recorded"; approval: Doc }
  | {
      type: "execution_completed";
      receipt: Doc;
      idempotency_key: string;
      payload_hash: string;
      slot: string;
      events: Doc[];
    }
  | { type: "cancellation_completed"; receipt_id: string; cancellation: Doc; slot: string; event: Doc; events?: Doc[] }
  | { type: "subscription_upsert"; subscription: SubscriptionRecord }
  | { type: "quote_expired"; quote_id: string; event: Doc }
  | { type: "subscription_cancelled"; subscription: SubscriptionRecord; event: Doc }
  | { type: "delivery_upsert"; delivery: DeliveryRecord }
  | { type: "grant_issued"; grant: GrantRecord; events: Doc[] }
  | {
      type: "grant_revoked";
      grant: GrantRecord;
      subscriptions: SubscriptionRecord[];
      deliveries: DeliveryRecord[];
      approval_invalidations: Array<{ approval_id: string; grant_id: string }>;
      payment_voids: Array<{ authorization_id: string; grant_id: string }>;
      events: Doc[];
      subscription_events?: Doc[]; // subscription.cancelled per stopped sub
    };

const isRecordObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function recordField(record: Record<string, unknown>, field: string, where: string): string {
  const value = record[field];
  if (typeof value !== "string" || !value) throw new Error(`${where}: record field "${field}" must be a non-empty string`);
  return value;
}

function recordDoc(record: Record<string, unknown>, field: string, where: string): Doc {
  const value = record[field];
  if (!isRecordObject(value)) throw new Error(`${where}: record field "${field}" must be an object`);
  return value as Doc;
}

function applyEvent(event: Doc, receiptId: string, where: string): void {
  if (typeof event.event_id !== "string" || !event.event_id) {
    throw new Error(`${where}: lifecycle event is missing event_id`);
  }
  if (event.sequence !== eventSequence) {
    throw new Error(`${where}: lifecycle event sequence ${String(event.sequence)} != expected ${eventSequence}`);
  }
  eventSequence++;
  const prior = eventsByReceipt.get(receiptId) ?? [];
  prior.push(event);
  eventsByReceipt.set(receiptId, prior);
}

/** Apply one quote/subscription-subject event (exact global sequence). */
function applySubjectEvent(map: Map<string, Doc[]>, subjectId: string, event: Doc, where: string): void {
  if (typeof event.event_id !== "string" || !event.event_id) {
    throw new Error(`${where}: lifecycle event is missing event_id`);
  }
  if (event.sequence !== eventSequence) {
    throw new Error(`${where}: lifecycle event sequence ${String(event.sequence)} != expected ${eventSequence}`);
  }
  eventSequence++;
  const prior = map.get(subjectId) ?? [];
  prior.push(structuredClone(event));
  map.set(subjectId, prior);
}

function recordGrant(raw: Record<string, unknown>, where: string): GrantRecord {
  const grant = recordDoc(raw, "grant", where) as unknown as GrantRecord;
  recordField(grant as unknown as Record<string, unknown>, "grant_id", where);
  if (!["active", "revoked"].includes(grant.status) ||
      !isRecordObject(grant.grantor) ||
      typeof grant.grantor.pseudonymous_id !== "string" ||
      typeof grant.grantor.platform !== "string" ||
      !Array.isArray(grant.scopes) || !Array.isArray(grant.capability_ids) ||
      !Array.isArray(grant.data_fields) ||
      !(grant.spending_cap === null || isRecordObject(grant.spending_cap)) ||
      typeof grant.purpose !== "string" ||
      typeof grant.issued_at !== "string" || typeof grant.expires_at !== "string" ||
      !isRecordObject(grant.agent_key) ||
      typeof grant.nonce !== "string" ||
      typeof grant.management_token_hash !== "string" ||
      !(grant.cascade === null || isRecordObject(grant.cascade)) ||
      !Array.isArray(grant.audit)) {
    throw new Error(`${where}: malformed grant snapshot`);
  }
  return grant;
}

function recordGrantEvents(raw: Record<string, unknown>, grantId: string, where: string): Doc[] {
  if (!Array.isArray(raw.events) || !raw.events.length ||
      raw.events.some((e) => !isRecordObject(e))) {
    throw new Error(`${where}: grant record events must be a non-empty array of objects`);
  }
  const events = raw.events as Doc[];
  events.forEach((event, i) => {
    const subject = event.subject as Record<string, unknown> | undefined;
    if (typeof event.event_id !== "string" || !event.event_id ||
        event.sequence !== eventSequence + i || subject?.grant_id !== grantId) {
      throw new Error(`${where}: grant event sequence ${String(event.sequence)} != expected ${eventSequence + i} (or subject grant mismatch)`);
    }
  });
  return events;
}


// --- Cycle-5 snapshot records ---------------------------------------------
// A snapshot captures the FULL durable state at a record boundary: every
// map/set above plus eventSequence and a copy of the meta (signing key)
// record. Replay replaces all state from it, then applies the tail
// records after it, so snapshot+tail equals full-log replay. Validation
// is strict (shape, duplicate keys, event-sequence sanity, SHA-256
// checksum over the state object): a corrupt snapshot fails startup
// loudly rather than serving partial state. Cross-references that the
// TTL sweep may legitimately have pruned (e.g. an evicted approval whose
// receipt is also gone) are NOT required. In-memory-only state (rate
// limiters, quote owner IPs, read nonces, delivery timers) is excluded,
// exactly as it is excluded from the log.
function snapshotChecksum(state: Record<string, unknown>): string {
  return createHash("sha256").update(JSON.stringify(state), "utf8").digest("hex");
}

function buildSnapshotRecord(meta: MetaRecord): StateRecord {
  const state: Record<string, unknown> = {
    meta,
    event_sequence: eventSequence,
    quotes: [...quotes.entries()],
    approvals: [...approvals.entries()],
    approval_nonces: [...approvalNonces],
    approval_by_quote: [...approvalByQuote.entries()],
    executed_quotes: [...executedQuotes],
    consumed_approvals: [...consumedApprovals],
    receipts: [...receipts.entries()],
    idempotency: [...idempotency.entries()],
    booked_slots: [...bookedSlots],
    cancellations: [...cancellations.entries()],
    events_by_receipt: [...eventsByReceipt.entries()],
    subscriptions: [...subscriptions.entries()],
    deliveries: [...deliveries.entries()],
    grants: [...grants.entries()],
    grant_events: [...grantEvents.entries()],
    events_by_quote: [...eventsByQuote.entries()],
    quote_owner_agents: [...quoteOwnerAgent.entries()].filter(([quoteId]) => quotes.has(quoteId) || eventsByQuote.has(quoteId)),
    events_by_subscription: [...eventsBySubscription.entries()],
    invalidated_approvals: [...invalidatedApprovals.entries()],
    voided_payment_authorizations: [...voidedPaymentAuthorizations.entries()],
  };
  return {
    type: "snapshot", version: 1, created_at: new Date().toISOString(),
    state, checksum: snapshotChecksum(state),
  };
}

function snapshotEntries(
  state: Record<string, unknown>, field: string, where: string,
): Array<[string, unknown]> {
  const value = state[field];
  if (!Array.isArray(value)) throw new Error(`${where}: corrupt snapshot: "${field}" must be an array of [key, value] pairs`);
  const seen = new Set<string>();
  for (const pair of value) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || !pair[0] || seen.has(pair[0])) {
      throw new Error(`${where}: corrupt snapshot: "${field}" has a malformed or duplicate key`);
    }
    seen.add(pair[0]);
  }
  return value as Array<[string, unknown]>;
}

function snapshotStrings(state: Record<string, unknown>, field: string, where: string): string[] {
  const value = state[field];
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string" || !v) ||
      new Set(value).size !== value.length) {
    throw new Error(`${where}: corrupt snapshot: "${field}" must be an array of unique non-empty strings`);
  }
  return value as string[];
}

function snapshotDocMap(
  state: Record<string, unknown>, field: string, idField: string, where: string,
): Map<string, Doc> {
  const map = new Map<string, Doc>();
  for (const [key, value] of snapshotEntries(state, field, where)) {
    if (!isRecordObject(value) || value[idField] !== key) {
      throw new Error(`${where}: corrupt snapshot: "${field}" entry ${key} is not a document with matching ${idField}`);
    }
    map.set(key, structuredClone(value) as Doc);
  }
  return map;
}

function snapshotEventMap(
  state: Record<string, unknown>, field: string, where: string,
  sequences: Set<number>, eventSeq: number,
): Map<string, Doc[]> {
  const map = new Map<string, Doc[]>();
  for (const [key, value] of snapshotEntries(state, field, where)) {
    if (!Array.isArray(value) || value.some((e) => !isRecordObject(e))) {
      throw new Error(`${where}: corrupt snapshot: "${field}" entry ${key} must be an array of event objects`);
    }
    for (const event of value as Doc[]) {
      if (typeof event.event_id !== "string" || !event.event_id ||
          !Number.isSafeInteger(event.sequence) || (event.sequence as number) < 0 ||
          (event.sequence as number) >= eventSeq || sequences.has(event.sequence as number)) {
        throw new Error(`${where}: corrupt snapshot: event sequence ${String(event.sequence)} is duplicate or outside event_sequence ${eventSeq}`);
      }
      sequences.add(event.sequence as number);
    }
    map.set(key, structuredClone(value) as Doc[]);
  }
  return map;
}

function applySnapshot(raw: Record<string, unknown>, where: string): void {
  if (raw.version !== 1) {
    throw new Error(`${where}: corrupt snapshot: unsupported version ${JSON.stringify(raw.version)}`);
  }
  const state = recordDoc(raw, "state", where);
  if (typeof raw.checksum !== "string" || raw.checksum !== snapshotChecksum(state)) {
    throw new Error(`${where}: corrupt snapshot: checksum mismatch; refusing to start with partial state`);
  }
  const meta = state.meta;
  if (!isRecordObject(meta) || meta.type !== "meta") {
    throw new Error(`${where}: corrupt snapshot: state.meta must be the meta record`);
  }
  parseMetaKey(meta, where); // validates version/key_id/PEM (key itself comes from the meta line)
  const eventSeq = state.event_sequence;
  if (!Number.isSafeInteger(eventSeq) || (eventSeq as number) < 0) {
    throw new Error(`${where}: corrupt snapshot: event_sequence must be a non-negative integer`);
  }
  // Build everything into locals first: a malformed snapshot must not
  // leave half-replaced state behind.
  const newQuotes = snapshotDocMap(state, "quotes", "quote_id", where);
  const newApprovals = snapshotDocMap(state, "approvals", "approval_id", where);
  for (const approval of newApprovals.values()) {
    recordField(approval, "quote_id", where);
    recordField(approval, "nonce", where);
  }
  const newApprovalNonces = new Set(snapshotStrings(state, "approval_nonces", where));
  for (const approval of newApprovals.values()) {
    if (!newApprovalNonces.has(String(approval.nonce))) {
      throw new Error(`${where}: corrupt snapshot: approval nonce not burned for ${String(approval.approval_id)}`);
    }
  }
  const newApprovalByQuote = new Map<string, string>();
  for (const [quoteId, approvalId] of snapshotEntries(state, "approval_by_quote", where)) {
    if (typeof approvalId !== "string" || !approvalId) {
      throw new Error(`${where}: corrupt snapshot: approval_by_quote values must be approval ids`);
    }
    newApprovalByQuote.set(quoteId, approvalId);
  }
  const newExecutedQuotes = new Set(snapshotStrings(state, "executed_quotes", where));
  const newConsumedApprovals = new Set(snapshotStrings(state, "consumed_approvals", where));
  const newReceipts = snapshotDocMap(state, "receipts", "receipt_id", where);
  const newIdempotency = new Map<string, { payload_hash: string; receipt_id: string }>();
  for (const [key, value] of snapshotEntries(state, "idempotency", where)) {
    if (!isRecordObject(value) || typeof value.payload_hash !== "string" || !value.payload_hash ||
        typeof value.receipt_id !== "string" || !value.receipt_id) {
      throw new Error(`${where}: corrupt snapshot: idempotency entry ${key} is malformed`);
    }
    const snapReceipt = newReceipts.get(value.receipt_id);
    newIdempotency.set(
      storedIdempotencyKey(key, snapReceipt, newApprovals.get(String(snapReceipt?.approval_id))),
      { payload_hash: value.payload_hash, receipt_id: value.receipt_id });
  }
  const newBookedSlots = new Set(snapshotStrings(state, "booked_slots", where).map(normalizeSlot));
  const newCancellations = new Map<string, Doc>();
  for (const [key, value] of snapshotEntries(state, "cancellations", where)) {
    if (!isRecordObject(value) || typeof value.receipt_id !== "string" || !value.receipt_id) {
      throw new Error(`${where}: corrupt snapshot: cancellations entry ${key} is malformed`);
    }
    newCancellations.set(key, structuredClone(value) as Doc);
  }
  const sequences = new Set<number>();
  const newEventsByReceipt = snapshotEventMap(state, "events_by_receipt", where, sequences, eventSeq as number);
  const newGrantEvents = snapshotEventMap(state, "grant_events", where, sequences, eventSeq as number);
  // Optional for snapshots written before quote/subscription subject
  // events existed; required-valid when present.
  const newEventsByQuote = state.events_by_quote === undefined
    ? new Map<string, Doc[]>()
    : snapshotEventMap(state, "events_by_quote", where, sequences, eventSeq as number);
  const newEventsBySubscription = state.events_by_subscription === undefined
    ? new Map<string, Doc[]>()
    : snapshotEventMap(state, "events_by_subscription", where, sequences, eventSeq as number);
  const newSubscriptions = new Map<string, SubscriptionRecord>();
  for (const [key, value] of snapshotEntries(state, "subscriptions", where)) {
    const sub = value as SubscriptionRecord;
    if (!isRecordObject(value) || sub.subscription_id !== key ||
        !["pending", "active", "challenge_failed", "deleted"].includes(sub.status) ||
        typeof sub.endpoint !== "string" || !Array.isArray(sub.event_types) ||
        !Array.isArray(sub.scopes) || !isRecordObject(sub.subscriber) ||
        typeof sub.expires_at !== "string" || typeof sub.management_token_hash !== "string" ||
        typeof sub.nonce !== "string" || !isRecordObject(sub.agent_key)) {
      throw new Error(`${where}: corrupt snapshot: malformed subscription ${key}`);
    }
    newSubscriptions.set(key, structuredClone(sub));
  }
  const newDeliveries = new Map<string, DeliveryRecord>();
  const newDeliveryKeys = new Set<string>();
  for (const [key, value] of snapshotEntries(state, "deliveries", where)) {
    const delivery = value as DeliveryRecord;
    if (!isRecordObject(value) || delivery.delivery_id !== key ||
        typeof delivery.subscription_id !== "string" || typeof delivery.event_id !== "string" ||
        !["pending", "delivered", "dead_letter", "cancelled"].includes(delivery.status) ||
        !Number.isInteger(delivery.attempts) || !isRecordObject(delivery.event)) {
      throw new Error(`${where}: corrupt snapshot: malformed delivery ${key}`);
    }
    newDeliveries.set(key, structuredClone(delivery));
    newDeliveryKeys.add(`${delivery.subscription_id}:${delivery.event_id}`);
  }
  const newGrants = new Map<string, GrantRecord>();
  for (const [key, value] of snapshotEntries(state, "grants", where)) {
    const grant = recordGrant({ grant: value }, where);
    if (grant.grant_id !== key) {
      throw new Error(`${where}: corrupt snapshot: grants entry ${key} has mismatched grant_id`);
    }
    newGrants.set(key, structuredClone(grant));
  }
  const stringPairMap = (field: string): Map<string, string> => {
    const map = new Map<string, string>();
    for (const [key, value] of snapshotEntries(state, field, where)) {
      if (typeof value !== "string" || !value) {
        throw new Error(`${where}: corrupt snapshot: "${field}" values must be non-empty strings`);
      }
      map.set(key, value);
    }
    return map;
  };
  // Optional for snapshots written before cycle 21 persisted the
  // signed-quote owner binding; required-valid when present.
  const newQuoteOwnerAgents = state.quote_owner_agents === undefined
    ? new Map<string, string>()
    : stringPairMap("quote_owner_agents");
  const newInvalidated = stringPairMap("invalidated_approvals");
  const newVoided = stringPairMap("voided_payment_authorizations");

  const replace = <K, V>(target: Map<K, V>, source: Map<K, V>): void => {
    target.clear();
    for (const [k, v] of source) target.set(k, v);
  };
  const replaceSet = (target: Set<string>, source: Set<string>): void => {
    target.clear();
    for (const v of source) target.add(v);
  };
  replace(quotes, newQuotes);
  replace(approvals, newApprovals);
  replaceSet(approvalNonces, newApprovalNonces);
  replace(approvalByQuote, newApprovalByQuote);
  replaceSet(executedQuotes, newExecutedQuotes);
  replaceSet(consumedApprovals, newConsumedApprovals);
  replace(receipts, newReceipts);
  replace(idempotency, newIdempotency);
  replaceSet(bookedSlots, newBookedSlots);
  replace(cancellations, newCancellations);
  replace(eventsByReceipt, newEventsByReceipt);
  replace(subscriptions, newSubscriptions);
  replace(deliveries, newDeliveries);
  replaceSet(deliveryKeys, newDeliveryKeys);
  replace(grants, newGrants);
  replace(grantEvents, newGrantEvents);
  replace(eventsByQuote, newEventsByQuote);
  replace(quoteOwnerAgent, newQuoteOwnerAgents);
  replace(eventsBySubscription, newEventsBySubscription);
  replace(invalidatedApprovals, newInvalidated);
  replace(voidedPaymentAuthorizations, newVoided);
  eventSequence = eventSeq as number;
}

/** Apply one transaction record to the in-memory state (live commit + replay). */
function applyRecord(raw: unknown, where: string): void {
  if (!isRecordObject(raw)) throw new Error(`${where}: state record must be a JSON object`);
  switch (raw.type) {
    case "meta":
      return; // signing key only; handled during startup, no map state
    case "snapshot":
      applySnapshot(raw, where); // full-state replace; tail records apply after it
      return;
    case "quote_issued": {
      const quote = recordDoc(raw, "quote", where);
      const quoteId = recordField(quote, "quote_id", where);
      if (quotes.has(quoteId)) throw new Error(`${where}: duplicate quote_id ${quoteId}`);
      quotes.set(quoteId, quote);
      if (typeof raw.owner_agent_key_hash === "string" && /^[0-9a-f]{64}$/.test(raw.owner_agent_key_hash)) {
        quoteOwnerAgent.set(quoteId, raw.owner_agent_key_hash);
      }
      return;
    }
    case "approval_recorded": {
      const approval = recordDoc(raw, "approval", where);
      const approvalId = recordField(approval, "approval_id", where);
      const quoteId = recordField(approval, "quote_id", where);
      const nonce = recordField(approval, "nonce", where);
      if (!quotes.has(quoteId)) throw new Error(`${where}: approval for unknown quote_id ${quoteId}`);
      // A quote's prior approval may be superseded once it was invalidated
      // by a grant revocation or had expired by the new approval's time.
      const priorApprovalId = approvalByQuote.get(quoteId);
      const priorApproval = priorApprovalId ? approvals.get(priorApprovalId) : undefined;
      const supersedeable = !priorApproval ||
        invalidatedApprovals.has(String(priorApproval.approval_id)) ||
        Date.parse(String(priorApproval.expires_at)) <= Date.parse(String(approval.approved_at));
      if (approvals.has(approvalId) || approvalNonces.has(nonce) || !supersedeable) {
        throw new Error(`${where}: duplicate approval ${approvalId} (id, nonce, or quote already recorded)`);
      }
      approvals.set(approvalId, approval);
      approvalNonces.add(nonce);
      approvalByQuote.set(quoteId, approvalId);
      return;
    }
    case "execution_completed": {
      const receipt = recordDoc(raw, "receipt", where);
      const receiptId = recordField(receipt, "receipt_id", where);
      const quoteId = recordField(receipt, "quote_id", where);
      const approvalId = recordField(receipt, "approval_id", where);
      const idempotencyKey = recordField(raw, "idempotency_key", where);
      const payloadHash = recordField(raw, "payload_hash", where);
      const slot = normalizeSlot(recordField(raw, "slot", where));
      if (!Array.isArray(raw.events) || raw.events.some((e) => !isRecordObject(e))) {
        throw new Error(`${where}: execution record events must be an array of objects`);
      }
      // Validate event sequences up front so apply cannot fail half-way.
      (raw.events as Doc[]).forEach((event, i) => {
        if (typeof event.event_id !== "string" || !event.event_id || event.sequence !== eventSequence + i) {
          throw new Error(`${where}: lifecycle event sequence ${String(event.sequence)} != expected ${eventSequence + i}`);
        }
      });
      if (!quotes.has(quoteId) || !approvals.has(approvalId)) {
        throw new Error(`${where}: execution for unknown quote/approval (${quoteId}/${approvalId})`);
      }
      const storedKey = storedIdempotencyKey(idempotencyKey, receipt, approvals.get(approvalId));
      if (receipts.has(receiptId) || executedQuotes.has(quoteId) || consumedApprovals.has(approvalId) ||
          idempotency.has(storedKey) || bookedSlots.has(slot)) {
        throw new Error(`${where}: duplicate execution (receipt, quote, approval, idempotency key, or slot)`);
      }
      bookedSlots.add(slot);
      executedQuotes.add(quoteId);
      consumedApprovals.add(approvalId);
      receipts.set(receiptId, receipt);
      idempotency.set(storedKey, { payload_hash: payloadHash, receipt_id: receiptId });
      for (const event of raw.events as Doc[]) applyEvent(event, receiptId, where);
      return;
    }
    case "cancellation_completed": {
      const receiptId = recordField(raw, "receipt_id", where);
      const cancellation = recordDoc(raw, "cancellation", where);
      const cancellationId = recordField(cancellation, "receipt_id", where);
      const slot = normalizeSlot(recordField(raw, "slot", where));
      const event = recordDoc(raw, "event", where);
      const cancelEvents = Array.isArray(raw.events) && raw.events.length ? raw.events as Doc[] : [event];
      cancelEvents.forEach((e, i) => {
        if (typeof e.event_id !== "string" || !e.event_id || e.sequence !== eventSequence + i) {
          throw new Error(`${where}: lifecycle event sequence ${String(e.sequence)} != expected ${eventSequence + i}`);
        }
      });
      if (!receipts.has(receiptId)) throw new Error(`${where}: cancellation for unknown receipt_id ${receiptId}`);
      if (cancellations.has(receiptId) || receipts.has(cancellationId)) {
        throw new Error(`${where}: duplicate cancellation for receipt_id ${receiptId}`);
      }
      bookedSlots.delete(slot);
      cancellations.set(receiptId, cancellation);
      receipts.set(cancellationId, cancellation);
      for (const e of cancelEvents) applyEvent(e, receiptId, where);
      return;
    }
    case "subscription_upsert": {
      // Snapshot upsert: registration (pending), activation / challenge
      // failure, renewal, and the delete tombstone are successive
      // snapshots of the same subscription_id; the latest wins.
      const sub = recordDoc(raw, "subscription", where) as unknown as SubscriptionRecord;
      recordField(sub as unknown as Record<string, unknown>, "subscription_id", where);
      if (!["pending", "active", "challenge_failed", "deleted"].includes(sub.status) ||
          typeof sub.endpoint !== "string" || !Array.isArray(sub.event_types) ||
          !Array.isArray(sub.scopes) || !isRecordObject(sub.subscriber) ||
          typeof sub.expires_at !== "string" || typeof sub.management_token_hash !== "string" ||
          typeof sub.nonce !== "string" || !isRecordObject(sub.agent_key) ||
          !(sub.grant_id === undefined || sub.grant_id === null || typeof sub.grant_id === "string") ||
          !(sub.grant_revoked_at === undefined || sub.grant_revoked_at === null ||
            typeof sub.grant_revoked_at === "string")) {
        throw new Error(`${where}: malformed subscription snapshot`);
      }
      subscriptions.set(sub.subscription_id, structuredClone(sub));
      return;
    }
    case "delivery_upsert": {
      const delivery = recordDoc(raw, "delivery", where) as unknown as DeliveryRecord;
      recordField(delivery as unknown as Record<string, unknown>, "delivery_id", where);
      if (typeof delivery.subscription_id !== "string" || typeof delivery.event_id !== "string" ||
          !["pending", "delivered", "dead_letter", "cancelled"].includes(delivery.status) ||
          !Number.isInteger(delivery.attempts) || !isRecordObject(delivery.event)) {
        throw new Error(`${where}: malformed delivery snapshot`);
      }
      deliveries.set(delivery.delivery_id, structuredClone(delivery));
      deliveryKeys.add(`${delivery.subscription_id}:${delivery.event_id}`);
      return;
    }
    case "grant_issued": {
      const grant = recordGrant(raw, where);
      const events = recordGrantEvents(raw, grant.grant_id, where);
      if (grants.has(grant.grant_id)) throw new Error(`${where}: duplicate grant_id ${grant.grant_id}`);
      if (grant.status !== "active" || grant.cascade !== null) {
        throw new Error(`${where}: grant_issued snapshot must be active with no cascade`);
      }
      grants.set(grant.grant_id, structuredClone(grant));
      grantEvents.set(grant.grant_id, structuredClone(events));
      eventSequence += events.length;
      return;
    }
    case "grant_revoked": {
      // Single atomic cascade record: revoked grant snapshot (audit log
      // included), stopped subscription snapshots, cancelled delivery
      // snapshots, approval invalidations, payment voids, and the signed
      // grant events land together or not at all. Everything is validated
      // before any map changes, so apply cannot fail half-way.
      const grant = recordGrant(raw, where);
      const events = recordGrantEvents(raw, grant.grant_id, where);
      const prior = grants.get(grant.grant_id);
      if (!prior || prior.status !== "active" || grant.status !== "revoked" || !grant.cascade) {
        throw new Error(`${where}: grant_revoked for unknown or already-revoked grant ${grant.grant_id}`);
      }
      if (!Array.isArray(raw.subscriptions) || !Array.isArray(raw.deliveries) ||
          !Array.isArray(raw.approval_invalidations) || !Array.isArray(raw.payment_voids)) {
        throw new Error(`${where}: grant_revoked cascade arrays are required`);
      }
      const subs = raw.subscriptions as SubscriptionRecord[];
      const dels = raw.deliveries as DeliveryRecord[];
      const invalidations = raw.approval_invalidations as Array<{ approval_id: string; grant_id: string }>;
      const voids = raw.payment_voids as Array<{ authorization_id: string; grant_id: string }>;
      for (const sub of subs) {
        if (!isRecordObject(sub) || typeof sub.subscription_id !== "string" ||
            !subscriptions.has(sub.subscription_id) || sub.status !== "deleted" ||
            sub.grant_id !== grant.grant_id) {
          throw new Error(`${where}: malformed cascade subscription snapshot`);
        }
      }
      for (const delivery of dels) {
        if (!isRecordObject(delivery) || typeof delivery.delivery_id !== "string" ||
            !deliveries.has(delivery.delivery_id) || delivery.status !== "cancelled") {
          throw new Error(`${where}: malformed cascade delivery snapshot`);
        }
      }
      for (const inv of invalidations) {
        if (!isRecordObject(inv) || typeof inv.approval_id !== "string" ||
            inv.grant_id !== grant.grant_id || !approvals.has(inv.approval_id) ||
            invalidatedApprovals.has(inv.approval_id)) {
          throw new Error(`${where}: malformed cascade approval invalidation`);
        }
      }
      for (const v of voids) {
        if (!isRecordObject(v) || typeof v.authorization_id !== "string" || !v.authorization_id ||
            v.grant_id !== grant.grant_id || voidedPaymentAuthorizations.has(v.authorization_id)) {
          throw new Error(`${where}: malformed cascade payment void`);
        }
      }
      const subEvents = (raw.subscription_events ?? []) as Doc[];
      if (!Array.isArray(subEvents) || subEvents.some((e) => !isRecordObject(e))) {
        throw new Error(`${where}: grant_revoked subscription_events must be an array of objects`);
      }
      const stoppedIds = new Set(subs.map((sub) => sub.subscription_id));
      subEvents.forEach((event, i) => {
        const subject = event.subject as Record<string, unknown> | undefined;
        if (typeof event.event_id !== "string" || !event.event_id ||
            event.event_type !== "subscription.cancelled" ||
            event.sequence !== eventSequence + events.length + i ||
            typeof subject?.subscription_id !== "string" ||
            !stoppedIds.has(subject.subscription_id) ||
            eventsBySubscription.has(subject.subscription_id)) {
          throw new Error(`${where}: malformed cascade subscription.cancelled event`);
        }
      });
      grants.set(grant.grant_id, structuredClone(grant));
      for (const sub of subs) subscriptions.set(sub.subscription_id, structuredClone(sub));
      for (const delivery of dels) {
        deliveries.set(delivery.delivery_id, structuredClone(delivery));
        deliveryKeys.add(`${delivery.subscription_id}:${delivery.event_id}`);
      }
      for (const inv of invalidations) invalidatedApprovals.set(inv.approval_id, grant.grant_id);
      for (const v of voids) voidedPaymentAuthorizations.set(v.authorization_id, grant.grant_id);
      const chain = grantEvents.get(grant.grant_id) ?? [];
      chain.push(...structuredClone(events));
      grantEvents.set(grant.grant_id, chain);
      eventSequence += events.length;
      for (const event of subEvents) {
        applySubjectEvent(eventsBySubscription,
          String((event.subject as Record<string, unknown>).subscription_id), event, where);
      }
      return;
    }
    case "quote_expired": {
      const quoteId = recordField(raw, "quote_id", where);
      const event = recordDoc(raw, "event", where);
      const subject = event.subject as Record<string, unknown> | undefined;
      if (!quotes.has(quoteId) || executedQuotes.has(quoteId) ||
          eventsByQuote.has(quoteId) ||
          event.event_type !== "quote.expired" ||
          subject?.quote_id !== quoteId || subject?.receipt_id) {
        throw new Error(`${where}: quote_expired for unknown/executed/already-emitted quote ${quoteId}`);
      }
      applySubjectEvent(eventsByQuote, quoteId, event, where);
      return;
    }
    case "subscription_cancelled": {
      const sub = recordDoc(raw, "subscription", where) as unknown as SubscriptionRecord;
      recordField(sub as unknown as Record<string, unknown>, "subscription_id", where);
      const event = recordDoc(raw, "event", where);
      const subject = event.subject as Record<string, unknown> | undefined;
      const priorSub = subscriptions.get(sub.subscription_id);
      if (!priorSub || priorSub.status === "deleted" || sub.status !== "deleted" ||
          typeof sub.endpoint !== "string" || !Array.isArray(sub.event_types) ||
          !Array.isArray(sub.scopes) || !isRecordObject(sub.subscriber) ||
          typeof sub.expires_at !== "string" || typeof sub.management_token_hash !== "string" ||
          typeof sub.nonce !== "string" || !isRecordObject(sub.agent_key) ||
          event.event_type !== "subscription.cancelled" ||
          subject?.subscription_id !== sub.subscription_id ||
          eventsBySubscription.has(sub.subscription_id)) {
        throw new Error(`${where}: malformed subscription_cancelled record`);
      }
      subscriptions.set(sub.subscription_id, structuredClone(sub));
      applySubjectEvent(eventsBySubscription, sub.subscription_id, event, where);
      return;
    }
    default:
      throw new Error(`${where}: unknown state record type ${JSON.stringify(raw.type)}`);
  }
}

interface StateStore {
  append(record: StateRecord): void;
}

let stateStore: StateStore | null = null;

/**
 * Persist-then-apply one mutation. With no MERCHANT_AGENT_PROTOCOL_STATE_FILE this is just the
 * apply (the original in-memory behavior). A failed append throws before
 * any in-memory change, which the router maps to a 500.
 */
function commit(record: StateRecord): void {
  stateStore?.append(record);
  applyRecord(record, "live transaction");
}

function metaRecord(key: KeyPair): MetaRecord {
  return {
    type: "meta",
    version: 1,
    key_id: key.key_id,
    private_key_pem: exportPrivateKeyPem(key),
    created_at: new Date().toISOString(),
  };
}

function parseMetaKey(record: Record<string, unknown>, where: string): KeyPair {
  if (record.version !== 1) throw new Error(`${where}: unsupported meta record version ${JSON.stringify(record.version)}`);
  const keyId = recordField(record, "key_id", where);
  const pem = recordField(record, "private_key_pem", where);
  try {
    return keyPairFromPrivateKeyPem(keyId, pem);
  } catch (err) {
    throw new Error(`${where}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/**
 * Open (creating parent dirs and the 0600 file if needed), repair a torn
 * final line, and replay the log into the in-memory maps. Returns the
 * store plus the signing key from the latest meta record, if any.
 * Throws on any corrupt complete line: serving partial state silently
 * would break single-use/idempotency guarantees, so startup fails loudly.
 */
function openStateStore(file: string): { store: StateStore; metaKey: KeyPair | null } {
  const path = resolve(file);
  mkdirSync(dirname(path), { recursive: true });
  const existed = existsSync(path);
  let fd = openSync(path, "a+", 0o600);
  let broken = false;
  let latestMeta: MetaRecord | null = null; // last meta record in the log
  let tailRecords = 0; // non-meta records after the last snapshot
  let compactSuppressedUntilBytes = 0; // no-benefit/failure cooldown
  let replayed = false; // compaction only once state reflects the log

  const fsyncDir = (): void => {
    try {
      const dirFd = openSync(dirname(path), "r");
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch { /* directory fsync unsupported on some filesystems */ }
  };

  /**
   * Cycle-5 compaction: atomically rewrite the log as meta + snapshot.
   * Runs only at a record boundary where in-memory state reflects
   * exactly the records already in the file (before an append, or after
   * startup replay), so snapshot+tail replay equals full replay. The
   * rewrite goes to a 0600 tmp file in the same directory, is fsynced,
   * renamed over the log, and the directory is fsynced; a crash before
   * the rename leaves the old log untouched (the stale tmp is cleaned
   * on the next startup). Only rewrites when the result is strictly
   * smaller; otherwise (or on failure) the log is left as-is and the
   * next attempt waits for meaningful growth, so a snapshot-sized log
   * is not re-serialized on every append. Compaction failure never
   * fails the mutation that triggered it: the append proceeds against
   * the intact log under the usual byte-cap rules.
   */
  const maybeCompact = (when: string): void => {
    if (!replayed || broken || !latestMeta) return;
    if (STATE_COMPACT_BYTES <= 0 && STATE_COMPACT_RECORDS <= 0) return;
    let size: number;
    try {
      size = fstatSync(fd).size;
    } catch {
      return;
    }
    const due = (STATE_COMPACT_BYTES > 0 && size >= STATE_COMPACT_BYTES) ||
      (STATE_COMPACT_RECORDS > 0 && tailRecords >= STATE_COMPACT_RECORDS);
    if (!due || size < compactSuppressedUntilBytes) return;
    try {
      // Rename would replace a symlink itself, not its target: never
      // compact through one (the state file must be a regular file).
      if (lstatSync(path).isSymbolicLink()) {
        console.error(`[reference] WARNING: state file ${path} is a symlink; compaction skipped (use a regular file)`);
        compactSuppressedUntilBytes = Number.MAX_SAFE_INTEGER;
        return;
      }
    } catch { return; }
    const suppress = (): void => {
      compactSuppressedUntilBytes = size + Math.max(64 * 1024, Math.floor(size / 4));
    };
    let content: Buffer;
    try {
      content = Buffer.from(
        JSON.stringify(latestMeta) + "\n" + JSON.stringify(buildSnapshotRecord(latestMeta)) + "\n",
        "utf8",
      );
    } catch (err) {
      console.error(`[reference] WARNING: state compaction (${when}) could not serialize snapshot: ${err instanceof Error ? err.message : String(err)}; log left unchanged`);
      suppress();
      return;
    }
    if (content.length >= size) {
      suppress(); // log is already snapshot-sized; nothing to gain
      return;
    }
    const tmp = `${path}.compact-${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
    let renamed = false;
    try {
      const tmpFd = openSync(tmp, "wx", 0o600);
      try {
        fchmodSync(tmpFd, 0o600);
        let written = 0;
        while (written < content.length) {
          const n = writeSync(tmpFd, content, written, content.length - written, null);
          if (n <= 0) throw new Error(`short write to compaction tmp file ${tmp}`);
          written += n;
        }
        fsyncSync(tmpFd);
      } finally {
        closeSync(tmpFd);
      }
      renameSync(tmp, path);
      renamed = true;
      fsyncDir();
      // The old fd points at the replaced inode; reopen the new file.
      closeSync(fd);
      fd = openSync(path, "a+", 0o600);
      fchmodSync(fd, 0o600);
      tailRecords = 0;
      compactSuppressedUntilBytes = 0;
      console.error(`[reference] compacted state file ${path} (${when}): ${size} -> ${content.length} bytes (meta + snapshot)`);
    } catch (err) {
      console.error(`[reference] WARNING: state compaction (${when}) failed: ${err instanceof Error ? err.message : String(err)}; ${renamed ? "snapshot is in place" : "original log left unchanged"}`);
      if (!renamed) {
        try { unlinkSync(tmp); } catch { /* stale tmp is cleaned on startup */ }
        suppress();
      } else {
        // Rename landed but reopening failed: refuse further mutations
        // rather than append to the replaced inode.
        broken = true;
      }
    }
  };

  const store: StateStore = {
    append(record: StateRecord): void {
      if (broken) throw new Error(`state file ${path} is unwritable after a failed append; restart required`);
      // Compact BEFORE appending: in-memory state reflects exactly the
      // records already in the log, so the snapshot is a clean record
      // boundary and this record becomes the first tail record. This
      // can also bring an over-cap log back under MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES;
      // if it does not, the cap rules below apply unchanged (safety
      // records still append, new commitments still stop).
      maybeCompact("pre-append");
      const line = Buffer.from(JSON.stringify(record) + "\n", "utf8");
      const start = fstatSync(fd).size;
      // Cycle-4 disk-fill bound: refuse growth past MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES.
      // Safety records tied to existing commitments (cancel, grant
      // revoke, subscription delete, delivery outcome, meta) still
      // append — each is finite per existing entity and blocking them
      // would strand users; new commitments are what stop.
      const safetyRecord = record.type === "meta" ||
        record.type === "cancellation_completed" ||
        record.type === "grant_revoked" ||
        record.type === "delivery_upsert" ||
        record.type === "quote_expired" ||
        record.type === "subscription_cancelled" ||
        (record.type === "subscription_upsert" && record.subscription.status === "deleted");
      if (STATE_MAX_BYTES > 0 && !safetyRecord && start + line.length > STATE_MAX_BYTES) {
        throw new StateCapacityError("state_file_bytes", STATE_MAX_BYTES);
      }
      try {
        let written = 0;
        while (written < line.length) {
          const n = writeSync(fd, line, written, line.length - written, null);
          if (n <= 0) throw new Error(`short write to state file ${path}`);
          written += n;
        }
        fsyncSync(fd);
      } catch (err) {
        // Roll back any partial bytes so the next append does not turn
        // them into a corrupt non-final line; if even that fails, refuse
        // further mutations rather than corrupt the log.
        try {
          ftruncateSync(fd, start);
          fsyncSync(fd);
        } catch {
          broken = true;
        }
        throw err;
      }
      if (record.type === "meta") latestMeta = record;
      else if (record.type === "snapshot") tailRecords = 0;
      else tailRecords++;
    },
  };
  try {
    fchmodSync(fd, 0o600); // the log holds the signing key; tighten pre-existing files too
    if (!existed) fsyncDir(); // make the file's creation itself durable (best effort)
    // Clean stale compaction tmp files from a crash before rename. The
    // original log is authoritative; a tmp is never read. Single-process
    // only: no other live server may be compacting this file.
    try {
      const prefix = `${basename(path)}.compact-`;
      for (const entry of readdirSync(dirname(path))) {
        if (entry.startsWith(prefix) && entry.endsWith(".tmp")) {
          try {
            unlinkSync(resolve(dirname(path), entry));
            console.error(`[reference] removed stale compaction tmp file ${entry} (crash before rename; log intact)`);
          } catch { /* best effort */ }
        }
      }
    } catch { /* directory listing is best effort */ }
    const size = fstatSync(fd).size;
    let content = Buffer.alloc(size);
    let read = 0;
    while (read < size) {
      const n = readSync(fd, content, read, size - read, read);
      if (n <= 0) throw new Error(`short read from state file ${path}`);
      read += n;
    }
    let needsNewline = false;
    if (size > 0 && content[size - 1] !== 0x0a) {
      const lastNewline = content.lastIndexOf(0x0a);
      const tail = content.subarray(lastNewline + 1).toString("utf8");
      let tailIsComplete = true;
      try {
        JSON.parse(tail);
      } catch {
        tailIsComplete = false;
      }
      if (tailIsComplete) {
        // Complete record whose trailing newline never landed; keep it and
        // normalize below so the next append starts on its own line.
        needsNewline = true;
      } else if (/"type"\s*:\s*"snapshot"/.test(tail)) {
        // A snapshot only becomes visible via atomic rename of a fully
        // fsynced tmp file, so a torn snapshot means corruption, not a
        // crash mid-append — and it may be the only copy of the state.
        // Never truncate it away: fail loudly.
        throw new Error(`state file ${path}: torn/corrupt snapshot record at end of file; refusing to start with partial state (restore from backup)`);
      } else {
        // Torn final line (crash mid-append): truncate it away before any
        // new append can make it a corrupt non-final line.
        console.error(`[reference] truncating torn final line (${size - lastNewline - 1} bytes) in state file ${path}`);
        ftruncateSync(fd, lastNewline + 1);
        fsyncSync(fd);
        content = content.subarray(0, lastNewline + 1);
      }
    }
    const lines = content.toString("utf8").split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    let metaKey: KeyPair | null = null;
    lines.forEach((line, index) => {
      const where = `state file ${path} line ${index + 1}`;
      let record: unknown;
      try {
        record = JSON.parse(line);
      } catch {
        throw new Error(`${where}: corrupt JSON line; refusing to start with partial state`);
      }
      if (!isRecordObject(record)) throw new Error(`${where}: state record must be a JSON object`);
      if (index === 0 && record.type !== "meta") {
        throw new Error(`${where}: first state record must be the meta (signing key) record`);
      }
      if (record.type === "meta") {
        metaKey = parseMetaKey(record, where); // later meta supersedes (key rotation)
        latestMeta = record as unknown as MetaRecord;
      } else if (record.type === "snapshot") {
        // The snapshot embeds a copy of the meta it was compacted with;
        // it must match the meta line preceding it, or the file is corrupt.
        const embedded = isRecordObject(record.state) ? record.state.meta : undefined;
        if (!latestMeta || !isRecordObject(embedded) ||
            embedded.key_id !== latestMeta.key_id ||
            embedded.private_key_pem !== latestMeta.private_key_pem) {
          throw new Error(`${where}: corrupt snapshot: embedded meta does not match the preceding meta record`);
        }
        tailRecords = 0;
      } else {
        tailRecords++;
      }
      applyRecord(record, where);
    });
    if (needsNewline) {
      writeSync(fd, "\n", null, "utf8");
      fsyncSync(fd);
    }
    replayed = true;
    // Startup compaction: collapse an over-threshold log (e.g. one grown
    // under a higher threshold, or full of superseded upserts) before
    // serving. Snapshot state is the exact replayed state here — the
    // TTL sweep runs later and its evictions fold into the next snapshot.
    maybeCompact("startup");
    return { store, metaKey };
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

/**
 * Resolve the signing key set, replaying durable state first when
 * MERCHANT_AGENT_PROTOCOL_STATE_FILE is set. Precedence: an explicitly configured key
 * (MERCHANT_AGENT_PROTOCOL_KEY_FILE / MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM) is the active signer and supersedes
 * the state file's meta record; otherwise the meta record's key is reused
 * across restarts, and on first creation a fresh key is generated and
 * persisted in the meta record before serving.
 */
function initKeySet(): { keys: KeyPair[]; active: KeyPair } {
  const keyId = process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID ?? "northwind-2026-1";
  const stateFile = process.env.MERCHANT_AGENT_PROTOCOL_STATE_FILE || undefined;
  if (!stateFile) {
    return loadKeySet({ file: process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE, privateKeyPem: process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM, keyId, label: "reference" });
  }
  const opened = openStateStore(stateFile);
  stateStore = opened.store;
  const metaKey = opened.metaKey;
  if (process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE || process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM) {
    const configured = loadKeySet({ file: process.env.MERCHANT_AGENT_PROTOCOL_KEY_FILE, privateKeyPem: process.env.MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM, keyId, label: "reference" });
    const clash = metaKey && configured.keys.find((k) => k.key_id === metaKey.key_id && k.public_key !== metaKey.public_key);
    if (clash) {
      throw new Error(`signing key ${metaKey.key_id} in state file ${resolve(stateFile)} differs from the configured key with the same key_id`);
    }
    if (!metaKey || metaKey.key_id !== configured.active.key_id || metaKey.public_key !== configured.active.public_key) {
      stateStore.append(metaRecord(configured.active));
    }
    const keys = [...configured.keys];
    if (metaKey && !keys.some((k) => k.key_id === metaKey.key_id)) {
      // Keep the previous signer discoverable (public only) so receipts it
      // signed still verify after rotation.
      keys.push({ ...metaKey, privateKey: null, status: "retiring" });
    }
    return { keys, active: configured.active };
  }
  if (metaKey) {
    if (process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID && process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID !== metaKey.key_id) {
      console.error(`[reference] MERCHANT_AGENT_PROTOCOL_KEY_ID=${process.env.MERCHANT_AGENT_PROTOCOL_KEY_ID} ignored; reusing signing key ${metaKey.key_id} from state file ${resolve(stateFile)}`);
    }
    return { keys: [metaKey], active: metaKey };
  }
  const generated = generateKeyPair(keyId);
  stateStore.append(metaRecord(generated));
  console.error(`[reference] generated signing key ${keyId} persisted in state file ${resolve(stateFile)} (0600) — back it up, never commit it`);
  return { keys: [generated], active: generated };
}

const keySet = ((): { keys: KeyPair[]; active: KeyPair } => {
  try {
    return initKeySet();
  } catch (err) {
    console.error(`FATAL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
})();
const key = keySet.active;



// --- Event replay (spec/EVENTS-AND-LIFECYCLE.md §8) -----------------------
// GET /merchant-agent-protocol/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?subject=quote:<id> | subscription:<id> | business
// GET /merchant-agent-protocol/events?subject=grant:<id>&after_sequence=N&limit=100
// GET /merchant-agent-protocol/events?since=<RFC3339>&limit=100   (cross-subject catch-up)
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
function replayAuthError(req: IncomingMessage, crossSubject: boolean): [number, string, string, string] | null {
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
function handleEventReplay(req: IncomingMessage, res: ServerResponse, url: URL,
  allEvents: Doc[], receiptExists: (id: string) => boolean): void {
  const subjectParam = url.searchParams.get("subject");
  const receiptParam = url.searchParams.get("receipt_id");
  const sinceParam = url.searchParams.get("since");
  let receiptId: string | null = null;
  let grantId: string | null = null;
  let quoteId: string | null = null;
  let subscriptionId: string | null = null;
  let businessSubject = false;
  if (subjectParam === "business") {
    businessSubject = true;
  } else if (subjectParam) {
    const m = subjectParam.match(/^(receipt|grant|quote|subscription):(.+)$/);
    if (!m) return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id>, quote:<quote_id>, " +
      "subscription:<subscription_id>, grant:<grant_id>, or business.");
    if (m[1] === "receipt") receiptId = m[2];
    else if (m[1] === "grant") grantId = m[2];
    else if (m[1] === "quote") quoteId = m[2];
    else subscriptionId = m[2];
  } else if (receiptParam) receiptId = receiptParam;
  if (!receiptId && !grantId && !quoteId && !subscriptionId && !businessSubject && !sinceParam) {
    return fail(res, 400, "validation", "missing_replay_query",
      "Provide subject=receipt:<id>, subject=quote:<id>, subject=subscription:<id>, " +
      "subject=grant:<id>, or subject=business (optionally after_sequence) or since=<RFC3339>.");
  }
  if (grantId) {
    // Grant event history is the grantor's: the grant's management token
    // authorizes it, or the configured events-token auth (§6.4) does.
    const grant = grants.get(grantId);
    if (!managementTokenMatches(grant, bearerToken(req))) {
      if (!EVENTS_TOKEN) return invalidManagementToken(res, "grant");
      const authError = replayAuthError(req, false);
      if (authError) return fail(res, authError[0], authError[1] as ErrorCategory, authError[2], authError[3]);
    }
  } else if (subscriptionId) {
    // Subscription event history is the subscriber's: the ended
    // subscription's management token (tombstone retained) authorizes
    // it, or the configured events-token auth does.
    const sub = subscriptions.get(subscriptionId);
    if (!managementTokenMatches(sub, bearerToken(req))) {
      if (!EVENTS_TOKEN) return invalidManagementToken(res);
      const authError = replayAuthError(req, false);
      if (authError) return fail(res, authError[0], authError[1] as ErrorCategory, authError[2], authError[3]);
    }
  } else {
    const authError = replayAuthError(req, !receiptId && !quoteId && !businessSubject);
    if (authError) return fail(res, authError[0], authError[1] as ErrorCategory, authError[2], authError[3]);
  }
  // Cycle 20: authenticated reads must not be bypassable via event
  // replay (signed read proof, action "events.read", before existence).
  if (receiptId && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const readIssue = authenticatedReadIssue(req, receipts.get(receiptId), "events.read", approvals);
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  // Cycle 21: quote-subject replay is not a quote-UUID capability under
  // authenticated reads either (signed owner proof, before existence).
  if (quoteId && REQUIRE_AUTHENTICATED_READS && !EVENTS_TOKEN) {
    const approvalId = approvalByQuote.get(quoteId);
    const readIssue = signedOwnerProofIssue(req, { action: "events.read",
      fields: { quote_id: quoteId },
      approval: approvalId ? approvals.get(approvalId) : undefined,
      ownerKeyHash: quoteOwnerAgent.get(quoteId) });
    if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message);
  }
  if (receiptId && !receiptExists(receiptId)) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
  if (quoteId && !quotes.has(quoteId) && !eventsByQuote.has(quoteId)) {
    return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  }
  const subjectMatches = (e: Doc): boolean => {
    const subject = e.subject as Record<string, unknown> | undefined;
    if (receiptId) return subject?.receipt_id === receiptId;
    if (grantId) return subject?.grant_id === grantId;
    if (quoteId) return subject?.quote_id === quoteId && !subject?.receipt_id;
    if (subscriptionId) return subject?.subscription_id === subscriptionId;
    if (businessSubject) {
      return !subject?.receipt_id && !subject?.grant_id &&
        !subject?.quote_id && !subject?.subscription_id;
    }
    return true; // cross-subject since: every subject alike
  };
  let sinceMs: number | null = null;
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
  const subjectLabel = receiptId ? `receipt:${receiptId}`
    : grantId ? `grant:${grantId}`
    : quoteId ? `quote:${quoteId}`
    : subscriptionId ? `subscription:${subscriptionId}`
    : businessSubject ? "business" : null;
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
  const sorted = [...allEvents].sort((x, y) => Number(x.sequence) - Number(y.sequence));
  const cutoffMs = Date.now() - EVENT_RETENTION_MS;
  const retained = sorted.filter((e) => Date.parse(String(e.occurred_at)) >= cutoffMs);
  const earliestAvailable = retained.length ? Number(retained[0].sequence) : null;
  const latestSequence = sorted.length ? Number(sorted[sorted.length - 1].sequence) : null;
  const matching = retained.filter((e) =>
    Number(e.sequence) > afterSequence && subjectMatches(e) &&
    (sinceMs === null || Date.parse(String(e.occurred_at)) >= sinceMs));
  const page = matching.slice(0, limit);
  const hasMore = matching.length > page.length;
  const nextCursor = hasMore
    ? Buffer.from(JSON.stringify({ v: 1, after: Number(page[page.length - 1].sequence), f: fingerprint }), "utf8")
        .toString("base64url")
    : null;
  // Gap detection: anything the caller asked for that retention has already
  // dropped. Global-sequence gap (subject sequences are a sparse
  // subsequence); the per-subject hash chain is the precise check.
  let gap: Record<string, unknown> = { detected: false };
  const pruned = sorted.filter((e) =>
    Number(e.sequence) > afterSequence && Date.parse(String(e.occurred_at)) < cutoffMs &&
    subjectMatches(e) &&
    (sinceMs === null || Date.parse(String(e.occurred_at)) >= sinceMs));
  if (pruned.length) {
    gap = { detected: true, reason: "retention_window", scope: "global_sequence",
      missing_from_sequence: Number(pruned[0].sequence),
      missing_to_sequence: Number(pruned[pruned.length - 1].sequence),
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
  const subjectKey = (e: Doc): string => {
    const subject = e.subject as Record<string, unknown> | undefined;
    return subject?.receipt_id ? `receipt:${String(subject.receipt_id)}`
      : subject?.subscription_id ? `subscription:${String(subject.subscription_id)}`
      : subject?.grant_id ? `grant:${String(subject.grant_id)}`
      : subject?.quote_id ? `quote:${String(subject.quote_id)}` : "business";
  };
  const chainLinked = page.every((e, i) => i === 0 ||
    ((e.previous_event_hash as Hash | null)?.value ?? null) === ((page[i - 1].event_hash as Hash | undefined)?.value ?? null) ||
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
      also: "(subject, sequence)",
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
function negotiateExtensions(req: IncomingMessage, res: ServerResponse): boolean {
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
function send(res: ServerResponse, status: number, body: unknown,
    headers?: Record<string, string>): void {
  res.writeHead(status, { "content-type": "application/json",
    "cache-control": "no-store", "referrer-policy": "no-referrer", ...headers });
  res.end(JSON.stringify(body, null, 2));
}

/** Schema-shaped error object (schemas/error.schema.json), sent unwrapped. */
function fail(
  res: ServerResponse,
  status: number,
  category: ErrorCategory,
  code: string,
  message: string,
  fieldErrors?: Array<{ field: string; issue: string }>,
  headers?: Record<string, string>,
): void {
  send(res, status, {
    code: `merchant-agent-protocol.${category}.${code}`,
    category,
    message,
    retryable: category === "transient" || category === "capacity",
    http_status: status,
    ...(fieldErrors ? { field_errors: fieldErrors } : {}),
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  }, headers);
}

/** Client error carrying taxonomy fields; thrown by readJson, mapped in the router. */
class RequestError extends Error {
  status: number;
  category: ErrorCategory;
  code: string;
  constructor(status: number, category: ErrorCategory, code: string, message: string) {
    super(message);
    this.status = status;
    this.category = category;
    this.code = code;
  }
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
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
interface RateConfig { limit: number; burst: number }
const rateConfig = (name: string, limit: number, burst: number): RateConfig => ({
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
};
const RATE_MAX_BUCKETS = Math.max(16, envInt("MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_MAX_BUCKETS", 10_000, 16));
const RATE_TRUST_PROXY = process.env.MERCHANT_AGENT_PROTOCOL_RATE_LIMIT_TRUST_PROXY === "1";
interface RateDenial { reason: string; retryAfterMs: number }
interface TokenBucketLimiter {
  acquire(key: string): { allowed: true; release(): void } | ({ allowed: false } & RateDenial);
  prune(): number;
}
// Same semantics as gateway/outbound.mjs createEndpointRateLimiter
// (duplicated: this server is a single self-contained file).
function createTokenBucketLimiter(cfg: RateConfig): TokenBucketLimiter {
  const capacity = cfg.burst;
  const refillPerMs = cfg.limit / 60_000;
  const buckets = new Map<string, { tokens: number; updatedAt: number; inFlight: number }>();
  const refill = (b: { tokens: number; updatedAt: number; inFlight: number }) => {
    const now = Date.now();
    b.tokens = Math.min(capacity, b.tokens + Math.max(0, now - b.updatedAt) * refillPerMs);
    b.updatedAt = now;
    return b;
  };
  function prune(): number {
    let evicted = 0;
    for (const [k, v] of buckets) {
      if (v.inFlight === 0 && refill(v).tokens >= capacity) { buckets.delete(k); evicted++; }
    }
    return evicted;
  }
  return {
    prune,
    acquire(key: string) {
      let b = buckets.get(key);
      if (!b) {
        if (buckets.size >= RATE_MAX_BUCKETS) prune();
        if (buckets.size >= RATE_MAX_BUCKETS) {
          return { allowed: false as const, reason: "capacity", retryAfterMs: 1000 };
        }
        b = { tokens: capacity, updatedAt: Date.now(), inFlight: 0 };
        buckets.set(key, b);
      }
      refill(b);
      if (b.tokens < 1) {
        return { allowed: false as const, reason: "rate",
          retryAfterMs: Math.max(1, Math.ceil((1 - b.tokens) / refillPerMs)) };
      }
      b.tokens -= 1;
      b.inFlight += 1;
      let released = false;
      return { allowed: true as const, release() {
        if (!released) { released = true; b.inFlight = Math.max(0, b.inFlight - 1); }
      } };
    },
  };
}
const inboundLimiters = {
  read: createTokenBucketLimiter(RATE_LIMITS.read),
  quote: createTokenBucketLimiter(RATE_LIMITS.quote),
  write: createTokenBucketLimiter(RATE_LIMITS.write),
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
function clientIpBucket(req: IncomingMessage): string {
  if (RATE_TRUST_PROXY) {
    const first = String(req.headers["x-forwarded-for"] ?? "").split(",").at(-1).trim();
    if (isIP(first)) return rateLimitBucketKey(first);
  }
  return rateLimitBucketKey(req.socket.remoteAddress ?? "unknown");
}
/** 429 taxonomy error (TRUST-AND-IDENTITY §6.3): policy.rate_limited. */
function rateLimited(res: ServerResponse, denial: RateDenial, scope: string, cfg: RateConfig): void {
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
  }, { "retry-after": String(retryAfterSeconds) });
}
/** 429 when a bounded state map / the JSONL log is at capacity. */
function stateCapacityExceeded(res: ServerResponse, resource: string, limit: number, extraDetails?: Record<string, unknown>): void {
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
  }, { "retry-after": "60" });
}
/** Consume one token; returns the denial (response not yet sent) or null. */
function consumeToken(limiter: TokenBucketLimiter, key: string): RateDenial | null {
  const grant = limiter.acquire(key);
  if (!grant.allowed) return grant;
  grant.release(); // inbound limiting is rate-only, no concurrency hold
  return null;
}
/** Router gate: per-IP bucket by route class. True = denied, response sent. */
function inboundRateLimited(req: IncomingMessage, res: ServerResponse, pathname: string): boolean {
  if (pathname === "/health") return false; // liveness probes stay cheap
  const cls = req.method === "POST" && pathname.endsWith("/merchant-agent-protocol/actions/quote") ? "quote"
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
function agentRateLimited(req: IncomingMessage, res: ServerResponse, agentPublicKey: string): boolean {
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
function challengeRateLimited(res: ServerResponse, endpoint: string, agentPublicKey: string): boolean {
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
const quoteOwnerIp = new Map<string, string>();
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

// Weight of an already-issued quote, recomputed from its stored
// parameters + catalog so replayed holds (no in-memory owner) still
// spend weighted units against the global/unsigned budgets.
function storedQuoteWeight(q) {
  const params = isPlainObject(q.parameters) ? q.parameters : {};
  const svc = typeof params.service_id === "string" && Object.hasOwn(SERVICES, params.service_id)
    ? SERVICES[params.service_id] : undefined;
  const party = Number.isInteger(params.party_size) ? params.party_size : 1;
  return quoteHoldWeight({ units: party, durationMinutes: svc?.duration_minutes,
    amountMinor: svc ? svc.price.amount_minor * party : q.price?.amount_minor });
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
      !(SIGNING_ALGORITHMS as readonly string[]).includes(signer.algorithm) ||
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
  if (!resolved || resolved.algorithm !== signer.algorithm ||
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
  if (!principalKey || !(SIGNING_ALGORITHMS as readonly string[]).includes(principalKey.algorithm) ||
      typeof principalKey.key_id !== "string" || !principalKey.key_id ||
      typeof principalKey.public_key !== "string" || !principalKey.public_key ||
      !principalSignature || principalSignature.algorithm !== principalKey.algorithm ||
      principalSignature.key_id !== principalKey.key_id) {
    return invalid("Mandate requires a principal signing key and matching principal signature.");
  }
  if (mandate.kind === "standing_mandate") {
    const agentKey = agentKeyOf(body);
    if (!agentKey || principalKey.algorithm !== agentKey.algorithm ||
        principalKey.public_key !== agentKey.public_key) {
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
async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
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
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += (chunk as Buffer).length;
    if (total > MAX_BODY_BYTES) {
      throw new RequestError(413, "validation", "body_too_large", `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    }
    chunks.push(chunk as Buffer);
  }
  if (total === 0) return {};
  // CSRF guard: a non-empty body must be declared application/json, so a
  // cross-site form post (text/plain etc.) can never smuggle a JSON body.
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    throw new RequestError(415, "validation", "unsupported_content_type",
      "Request body must be application/json.");
  }
  let parsed: unknown;
  try {
    // Duplicate keys at any depth reject before canonicalization
    // (KNOWN-ISSUES #9); malformed JSON keeps invalid_json.
    parsed = parseJsonStrict(Buffer.concat(chunks).toString("utf8"));
  } catch (err) {
    if (err instanceof DuplicateJsonKeyError) {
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
  "approval_method", "payment_authorization", "signature", "extensions", "signer", "mandate", "protocol_version",
]);

type ApprovalProblem = { status: number; category: ErrorCategory; code: string; message: string };
const problem = (status: number, category: ErrorCategory, code: string, message: string): ApprovalProblem =>
  ({ status, category, code, message });

function isMoney(v: unknown): v is Money {
  // Closed shape: exactly {amount_minor, currency}, safe-integer minor units.
  return isPlainObject(v) && Object.keys(v).length === 2 &&
    Object.hasOwn(v, "amount_minor") && Object.hasOwn(v, "currency") &&
    Number.isSafeInteger(v.amount_minor) && (v.amount_minor as number) >= 0 &&
    typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);
}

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
const unknownCritical = (where: string, field: string): ApprovalProblem =>
  problem(400, "validation", "unknown_critical_field",
    `Unknown critical field: ${where}.${field}; consent/payment/identity-bearing unknowns are refused, not ignored.`);
function closedKeysIssue(value: unknown, allowed: string[], where: string): ApprovalProblem | null {
  if (!isPlainObject(value)) return null;
  for (const field of Object.keys(value)) {
    if (!allowed.includes(field)) return unknownCritical(where, field);
  }
  return null;
}
function extensionsIssue(extensions: unknown): ApprovalProblem | null {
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
function businessRefIssue(value: unknown, expectedDomain: unknown, where: string,
    mismatch: ApprovalProblem): ApprovalProblem | null {
  const issue = closedKeysIssue(value, ["domain", "legal_name"], where);
  if (issue) return issue;
  if (!isPlainObject(value) || typeof value.domain !== "string" ||
      value.domain !== expectedDomain ||
      (value.legal_name !== undefined && typeof value.legal_name !== "string")) {
    return mismatch;
  }
  return null;
}
const moneyEqual = (a: unknown, b: unknown): boolean =>
  isMoney(a) && isMoney(b) && a.amount_minor === b.amount_minor && a.currency === b.currency;
/** Canonical cap: quote.payment.amount_cap (price when the quote names none). */
function canonicalCap(quote: Doc): Money | null {
  const raw = (quote.payment as Record<string, unknown> | undefined)?.amount_cap;
  if (raw === undefined) return quote.price as Money;
  return isMoney(raw) ? raw : null;
}
/** Effective cap for grant accounting: approval payment cap ?? quote cap ?? price. */
function effectiveCap(approval: Doc, quote: Doc | undefined): Money | null {
  const payment = approval.payment_authorization as Record<string, unknown> | undefined;
  if (isMoney(payment?.amount_cap)) return payment.amount_cap as Money;
  if (!quote) return null;
  return canonicalCap(quote) ?? (quote.price as Money);
}

// Receipt-ID capability: cancel/dispute require a signed ownership request
// from the receipt approval's approver, signed by the approval's agent key.
// Nonces are single-use in memory; the one exception is an idempotent
// cancel replay against an already-cancelled receipt (same receipt only).
const receiptRequestNonces = new Map<string, { action: string; receipt_id: string }>();
const RECEIPT_REQUEST_FIELDS = [
  "receipt_id", "idempotency_key", "action", "requester", "nonce",
  "requested_at", "reason", "description", "extensions", "signature", "protocol_version",
];
function receiptOwnershipIssue(body: Record<string, unknown>, receipt: Doc, action: string,
    alreadyCancelled = false):
    { issue: ApprovalProblem | null; nonceKey?: string; replay?: boolean } {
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
  const ext = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKey = isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
  if (body.action === undefined || !isPlainObject(body.requester) ||
      typeof body.nonce !== "string" || typeof body.requested_at !== "string" ||
      !agentKey || !isPlainObject(body.signature)) {
    return { issue: required };
  }
  const approval = approvals.get(String(receipt.approval_id));
  const approver = isPlainObject(approval?.approver) ? approval.approver : undefined;
  const approvalExt = isPlainObject(approval?.extensions)
    ? (approval.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const approvalAgentKey = isPlainObject(approvalExt?.agent_signing_key)
    ? approvalExt.agent_signing_key : undefined;
  const requester = body.requester;
  const signature = body.signature as Record<string, unknown>;
  if (!approval || !approver || !approvalAgentKey ||
      body.action !== action ||
      requester.type !== approver.type ||
      requester.pseudonymous_id !== approver.pseudonymous_id ||
      requester.platform !== approver.platform ||
      !(SIGNING_ALGORITHMS as readonly string[]).includes(agentKey.algorithm) ||
      agentKey.algorithm !== approvalAgentKey.algorithm ||
      typeof agentKey.public_key !== "string" ||
      agentKey.public_key !== approvalAgentKey.public_key ||
      (approvalAgentKey.key_id !== undefined && agentKey.key_id !== approvalAgentKey.key_id) ||
      signature.algorithm !== agentKey.algorithm ||
      signature.key_id !== agentKey.key_id ||
      typeof signature.value !== "string" ||
      (body.nonce as string).length < 16 || (body.nonce as string).length > 256 ||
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
    agentKey.public_key, body.nonce].map(String).join("|");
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
 * consent rules). Returns the first problem found, or null. Recording
 * (nonce/id/quote binding) happens only after this passes, so a rejected
 * approval never burns the quote for the legitimate approver.
 */
function validateApproval(body: Record<string, unknown>, quote: Doc): ApprovalProblem | null {
  const price = quote.price as Money;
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
    closedKeysIssue((body.scope as Record<string, unknown> | undefined)?.max_amount,
      ["amount_minor", "currency"], "scope.max_amount") ||
    closedKeysIssue((body.payment_authorization as Record<string, unknown> | undefined)?.amount_cap,
      ["amount_minor", "currency"], "payment_authorization.amount_cap") ||
    closedKeysIssue((body.payment_authorization as Record<string, unknown> | undefined)?.commitment_hash,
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
  if (approvals.has(body.approval_id as string) || (typeof body.nonce === "string" && approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  const priorApproval = approvals.get(approvalByQuote.get(String(quote.quote_id)) ?? "");
  if (priorApproval && Date.parse(String(priorApproval.expires_at)) > Date.now() &&
      !invalidatedApprovals.has(String(priorApproval.approval_id))) {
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
  if (!["user", "delegate"].includes(String(approver.type)) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  const businessIssue = businessRefIssue(body.business, (quote.business as Record<string, unknown> | undefined)?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return businessIssue;
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(String(body.approved_at ?? ""));
  const expiresAt = Date.parse(String(body.expires_at ?? ""));
  if (Number.isNaN(approvedAt) || approvedAt > now + 5 * 60_000 ||
      approvedAt < Date.parse(String(quote.issued_at)) - 5 * 60_000) {
    return problem(400, "consent", "invalid_approval_time", "approved_at must be a valid date-time within clock-skew tolerance of the quote and not in the future.");
  }
  if (Number.isNaN(expiresAt) || expiresAt <= now) {
    return problem(410, "consent", "approval_expired", "Approval has expired.");
  }
  if (expiresAt > Date.parse(String(quote.expires_at))) {
    return problem(400, "consent", "approval_outlives_quote", "Approval expires_at must not exceed the quote expiry.");
  }
  if (!APPROVAL_METHODS.has(String(body.approval_method))) {
    return problem(400, "validation", "invalid_approval_method", "approval_method is not recognized.");
  }
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(String(body.approval_method))) {
    return problem(403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  const scope = body.scope;
  const scopeIssue = closedKeysIssue(scope,
    ["max_amount", "data_fields_consented", "purpose"], "scope");
  if (scopeIssue) return scopeIssue;
  if (isPlainObject(scope) && (scope as Record<string, unknown>).purpose !== undefined && typeof (scope as Record<string, unknown>).purpose !== "string") {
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
    ? closedKeysIssue((scope as Record<string, unknown>).max_amount, ["amount_minor", "currency"], "scope.max_amount")
    : null;
  if (scopeCapIssue) return scopeCapIssue;
  if (!isPlainObject(scope) || !moneyEqual((scope as Record<string, unknown>).max_amount, cap)) {
    return problem(403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const allowedFields = new Set(
    ((quote.data_required ?? []) as Array<Record<string, unknown>>).map((d) => String(d.field)),
  );
  const consented = (scope as Record<string, unknown>).data_fields_consented;
  if (!Array.isArray(consented) || consented.some((f) => typeof f !== "string") ||
      new Set(consented).size !== consented.length) {
    return problem(400, "validation", "invalid_scope", "scope.data_fields_consented must be an array of unique field names.");
  }
  for (const field of consented as string[]) {
    if (!allowedFields.has(field)) {
      return problem(403, "policy", "data_overcollection", `Data field ${field} is not in the quote's data_required.`);
    }
  }
  for (const d of (quote.data_required ?? []) as Array<Record<string, unknown>>) {
    if (d.required === true && !(consented as string[]).includes(String(d.field))) {
      return problem(403, "consent", "required_data_not_consented", `Required data field ${d.field} was not consented to.`);
    }
  }
  const paymentRequired = (quote.payment as Record<string, unknown> | undefined)?.required === true;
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
    const quotePayment = quote.payment as Record<string, unknown> | undefined;
    const expectedPurpose = quotePayment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
    const offeredMethods = Array.isArray(quotePayment?.methods) ? quotePayment.methods : [];
    if (!PAYMENT_METHODS.has(String(payment.method)) ||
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
    const validUntil = Date.parse(String(payment.valid_until ?? ""));
    if (!PAYMENT_PURPOSES.has(String(payment.purpose)) || payment.purpose !== expectedPurpose ||
        Number.isNaN(validUntil) || validUntil <= now ||
        validUntil > expiresAt || validUntil > Date.parse(String(quote.expires_at))) {
      return problem(402, "payment", "payment_authorization_invalid",
        `payment_authorization.purpose must be ${expectedPurpose} for this quote and valid_until must be in the future, no later than the approval and quote expiries.`);
    }
    if (payment.quote_id !== undefined && payment.quote_id !== quote.quote_id) {
      return problem(402, "payment", "payment_authorization_invalid",
        "payment_authorization.quote_id must equal the quote_id when present.");
    }
    if (payment.business !== undefined) {
      const issue = businessRefIssue(payment.business,
        (quote.business as Record<string, unknown> | undefined)?.domain,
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
      const mandate = payment.mandate_ref as Record<string, unknown>;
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
          typeof mandateHash.value !== "string" || !/^[a-f0-9]{64}$/.test(String(mandateHash.value))) {
        return problem(402, "payment", "payment_authorization_invalid",
          "payment_authorization.mandate_ref must be {type, mandate_id, mandate_hash:{algorithm:'sha-256',value}} with non-empty string type/mandate_id.");
      }
    }
  }
  // A payment authorization voided by a grant revocation can never be
  // reused, under any grant or none.
  if (isPlainObject(payment) && typeof payment.authorization_id === "string" &&
      voidedPaymentAuthorizations.has(payment.authorization_id)) {
    return problem(402, "payment", "payment_authorization_voided",
      "Payment authorization was voided (grant revoked); a fresh authorization is required.");
  }
  // Standing-grant binding: everything except the agent-key match, which
  // only the approve handler can check (it holds the verified agent key).
  const grantIssue = validateGrantBinding({
    grantId: body.grant_id,
    paymentGrantId: isPlainObject(payment) ? payment.grant_id : undefined,
    approver: {
      pseudonymous_id: approver.pseudonymous_id as string,
      platform: approver.platform as string,
    },
    agentPublicKey: null,
    capabilityId: String(body.capability_id ?? quote.capability_id),
    dataFieldsConsented: consented as string[],
    payment: isPlainObject(payment) ? payment : null,
    price,
    quoteCap: cap,
  });
  if (grantIssue) return grantIssue;
  const signerIssue = signerAuthorityIssue(body, approver.platform as string, approvedAt);
  if (signerIssue) return signerIssue;
  const mandateProblem = mandateIssue(body, quote, approver, cap, consented as string[]);
  if (mandateProblem) return mandateProblem;
  return null;
}

const businessRef = { domain: BUSINESS_DOMAIN, legal_name: BUSINESS_LEGAL_NAME };


// --- Cycle-4 versioning: signed instances + capability semantics hash -----
// protocol_version rides inside every signed instance this server issues
// (quote, receipt, grant, lifecycle event) and is enforced on signed
// requests it accepts (approval, grant, subscription, cancel/dispute):
// a present-but-unsupported value is refused, never guessed at. Missing
// means a pre-cycle-4 peer speaking 0.1 (required from the next minor).
function protocolVersionIssue(body: Record<string, unknown>): ApprovalProblem | null {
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
function capabilityHash(capability: Record<string, unknown>): Hash {
  const projection = Object.fromEntries(
    CAPABILITY_SEMANTIC_FIELDS.filter((k) => capability[k] !== undefined)
      .map((k) => [k, capability[k]]));
  return sha256Hash(projection);
}
function capabilityBinding(capabilityId: string): { capability_version: string; capability_hash: Hash } {
  const doc = capabilities() as { capabilities: Array<Record<string, unknown>> };
  const cap = doc.capabilities.find((c) => c.capability_id === capabilityId);
  return { capability_version: String(cap?.version ?? "1.0.0"),
    capability_hash: (cap?.capability_hash as Hash) ?? capabilityHash(cap ?? {}) };
}
function discoveryCapabilities(): Array<Record<string, unknown>> {
  const doc = capabilities() as { capabilities: Array<Record<string, unknown>> };
  return doc.capabilities.map((c) => ({
    capability_id: c.capability_id, version: c.version, capability_hash: c.capability_hash,
  }));
}

function discoveryDoc(): Doc {
  return signDoc(
    {
      merchant_agent_protocol_version: PROTOCOL_VERSION,
      protocol_versions: [PROTOCOL_VERSION],
      environment: MERCHANT_AGENT_PROTOCOL_ENVIRONMENT,
      business: {
        legal_name: BUSINESS_LEGAL_NAME,
        display_name: "Northwind Studio",
        domain: BUSINESS_DOMAIN,
        service_areas: ["US-CA"],
      },
      signing_keys: publicSigningKeys(keySet.keys, "discovery"),
      endpoints: {
        capabilities: `${PUBLIC_ORIGIN}/merchant-agent-protocol/capabilities`,
        actions: `${PUBLIC_ORIGIN}/merchant-agent-protocol/actions`,
        events: `${PUBLIC_ORIGIN}/merchant-agent-protocol/events`,
        webhooks: `${PUBLIC_ORIGIN}/merchant-agent-protocol/events/subscriptions`,
        grants: `${PUBLIC_ORIGIN}/merchant-agent-protocol/grants`,
        openapi: `${PUBLIC_ORIGIN}/merchant-agent-protocol/openapi.json`,
      },
      capabilities: discoveryCapabilities(),
      supported_action_types: ["reserve", "cancel", "support"],
      vertical_profiles: ["appointments"],
      conformance_level: "L4",
      policies: {
        data_use_url: `${PUBLIC_ORIGIN}/privacy`,
        agent_conduct_url: `${PUBLIC_ORIGIN}/agent-policy`,
        terms_url: `${PUBLIC_ORIGIN}/terms`,
        retention_days: 90,
        event_retention_days: EVENT_RETENTION_DAYS,
        authenticated_reads: REQUIRE_AUTHENTICATED_READS,
        signer_authority_required: REQUIRE_SIGNER_AUTHORITY,
        rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
        abuse_policy: abusePolicyDeclaration(),
      },
      verification_claims: [{ claim: "domain_control", issuer: BUSINESS_DOMAIN }],
      scopes_supported: [
        { id: "bookings.create", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" },
        { id: "bookings.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
        { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
        { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
        { id: "receipts.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
        { id: "payments.authorize", change: "write", reversibility: "time_limited", personal_data: "sensitive" },
      ],
      extensions_supported: [{ id: "io.github.jingyao1991.merchant-agent-protocol.reference", version: "1", required: false }],
      graceful_gaps: {
        unsupported: [
          { action: "walk_in_waitlist", reason: "No live waitlist via agents", alternative: `${PUBLIC_ORIGIN}/book` },
          { action: "medical_advice", reason: "Cannot give medical advice via agents", alternative: `Email support@${BUSINESS_DOMAIN}` },
        ],
        feedback_endpoint: `${PUBLIC_ORIGIN}/merchant-agent-protocol/feedback`,
        human_hours: "Mon-Fri 9:00-17:00 PT",
      },
      conversation_policy: {
        ai_disclosure_required: true, human_handoff_available: true,
        participant: { kind: "ai_agent", role: "business_agent", display_name: "Northwind assistant", disclosure: "AI assistant for Northwind Studio" },
      },
      human_fallback: {
        url: `${PUBLIC_ORIGIN}/book`,
        support_email: `support@${BUSINESS_DOMAIN}`,
      },
      updated_at: new Date().toISOString(),
    },
    key,
  );
}

function capabilityDefinitions(): unknown {
  return {
    capabilities: [
      {
        capability_id: CAPABILITY_ID,
        version: "1.0.0",
        action_type: "reserve",
        title: "Reserve an appointment",
        description: "Reserve an appointment slot. Quote is binding until expiry.",
        business: businessRef,
        input_schema: {
          type: "object",
          required: ["service_id", "starts_at"],
          properties: {
            service_id: { type: "string", enum: Object.keys(SERVICES) },
            starts_at: { type: "string", format: "date-time" },
            party_size: { type: "integer", minimum: 1, maximum: 4 },
          },
          additionalProperties: false,
        },
        output_schema: {
          type: "object",
          required: ["booking_reference", "starts_at", "service_id"],
          properties: {
            booking_reference: { type: "string" },
            starts_at: { type: "string", format: "date-time" },
            service_id: { type: "string" },
          },
        },
        pricing: { model: "quoted", currency: "USD", notes: "Exact price is fixed in the signed quote." },
        commitment: {
          binding_quote: true,
          hold_duration_seconds: Math.round(QUOTE_TTL_MS / 1000), // integer: canonical-safe
          cancellation_policy: CANCELLATION_POLICY,
        },
        approval_requirement: "user_approval",
        scopes: [{ id: "bookings.create", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" }],
        data_required: DATA_REQUIRED,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        rate_limits: { requests_per_minute: RATE_LIMITS.quote.limit, burst: RATE_LIMITS.quote.burst },
        sla: { response_time_ms_p95: 2000, availability_percent: 99 },
        error_codes: [
          "merchant-agent-protocol.validation.unknown_capability",
          "merchant-agent-protocol.capacity.slot_unavailable",
          "merchant-agent-protocol.consent.commitment_hash_mismatch",
          "merchant-agent-protocol.payment.payment_authorization_invalid",
        ],
        vertical_profiles: ["appointments"],
        extensions: {
          // Non-normative sample so agents/validators can construct a valid
          // request. Reference-implementation extension, not core protocol.
          "io.github.jingyao1991.merchant-agent-protocol.reference": {
            example_input: { service_id: "haircut", starts_at: "2030-01-01T10:00:00Z", party_size: 1 },
          },
        },
      },
    ],
  };
}

/**
 * Build a signed, hash-chained lifecycle event
 * (schemas/lifecycle-event.schema.json) without recording it: `prior` is
 * the receipt's existing (or, within one execution, already-built) events
 * and `sequence` the next global sequence. Recording happens in
 * applyRecord(), after the transaction record is durable, so a failed
 * append consumes no sequence and leaves no event behind.
 */
function capabilities(): unknown {
  const doc = capabilityDefinitions() as { capabilities: Array<Record<string, unknown>> };
  return { capabilities: doc.capabilities.map((c) => ({ ...c, capability_hash: capabilityHash(c) })) };
}

/** Live OpenAPI document from actual capabilities(); base = public origin. */
function openApiDoc(): unknown {
  const caps = (capabilities() as { capabilities: Array<Record<string, unknown>> }).capabilities;
  return buildOpenApi(null, caps, {
    base: PUBLIC_ORIGIN,
    ep: { openapi: `${PUBLIC_ORIGIN}/merchant-agent-protocol/openapi.json` },
    displayName: "Northwind Studio",
    capHashes: new Map(caps.map((c) => [c.capability_id, c.capability_hash])),
  });
}

function buildEvent(
  eventType: string,
  subject: Record<string, unknown>,
  payload: Record<string, unknown>,
  prior: Doc[],
  sequence: number,
): Doc {
  const previous = prior[prior.length - 1];
  const unsigned: Record<string, unknown> = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: new Date().toISOString(),
    sequence,
    actor: { type: "business", id: BUSINESS_DOMAIN },
    subject: { ...subject, capability_id: CAPABILITY_ID, business: businessRef },
    previous_event_hash: previous ? (previous.event_hash as Hash) : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  return signDoc(unsigned, key) as Doc;
}

/**
 * Quote/subscription-subject events (EVENTS §2-§3): same signed,
 * sequenced, hash-chained envelope as receipt/grant events, chained per
 * subject. Built uncommitted so they ride inside the persistence
 * transaction of the transition that caused them.
 */
function buildSubjectEvent(
  eventType: string,
  subject: Record<string, unknown>,
  payload: Record<string, unknown>,
  prior: Doc[],
  sequence: number,
  occurredAt?: string,
): Doc {
  const previous = prior[prior.length - 1];
  const unsigned: Record<string, unknown> = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: occurredAt ?? new Date().toISOString(),
    sequence,
    actor: { type: "business", id: BUSINESS_DOMAIN },
    subject: { ...subject, business: businessRef },
    previous_event_hash: previous ? (previous.event_hash as Hash) : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  return signDoc(unsigned, key) as Doc;
}
function buildSubscriptionCancelledEvent(
  sub: SubscriptionRecord, cancelledBy: string, effectiveAt: string,
  sequence: number, extra: Record<string, unknown> = {},
): Doc {
  return buildSubjectEvent("subscription.cancelled",
    { subscription_id: sub.subscription_id },
    { subscription_id: sub.subscription_id, effective_at: effectiveAt,
      cancelled_by: cancelledBy, ...extra },
    eventsBySubscription.get(sub.subscription_id) ?? [], sequence, effectiveAt);
}

// --- Standing grants (§ GRANTS-AND-REVOCATION) -----------------------------
const GRANT_FIELDS = new Set([
  "grantor", "business", "scopes", "capability_ids", "data_fields", "spending_cap",
  "purpose", "expires_at", "nonce", "requested_at", "signature", "extensions", "consent", "signer", "protocol_version",
]);
const SUPPORTED_GRANT_SCOPES = new Set([
  "bookings.create", "bookings.cancel", "messages.send",
  "events.read", "receipts.read", "payments.authorize",
]);
const GRANT_DAY_MS = 86400_000;
const DATA_FIELD_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/;

function knownCapabilityIds(): string[] {
  const doc = capabilities() as { capabilities: Array<Record<string, unknown>> };
  return doc.capabilities.map((c) => String(c.capability_id));
}
function requiredScopesForCapability(capabilityId: string): string[] {
  const doc = capabilities() as { capabilities: Array<Record<string, unknown>> };
  const capability = doc.capabilities.find((c) => c.capability_id === capabilityId);
  const scopes = (capability?.scopes ?? []) as Array<Record<string, unknown>>;
  return scopes.map((s) => String(s.id));
}

function computedGrantStatus(grant: GrantRecord, now = Date.now()): "active" | "revoked" | "expired" {
  if (grant.status === "revoked") return "revoked";
  return Date.parse(grant.expires_at) <= now ? "expired" : "active";
}

/**
 * Spending-cap accounting at the effective cap (approval payment cap ??
 * quote payment cap ?? price): spent = caps of executed bound approvals;
 * reserved = caps of pending bound approvals (not executed, invalidated,
 * or expired). excludeApprovalId drops one pending approval from reserved
 * (execute re-checks its own reservation).
 */
function grantUsage(grant: GrantRecord, excludeApprovalId?: string):
  { spent_minor: number; reserved_minor: number; remaining_minor: number | null; currency: string | null } {
  const now = Date.now();
  let spent = 0;
  let reserved = 0;
  for (const approval of approvals.values()) {
    if (approval.grant_id !== grant.grant_id) continue;
    const quote = quotes.get(String(approval.quote_id));
    const cap = effectiveCap(approval, quote);
    if (!cap) continue;
    if (grant.spending_cap && cap.currency !== grant.spending_cap.currency) continue;
    if (consumedApprovals.has(String(approval.approval_id))) {
      spent += cap.amount_minor;
    } else if (String(approval.approval_id) !== excludeApprovalId &&
        !invalidatedApprovals.has(String(approval.approval_id)) &&
        Date.parse(String(approval.expires_at)) > now) {
      reserved += cap.amount_minor;
    }
  }
  return {
    spent_minor: spent,
    reserved_minor: reserved,
    remaining_minor: grant.spending_cap
      ? Math.max(0, grant.spending_cap.amount_minor - spent - reserved)
      : null,
    currency: grant.spending_cap?.currency ?? null,
  };
}

/** Public grant document (schemas/grant.schema.json), business-signed afresh
 *  on every return so status/usage attest the current state. */
function publicGrant(grant: GrantRecord): Doc {
  return signDoc(
    {
      protocol_version: PROTOCOL_VERSION,
      grant_id: grant.grant_id,
      status: computedGrantStatus(grant),
      grantor: { ...grant.grantor },
      business: businessRef,
      scopes: [...grant.scopes],
      capability_ids: [...grant.capability_ids],
      data_fields: [...grant.data_fields],
      spending_cap: grant.spending_cap ? { ...grant.spending_cap } : null,
      purpose: grant.purpose,
      issued_at: grant.issued_at,
      expires_at: grant.expires_at,
      revoked_at: grant.revoked_at,
      revocation_reason: grant.revocation_reason,
      agent_key_id: grant.agent_key.key_id,
      ...(grant.consent ? { consent: grant.consent } : {}),
      ...(grant.signer ? { signer: grant.signer } : {}),
      usage: grantUsage(grant),
    },
    key,
  ) as Doc;
}

function grantNotActiveProblem(grant: GrantRecord, expiredStatus = 410): ApprovalProblem | null {
  if (grant.status === "revoked") {
    return problem(403, "consent", "grant_revoked", "Grant has been revoked; bound actions are no longer authorized.");
  }
  if (Date.parse(grant.expires_at) <= Date.now()) {
    return problem(expiredStatus, "consent", "grant_expired", "Grant has expired; a new grant is required.");
  }
  return null;
}

interface GrantBindingCheck {
  grantId: unknown;
  paymentGrantId: unknown;
  approver: { pseudonymous_id: string; platform: string };
  agentPublicKey: string | null; // null = verified later by the approve handler
  capabilityId: string;
  dataFieldsConsented: string[];
  payment: Record<string, unknown> | null;
  price: Money;
  quoteCap?: Money | null;
  excludeApprovalId?: string;
}

/**
 * Enforce a standing grant on one approval (approve time and again at
 * execute): grant exists and is active/unexpired, grantor and agent key
 * match, capability and its required scopes are covered, consented data
 * fields are within the grant, payments require payments.authorize, and
 * the quote price fits the spending cap after spent + reserved.
 */
function validateGrantBinding(check: GrantBindingCheck): ApprovalProblem | null {
  const { grantId, paymentGrantId } = check;
  if (grantId === undefined && paymentGrantId === undefined) return null;
  if ((grantId !== undefined && (typeof grantId !== "string" || !grantId)) ||
      (paymentGrantId !== undefined && (typeof paymentGrantId !== "string" || !paymentGrantId))) {
    return problem(400, "validation", "invalid_grant_id", "grant_id must be a non-empty string.");
  }
  // When a payment authorization is present, its grant_id must equal the
  // approval's (either one present without the other is a mismatch); a
  // grant-bound approval with no payment authorization binds by itself.
  if (paymentGrantId !== undefined && grantId === undefined) {
    return problem(403, "consent", "grant_mismatch",
      "payment_authorization.grant_id must equal the approval grant_id when either is present.");
  }
  if (check.payment && grantId !== undefined && paymentGrantId !== grantId) {
    return problem(403, "consent", "grant_mismatch",
      "payment_authorization.grant_id must equal the approval grant_id when either is present.");
  }
  if (grantId === undefined) return null;
  const grant = grants.get(grantId as string);
  if (!grant) return problem(404, "consent", "grant_not_found", "grant_id not found.");
  const notActive = grantNotActiveProblem(grant);
  if (notActive) return notActive;
  if (grant.grantor.pseudonymous_id !== check.approver.pseudonymous_id ||
      grant.grantor.platform !== check.approver.platform) {
    return problem(403, "consent", "grant_grantor_mismatch",
      "Approver does not match the grant grantor.");
  }
  if (check.agentPublicKey !== null && check.agentPublicKey !== grant.agent_key.public_key) {
    return problem(403, "consent", "grant_agent_key_mismatch",
      "Approval agent signing key does not match the key the grant is bound to.");
  }
  if (grant.capability_ids.length && !grant.capability_ids.includes(check.capabilityId)) {
    return problem(403, "policy", "grant_scope_exceeded",
      `Capability ${check.capabilityId} is not covered by the grant.`);
  }
  for (const scope of requiredScopesForCapability(check.capabilityId)) {
    if (!grant.scopes.includes(scope)) {
      return problem(403, "policy", "grant_scope_exceeded",
        `Capability requires scope ${scope}, which the grant does not cover.`);
    }
  }
  for (const field of check.dataFieldsConsented) {
    if (!grant.data_fields.includes(field)) {
      return problem(403, "policy", "grant_scope_exceeded",
        `Data field ${field} is not covered by the grant.`);
    }
  }
  if (check.payment && !grant.scopes.includes("payments.authorize")) {
    return problem(403, "policy", "grant_scope_exceeded",
      "Payment authorization requires the payments.authorize scope, which the grant does not cover.");
  }
  if (grant.spending_cap) {
    const cap = grant.spending_cap;
    const usage = grantUsage(grant, check.excludeApprovalId);
    const remaining = cap.amount_minor - usage.spent_minor - usage.reserved_minor;
    // The effective cap (payment cap ?? quote cap ?? price) must fit the
    // remaining grant cap, in the grant cap's currency.
    const paymentCap = check.payment?.amount_cap;
    const effective = isMoney(paymentCap) ? paymentCap : (check.quoteCap ?? check.price);
    if (cap.currency !== effective.currency || effective.amount_minor > remaining) {
      return problem(403, "consent", "grant_spending_cap_exceeded",
        "Effective cap (payment/quote amount_cap) exceeds the grant spending cap (after spent + reserved) or its currency differs.");
    }
  }
  return null;
}

/** Enforce a standing grant on an event-subscription registration. */
function validateGrantForSubscription(
  grantId: unknown,
  subscriber: { pseudonymous_id: string; platform: string },
  agentPublicKey: string,
  scopes: string[],
): ApprovalProblem | null {
  if (grantId === undefined || grantId === null) return null;
  if (typeof grantId !== "string" || !grantId) {
    return problem(400, "validation", "invalid_grant_id", "grant_id must be a non-empty string.");
  }
  const grant = grants.get(grantId);
  if (!grant) return problem(404, "consent", "grant_not_found", "grant_id not found.");
  const notActive = grantNotActiveProblem(grant);
  if (notActive) return notActive;
  if (grant.grantor.pseudonymous_id !== subscriber.pseudonymous_id ||
      grant.grantor.platform !== subscriber.platform) {
    return problem(403, "consent", "grant_grantor_mismatch",
      "Subscriber does not match the grant grantor.");
  }
  if (agentPublicKey !== grant.agent_key.public_key) {
    return problem(403, "consent", "grant_agent_key_mismatch",
      "Subscription agent signing key does not match the key the grant is bound to.");
  }
  for (const scope of scopes) {
    if (!grant.scopes.includes(scope)) {
      return problem(403, "policy", "grant_scope_exceeded",
        `Subscription scope ${scope} is not covered by the grant.`);
    }
  }
  return null;
}

/** Signed, hash-chained grant lifecycle event (subject {business, grant_id};
 *  chained per grant via previous_event_hash, global sequence). */
function buildGrantEvent(
  eventType: string,
  grantId: string,
  payload: Record<string, unknown>,
  prior: Doc[],
  sequence: number,
): Doc {
  const previous = prior[prior.length - 1];
  const unsigned: Record<string, unknown> = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: new Date().toISOString(),
    sequence,
    actor: { type: "business", id: BUSINESS_DOMAIN },
    subject: { grant_id: grantId, business: businessRef },
    previous_event_hash: previous ? (previous.event_hash as Hash) : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  return signDoc(unsigned, key) as Doc;
}

function grantAuditEntry(grantId: string, action: string, actor: string,
  occurredAt: string, details: Record<string, unknown>): GrantAuditEntry {
  return { audit_id: randomUUID(), grant_id: grantId, action, actor, occurred_at: occurredAt, details };
}

function grantNonceReplayed(grantor: { pseudonymous_id: string; platform: string },
  publicKey: string, nonce: string): boolean {
  for (const grant of grants.values()) {
    if (grant.nonce === nonce &&
        grant.grantor.pseudonymous_id === grantor.pseudonymous_id &&
        grant.grantor.platform === grantor.platform &&
        grant.agent_key.public_key === publicKey) return true;
  }
  return false;
}

async function handleCreateGrant(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const reject = (issue: ApprovalProblem): void => fail(res, issue.status, issue.category, issue.code, issue.message);
  const grantVersionFirst = protocolVersionIssue(body);
  if (grantVersionFirst) return reject(grantVersionFirst);
  for (const field of Object.keys(body)) {
    if (!GRANT_FIELDS.has(field)) {
      return reject(problem(400, "validation", "unknown_critical_field", `Unknown grant field: ${field}`));
    }
  }
  const grantVersionIssue = protocolVersionIssue(body);
  if (grantVersionIssue) return reject(grantVersionIssue);
  const grantExtIssue = extensionsIssue(body.extensions);
  if (grantExtIssue) return reject(grantExtIssue);
  const grantSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (grantSigIssue) return reject(grantSigIssue);
  const grantCanonicalIssue = canonicalSafeIssue(body);
  if (grantCanonicalIssue) return reject(grantCanonicalIssue);
  // Grantor: pseudonymous identity only, exactly {pseudonymous_id, platform}.
  const grantorRaw = body.grantor;
  if (isPlainObject(grantorRaw)) {
    for (const field of Object.keys(grantorRaw)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return reject(problem(400, "validation", "unknown_critical_field", `Unknown grant field: grantor.${field}`));
      }
    }
  }
  if (!isPlainObject(grantorRaw) ||
      typeof grantorRaw.pseudonymous_id !== "string" || !grantorRaw.pseudonymous_id ||
      grantorRaw.pseudonymous_id.length > 512 ||
      typeof grantorRaw.platform !== "string" || !grantorRaw.platform ||
      grantorRaw.platform.length > 512) {
    return reject(problem(400, "validation", "invalid_grantor",
      "grantor {pseudonymous_id, platform} with non-empty string values is required."));
  }
  const grantor = { pseudonymous_id: grantorRaw.pseudonymous_id, platform: grantorRaw.platform };
  // Scopes: non-empty, unique, subset of the supported grant scopes.
  const scopes = body.scopes;
  if (!Array.isArray(scopes) || !scopes.length ||
      scopes.some((s) => typeof s !== "string") ||
      new Set(scopes).size !== scopes.length) {
    return reject(problem(400, "validation", "invalid_scopes",
      "scopes must be a non-empty array of unique scope ids."));
  }
  for (const scope of scopes as string[]) {
    if (!SUPPORTED_GRANT_SCOPES.has(scope)) {
      return reject(problem(403, "policy", "grant_scope_exceeded",
        `Scope ${scope} is not supported by this business (see discovery scopes_supported).`));
    }
  }
  // Capability ids: optional; when present non-empty, unique, known.
  let capabilityIds: string[] = [];
  if (body.capability_ids !== undefined) {
    const ids = body.capability_ids;
    if (!Array.isArray(ids) || !ids.length ||
        ids.some((id) => typeof id !== "string" || !id) ||
        new Set(ids).size !== ids.length) {
      return reject(problem(400, "validation", "invalid_capability_ids",
        "capability_ids must be a non-empty array of unique capability ids when present."));
    }
    const known = knownCapabilityIds();
    for (const id of ids as string[]) {
      if (!known.includes(id)) {
        return reject(problem(400, "validation", "unknown_capability", `Unknown capability: ${id}`));
      }
    }
    capabilityIds = [...(ids as string[])];
  }
  // Data fields: optional unique dotted field names (empty = none consented).
  let dataFields: string[] = [];
  if (body.data_fields !== undefined) {
    const fields = body.data_fields;
    if (!Array.isArray(fields) ||
        fields.some((f) => typeof f !== "string" || !DATA_FIELD_RE.test(f)) ||
        new Set(fields).size !== fields.length) {
      return reject(problem(400, "validation", "invalid_data_fields",
        "data_fields must be an array of unique dotted field names."));
    }
    dataFields = [...(fields as string[])];
  }
  // Spending cap: money >= 0 or null; required with payments.authorize.
  let spendingCap: Money | null = null;
  if (body.spending_cap !== undefined && body.spending_cap !== null) {
    const cap = body.spending_cap;
    if (!isMoney(cap) || Object.keys(cap).some((f) => !["amount_minor", "currency"].includes(f))) {
      return reject(problem(400, "validation", "invalid_spending_cap",
        "spending_cap must be money {amount_minor >= 0, currency} or null."));
    }
    spendingCap = { amount_minor: cap.amount_minor, currency: cap.currency };
  }
  if ((scopes as string[]).includes("payments.authorize") && !spendingCap) {
    return reject(problem(400, "validation", "spending_cap_required",
      "spending_cap is required when scopes include payments.authorize."));
  }
  if (typeof body.purpose !== "string" || !body.purpose.trim() || body.purpose.length > 2000) {
    return reject(problem(400, "validation", "invalid_purpose",
      "purpose is required (non-empty human-readable purpose shown at grant time)."));
  }
  const now = Date.now();
  let expiresAt: string;
  if (body.expires_at !== undefined) {
    const expiresMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
    if (!Number.isFinite(expiresMs) || expiresMs <= now || expiresMs > now + 90 * GRANT_DAY_MS) {
      return reject(problem(400, "validation", "invalid_expires_at",
        "expires_at must be a future date-time at most 90 days out."));
    }
    expiresAt = new Date(expiresMs).toISOString();
  } else {
    expiresAt = new Date(now + 30 * GRANT_DAY_MS).toISOString();
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return reject(problem(400, "consent", "invalid_grant_signature",
      "nonce (16-256 chars) is required for replay protection."));
  }
  // Consent proof (cycle 3): issuance requires explicit user consent bound
  // to the exact terms shown (terms_hash) and to this business. The agent
  // signature alone proves possession of a key, not that the user agreed.
  const businessIssue = businessRefIssue(body.business, BUSINESS_DOMAIN, "business",
    problem(403, "consent", "business_mismatch", "grant.business.domain must equal this business domain."));
  if (businessIssue) return reject(businessIssue);
  const consent = isPlainObject(body.consent) ? body.consent : undefined;
  const consentClosed = closedKeysIssue(body.consent,
    ["method", "consented_at", "terms_hash"], "consent");
  if (consentClosed) return reject(consentClosed);
  const consentedAt = Date.parse(String(consent?.consented_at ?? ""));
  const expectedTermsHash = sha256Hash({
    business: body.business, grantor, scopes, capability_ids: capabilityIds,
    data_fields: dataFields, spending_cap: spendingCap, purpose: body.purpose,
    expires_at: expiresAt,
  });
  if (!consent || !["explicit_confirmation", "biometric", "passkey"].includes(String(consent.method)) ||
      !Number.isFinite(consentedAt) || Math.abs(now - consentedAt) > 5 * 60_000 ||
      !hashesEqual(consent.terms_hash, expectedTermsHash)) {
    return reject(problem(403, "consent", "grant_consent_invalid",
      "Grant issuance requires consent {method, consented_at within 5 minutes, terms_hash over the exact grant terms including business}."));
  }
  const grantSignerIssue = signerAuthorityIssue(body, grantor.platform, now);
  if (grantSignerIssue) return reject(grantSignerIssue);
  // Signature, like subscription registration: agent key in the reference
  // extension, signature over the canonical body minus signature. Cycle 21:
  // freshness is the SIGNED body requested_at (±5 minutes, required);
  // signature.signed_at is unauthenticated advisory and never consulted,
  // so rewriting it cannot resurrect a captured issuance request.
  const ext = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKeyRaw = isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
  const signature = isPlainObject(body.signature) ? body.signature : undefined;
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!agentKeyRaw || !(SIGNING_ALGORITHMS as readonly string[]).includes(agentKeyRaw.algorithm) ||
      typeof agentKeyRaw.key_id !== "string" || !agentKeyRaw.key_id ||
      typeof agentKeyRaw.public_key !== "string" || !agentKeyRaw.public_key ||
      !signature || signature.algorithm !== agentKeyRaw.algorithm ||
      signature.key_id !== agentKeyRaw.key_id ||
      typeof signature.value !== "string" || !signature.value ||
      typeof signature.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(now - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKeyRaw)) {
    return reject(problem(403, "consent", "invalid_grant_signature",
      "Grant signature does not verify against the agent signing key, or signed requested_at is missing/outside ±5 minutes (signature.signed_at is advisory only)."));
  }
  const agentKey = {
    algorithm: agentKeyRaw.algorithm as SigningAlgorithm,
    key_id: agentKeyRaw.key_id,
    public_key: agentKeyRaw.public_key,
  };
  if (grantNonceReplayed(grantor, agentKey.public_key, body.nonce)) {
    return reject(problem(409, "consent", "grant_replay",
      "Grant nonce was already recorded; grant issuance is replay-protected."));
  }
  if (agentRateLimited(req, res, agentKey.public_key)) return;
  sweepState();
  if (grants.size >= STATE_CAPS.grants) {
    return stateCapacityExceeded(res, "grants", STATE_CAPS.grants);
  }
  const managementToken = randomBytes(32).toString("base64url");
  const issuedAt = new Date().toISOString();
  const grant: GrantRecord = {
    grant_id: `grant_${randomUUID()}`,
    status: "active",
    grantor,
    scopes: [...(scopes as string[])],
    capability_ids: capabilityIds,
    data_fields: dataFields,
    spending_cap: spendingCap,
    purpose: body.purpose,
    issued_at: issuedAt,
    expires_at: expiresAt,
    revoked_at: null,
    revocation_reason: null,
    agent_key: agentKey,
    consent: body.consent as Record<string, unknown>,
    ...(isPlainObject(body.signer) ? { signer: body.signer as Record<string, unknown> } : {}),
    nonce: body.nonce,
    management_token_hash: createHash("sha256").update(managementToken).digest("hex"),
    cascade: null,
    audit: [],
  };
  grant.audit.push(grantAuditEntry(grant.grant_id, "grant.issued", "grantor", issuedAt, {
    scopes: grant.scopes, capability_ids: grant.capability_ids,
    data_fields: grant.data_fields, spending_cap: grant.spending_cap,
    purpose: grant.purpose, expires_at: grant.expires_at,
  }));
  const event = buildGrantEvent("business.grant_issued", grant.grant_id, {
    grant_id: grant.grant_id, status: "active", grantor: grant.grantor,
    scopes: grant.scopes, capability_ids: grant.capability_ids,
    data_fields: grant.data_fields, spending_cap: grant.spending_cap,
    purpose: grant.purpose, issued_at: grant.issued_at, expires_at: grant.expires_at,
  }, [], eventSequence);
  commit({ type: "grant_issued", grant, events: [event] });
  return send(res, 201, { grant: publicGrant(grants.get(grant.grant_id) ?? grant), management_token: managementToken });
}

function handleListGrants(req: IncomingMessage, res: ServerResponse, url: URL): void {
  const grantorId = url.searchParams.get("grantor_id");
  const platform = url.searchParams.get("platform");
  if (!grantorId || !platform) {
    return fail(res, 400, "validation", "missing_grantor",
      "grantor_id and platform query parameters are required.");
  }
  const presented = bearerToken(req);
  const mine = [...grants.values()].filter((grant) =>
    grant.grantor.pseudonymous_id === grantorId && grant.grantor.platform === platform);
  if (!mine.some((grant) => managementTokenMatches(grant, presented))) {
    return invalidManagementToken(res, "grant");
  }
  mine.sort((a, b) => a.issued_at.localeCompare(b.issued_at) ||
    a.grant_id.localeCompare(b.grant_id));
  return send(res, 200, { grants: mine.map(publicGrant) });
}

function handleGrantAudit(req: IncomingMessage, res: ServerResponse, id: string): void {
  const grant = grants.get(id);
  if (!managementTokenMatches(grant, bearerToken(req))) return invalidManagementToken(res, "grant");
  return send(res, 200, { grant_id: grant.grant_id, audit: structuredClone(grant.audit) });
}

async function handleRevokeGrant(req: IncomingMessage, res: ServerResponse, id: string): Promise<void> {
  let grant = grants.get(id);
  if (!managementTokenMatches(grant, bearerToken(req))) return invalidManagementToken(res, "grant");
  const body = await readJson(req);
  // Re-read after the await: a concurrent revoke must not run the cascade twice.
  grant = grants.get(id);
  if (!managementTokenMatches(grant, bearerToken(req))) return invalidManagementToken(res, "grant");
  const grantRecord: GrantRecord = grant;
  for (const field of Object.keys(body)) {
    if (field !== "reason") {
      return fail(res, 400, "validation", "unknown_field", `Unknown revoke field: ${field}`);
    }
  }
  if (body.reason !== undefined && body.reason !== null &&
      (typeof body.reason !== "string" || body.reason.length > 512)) {
    return fail(res, 400, "validation", "invalid_reason", "reason must be a string of at most 512 characters.");
  }
  const emptyCascade: GrantCascade = {
    subscriptions_stopped: [], pending_deliveries_cancelled: [],
    approvals_invalidated: [], payment_authorizations_voided: [], events: [],
  };
  if (grantRecord.status === "revoked") {
    // Idempotent: the cascade already ran; return its recorded summary.
    return send(res, 200, {
      grant: publicGrant(grant),
      cascade: grantRecord.cascade ?? emptyCascade,
      audit: structuredClone(grantRecord.audit),
    });
  }
  const reason = typeof body.reason === "string" && body.reason ? body.reason : null;
  const nowIso = new Date().toISOString();
  const now = Date.parse(nowIso);
  // Cascade targets, in deterministic order.
  const boundSubs = [...subscriptions.values()]
    .filter((sub) => sub.grant_id === grantRecord.grant_id)
    .sort((a, b) => a.created_at.localeCompare(b.created_at) ||
      a.subscription_id.localeCompare(b.subscription_id));
  const stoppedSubs = boundSubs.filter((sub) => sub.status !== "deleted");
  const boundSubIds = new Set(boundSubs.map((sub) => sub.subscription_id));
  const cancelledDeliveries = [...deliveries.values()]
    .filter((d) => boundSubIds.has(d.subscription_id) && d.status === "pending")
    .sort((a, b) => a.created_at.localeCompare(b.created_at) ||
      a.delivery_id.localeCompare(b.delivery_id));
  const pendingApprovals = [...approvals.values()]
    .filter((approval) => approval.grant_id === grantRecord.grant_id &&
      !consumedApprovals.has(String(approval.approval_id)) &&
      !invalidatedApprovals.has(String(approval.approval_id)) &&
      Date.parse(String(approval.expires_at)) > now)
    .sort((a, b) => String(a.approval_id).localeCompare(String(b.approval_id)));
  const voidedIds: string[] = [];
  for (const approval of pendingApprovals) {
    const payment = approval.payment_authorization as Record<string, unknown> | undefined;
    const authorizationId = payment?.authorization_id;
    if (typeof authorizationId === "string" && authorizationId &&
        !voidedPaymentAuthorizations.has(authorizationId) && !voidedIds.includes(authorizationId)) {
      voidedIds.push(authorizationId);
    }
  }
  const cascadeSummary = {
    subscriptions_stopped: stoppedSubs.map((sub) => sub.subscription_id),
    pending_deliveries_cancelled: cancelledDeliveries.map((d) => d.delivery_id),
    approvals_invalidated: pendingApprovals.map((a) => String(a.approval_id)),
    payment_authorizations_voided: voidedIds,
  };
  const priorEvents = grantEvents.get(grantRecord.grant_id) ?? [];
  const revokedEvent = buildGrantEvent("business.grant_revoked", grantRecord.grant_id, {
    grant_id: grantRecord.grant_id, status: "revoked", reason, revoked_at: nowIso,
    cascade: cascadeSummary,
  }, priorEvents, eventSequence);
  const cascadeEvent = buildGrantEvent("business.grant_cascade_completed", grantRecord.grant_id, {
    grant_id: grantRecord.grant_id, cascade: cascadeSummary,
  }, [...priorEvents, revokedEvent], eventSequence + 1);
  const cascade: GrantCascade = {
    ...cascadeSummary,
    events: [String(revokedEvent.event_id), String(cascadeEvent.event_id)],
  };
  // One subscription.cancelled per stopped subscription, sequenced after
  // the grant events, riding in the same atomic cascade record.
  const subscriptionEvents = stoppedSubs.map((sub, i) =>
    buildSubscriptionCancelledEvent(sub, "grant_revocation", nowIso,
      eventSequence + 2 + i, { grant_id: grantRecord.grant_id }));
  const auditEntries: GrantAuditEntry[] = [
    grantAuditEntry(grantRecord.grant_id, "grant.revoked", "grantor", nowIso, { reason }),
    ...stoppedSubs.map((sub) => grantAuditEntry(grantRecord.grant_id, "subscription.stopped", "business", nowIso,
      { subscription_id: sub.subscription_id })),
    ...cancelledDeliveries.map((d) => grantAuditEntry(grantRecord.grant_id, "delivery.cancelled", "business", nowIso,
      { delivery_id: d.delivery_id, subscription_id: d.subscription_id, event_id: d.event_id })),
    ...pendingApprovals.map((a) => grantAuditEntry(grantRecord.grant_id, "approval.invalidated", "business", nowIso,
      { approval_id: String(a.approval_id), quote_id: String(a.quote_id) })),
    ...voidedIds.map((authorizationId) => grantAuditEntry(grantRecord.grant_id, "payment_authorization.voided", "business", nowIso,
      { authorization_id: authorizationId })),
    grantAuditEntry(grantRecord.grant_id, "cascade.completed", "business", nowIso, { cascade }),
  ];
  const revokedGrant: GrantRecord = {
    ...grantRecord,
    status: "revoked",
    revoked_at: nowIso,
    revocation_reason: reason,
    cascade,
    audit: [...grantRecord.audit, ...auditEntries],
  };
  // One atomic record for the whole cascade; timers are cancelled only
  // after it commits, so a failed append leaves delivery untouched.
  commit({
    type: "grant_revoked",
    grant: revokedGrant,
    subscriptions: stoppedSubs.map((sub) => ({
      ...sub, status: "deleted" as const, grant_revoked_at: nowIso,
    })),
    deliveries: cancelledDeliveries.map((d) => ({
      ...d, status: "cancelled" as const, next_attempt_at: null,
      last_error: "grant_revoked", updated_at: nowIso,
    })),
    approval_invalidations: pendingApprovals.map((a) => ({
      approval_id: String(a.approval_id), grant_id: grantRecord.grant_id,
    })),
    payment_voids: voidedIds.map((authorizationId) => ({
      authorization_id: authorizationId, grant_id: grantRecord.grant_id,
    })),
    events: [revokedEvent, cascadeEvent],
    subscription_events: subscriptionEvents,
  });
  for (const sub of boundSubs) cancelDeliveryTimersForSubscription(sub.subscription_id);
  enqueueEventDeliveries(subscriptionEvents, "");
  const current = grants.get(grantRecord.grant_id) ?? revokedGrant;
  return send(res, 200, {
    grant: publicGrant(current),
    cascade: current.cascade ?? cascade,
    audit: structuredClone(current.audit),
  });
}

// --- PA event subscriptions (§4) + webhook delivery (§5) ------------------
// Registration is a signed request (like approvals): the agent signing key
// rides in extensions["io.github.jingyao1991.merchant-agent-protocol.reference"]
// .agent_signing_key and signature verifies over the canonical body minus
// signature, signed requested_at within ±5 minutes (cycle 21;
// signature.signed_at advisory only), nonce replay-rejected. The
// endpoint is challenge-verified synchronously (signed
// business.subscription_challenge event, nonce echo) before activation, so
// events can never be sprayed at a third-party URL. Delivery is
// at-least-once with persisted attempts/backoff/dead-letter; it never
// blocks or fails execute/cancel. A subscription only ever receives
// events for receipts whose approval approver (pseudonymous_id + platform)
// AND approval agent key match the subscriber + registration key — the
// grant scoping of §4.1 in this guest-flow reference profile.
const SUBSCRIPTION_FIELDS = new Set([
  "endpoint", "event_types", "subject_filter", "scopes", "subscriber",
  "expires_at", "subscription_secret", "nonce", "requested_at", "signature", "extensions",
  "grant_id", "protocol_version",
]);
const SUBSCRIPTION_SCOPES = new Set(["events.read", "receipts.read"]);
const EVENT_NAMESPACES = new Set([
  "quote", "approval", "execution", "receipt", "cancellation", "refund",
  "payment", "subscription", "order", "business",
]);
const DAY_MS = 86400_000;

function envTimeoutMs(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
const CHALLENGE_TIMEOUT_MS = envTimeoutMs("MERCHANT_AGENT_PROTOCOL_EVENT_CHALLENGE_TIMEOUT_MS", 5000);
const DELIVERY_TIMEOUT_MS = envTimeoutMs("MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_TIMEOUT_MS", 10000);
const DELIVERY_RETRY_DELAYS_MS: number[] = ((): number[] => {
  const raw = process.env.MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS;
  if (raw === undefined) return [60000, 300000, 1800000, 7200000, 21600000, 86400000, 86400000, 86400000];
  if (!raw.trim()) return []; // explicitly empty: no retries, first failure dead-letters
  return raw.split(",").map((s) => Number(s.trim())).filter((n) => Number.isFinite(n) && n >= 0);
})();

// Public = globally routable unicast; private/loopback/link-local/CGNAT/
// documentation/multicast/reserved and IPv6 transition forms are refused.
// (Same policy as gateway/outbound.mjs; duplicated because the reference
// server is a single self-contained file.)
function expandIpv6(ip: string): number[] | null {
  let text = ip.toLowerCase().split("%")[0];
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    if (isIP(v4[1]) !== 4) return null;
    const [a, b, c, d] = v4[1].split(".").map(Number);
    text = text.slice(0, -v4[1].length) +
      ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parse = (s: string): number[] => (s === "" ? [] : s.split(":").map((g) => parseInt(g, 16)));
  let groups: number[];
  if (halves.length === 2) {
    const left = parse(halves[0]);
    const right = parse(halves[1]);
    if (left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    groups = parse(text);
  }
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}
function isPublicIp(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) {
    const [a, b, c] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 192 && b === 88 && c === 99) return false;
    if (a === 192 && b === 168) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false; // multicast + reserved + broadcast
    return true;
  }
  if (version === 6) {
    const groups = expandIpv6(ip);
    if (!groups) return false;
    if ((groups[0] & 0xe000) !== 0x2000) return false; // global unicast 2000::/3 only
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return false; // documentation
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return false; // Teredo
    if (groups[0] === 0x2001 && (groups[1] & 0xfff0) === 0x0020) return false; // ORCHIDv2
    if (groups[0] === 0x2002) return false; // 6to4
    if (groups[0] === 0x3fff && (groups[1] & 0xf000) === 0) return false; // documentation
    if (groups[0] === 0x5f00) return false; // SRv6 SIDs
    return true;
  }
  return false;
}

interface EndpointCheck { url: URL; loopback: boolean }
const invalidEndpoint = (message: string): ApprovalProblem =>
  problem(400, "validation", "invalid_endpoint", message);
// Cycle-4 SSRF: loopback callbacks are a local-development receiver, not
// a production feature — without this explicit opt-in (refused under
// NODE_ENV=production) the challenge POST is an SSRF primitive against
// services on the business's own host. Same for non-443 ports and the
// test-only DNS mock (mirrors gateway/outbound.mjs policy + mock hooks).
const ALLOW_LOOPBACK_CALLBACKS = process.env.MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS === "1";
const OUTBOUND_DNS_MOCK = process.env.MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK === "1";
const OUTBOUND_DNS_MOCK_FILE = process.env.MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK_FILE || "";
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) && ALLOW_LOOPBACK_CALLBACKS) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS must not be enabled when NODE_ENV=production");
}
if ((["production", "prod"].includes(String(process.env.NODE_ENV ?? "").trim().toLowerCase()) || IS_PRODUCTION) && OUTBOUND_DNS_MOCK) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK must not be enabled when NODE_ENV=production");
}
if (OUTBOUND_DNS_MOCK && !OUTBOUND_DNS_MOCK_FILE) {
  throw new Error("MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK_FILE is required when MERCHANT_AGENT_PROTOCOL_OUTBOUND_DNS_MOCK=1");
}
const NON_PUBLIC_SUFFIXES = [".localhost", ".local", ".home.arpa", ".internal", ".intranet", ".corp", ".lan"];
const isLoopbackHost = (host: string): boolean =>
  host === "localhost" || host.endsWith(".localhost") || host === "::1" ||
  (isIP(host) === 4 && Number(host.split(".")[0]) === 127);

/**
 * Synchronous endpoint shape checks (EVENTS §4.1 SSRF guard): https on
 * port 443 to a public DNS name/IP; no credentials, no fragment;
 * private/reserved/loopback literals and non-public names rejected.
 * Loopback http (any port) only under MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1.
 * DNS is checked separately (validateEndpointDns) after the registration
 * signature verifies, so unauthenticated requests cannot trigger
 * resolver work. Obfuscated IPv4 forms (0x7f000001, 2130706433, 127.1)
 * are normalized by the URL parser before classification.
 */
function checkEndpointShape(raw: unknown): { check: EndpointCheck } | { issue: ApprovalProblem } {
  if (typeof raw !== "string" || !raw || raw.length > 2048) {
    return { issue: invalidEndpoint("endpoint must be a URL of at most 2048 characters.") };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { issue: invalidEndpoint("endpoint must be a valid URL.") };
  }
  if (url.username || url.password || /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(raw)) {
    return { issue: invalidEndpoint("endpoint must not embed credentials.") };
  }
  if (raw.includes("#")) return { issue: invalidEndpoint("endpoint must not contain a fragment.") };
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { issue: invalidEndpoint("endpoint must use https.") };
  }
  if (url.port === "0") return { issue: invalidEndpoint("endpoint port must not be 0.") };
  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host) return { issue: invalidEndpoint("endpoint must contain a host.") };
  const loopback = isLoopbackHost(host);
  if (loopback && !ALLOW_LOOPBACK_CALLBACKS) {
    return { issue: invalidEndpoint(
      "endpoint host is loopback; loopback callbacks require MERCHANT_AGENT_PROTOCOL_ALLOW_LOOPBACK_CALLBACKS=1 (local development only).") };
  }
  if (url.protocol === "http:" && !loopback) {
    return { issue: invalidEndpoint("endpoint must use https (http only for loopback in local development).") };
  }
  if (loopback && url.protocol !== "http:") {
    return { issue: invalidEndpoint("loopback endpoints are only accepted over http in local development.") };
  }
  if (!loopback && url.port && url.port !== "443") {
    return { issue: invalidEndpoint("endpoint must use port 443.") };
  }
  if (isIP(host)) {
    if (!loopback && !isPublicIp(host)) {
      return { issue: invalidEndpoint("endpoint host is a private/reserved IP address.") };
    }
  } else if (!loopback) {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(host) ||
        !host.includes(".") || NON_PUBLIC_SUFFIXES.some((s) => host.endsWith(s))) {
      return { issue: invalidEndpoint("endpoint host is not a public DNS name.") };
    }
  }
  return { check: { url, loopback } };
}

interface ResolvedAddress { address: string; family: number }
/**
 * Resolve + classify every A/AAAA answer: one private/reserved/loopback
 * answer poisons the set. Returns the validated addresses so the caller
 * can PIN the connection to them — resolving here and then letting
 * fetch() re-resolve was a DNS-rebinding TOCTOU (cycle-4 finding).
 */
async function resolveEndpointAddresses(
  check: EndpointCheck,
): Promise<{ addresses: ResolvedAddress[] } | { issue: ApprovalProblem }> {
  let host = check.url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (check.loopback) {
    return { addresses: isIP(host)
      ? [{ address: host, family: isIP(host) }]
      : [{ address: "127.0.0.1", family: 4 }] };
  }
  if (isIP(host)) return { addresses: [{ address: host, family: isIP(host) }] };
  let raw: Array<{ address: string } | string>;
  try {
    if (OUTBOUND_DNS_MOCK) {
      // Test-only mock, re-read per resolution so a harness can flip
      // answers between registration and delivery (rebinding drill).
      const parsed = JSON.parse(readFileSync(resolve(OUTBOUND_DNS_MOCK_FILE), "utf8")) as Record<string, unknown>;
      const answers = parsed?.[host];
      if (!Array.isArray(answers) || !answers.length) throw new Error("mock DNS: no records");
      raw = answers as string[];
    } else {
      raw = await lookup(host, { all: true, verbatim: true });
    }
  } catch {
    return { issue: invalidEndpoint("endpoint hostname does not resolve.") };
  }
  const addresses = raw
    .map((e) => (typeof e === "string" ? e : e.address))
    .filter((a) => isIP(String(a)))
    .map((a) => ({ address: String(a), family: isIP(String(a)) }));
  if (!addresses.length || addresses.length > 32 ||
      addresses.some((a) => !isPublicIp(a.address))) {
    return { issue: invalidEndpoint("endpoint hostname resolves to a private/reserved address.") };
  }
  return { addresses };
}
async function validateEndpointDns(check: EndpointCheck): Promise<ApprovalProblem | null> {
  const resolved = await resolveEndpointAddresses(check);
  return "issue" in resolved ? resolved.issue : null;
}

/**
 * POST JSON to a subscription endpoint with the socket PINNED to the
 * validated addresses (custom lookup, no pooling; TLS SNI + certificate
 * verification still against the hostname). Redirects are returned, not
 * followed. One overall deadline; response body capped. This replaces
 * fetch(), whose independent re-resolution was the rebinding window.
 */
async function postPinnedJson(endpoint: string, headers: Record<string, string>,
    body: string, timeoutMs: number, maxResponseBytes: number):
    Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string; tooLarge: boolean }> {
  const shape = checkEndpointShape(endpoint);
  if ("issue" in shape) throw new Error(shape.issue.message);
  const resolved = await resolveEndpointAddresses(shape.check);
  if ("issue" in resolved) throw new Error(resolved.issue.message);
  const { url } = shape.check;
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  const addresses = resolved.addresses;
  const payload = Buffer.from(body, "utf8");
  const transport = url.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settle = (fn: (v: never) => void, value: never) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      fn(value);
    };
    const req = transport(url, {
      method: "POST",
      agent: false,
      lookup: (_hostname: string, options: { all?: boolean },
          callback: (err: Error | null, address?: unknown, family?: number) => void) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      ...(url.protocol === "https:" && !isIP(host) ? { servername: host } : {}),
      headers: { ...headers, "content-length": String(payload.length), connection: "close" },
    }, (res) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let tooLarge = false;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxResponseBytes) { tooLarge = true; res.destroy(); }
        else chunks.push(chunk);
      });
      const done = () => settle(resolvePromise as (v: never) => void, {
        status: res.statusCode ?? 0, headers: res.headers,
        text: tooLarge ? "" : Buffer.concat(chunks).toString("utf8"), tooLarge,
      } as never);
      res.on("end", done);
      res.on("close", done);
      res.on("error", done);
    });
    const deadline = setTimeout(() => {
      req.destroy(new Error(`callback timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    deadline.unref?.();
    req.on("error", (err) => settle(rejectPromise as (v: never) => void, err as never));
    req.end(payload);
  });
}

function eventTypePatternIssue(pattern: unknown): ApprovalProblem | null {
  const malformed = problem(400, "validation", "invalid_event_types",
    'event_types entries must be "*", "<namespace>.*", or an exact dotted event type.');
  if (typeof pattern !== "string" || !pattern) return malformed;
  if (pattern === "*") return null;
  const wildcard = pattern.match(/^([a-z][a-z0-9_]*)\.\*$/);
  const exact = pattern.match(/^([a-z][a-z0-9_]*)(\.[a-z][a-z0-9_]*)+$/);
  const namespace = wildcard?.[1] ?? exact?.[1];
  if (!namespace) return malformed;
  if (!EVENT_NAMESPACES.has(namespace)) {
    return problem(403, "policy", "subscription_scope_exceeded",
      `event_types namespace "${namespace}" is outside the subscribable scope (wrong scope).`);
  }
  return null;
}
function eventTypeMatches(patterns: string[], eventType: string): boolean {
  return patterns.some((p) =>
    p === "*" || (p.endsWith(".*") ? eventType.startsWith(p.slice(0, -1)) : p === eventType));
}

/** Approver identity + agent key bound to an approval, if any. */
function approvalOwner(approval: Doc | undefined): { pseudonymous_id: string; platform: string; public_key: string } | null {
  if (!approval) return null;
  const approver = approval.approver as Record<string, unknown> | undefined;
  const ext = isPlainObject(approval.extensions)
    ? (approval.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKey = isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
  if (typeof approver?.pseudonymous_id !== "string" || typeof approver?.platform !== "string" ||
      typeof agentKey?.public_key !== "string") return null;
  return {
    pseudonymous_id: approver.pseudonymous_id,
    platform: approver.platform,
    public_key: agentKey.public_key,
  };
}
function receiptOwner(receiptId: string): { pseudonymous_id: string; platform: string; public_key: string } | null {
  const receipt = receipts.get(receiptId);
  return approvalOwner(receipt ? approvals.get(String(receipt.approval_id)) : undefined);
}
function ownerMatchesSubscription(
  owner: { pseudonymous_id: string; platform: string; public_key: string } | null,
  sub: SubscriptionRecord,
): boolean {
  return Boolean(owner &&
    owner.pseudonymous_id === sub.subscriber.pseudonymous_id &&
    owner.platform === sub.subscriber.platform &&
    owner.public_key === sub.agent_key.public_key);
}
function subscriptionOwnsReceipt(sub: SubscriptionRecord, receiptId: string): boolean {
  return ownerMatchesSubscription(receiptOwner(receiptId), sub);
}
/** A quote's owner is its recorded approval's approver + agent key; a
 *  quote nobody approved has no owner and is delivered to nobody. */
function subscriptionOwnsQuote(sub: SubscriptionRecord, quoteId: string): boolean {
  const approvalId = approvalByQuote.get(quoteId);
  return ownerMatchesSubscription(
    approvalOwner(approvalId ? approvals.get(approvalId) : undefined), sub);
}

function computedStatus(sub: SubscriptionRecord, now = Date.now()): string {
  if (sub.status !== "deleted" && Date.parse(sub.expires_at) <= now) return "expired";
  return sub.status;
}
function isDeliverable(sub: SubscriptionRecord, now = Date.now()): boolean {
  if (sub.status !== "active" || Date.parse(sub.expires_at) <= now) return false;
  // Defense in depth: a grant-bound subscription only delivers while its
  // grant is active and unexpired (revocation also deletes the sub and
  // cancels pending deliveries in the cascade).
  if (sub.grant_id) {
    const grant = grants.get(sub.grant_id);
    if (!grant || grant.status !== "active" || Date.parse(grant.expires_at) <= now) return false;
  }
  return true;
}
/** Wire view: never the token hash, subscription secret, or agent key. */
function publicSubscription(sub: SubscriptionRecord): Record<string, unknown> {
  const counts = { pending: 0, delivered: 0, dead_letter: 0, cancelled: 0 };
  for (const d of deliveries.values()) {
    if (d.subscription_id === sub.subscription_id) counts[d.status]++;
  }
  return {
    id: sub.subscription_id,
    subscription_id: sub.subscription_id,
    status: computedStatus(sub),
    endpoint: sub.endpoint,
    event_types: [...sub.event_types],
    scopes: [...sub.scopes],
    subject_filter: sub.subject_filter ? { receipt_ids: [...sub.subject_filter.receipt_ids] } : null,
    subscriber: { ...sub.subscriber },
    expires_at: sub.expires_at,
    created_at: sub.created_at,
    activated_at: sub.activated_at,
    signing_kid: sub.signing_kid,
    grant_id: sub.grant_id ?? null,
    ...(sub.grant_revoked_at ? { grant_revoked_at: sub.grant_revoked_at } : {}),
    delivery_counts: counts,
  };
}

function bearerToken(req: IncomingMessage): string {
  const match = String(req.headers.authorization ?? "").match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}
function managementTokenMatches(
  record: { management_token_hash: string } | undefined | null, presented: string,
): boolean {
  // Cycle-18: always hash + timing-safe compare (dummy hash for a missing
  // record) so unknown-id and wrong-token are indistinguishable in
  // response and coarse timing (existence oracle, #13).
  const presentedHash = createHash("sha256").update(presented || "").digest();
  const storedHash = record?.management_token_hash
    ? Buffer.from(record.management_token_hash, "hex") : Buffer.alloc(32);
  const matches = storedHash.length === presentedHash.length &&
    timingSafeEqual(presentedHash, storedHash);
  return Boolean(record && presented && matches);
}
const invalidManagementToken = (res: ServerResponse, noun = "subscription"): void =>
  fail(res, 403, "policy", "invalid_management_token",
    `Authorization: Bearer <management_token> for this ${noun} is required.`);

function eventPostHeaders(sub: SubscriptionRecord, event: Doc): Record<string, string> {
  return {
    "content-type": "application/json",
    "merchant-agent-protocol-event-id": String(event.event_id),
    "merchant-agent-protocol-event-type": String(event.event_type),
    "merchant-agent-protocol-signature": String((event.signature as Signature | undefined)?.value ?? ""),
    "merchant-agent-protocol-subscription-id": sub.subscription_id,
    ...(sub.subscription_secret ? { "merchant-agent-protocol-subscription-secret": sub.subscription_secret } : {}),
  };
}

/**
 * Synchronous endpoint-ownership challenge (§4.1): POST a signed
 * business.subscription_challenge lifecycle-shaped event (sequence 0,
 * subject {business}, previous_event_hash null — it is not part of any
 * receipt's hash chain and is never stored/replayed) carrying a fresh
 * 32-byte challenge_nonce. Activation requires a 2xx JSON body echoing
 * the nonce exactly ({challenge_nonce} or {nonce}); redirects are not
 * followed, the response is capped at 16 KiB, and the whole exchange is
 * time-boxed. Any failure leaves the subscription inactive.
 */
async function runSubscriptionChallenge(sub: SubscriptionRecord): Promise<{ ok: boolean; error: string | null }> {
  const shape = checkEndpointShape(sub.endpoint);
  if ("issue" in shape) return { ok: false, error: shape.issue.message };
  const dnsIssue = await validateEndpointDns(shape.check);
  if (dnsIssue) return { ok: false, error: dnsIssue.message };
  const challengeNonce = randomBytes(32).toString("base64url");
  const now = Date.now();
  const unsigned: Record<string, unknown> = {
    protocol_version: PROTOCOL_VERSION,
    event_id: randomUUID(),
    event_type: "business.subscription_challenge",
    occurred_at: new Date(now).toISOString(),
    sequence: 0,
    actor: { type: "business", id: BUSINESS_DOMAIN },
    subject: { business: businessRef },
    previous_event_hash: null,
    payload: {
      subscription_id: sub.subscription_id,
      challenge_nonce: challengeNonce,
      endpoint: sub.endpoint,
      challenge_expires_at: new Date(now + 5 * 60_000).toISOString(),
    },
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(unsigned, key) as Doc;
  let response: Awaited<ReturnType<typeof postPinnedJson>>;
  try {
    // Pinned to the addresses validated inside postPinnedJson: no
    // check-then-fetch DNS-rebinding window (cycle-4).
    response = await postPinnedJson(sub.endpoint, eventPostHeaders(sub, event),
      JSON.stringify(event), CHALLENGE_TIMEOUT_MS, 16 * 1024);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? `${err.name}: ${err.message}` : "challenge request failed" };
  }
  if (response.status < 200 || response.status >= 300) {
    return { ok: false, error: `challenge endpoint returned HTTP ${response.status}` };
  }
  if (response.tooLarge) return { ok: false, error: "challenge response exceeded 16 KiB" };
  const text = response.text;
  let body: unknown;
  try {
    body = parseJsonStrict(text);
  } catch (err) {
    return { ok: false, error: err instanceof DuplicateJsonKeyError
      ? "challenge response contains duplicate JSON keys (merchant-agent-protocol.validation.duplicate_keys)"
      : "challenge response was not JSON" };
  }
  if (!isPlainObject(body) || (body.challenge_nonce !== challengeNonce && body.nonce !== challengeNonce)) {
    return { ok: false, error: "challenge response did not echo the challenge nonce" };
  }
  return { ok: true, error: null };
}

function subscriptionNonceReplayed(subscriber: { pseudonymous_id: string; platform: string },
  publicKey: string, nonce: string): boolean {
  for (const sub of subscriptions.values()) {
    if (sub.nonce === nonce &&
        sub.subscriber.pseudonymous_id === subscriber.pseudonymous_id &&
        sub.subscriber.platform === subscriber.platform &&
        sub.agent_key.public_key === publicKey) return true;
  }
  return false;
}

async function handleCreateSubscription(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const reject = (issue: ApprovalProblem): void => fail(res, issue.status, issue.category, issue.code, issue.message);
  const subVersionFirst = protocolVersionIssue(body);
  if (subVersionFirst) return reject(subVersionFirst);
  for (const field of Object.keys(body)) {
    if (!SUBSCRIPTION_FIELDS.has(field)) {
      return reject(problem(400, "validation", "unknown_critical_field", `Unknown subscription field: ${field}`));
    }
  }
  const subscriptionVersionIssue = protocolVersionIssue(body);
  if (subscriptionVersionIssue) return reject(subscriptionVersionIssue);
  const subExtIssue = extensionsIssue(body.extensions);
  if (subExtIssue) return reject(subExtIssue);
  const subSigIssue = closedKeysIssue(body.signature, ["algorithm", "key_id", "value", "signed_at"], "signature");
  if (subSigIssue) return reject(subSigIssue);
  // Subscriber: pseudonymous identity only, exactly {pseudonymous_id, platform}.
  const subscriberRaw = body.subscriber;
  if (isPlainObject(subscriberRaw)) {
    for (const field of Object.keys(subscriberRaw)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return reject(problem(400, "validation", "unknown_critical_field", `Unknown subscription field: subscriber.${field}`));
      }
    }
  }
  if (!isPlainObject(subscriberRaw) ||
      typeof subscriberRaw.pseudonymous_id !== "string" || !subscriberRaw.pseudonymous_id ||
      subscriberRaw.pseudonymous_id.length > 512 ||
      typeof subscriberRaw.platform !== "string" || !subscriberRaw.platform ||
      subscriberRaw.platform.length > 512) {
    return reject(problem(400, "validation", "invalid_subscriber",
      "subscriber {pseudonymous_id, platform} with non-empty string values is required."));
  }
  const subscriber = {
    pseudonymous_id: subscriberRaw.pseudonymous_id,
    platform: subscriberRaw.platform,
  };
  // Scopes: events.read required; only events.read / receipts.read allowed.
  const scopes = body.scopes;
  if (!Array.isArray(scopes) || scopes.some((s) => typeof s !== "string") ||
      new Set(scopes).size !== scopes.length ||
      !scopes.includes("events.read") ||
      scopes.some((s) => !SUBSCRIPTION_SCOPES.has(s as string))) {
    return reject(problem(403, "policy", "subscription_scope_exceeded",
      'scopes must be an array including "events.read" and only "events.read"/"receipts.read" (wrong scope).'));
  }
  // Event types: non-empty, unique, "*" / "<namespace>.*" / exact dotted.
  const eventTypes = body.event_types;
  if (!Array.isArray(eventTypes) || !eventTypes.length ||
      eventTypes.some((t) => typeof t !== "string") ||
      new Set(eventTypes).size !== eventTypes.length) {
    return reject(problem(400, "validation", "invalid_event_types",
      "event_types must be a non-empty array of unique event type patterns."));
  }
  for (const pattern of eventTypes) {
    const issue = eventTypePatternIssue(pattern);
    if (issue) return reject(issue);
  }
  // Subject filter: optional, only {receipt_ids: [non-empty unique ids]}.
  let subjectFilter: { receipt_ids: string[] } | null = null;
  if (body.subject_filter !== undefined) {
    const filter = body.subject_filter;
    if (isPlainObject(filter)) {
      for (const field of Object.keys(filter)) {
        if (field !== "receipt_ids") {
          return reject(problem(400, "validation", "unknown_critical_field", `Unknown subscription field: subject_filter.${field}`));
        }
      }
    }
    if (!isPlainObject(filter) || !Array.isArray(filter.receipt_ids) || !filter.receipt_ids.length ||
        filter.receipt_ids.some((id) => typeof id !== "string" || !id) ||
        new Set(filter.receipt_ids).size !== filter.receipt_ids.length) {
      return reject(problem(400, "validation", "invalid_subject_filter",
        "subject_filter must be {receipt_ids: [non-empty unique receipt ids]}."));
    }
    subjectFilter = { receipt_ids: [...(filter.receipt_ids as string[])] };
  }
  const endpointShape = checkEndpointShape(body.endpoint);
  if ("issue" in endpointShape) return reject(endpointShape.issue);
  const endpoint = body.endpoint as string;
  const now = Date.now();
  let expiresAt: string;
  if (body.expires_at !== undefined) {
    const expiresMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
    if (!Number.isFinite(expiresMs) || expiresMs <= now || expiresMs > now + 90 * DAY_MS) {
      return reject(problem(400, "validation", "invalid_expires_at",
        "expires_at must be a future date-time at most 90 days out."));
    }
    expiresAt = body.expires_at as string;
  } else {
    expiresAt = new Date(now + 30 * DAY_MS).toISOString();
  }
  let subscriptionSecret: string | null = null;
  if (body.subscription_secret !== undefined) {
    if (typeof body.subscription_secret !== "string" ||
        body.subscription_secret.length < 16 || body.subscription_secret.length > 256) {
      return reject(problem(400, "validation", "invalid_subscription_secret",
        "subscription_secret must be 16-256 characters."));
    }
    subscriptionSecret = body.subscription_secret;
  }
  if (typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return reject(problem(400, "consent", "invalid_subscription_signature",
      "nonce (16-256 chars) is required for replay protection."));
  }
  // Signature, like approvals: agent key in the reference extension,
  // signature over the canonical body minus signature. Cycle 21:
  // freshness is the SIGNED body requested_at (±5 minutes, required);
  // signature.signed_at is unauthenticated advisory and never consulted.
  const ext = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKeyRaw = isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
  const signature = isPlainObject(body.signature) ? body.signature : undefined;
  const requestedAt = typeof body.requested_at === "string" ? Date.parse(body.requested_at) : NaN;
  if (!agentKeyRaw || !(SIGNING_ALGORITHMS as readonly string[]).includes(agentKeyRaw.algorithm) ||
      typeof agentKeyRaw.key_id !== "string" || !agentKeyRaw.key_id ||
      typeof agentKeyRaw.public_key !== "string" || !agentKeyRaw.public_key ||
      !signature || signature.algorithm !== agentKeyRaw.algorithm ||
      signature.key_id !== agentKeyRaw.key_id ||
      typeof signature.value !== "string" || !signature.value ||
      typeof signature.signed_at !== "string" ||
      !Number.isFinite(requestedAt) || Math.abs(now - requestedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKeyRaw)) {
    return reject(problem(403, "consent", "invalid_subscription_signature",
      "Subscription signature does not verify against the agent signing key, or signed requested_at is missing/outside ±5 minutes (signature.signed_at is advisory only)."));
  }
  const agentKey = {
    algorithm: agentKeyRaw.algorithm as SigningAlgorithm,
    key_id: agentKeyRaw.key_id,
    public_key: agentKeyRaw.public_key,
  };
  if (subscriptionNonceReplayed(subscriber, agentKey.public_key, body.nonce)) {
    return reject(problem(409, "consent", "subscription_replay",
      "Subscription nonce was already recorded; registrations are replay-protected."));
  }
  // Standing-grant binding (after signature verification): grant active,
  // subscriber == grantor, agent key matches, scopes covered by the grant.
  const grantIssue = validateGrantForSubscription(
    body.grant_id, subscriber, agentKey.public_key, scopes as string[]);
  if (grantIssue) return reject(grantIssue);
  const grantId = typeof body.grant_id === "string" ? body.grant_id : null;
  // Subject ownership (after signature verification, so receipt existence
  // never leaks to an unauthenticated caller): every filtered receipt
  // must belong to this subscriber + agent key.
  if (subjectFilter) {
    const probe: SubscriptionRecord = {
      subscription_id: "", status: "pending", endpoint, event_types: [], scopes: [],
      subject_filter: subjectFilter, subscriber, expires_at: expiresAt,
      created_at: new Date(now).toISOString(), activated_at: null, signing_kid: key.key_id,
      management_token_hash: "", subscription_secret: null, nonce: body.nonce, agent_key: agentKey,
      grant_id: grantId,
    };
    if (subjectFilter.receipt_ids.some((receiptId) => !subscriptionOwnsReceipt(probe, receiptId))) {
      return reject(problem(403, "policy", "subject_not_in_scope",
        "subject_filter includes a receipt outside this subscriber's scope."));
    }
  }
  const dnsIssue = await validateEndpointDns(endpointShape.check);
  if (dnsIssue) return reject(dnsIssue);
  // Re-check replay after the DNS await: a concurrent identical
  // registration may have committed while this one was resolving. No
  // await between this check and the pending commit below.
  if (subscriptionNonceReplayed(subscriber, agentKey.public_key, body.nonce)) {
    return reject(problem(409, "consent", "subscription_replay",
      "Subscription nonce was already recorded; registrations are replay-protected."));
  }
  // The grant may have been revoked/expired while DNS resolved.
  const grantRecheck = validateGrantForSubscription(
    body.grant_id, subscriber, agentKey.public_key, scopes as string[]);
  if (grantRecheck) return reject(grantRecheck);
  // Cycle-4: cap retained subscriptions, then spend challenge tokens
  // (per endpoint + per agent) BEFORE persisting pending or POSTing the
  // challenge — a refused registration creates no state and sends nothing.
  sweepState();
  if (subscriptions.size >= STATE_CAPS.subscriptions) {
    return stateCapacityExceeded(res, "subscriptions", STATE_CAPS.subscriptions);
  }
  if (challengeRateLimited(res, endpoint, agentKey.public_key)) return;
  const managementToken = randomBytes(32).toString("base64url");
  const pending: SubscriptionRecord = {
    subscription_id: `sub_${randomUUID()}`,
    status: "pending",
    endpoint,
    event_types: [...(eventTypes as string[])],
    scopes: [...(scopes as string[])],
    subject_filter: subjectFilter,
    subscriber,
    expires_at: expiresAt,
    created_at: new Date().toISOString(),
    activated_at: null,
    signing_kid: key.key_id,
    management_token_hash: createHash("sha256").update(managementToken).digest("hex"),
    subscription_secret: subscriptionSecret,
    nonce: body.nonce,
    agent_key: agentKey,
    grant_id: grantId,
  };
  // Persist pending BEFORE the challenge: a crash mid-challenge leaves a
  // non-deliverable pending record (nonce burned), never an active sub
  // whose endpoint ownership was not proven.
  commit({ type: "subscription_upsert", subscription: pending });
  const challenge = await runSubscriptionChallenge(pending);
  const current = subscriptions.get(pending.subscription_id) ?? pending;
  if (!challenge.ok || current.status === "deleted") {
    if (current.status !== "deleted") {
      commit({ type: "subscription_upsert", subscription: { ...current, status: "challenge_failed" } });
    }
    // details carries the id + one-time management token so the PA can
    // renew (re-challenge) or delete the failed subscription; the token
    // is still returned exactly once, here instead of in a 201.
    return send(res, 422, {
      code: "merchant-agent-protocol.policy.subscription_challenge_failed",
      category: "policy",
      message: `Endpoint challenge failed (${challenge.error ?? "subscription deleted during challenge"}); subscription is not active and will not receive events.`,
      retryable: false,
      http_status: 422,
      details: {
        subscription_id: pending.subscription_id,
        status: current.status === "deleted" ? "deleted" : "challenge_failed",
        management_token: managementToken,
      },
      correlation_id: `corr_${randomUUID()}`,
      occurred_at: new Date().toISOString(),
    });
  }
  const active: SubscriptionRecord = {
    ...current, status: "active", activated_at: new Date().toISOString(), signing_kid: key.key_id,
  };
  commit({ type: "subscription_upsert", subscription: active });
  return send(res, 201, {
    subscription_id: active.subscription_id,
    status: "active",
    endpoint: active.endpoint,
    event_types: [...active.event_types],
    scopes: [...active.scopes],
    subject_filter: active.subject_filter ? { receipt_ids: [...active.subject_filter.receipt_ids] } : null,
    subscriber: { ...active.subscriber },
    expires_at: active.expires_at,
    signing_kid: active.signing_kid,
    grant_id: active.grant_id ?? null,
    management_token: managementToken,
  });
}

function handleListSubscriptions(req: IncomingMessage, res: ServerResponse, url: URL): void {
  const subscriberId = url.searchParams.get("subscriber_id");
  const platform = url.searchParams.get("platform");
  if (!subscriberId || !platform) {
    return fail(res, 400, "validation", "missing_subscriber",
      "subscriber_id and platform query parameters are required.");
  }
  const presented = bearerToken(req);
  // Deleted subscriptions stay listed as tombstones (status "deleted",
  // delivery counts incl. cascade-cancelled deliveries): after a grant
  // revocation the PA must be able to see that its subscriptions stopped,
  // and a stopped subscription's management token still authenticates.
  const mine = [...subscriptions.values()].filter((sub) =>
    sub.subscriber.pseudonymous_id === subscriberId &&
    sub.subscriber.platform === platform);
  if (!mine.some((sub) => managementTokenMatches(sub, presented))) {
    return invalidManagementToken(res);
  }
  mine.sort((a, b) => a.created_at.localeCompare(b.created_at) ||
    a.subscription_id.localeCompare(b.subscription_id));
  return send(res, 200, { subscriptions: mine.map(publicSubscription) });
}

async function handleRenewSubscription(req: IncomingMessage, res: ServerResponse, id: string): Promise<void> {
  let sub = subscriptions.get(id);
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  if (sub.status === "deleted") {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  const body = await readJson(req);
  // Re-read after the await: a concurrent delete/renew must not be
  // overwritten by a snapshot taken before the body arrived.
  sub = subscriptions.get(id);
  if (!sub || sub.status === "deleted") {
    return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  }
  for (const field of Object.keys(body)) {
    if (field !== "expires_at") {
      return fail(res, 400, "validation", "unknown_field", `Unknown renew field: ${field}`);
    }
  }
  // A grant-bound subscription can only renew while its grant is active.
  if (sub.grant_id) {
    const grant = grants.get(sub.grant_id);
    const grantIssue = !grant
      ? problem(403, "consent", "grant_revoked", "Grant has been revoked; bound subscriptions cannot renew.")
      : grantNotActiveProblem(grant, 403);
    if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
  }
  const now = Date.now();
  const currentExpiryMs = Date.parse(sub.expires_at);
  const expired = currentExpiryMs <= now;
  let expiresAt: string;
  if (body.expires_at !== undefined) {
    const expiresMs = typeof body.expires_at === "string" ? Date.parse(body.expires_at) : NaN;
    if (!Number.isFinite(expiresMs) || expiresMs <= now || expiresMs > now + 90 * DAY_MS ||
        (!expired && expiresMs <= currentExpiryMs)) {
      return fail(res, 400, "validation", "invalid_expires_at",
        "expires_at must be future, at most 90 days out, and later than the current expiry (unless already expired).");
    }
    expiresAt = body.expires_at as string;
  } else {
    expiresAt = new Date(Math.min(now + 90 * DAY_MS, Math.max(now, currentExpiryMs) + 30 * DAY_MS)).toISOString();
  }
  if (sub.status === "active" && !expired) {
    const renewed: SubscriptionRecord = { ...sub, expires_at: expiresAt };
    commit({ type: "subscription_upsert", subscription: renewed });
    resumeDeliveriesForSubscription(renewed.subscription_id);
    return send(res, 200, publicSubscription(renewed));
  }
  // Expired / challenge_failed / pending (crash mid-challenge): ownership
  // must be re-proven before delivery resumes. The new expiry applies
  // only on success; failure stays inactive with the old expiry.
  const priorActivatedAt = sub.activated_at;
  const priorExpiryMs = currentExpiryMs;
  if (challengeRateLimited(res, sub.endpoint, sub.agent_key.public_key)) return;
  commit({ type: "subscription_upsert", subscription: { ...sub, status: "pending" } });
  const challenge = await runSubscriptionChallenge(sub);
  const current = subscriptions.get(id) ?? sub;
  if (!challenge.ok || current.status === "deleted") {
    if (current.status !== "deleted") {
      commit({ type: "subscription_upsert", subscription: { ...current, status: "challenge_failed" } });
    }
    return send(res, 422, {
      code: "merchant-agent-protocol.policy.subscription_challenge_failed",
      category: "policy",
      message: `Endpoint challenge failed (${challenge.error ?? "subscription deleted during challenge"}); subscription remains inactive.`,
      retryable: false,
      http_status: 422,
      details: {
        subscription_id: id,
        status: current.status === "deleted" ? "deleted" : computedStatus({ ...current, status: "challenge_failed" }),
      },
      correlation_id: `corr_${randomUUID()}`,
      occurred_at: new Date().toISOString(),
    });
  }
  const active: SubscriptionRecord = {
    ...current, status: "active", expires_at: expiresAt,
    activated_at: new Date().toISOString(), signing_kid: key.key_id,
  };
  commit({ type: "subscription_upsert", subscription: active });
  // Recover any events from the previous active window that never got a
  // delivery record (crash between execute commit and enqueue), then
  // resume paused pending deliveries. Events from the inactive gap are
  // not backfilled.
  if (priorActivatedAt) {
    scanMissingDeliveries(active, Date.parse(priorActivatedAt), priorExpiryMs);
  }
  resumeDeliveriesForSubscription(active.subscription_id);
  return send(res, 200, publicSubscription(active));
}

function handleDeleteSubscription(req: IncomingMessage, res: ServerResponse, id: string): void {
  const sub = subscriptions.get(id);
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  if (sub.status !== "deleted") {
    const effectiveAt = new Date().toISOString();
    const event = buildSubscriptionCancelledEvent(sub, "subscriber", effectiveAt, eventSequence);
    // Tombstone + subscription.cancelled in one atomic record.
    commit({
      type: "subscription_cancelled",
      subscription: { ...sub, status: "deleted" }, event,
    });
    cancelDeliveryTimersForSubscription(id);
    // Delivered to the owner's other live subscriptions, never the ended one.
    enqueueEventDeliveries([event], "");
  }
  return send(res, 200, { subscription_id: id, status: "deleted" });
}

// --- Webhook delivery (§5): at-least-once, persisted, never blocking -----
// Each (subscription, event) pair gets a delivery record persisted before
// the first attempt; outcomes (attempts, next_attempt_at, last_error,
// delivered/dead_letter) are upserted after every attempt. Retries use
// MERCHANT_AGENT_PROTOCOL_EVENT_DELIVERY_RETRY_DELAYS_MS (default 1m,5m,30m,2h,6h,24h,24h,24h
// after the initial attempt), honour 429 Retry-After as a floor, and
// dead-letter when the schedule is exhausted. On startup, pending
// deliveries resume and events after a subscription's activated_at with
// no delivery record are enqueued (crash between execute commit and
// enqueue); pre-activation events are never backfilled.
const deliveryTimers = new Map<string, ReturnType<typeof setTimeout>>();
const deliveriesInFlight = new Set<string>();

function commitDelivery(delivery: DeliveryRecord): void {
  try {
    commit({ type: "delivery_upsert", delivery });
  } catch (err) {
    // Delivery persistence must not fail execute/cancel (the transaction
    // already committed); keep the record in memory so delivery proceeds
    // and the startup scan can re-enqueue after a restart.
    console.error(`[reference] delivery state append failed: ${err instanceof Error ? err.message : String(err)}`);
    applyRecord({ type: "delivery_upsert", delivery }, "live transaction (unpersisted)");
  }
}

function subscriptionMatchesEvent(sub: SubscriptionRecord, event: Doc, receiptId: string): boolean {
  if (!eventTypeMatches(sub.event_types, String(event.event_type))) return false;
  const subject = event.subject as Record<string, unknown> | undefined;
  if (typeof subject?.receipt_id === "string") {
    if (sub.subject_filter && !sub.subject_filter.receipt_ids.includes(receiptId)) return false;
    return subscriptionOwnsReceipt(sub, receiptId);
  }
  // subject_filter names receipt ids only; non-receipt subjects never match it.
  if (sub.subject_filter) return false;
  if (typeof subject?.subscription_id === "string") {
    // subscription.cancelled goes to the ended subscription's owner's
    // OTHER live subscriptions — never to the ended one itself.
    if (sub.subscription_id === subject.subscription_id) return false;
    const ended = subscriptions.get(subject.subscription_id);
    return Boolean(ended &&
      ended.subscriber.pseudonymous_id === sub.subscriber.pseudonymous_id &&
      ended.subscriber.platform === sub.subscriber.platform &&
      ended.agent_key.public_key === sub.agent_key.public_key);
  }
  if (typeof subject?.quote_id === "string") {
    return subscriptionOwnsQuote(sub, subject.quote_id);
  }
  return false; // grant/business subjects are not delivered in this profile
}

function createDelivery(sub: SubscriptionRecord, event: Doc, receiptId: string): DeliveryRecord | null {
  const dedupKey = `${sub.subscription_id}:${String(event.event_id)}`;
  if (deliveryKeys.has(dedupKey)) return null;
  if (deliveries.size >= STATE_CAPS.deliveries) {
    // Bounded state: pending deliveries are never evicted to make room;
    // the event remains available via replay/status polling.
    console.error(`[reference] delivery state at capacity (${STATE_CAPS.deliveries}); ` +
      `skipping delivery enqueue for subscription ${sub.subscription_id}`);
    return null;
  }
  const now = new Date().toISOString();
  const delivery: DeliveryRecord = {
    delivery_id: `del_${randomUUID()}`,
    subscription_id: sub.subscription_id,
    event_id: String(event.event_id),
    event_type: String(event.event_type),
    receipt_id: receiptId,
    status: "pending",
    attempts: 0,
    next_attempt_at: now,
    last_error: null,
    event,
    created_at: now,
    updated_at: now,
    delivered_at: null,
  };
  commitDelivery(delivery);
  return deliveries.get(delivery.delivery_id) ?? delivery;
}

/**
 * Enqueue deliveries for freshly committed execution/cancellation
 * events. Synchronous record creation (persisted), asynchronous attempts
 * on timers — the execute/cancel response is never blocked on, or failed
 * by, a subscriber endpoint.
 */
function enqueueEventDeliveries(events: Doc[], receiptId: string): void {
  try {
    for (const sub of subscriptions.values()) {
      if (!isDeliverable(sub)) continue;
      for (const event of events) {
        // No backfill: a backdated quote.expired (occurred_at = lapse
        // instant) is never delivered to a subscription activated after
        // the lapse. Scans enforce their own window, incl. renewal's
        // previous active window, so this guard is enqueue-only.
        const subject = event.subject as Record<string, unknown> | undefined;
        if (typeof subject?.quote_id === "string" && !subject?.receipt_id &&
            sub.activated_at &&
            Date.parse(String(event.occurred_at)) < Date.parse(sub.activated_at)) continue;
        if (!subscriptionMatchesEvent(sub, event, receiptId)) continue;
        const delivery = createDelivery(sub, event, receiptId);
        if (delivery) scheduleDelivery(delivery.delivery_id, 0);
      }
    }
  } catch (err) {
    console.error(`[reference] event delivery enqueue failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function scheduleDelivery(deliveryId: string, delayMs?: number): void {
  const existing = deliveryTimers.get(deliveryId);
  if (existing) clearTimeout(existing);
  deliveryTimers.delete(deliveryId);
  const delivery = deliveries.get(deliveryId);
  if (!delivery || delivery.status !== "pending") return;
  const dueMs = delivery.next_attempt_at ? Date.parse(delivery.next_attempt_at) : Date.now();
  const wait = delayMs ?? Math.max(0, dueMs - Date.now());
  const timer = setTimeout(() => {
    deliveryTimers.delete(deliveryId);
    void attemptDelivery(deliveryId);
  }, Math.min(wait, 2147483647)); // setTimeout ceiling; attempt re-checks due time
  timer.unref?.();
  deliveryTimers.set(deliveryId, timer);
}

function cancelDeliveryTimersForSubscription(subscriptionId: string): void {
  for (const delivery of deliveries.values()) {
    if (delivery.subscription_id !== subscriptionId) continue;
    const timer = deliveryTimers.get(delivery.delivery_id);
    if (timer) clearTimeout(timer);
    deliveryTimers.delete(delivery.delivery_id);
  }
}

function resumeDeliveriesForSubscription(subscriptionId: string): void {
  for (const delivery of deliveries.values()) {
    if (delivery.subscription_id === subscriptionId && delivery.status === "pending") {
      scheduleDelivery(delivery.delivery_id);
    }
  }
}

function retryAfterMs(headers: Record<string, string | string[] | undefined>): number {
  const raw = headers["retry-after"];
  if (!raw) return 0;
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000;
  const dateMs = Date.parse(raw);
  return Number.isFinite(dateMs) ? Math.max(0, dateMs - Date.now()) : 0;
}

async function attemptDelivery(deliveryId: string): Promise<void> {
  if (deliveriesInFlight.has(deliveryId)) return;
  const delivery = deliveries.get(deliveryId);
  if (!delivery || delivery.status !== "pending") return;
  const sub = subscriptions.get(delivery.subscription_id);
  // Paused, not failed: deleted/expired/challenge_failed subscriptions
  // keep their pending records; renewal resumes them, deletion never does.
  if (!sub || !isDeliverable(sub)) return;
  if (delivery.next_attempt_at && Date.parse(delivery.next_attempt_at) > Date.now() + 250) {
    scheduleDelivery(deliveryId); // timer fired early (setTimeout ceiling chunk)
    return;
  }
  deliveriesInFlight.add(deliveryId);
  let failure: string | null = null;
  let retryAfterFloorMs = 0;
  try {
    // Re-validate the endpoint before every attempt: DNS may have moved
    // to a private address since registration (rebinding).
    const shape = checkEndpointShape(sub.endpoint);
    if ("issue" in shape) {
      failure = shape.issue.message;
    } else {
      const dnsIssue = await validateEndpointDns(shape.check);
      if (dnsIssue) failure = dnsIssue.message;
    }
    const currentSub = subscriptions.get(delivery.subscription_id);
    if (!failure && (!currentSub || !isDeliverable(currentSub))) return; // deleted/expired mid-check
    if (!failure) {
      try {
        const response = await postPinnedJson(sub.endpoint,
          eventPostHeaders(sub, delivery.event), JSON.stringify(delivery.event),
          DELIVERY_TIMEOUT_MS, 64 * 1024);
        if (response.status === 429) retryAfterFloorMs = retryAfterMs(response.headers);
        if (response.status < 200 || response.status >= 300) {
          failure = `endpoint returned HTTP ${response.status}`;
        }
      } catch (err) {
        failure = err instanceof Error ? `${err.name}: ${err.message}` : "delivery request failed";
      }
    }
  } finally {
    deliveriesInFlight.delete(deliveryId);
  }
  const attempts = delivery.attempts + 1;
  const now = new Date();
  if (!failure) {
    commitDelivery({
      ...delivery, status: "delivered", attempts, next_attempt_at: null,
      last_error: null, updated_at: now.toISOString(), delivered_at: now.toISOString(),
    });
    return;
  }
  const lastError = failure.slice(0, 500);
  if (attempts > DELIVERY_RETRY_DELAYS_MS.length) {
    commitDelivery({
      ...delivery, status: "dead_letter", attempts, next_attempt_at: null,
      last_error: lastError, updated_at: now.toISOString(),
    });
    return;
  }
  const delay = Math.max(DELIVERY_RETRY_DELAYS_MS[attempts - 1], retryAfterFloorMs);
  commitDelivery({
    ...delivery, status: "pending", attempts,
    next_attempt_at: new Date(now.getTime() + delay).toISOString(),
    last_error: lastError, updated_at: now.toISOString(),
  });
  scheduleDelivery(deliveryId);
}

/**
 * Crash recovery scan: enqueue events in [fromMs, untilMs) matching the
 * subscription that have no delivery record. Used at startup with
 * fromMs = activated_at (never backfill pre-activation events) and
 * untilMs = expires_at (events from an expired gap are not delivered).
 */
function scanMissingDeliveries(sub: SubscriptionRecord, fromMs: number, untilMs: number): void {
  if (sub.status === "deleted" || !Number.isFinite(fromMs)) return;
  if (sub.grant_id) {
    const grant = grants.get(sub.grant_id);
    if (!grant || grant.status !== "active" || Date.parse(grant.expires_at) <= Date.now()) return;
  }
  const scan = (events: Doc[], receiptId: string): void => {
    for (const event of events) {
      const occurredMs = Date.parse(String(event.occurred_at));
      if (!(occurredMs >= fromMs && occurredMs < untilMs)) continue;
      if (!subscriptionMatchesEvent(sub, event, receiptId)) continue;
      const delivery = createDelivery(sub, event, receiptId);
      if (delivery && isDeliverable(sub)) scheduleDelivery(delivery.delivery_id, 0);
    }
  };
  for (const [receiptId, events] of eventsByReceipt) scan(events, receiptId);
  for (const events of eventsByQuote.values()) scan(events, "");
  for (const events of eventsBySubscription.values()) scan(events, "");
}

function resumeEventDeliveries(): void {
  for (const sub of subscriptions.values()) {
    if (sub.activated_at && sub.status !== "deleted") {
      scanMissingDeliveries(sub, Date.parse(sub.activated_at), Date.parse(sub.expires_at));
    }
  }
  for (const delivery of deliveries.values()) {
    if (delivery.status !== "pending") continue;
    const sub = subscriptions.get(delivery.subscription_id);
    if (sub && isDeliverable(sub)) scheduleDelivery(delivery.delivery_id);
  }
}

async function handleQuote(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const quoteVersionIssue = protocolVersionIssue(body);
  if (quoteVersionIssue) return fail(res, quoteVersionIssue.status, quoteVersionIssue.category, quoteVersionIssue.code, quoteVersionIssue.message);
  if (body.capability_id !== CAPABILITY_ID) {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const parameters = (body.parameters ?? body.input ?? {}) as Record<string, unknown>;
  const quoteCanonicalIssue = canonicalSafeIssue(body.parameters ?? body.input ?? {});
  if (quoteCanonicalIssue) return fail(res, quoteCanonicalIssue.status, quoteCanonicalIssue.category, quoteCanonicalIssue.code, quoteCanonicalIssue.message);
  if (!isPlainObject(parameters)) {
    return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  }
  for (const field of Object.keys(parameters)) {
    if (!["service_id", "starts_at", "party_size"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  // Object.hasOwn: inherited names ("constructor", "toString", "__proto__")
  // are not services — a bare SERVICES[id] lookup would find them truthy.
  const service = typeof parameters.service_id === "string" && Object.hasOwn(SERVICES, parameters.service_id)
    ? SERVICES[parameters.service_id] : undefined;
  if (!service) {
    return fail(res, 400, "validation", "unknown_service", `Unknown service_id: ${String(parameters.service_id)}`, [
      { field: "parameters.service_id", issue: "unknown service" },
    ]);
  }
  const startsAtMs = typeof parameters.starts_at === "string" ? Date.parse(parameters.starts_at) : Number.NaN;
  if (Number.isNaN(startsAtMs) || startsAtMs <= Date.now()) {
    return fail(res, 400, "validation", "invalid_starts_at", "parameters.starts_at must be a future ISO 8601 date-time.", [
      { field: "parameters.starts_at", issue: "must be a future ISO 8601 date-time" },
    ]);
  }
  // Store the normalized instant in the quote, so execute/cancel and the
  // slot key all see one canonical spelling of the same moment.
  const startsAt = new Date(startsAtMs).toISOString();
  const partySize = parameters.party_size ?? 1;
  if (typeof partySize !== "number" || !Number.isInteger(partySize) || partySize < 1 || partySize > 4) {
    return fail(res, 400, "validation", "invalid_party_size", "parameters.party_size must be an integer 1-4.", [
      { field: "parameters.party_size", issue: "must be an integer 1-4" },
    ]);
  }
  const tier = quoteRequestTier(body, CAPABILITY_ID, parameters, BUSINESS_DOMAIN);
  if (tier.error) return fail(res, tier.error.status, tier.error.category, tier.error.code, tier.error.message);
  if (bookedSlots.has(slotKey(parameters.service_id, startsAt))) {
    return fail(res, 409, "capacity", "slot_unavailable", "That slot is already booked.");
  }
  // Cycle-4 quote-hold farming caps: live (unexpired, unexecuted) holds
  // per source IP and globally, plus the total retained-quotes cap.
  sweepState();
  const ip = clientIpBucket(req);
  // Weighted units, not quote counts (cycle 20).
  let liveQuotes = 0, liveUnsignedQuotes = 0, liveQuotesForIp = 0, liveUnsignedForIp = 0, liveForAgent = 0;
  const sourceIps = new Set<string>();
  for (const q of quotes.values()) {
    if (executedQuotes.has(String(q.quote_id)) || Date.parse(String(q.expires_at)) <= Date.now()) continue;
    const w = storedQuoteWeight(q);
    liveQuotes += w;
    const ownerIp = quoteOwnerIp.get(String(q.quote_id));
    const ownerAgent = quoteOwnerAgent.get(String(q.quote_id));
    if (ownerIp) sourceIps.add(ownerIp);
    if (!ownerAgent) liveUnsignedQuotes += w;
    if (ownerIp === ip) {
      liveQuotesForIp += w;
      if (!ownerAgent) liveUnsignedForIp += w;
    }
    if (tier.agentKeyHash && ownerAgent === tier.agentKeyHash) liveForAgent += w;
  }
  const holdWeight = quoteHoldWeight({ units: partySize,
    durationMinutes: service.duration_minutes,
    amountMinor: service.price.amount_minor * partySize });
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
  if (quotes.size >= STATE_CAPS.quotes) {
    return stateCapacityExceeded(res, "quotes", STATE_CAPS.quotes);
  }
  const price: Money = { amount_minor: service.price.amount_minor * partySize, currency: service.price.currency };
  const now = Date.now();
  const unsignedQuote: Record<string, unknown> = {
    protocol_version: PROTOCOL_VERSION,
    quote_id: randomUUID(),
    capability_id: CAPABILITY_ID,
    ...capabilityBinding(CAPABILITY_ID),
    business: businessRef,
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + holdTerms.ttlMs).toISOString(),
    parameters: { service_id: parameters.service_id, starts_at: startsAt, party_size: partySize },
    price,
    line_items: [
      { description: `${service.name} (${service.duration_minutes} minutes)`, quantity: partySize, unit_amount: service.price, amount: price },
    ],
    taxes_included: true,
    terms: {
      summary: `${service.name} for ${partySize} at ${startsAt}; ${price.amount_minor} ${price.currency} minor units, taxes included.`,
      cancellation_policy: CANCELLATION_POLICY,
      refund_policy: "Refunds to the original payment method within 5 business days.",
      terms_url: `${PUBLIC_ORIGIN}/terms`,
    },
    data_required: DATA_REQUIRED,
    payment: { required: true, methods: ["card_wallet", "card"], amount_cap: price, timing: "on_execute" },
    approval_requirement: "user_approval",
  };
  // commitment_hash covers the canonical quote minus signature/commitment_hash;
  // the signature then covers the quote (including commitment_hash) minus signature.
  unsignedQuote.commitment_hash = commitmentHash(unsignedQuote);
  const quote = signDoc(unsignedQuote, key) as Doc;
  commit({ type: "quote_issued", quote,
    ...(tier.agentKeyHash ? { owner_agent_key_hash: tier.agentKeyHash } : {}) });
  quoteOwnerIp.set(String(quote.quote_id), ip);
  if (tier.agentKeyHash) quoteOwnerAgent.set(String(quote.quote_id), tier.agentKeyHash);
  send(res, 200, quote);
}

async function handleApprove(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    emitQuoteExpired(quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  if (body.capability_id !== CAPABILITY_ID) {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Schema + consent validation (hash binding, replay, expiry, scope,
  // data minimization, payment binding). Nothing is recorded on failure.
  const issue = validateApproval(body, quote);
  if (issue) return fail(res, issue.status, issue.category, issue.code, issue.message);
  // The approval schema has no agent-key field; the reference profile carries
  // the agent platform's signing key in a namespaced extension so the
  // business can verify the approval signature. Production deployments
  // resolve platform keys from the platform's own discovery document.
  const ext = isPlainObject(body.extensions)
    ? (body.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKey = (isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : {}) as Record<string, unknown>;
  if (
    !(SIGNING_ALGORITHMS as readonly string[]).includes(agentKey.algorithm) ||
    typeof agentKey.public_key !== "string" ||
    (body.signature as Signature | undefined)?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  // Grant binding, agent-key half: validateApproval checked the rest, but
  // only here is the verified agent key known.
  if (typeof body.grant_id === "string") {
    const grant = grants.get(body.grant_id);
    if (grant && grant.agent_key.public_key !== agentKey.public_key) {
      return fail(res, 403, "consent", "grant_agent_key_mismatch",
        "Approval agent signing key does not match the key the grant is bound to.");
    }
  }
  if (agentRateLimited(req, res, String(agentKey.public_key))) return;
  sweepState();
  if (approvals.size >= STATE_CAPS.approvals) {
    return stateCapacityExceeded(res, "approvals", STATE_CAPS.approvals);
  }
  const approval = body as Doc;
  commit({ type: "approval_recorded", approval });
  // Recorded approval is returned as-is: its signature is the approver's and
  // must not be overwritten by the business.
  send(res, 200, approval);
}

async function handleExecute(req: IncomingMessage, res: ServerResponse): Promise<void> {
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
    const proofApproval = approvals.get(String(body.approval_id));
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
  const replayQuote = quotes.get(String(body.quote_id));
  const replayApproval = approvals.get(String(body.approval_id));
  const scopedKey = replayQuote && replayApproval && replayApproval.quote_id === replayQuote.quote_id
    ? scopedIdempotencyKey(replayApproval, replayQuote.capability_id, idempotencyKey) : null;
  const prior = scopedKey ? idempotency.get(scopedKey) : undefined;
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    // Idempotent replay: same key + same payload returns the original receipt.
    return send(res, 200, receipts.get(prior.receipt_id));
  }
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (quote.approval_requirement === "none") {
    return fail(res, 403, "consent", "silent_commitment_forbidden",
      "Quote approval_requirement is none: non-committing quotes cannot be approved or executed.");
  }
  // An approval invalidated by a grant revocation can never execute; say
  // so plainly before consumed/expiry checks (idempotent replay of an
  // already-executed approval returned its receipt above).
  const earlyApproval = approvals.get(String(body.approval_id));
  if (earlyApproval && earlyApproval.quote_id === quote.quote_id &&
      invalidatedApprovals.has(String(earlyApproval.approval_id))) {
    return fail(res, 403, "consent", "approval_invalidated",
      "Approval was invalidated by a grant revocation; a fresh approval is required.");
  }
  // Single-use enforcement before expiry/capacity: an executed quote or a
  // consumed approval can never execute again, even after cancellation
  // frees the slot (approval reuse must not resurrect a cancelled order).
  if (executedQuotes.has(String(quote.quote_id)) || consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    emitQuoteExpired(quote); // first touch after lapse emits exactly once
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  if (Date.parse(String(approval.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "approval_expired", "Approval has expired.");
  }
  if (quote.approval_requirement === "strong_approval" &&
      !["biometric", "passkey"].includes(String(approval.approval_method))) {
    return fail(res, 403, "consent", "strong_approval_required",
      "Quote requires strong_approval: approval_method must be biometric or passkey.");
  }
  // Cycle-4: at receipts cap, refuse BEFORE commit (approval stays
  // unconsumed, idempotent replay above still returns prior receipts).
  sweepState();
  if (receipts.size >= STATE_CAPS.receipts) {
    return stateCapacityExceeded(res, "receipts", STATE_CAPS.receipts);
  }
  const price = quote.price as Money;
  const payment = (approval.payment_authorization ?? {}) as Record<string, unknown>;
  // Re-check the bound grant at execution (active/unexpired, identity, key,
  // scopes, data fields, spending cap with this approval's own reservation
  // excluded): consent may have been revoked or exhausted since approval.
  const approver = (approval.approver ?? {}) as Record<string, unknown>;
  const approvalExt = isPlainObject(approval.extensions)
    ? (approval.extensions["io.github.jingyao1991.merchant-agent-protocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const approvalAgentKey = isPlainObject(approvalExt?.agent_signing_key)
    ? approvalExt.agent_signing_key : undefined;
  const grantIssue = validateGrantBinding({
    grantId: approval.grant_id,
    paymentGrantId: payment.grant_id,
    approver: {
      pseudonymous_id: String(approver.pseudonymous_id ?? ""),
      platform: String(approver.platform ?? ""),
    },
    agentPublicKey: typeof approvalAgentKey?.public_key === "string"
      ? approvalAgentKey.public_key : "",
    capabilityId: String(approval.capability_id ?? quote.capability_id),
    dataFieldsConsented: ((approval.scope as Record<string, unknown> | undefined)
      ?.data_fields_consented ?? []) as string[],
    payment: isPlainObject(approval.payment_authorization) ? payment : null,
    price,
    quoteCap: canonicalCap(quote),
    excludeApprovalId: String(approval.approval_id),
  });
  if (grantIssue) return fail(res, grantIssue.status, grantIssue.category, grantIssue.code, grantIssue.message);
  if (typeof payment.authorization_id === "string" &&
      voidedPaymentAuthorizations.has(payment.authorization_id)) {
    return fail(res, 402, "payment", "payment_authorization_voided",
      "Payment authorization was voided (grant revoked); a fresh authorization is required.");
  }
  // Cap equality re-checked at execute (legacy/crafted approvals included):
  // canonical cap = quote payment amount_cap; scope and payment caps must
  // equal it exactly, and the approval must name this business.
  const cap = canonicalCap(quote);
  if (!cap || cap.currency !== price.currency || cap.amount_minor < price.amount_minor) {
    return fail(res, 403, "consent", "cap_mismatch",
      "Quote payment amount_cap must be in the price currency and at least the quote price.");
  }
  const businessIssue = businessRefIssue(approval.business,
    (quote.business as Record<string, unknown> | undefined)?.domain, "business",
    problem(403, "consent", "business_mismatch",
      "approval.business.domain must equal the quote business domain."));
  if (businessIssue) return fail(res, businessIssue.status, businessIssue.category, businessIssue.code, businessIssue.message);
  if (!moneyEqual((approval.scope as Record<string, unknown> | undefined)?.max_amount, cap)) {
    return fail(res, 403, "consent", "cap_mismatch",
      "scope.max_amount must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const quotePayment = quote.payment as Record<string, unknown> | undefined;
  const expectedPurpose = quotePayment?.timing === "deposit_then_balance" ? "deposit" : "full_payment";
  const offeredMethods = Array.isArray(quotePayment?.methods) ? quotePayment.methods : [];
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) ||
      payment.status !== "authorized" ||
      !PAYMENT_PURPOSES.has(String(payment.purpose)) || payment.purpose !== expectedPurpose ||
      (quotePayment?.required === true && !offeredMethods.includes(payment.method)) ||
      !(Date.parse(String(payment.valid_until ?? "")) > Date.now()) ||
      Date.parse(String(payment.valid_until ?? "")) > Date.parse(String(approval.expires_at)) ||
      Date.parse(String(payment.valid_until ?? "")) > Date.parse(String(quote.expires_at))) {
    return fail(res, 402, "payment", "payment_authorization_invalid",
      "Payment authorization must claim authorized status, be bound to the commitment hash, and carry a valid purpose/valid_until.");
  }
  if (!moneyEqual(payment.amount_cap, cap)) {
    return fail(res, 402, "payment", "cap_mismatch",
      "payment_authorization.amount_cap must exactly equal the quote payment amount_cap (amount and currency).");
  }
  const parameters = quote.parameters as Record<string, unknown>;
  const slot = slotKey(parameters.service_id, parameters.starts_at);
  if (bookedSlots.has(slot)) return fail(res, 409, "capacity", "slot_unavailable", "That slot was booked after the quote was issued.");

  const receiptId = randomUUID();
  const bookingReference = `NW-${randomUUID().slice(0, 8).toUpperCase()}`;
  const executedAt = new Date();
  const receipt = signDoc(
    {
      protocol_version: PROTOCOL_VERSION,
      receipt_id: receiptId,
      quote_id: quote.quote_id,
      approval_id: approval.approval_id,
      ...(typeof payment.authorization_id === "string" && payment.authorization_id
        ? { payment_authorization_id: payment.authorization_id } : {}),
      capability_id: CAPABILITY_ID,
      business: businessRef,
      commitment_hash: quote.commitment_hash,
      status: "completed",
      executed_at: executedAt.toISOString(),
      idempotency_key: idempotencyKey,
      outcome: {
        summary: `${String(parameters.service_id)} appointment reserved for ${String(parameters.starts_at)}.`,
        details: {
          booking_reference: bookingReference,
          service_id: parameters.service_id,
          starts_at: parameters.starts_at,
          party_size: parameters.party_size,
        },
      },
      amount_charged: price,
      line_items: quote.line_items,
      references: {
        business_reference: bookingReference,
        payment_reference: String(payment.authorization_id ?? ""),
        confirmation_code: bookingReference,
      },
      terms_snapshot: {
        cancellation_policy: CANCELLATION_POLICY,
        terms_url: `${PUBLIC_ORIGIN}/terms`,
      },
      dispute: {
        window_ends_at: new Date(executedAt.getTime() + 30 * 86400_000).toISOString(),
        route_url: `${PUBLIC_ORIGIN}/merchant-agent-protocol/actions/dispute`,
      },
      support: { url: `${PUBLIC_ORIGIN}/support`, email: `support@${BUSINESS_DOMAIN}` },
    },
    key,
  ) as Doc;
  const subject = { quote_id: quote.quote_id, receipt_id: receiptId };
  const events: Doc[] = [];
  events.push(buildEvent("quote.issued", subject, { price }, events, eventSequence + events.length));
  events.push(buildEvent("approval.recorded", subject, { approval_id: approval.approval_id }, events, eventSequence + events.length));
  events.push(buildEvent("execution.completed", subject, { status: "completed" }, events, eventSequence + events.length));
  events.push(buildEvent("payment.captured", subject,
    { amount: price, payment_ref: String(payment.authorization_id ?? "") },
    events, eventSequence + events.length));
  events.push(buildEvent("receipt.issued", subject, { receipt_id: receiptId, status: "completed" }, events, eventSequence + events.length));
  // One transaction record for the whole execution: slot booking,
  // single-use consumption, receipt, idempotency, and events land together
  // or (on append failure) not at all.
  commit({ type: "execution_completed", receipt,
    idempotency_key: scopedIdempotencyKey(approval, quote.capability_id, idempotencyKey),
    payload_hash: payloadHash, slot, events });
  enqueueEventDeliveries(events, receiptId); // async attempts; never blocks/fails execute
  send(res, 201, receipt);
}

async function handleCancel(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = receipts.get(String(body.receipt_id));
  const existing = receipt ? cancellations.get(String(receipt.receipt_id)) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy receipt).
  const ownership = receiptOwnershipIssue(body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "cancel", !!existing);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  if (existing) {
    if (ownership.nonceKey) {
      receiptRequestNonces.set(ownership.nonceKey,
        { action: "cancel", receipt_id: String(receipt.receipt_id) });
    }
    return send(res, 200, existing);
  }
  // A cancellation receipt is itself in `receipts`, but it is not a booking:
  // cancelling it must not mint a second cancellation (or free a phantom
  // slot). Only the original receipt cancels, idempotently, above.
  const outcomeDetails = ((receipt.outcome as Record<string, unknown>)?.details ?? {}) as Record<string, unknown>;
  if (receipt.status === "cancelled" || typeof outcomeDetails.cancels_receipt_id === "string") {
    return fail(res, 409, "validation", "cancellation_not_cancellable",
      "receipt_id is a cancellation receipt; a cancellation cannot be cancelled. Cancel the original receipt instead.");
  }
  const details = ((receipt.outcome as Record<string, unknown>)?.details ?? {}) as Record<string, unknown>;
  const slot = slotKey(details.service_id, details.starts_at);
  const executedAt = new Date();
  // Cycle 22: honour the declared cancellation policy (free until
  // 2 hours before start, then 50% fee) instead of always refunding
  // in full. Unparseable starts_at falls back to a full refund.
  const chargedMoney = receipt.amount_charged as Money;
  const startsMs = Date.parse(String(details.starts_at ?? ""));
  const lateCancel = Number.isFinite(startsMs) && executedAt.getTime() > startsMs - 2 * 3600_000;
  const feeMinor = lateCancel ? Math.round(chargedMoney.amount_minor / 2) : 0;
  const refund = { amount_minor: chargedMoney.amount_minor - feeMinor,
    currency: chargedMoney.currency };
  const fee = { amount_minor: feeMinor, currency: chargedMoney.currency };
  const cancelApproval = approvals.get(String(receipt.approval_id));
  const cancelPayment = isPlainObject(cancelApproval?.payment_authorization)
    ? cancelApproval.payment_authorization : undefined;
  const cancelPaymentAuthId = typeof cancelPayment?.authorization_id === "string"
    ? cancelPayment.authorization_id
    : (typeof receipt.payment_authorization_id === "string" ? receipt.payment_authorization_id : undefined);
  const cancellation = signDoc(
    {
      protocol_version: PROTOCOL_VERSION,
      receipt_id: randomUUID(),
      quote_id: receipt.quote_id,
      approval_id: receipt.approval_id,
      ...(cancelPaymentAuthId ? { payment_authorization_id: cancelPaymentAuthId } : {}),
      capability_id: CAPABILITY_ID,
      business: businessRef,
      commitment_hash: receipt.commitment_hash,
      status: "cancelled",
      executed_at: executedAt.toISOString(),
      idempotency_key: String(body.idempotency_key ?? `cancel_${String(receipt.receipt_id)}`),
      outcome: {
        summary: lateCancel
          ? "Appointment cancelled inside 2 hours of start; 50% fee kept, remainder refunded to the original payment method."
          : "Appointment cancelled; full refund to the original payment method.",
        details: { cancels_receipt_id: receipt.receipt_id, refund, fee_charged: fee },
      },
      amount_charged: { amount_minor: 0, currency: (receipt.amount_charged as Money).currency },
      references: (receipt.references ?? {}) as Record<string, unknown>,
      terms_snapshot: { cancellation_policy: CANCELLATION_POLICY, terms_url: `${PUBLIC_ORIGIN}/terms` },
      dispute: {
        window_ends_at: new Date(executedAt.getTime() + 30 * 86400_000).toISOString(),
        route_url: `${PUBLIC_ORIGIN}/merchant-agent-protocol/actions/dispute`,
      },
      support: { url: `${PUBLIC_ORIGIN}/support`, email: `support@${BUSINESS_DOMAIN}` },
    },
    key,
  ) as Doc;
  const priorEvents = eventsByReceipt.get(String(receipt.receipt_id)) ?? [];
  const event = buildEvent(
    "cancellation.completed",
    { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled", refund, fee_charged: fee },
    priorEvents,
    eventSequence,
  );
  const refundEvent = buildEvent(
    "refund.issued",
    { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { refund },
    [...priorEvents, event],
    eventSequence + 1,
  );
  const cancelEvents = [event, refundEvent];
  commit({ type: "cancellation_completed", receipt_id: String(receipt.receipt_id), cancellation, slot, event, events: cancelEvents });
  if (ownership.nonceKey) {
    receiptRequestNonces.set(ownership.nonceKey,
      { action: "cancel", receipt_id: String(receipt.receipt_id) });
  }
  // Cancellation event subject is the original receipt (subject_filter and
  // ownership match against it, not the cancellation receipt).
  enqueueEventDeliveries(cancelEvents, String(receipt.receipt_id));
  send(res, 201, cancellation);
}

const DISPUTE_REASONS = new Set([
  "not_as_quoted",
  "not_fulfilled",
  "charged_incorrectly",
  "cancellation_refused",
  "data_misuse",
  "unauthorized",
  "other",
]);

async function handleDispute(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (typeof body.receipt_id !== "string" || !body.receipt_id) {
    return fail(res, 400, "validation", "missing_receipt_id", "receipt_id is required.");
  }
  if (body.idempotency_key !== undefined &&
      (typeof body.idempotency_key !== "string" || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const receipt = receipts.get(String(body.receipt_id));
  const disputeKey = String(body.idempotency_key ?? `dispute_${String(body.receipt_id)}`);
  const existingDispute = receipt ? disputes.get(String(receipt.receipt_id)) : undefined;
  // Cycle 20: ownership proof before existence disclosure (dummy receipt).
  const ownership = receiptOwnershipIssue(body,
    receipt ?? { receipt_id: String(body.receipt_id), approval_id: "\0none" }, "dispute",
    !!existingDispute && existingDispute.idempotency_key === disputeKey);
  if (ownership.issue) {
    return fail(res, ownership.issue.status, ownership.issue.category, ownership.issue.code, ownership.issue.message);
  }
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const quote = quotes.get(String(receipt.quote_id));
  const approval = approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  if (ownership.nonceKey) {
    receiptRequestNonces.set(ownership.nonceKey,
      { action: "dispute", receipt_id: String(receipt.receipt_id) });
  }
  if (existingDispute) {
    if (existingDispute.idempotency_key === disputeKey) return send(res, 200, existingDispute.bundle);
    return fail(res, 409, "validation", "dispute_already_open",
      "A dispute is already open for this receipt; a second dispute (new idempotency_key) is refused.");
  }
  const reason = DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other";
  const discovery = discoveryDoc();
  // Claim is net of any refund already issued: disputing a fully
  // refunded receipt must not re-claim the captured amount.
  const charged = receipt.amount_charged as Money;
  const cancelDoc = cancellations.get(String(receipt.receipt_id));
  const refundedMinor = ((cancelDoc?.outcome as Record<string, unknown>)?.details as
    Record<string, unknown> | undefined)?.refund as Money | undefined;
  const claimAmount = { amount_minor: Math.max(0,
    charged.amount_minor - (refundedMinor?.amount_minor ?? 0)), currency: charged.currency };
  // Evidence bundle (schemas/dispute-evidence.schema.json): discovery version
  // relied on, plus the full signed quote, approval, receipt, and events.
  const bundle = {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason,
    description: String(body.description ?? "Dispute opened via the reference implementation."),
    receipt_id: receipt.receipt_id,
    claim_amount: claimAmount,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        merchant_agent_protocol_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${PUBLIC_ORIGIN}/.well-known/merchant-agent-protocol.json`,
      },
      quote,
      approval,
      receipt,
      ...(isPlainObject(approval.payment_authorization)
        ? { payment_authorization: approval.payment_authorization } : {}),
      lifecycle_events: eventsByReceipt.get(String(receipt.receipt_id)) ?? [],
      payment_references: [String(((receipt.references ?? {}) as Record<string, unknown>).payment_reference ?? "")].filter(Boolean),
    },
  } as Doc;
  disputes.set(String(receipt.receipt_id), { idempotency_key: disputeKey, bundle });
  send(res, 201, bundle);
}

async function handleSupport(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const versionIssue = protocolVersionIssue(body);
  if (versionIssue) return fail(res, versionIssue.status, versionIssue.category, versionIssue.code, versionIssue.message);
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (!message || message.length > 4000) return fail(res, 400, "validation", "invalid_message", "message is required (max 4000 chars).");
  const wantsHuman = /\b(human|person|allergy|medical|complaint)\b/i.test(message);
  send(res, 201, {
    ticket_id: `ticket_${randomUUID().slice(0, 8)}`,
    status: wantsHuman ? "pending_human" : "open",
    message: wantsHuman
      ? "I'm an AI assistant for Northwind Studio and I've handed this to a human on the team. Conversation can't change a booking — changes go through a new quote you approve."
      : "I'm an AI assistant for Northwind Studio; a human can join this thread on request. Conversation can't change a booking — changes go through a new quote you approve.",
    participant: { kind: "ai_agent", role: "business_agent", display_name: "Northwind assistant", disclosure: "AI assistant for Northwind Studio" },
    handoff: wantsHuman
      ? { state: "requested", from_kind: "ai_agent", to_kind: "human", reason: "User request or sensitive topic", human_fallback_url: `${PUBLIC_ORIGIN}/book` }
      : { state: "offered", from_kind: "ai_agent", to_kind: "human", human_fallback_url: `${PUBLIC_ORIGIN}/book` },
    human_fallback: { url: `${PUBLIC_ORIGIN}/book`, email: `support@${BUSINESS_DOMAIN}` },
  });
}

// --- Cycle-4 state eviction ----------------------------------------------
// TTL sweep over every unbounded map. Invariants:
//   * a live commitment is never evicted: unexpired quotes, unconsumed
//     unexpired approvals, active/pending subscriptions, pending
//     deliveries, active grants;
//   * receipts + idempotency + executed/consumed markers are retained for
//     RECEIPT_RETENTION_MS (idempotent replay and dispute evidence depend
//     on them); only past retention do they go, together;
//   * approval/subscription nonces die with their record, which is only
//     evicted after the signed request that carried the nonce is itself
//     expired beyond replay usefulness;
//   * lifecycle events are bounded indirectly (finite events per receipt/
//     grant, both capped) and evict with their receipt/grant, so replay
//     gap detection over retained events stays exact.
// Eviction is in-memory; the JSONL log is bounded by MERCHANT_AGENT_PROTOCOL_STATE_MAX_BYTES,
// replay rehydrates then re-sweeps, and cycle-5 snapshot compaction folds
// the swept state into the next snapshot (the snapshot carries
// eventSequence explicitly, so sequence validation stays exact).
let lastSweepAt = 0;
/**
 * quote.expired (EVENTS §3): a quote that lapses unexecuted emits exactly
 * once — by the expiry sweep or on first approve/execute touch after
 * expires_at, whichever comes first. The persisted quote_expired record
 * (and its in-memory eventsByQuote entry) is the emitted marker, so a
 * restart never re-emits and a quote that lapses while the server is
 * down is emitted once by the startup sweep. occurred_at is the lapse
 * instant. A failed append emits nothing and is retried on the next
 * sweep; it never fails the touching request.
 */
function emitQuoteExpired(quote: Doc): boolean {
  const quoteId = String(quote.quote_id);
  if (executedQuotes.has(quoteId) || eventsByQuote.has(quoteId)) return false;
  if (!(Date.parse(String(quote.expires_at)) <= Date.now())) return false;
  const event = buildSubjectEvent("quote.expired",
    { quote_id: quoteId, capability_id: CAPABILITY_ID },
    { quote_id: quoteId, expired_at: quote.expires_at },
    [], eventSequence, String(quote.expires_at));
  try {
    commit({ type: "quote_expired", quote_id: quoteId, event });
  } catch (err) {
    console.error(`[reference] WARNING: failed to persist quote.expired for ${quoteId}: ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
  enqueueEventDeliveries([event], "");
  return true;
}
function emitExpiredQuotes(now = Date.now()): void {
  for (const quote of quotes.values()) {
    if (!executedQuotes.has(String(quote.quote_id)) &&
        Date.parse(String(quote.expires_at)) <= now) emitQuoteExpired(quote);
  }
}
function sweepState(force = false): void {
  const now = Date.now();
  if (!force && now - lastSweepAt < 250) return; // opportunistic calls are cheap
  lastSweepAt = now;
  emitExpiredQuotes(now); // before any quote eviction below
  for (const limiter of ALL_LIMITERS) limiter.prune();
  for (const [nonceKey, seen] of receiptReadNonces) {
    const at = isPlainObject(seen) ? seen.at : seen;
    if (typeof at !== "number" || now - at > 10 * 60_000) receiptReadNonces.delete(nonceKey);
  }
  // Receipts past retention, with everything that exists only for them.
  for (const [receiptId, receipt] of receipts) {
    const issuedMs = Date.parse(String(receipt.issued_at ?? receipt.executed_at ?? ""));
    if (!Number.isFinite(issuedMs) || now - issuedMs <= RECEIPT_RETENTION_MS) continue;
    receipts.delete(receiptId);
    cancellations.delete(receiptId);
    eventsByReceipt.delete(receiptId);
    for (const [key, entry] of idempotency) {
      if (entry.receipt_id === receiptId) idempotency.delete(key);
    }
  }
  for (const slot of bookedSlots) {
    const at = slot.lastIndexOf("@");
    const slotMs = at < 0 ? NaN : Date.parse(slot.slice(at + 1));
    if (Number.isFinite(slotMs) && now - slotMs > RECEIPT_RETENTION_MS) bookedSlots.delete(slot);
  }
  const receiptApprovalIds = new Set(
    [...receipts.values()].map((r) => String(r.approval_id)));
  // Approvals: unconsumed + expired past grace, or consumed whose receipt
  // has been evicted above. Nonce + quote binding go with the record.
  for (const [approvalId, approval] of approvals) {
    const expiresMs = Date.parse(String(approval.expires_at));
    const consumed = consumedApprovals.has(approvalId);
    const receiptGone = consumed && !receiptApprovalIds.has(approvalId);
    if (!receiptGone && (consumed || !Number.isFinite(expiresMs) ||
        now - expiresMs <= APPROVAL_RETENTION_MS)) continue;
    approvals.delete(approvalId);
    approvalNonces.delete(String(approval.nonce));
    if (approvalByQuote.get(String(approval.quote_id)) === approvalId) {
      approvalByQuote.delete(String(approval.quote_id));
    }
    consumedApprovals.delete(approvalId);
    invalidatedApprovals.delete(approvalId);
    const payment = approval.payment_authorization as Record<string, unknown> | undefined;
    if (typeof payment?.authorization_id === "string") {
      voidedPaymentAuthorizations.delete(payment.authorization_id);
    }
  }
  // Quotes: expired past grace with no retained approval and not executed
  // (executed quotes go once their receipt/approval are gone).
  for (const [quoteId, quote] of quotes) {
    const expiresMs = Date.parse(String(quote.expires_at));
    if (!Number.isFinite(expiresMs) || now - expiresMs <= QUOTE_RETENTION_MS) continue;
    if (approvalByQuote.has(quoteId)) continue;
    quotes.delete(quoteId);
    executedQuotes.delete(quoteId);
    quoteOwnerIp.delete(quoteId);
    // Cycle 21: the signed-quote owner binding outlives the quote while
    // its quote-subject events are retained for owner-proof replay.
    if (!eventsByQuote.has(quoteId)) quoteOwnerAgent.delete(quoteId);
  }
  for (const quoteId of quoteOwnerIp.keys()) {
    const quote = quotes.get(quoteId);
    if (!quote || executedQuotes.has(quoteId) ||
        Date.parse(String(quote.expires_at)) <= now) {
      quoteOwnerIp.delete(quoteId); // owner-agent binding retained (cycle 21, above)
    }
  }
  // Subscriptions: deleted / challenge_failed / expired past retention.
  // Active and pending (in-challenge) are live and never evicted.
  for (const [subId, sub] of subscriptions) {
    const expired = Date.parse(sub.expires_at) <= now;
    const terminal = sub.status === "deleted" || sub.status === "challenge_failed" || expired;
    if (!terminal) continue; // active/pending unexpired: live, never evicted
    const sinceMs = sub.status === "active" || sub.status === "pending"
      ? Date.parse(sub.expires_at) : Date.parse(sub.created_at);
    if (now - sinceMs <= SUBSCRIPTION_RETENTION_MS) continue;
    subscriptions.delete(subId);
    cancelDeliveryTimersForSubscription(subId);
    for (const [deliveryId, delivery] of deliveries) {
      if (delivery.subscription_id === subId && delivery.status !== "pending") {
        deliveries.delete(deliveryId);
        deliveryKeys.delete(`${delivery.subscription_id}:${delivery.event_id}`);
      }
    }
  }
  // Deliveries: terminal past event retention; pending never.
  if (EVENT_RETENTION_MS > 0) {
    for (const [deliveryId, delivery] of deliveries) {
      if (delivery.status === "pending") continue;
      const updatedMs = Date.parse(delivery.updated_at);
      if (Number.isFinite(updatedMs) && now - updatedMs > EVENT_RETENTION_MS) {
        deliveries.delete(deliveryId);
        deliveryKeys.delete(`${delivery.subscription_id}:${delivery.event_id}`);
      }
    }
  }
  // Quote/subscription-subject events: retained for the event-retention
  // window (replay), then evicted once their subject record is gone or
  // terminal — the persisted record remains the exactly-once marker in
  // the log, and a gone quote can never be re-emitted.
  if (EVENT_RETENTION_MS > 0) {
    for (const [quoteId, events] of eventsByQuote) {
      if (quotes.has(quoteId) && !executedQuotes.has(quoteId)) continue;
      if (events.every((e) => now - Date.parse(String(e.occurred_at)) > EVENT_RETENTION_MS)) {
        eventsByQuote.delete(quoteId);
        if (!quotes.has(quoteId)) quoteOwnerAgent.delete(quoteId);
      }
    }
    for (const [subId, events] of eventsBySubscription) {
      const sub = subscriptions.get(subId);
      if (sub && sub.status !== "deleted") continue;
      if (events.every((e) => now - Date.parse(String(e.occurred_at)) > EVENT_RETENTION_MS)) {
        eventsBySubscription.delete(subId);
      }
    }
  }
  // Grants: revoked/expired past retention, with their events.
  for (const [grantId, grant] of grants) {
    const terminalMs = grant.status === "revoked"
      ? Date.parse(String(grant.revoked_at ?? grant.expires_at))
      : Date.parse(grant.expires_at);
    if (grant.status === "active" && Date.parse(grant.expires_at) > now) continue;
    if (!Number.isFinite(terminalMs) || now - terminalMs <= GRANT_RETENTION_MS) continue;
    grants.delete(grantId);
    grantEvents.delete(grantId);
  }
}
if (STATE_SWEEP_INTERVAL_MS > 0) {
  const sweepTimer = setInterval(() => {
    try { sweepState(true); } catch (err) {
      console.error(`[reference] state sweep failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }, STATE_SWEEP_INTERVAL_MS);
  sweepTimer.unref?.();
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/merchant-agent-protocol\/actions\/status\/(.+)$/);
  const subscriptionRenewMatch = url.pathname.match(/^\/merchant-agent-protocol\/events\/subscriptions\/([^/]+)\/renew$/);
  const subscriptionMatch = url.pathname.match(/^\/merchant-agent-protocol\/events\/subscriptions\/([^/]+)$/);
  const grantAuditMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)\/audit$/);
  const grantRevokeMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)\/revoke$/);
  const grantMatch = url.pathname.match(/^\/merchant-agent-protocol\/grants\/([^/]+)$/);
  void (async () => {
    try {
      if (inboundRateLimited(req, res, url.pathname)) return;
      if (!negotiateExtensions(req, res)) return;
      if (route === "GET /.well-known/merchant-agent-protocol.json") return send(res, 200, discoveryDoc());
      if (route === "GET /merchant-agent-protocol/capabilities") return send(res, 200, capabilities());
      // Read-bucket rate limited like every GET (inboundRateLimited above).
      if (route === "GET /merchant-agent-protocol/openapi.json") return send(res, 200, openApiDoc());
      if (route === "GET /merchant-agent-protocol/events") return handleEventReplay(req, res, url,
        [...[...eventsByReceipt.values()].flat(), ...[...grantEvents.values()].flat(),
         ...[...eventsByQuote.values()].flat(), ...[...eventsBySubscription.values()].flat()],
        (id) => receipts.has(id));
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "POST /merchant-agent-protocol/actions/quote") return await handleQuote(req, res);
      if (route === "POST /merchant-agent-protocol/actions/approve") return await handleApprove(req, res);
      if (route === "POST /merchant-agent-protocol/actions/execute") return await handleExecute(req, res);
      if (route === "POST /merchant-agent-protocol/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /merchant-agent-protocol/actions/dispute") return await handleDispute(req, res);
      if (route === "POST /merchant-agent-protocol/actions/support") return await handleSupport(req, res);
      if (route === "POST /merchant-agent-protocol/events/subscriptions") return await handleCreateSubscription(req, res);
      if (route === "GET /merchant-agent-protocol/events/subscriptions") return handleListSubscriptions(req, res, url);
      if (req.method === "POST" && subscriptionRenewMatch) {
        return await handleRenewSubscription(req, res, decodeURIComponent(subscriptionRenewMatch[1]));
      }
      if (req.method === "DELETE" && subscriptionMatch) {
        return handleDeleteSubscription(req, res, decodeURIComponent(subscriptionMatch[1]));
      }
      if (route === "POST /merchant-agent-protocol/grants") return await handleCreateGrant(req, res);
      if (route === "GET /merchant-agent-protocol/grants") return handleListGrants(req, res, url);
      if (req.method === "GET" && grantAuditMatch) {
        return handleGrantAudit(req, res, decodeURIComponent(grantAuditMatch[1]));
      }
      if (req.method === "POST" && grantRevokeMatch) {
        return await handleRevokeGrant(req, res, decodeURIComponent(grantRevokeMatch[1]));
      }
      if (req.method === "DELETE" && grantMatch) {
        return await handleRevokeGrant(req, res, decodeURIComponent(grantMatch[1]));
      }
      if (req.method === "GET" && receiptMatch) {
        const receipt = receipts.get(decodeURIComponent(receiptMatch[1]));
        // Cycle-18: authenticated-read check BEFORE existence, so an
        // unauthenticated probe cannot distinguish existent from
        // nonexistent receipt_ids (existence oracle, #13).
        const readIssue = authenticatedReadIssue(req, receipt, "receipt.read", approvals);
        if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, NO_STORE_HEADERS);
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.", undefined, NO_STORE_HEADERS);
        return send(res, 200, receipt, NO_STORE_HEADERS);
      }
      if (req.method === "GET" && statusMatch) {
        const receipt = receipts.get(decodeURIComponent(statusMatch[1]));
        // Cycle-18: authenticated-read check BEFORE existence, so an
        // unauthenticated probe cannot distinguish existent from
        // nonexistent receipt_ids (existence oracle, #13).
        const readIssue = authenticatedReadIssue(req, receipt, "status.read", approvals);
        if (readIssue) return fail(res, readIssue.status, readIssue.category, readIssue.code, readIssue.message, undefined, NO_STORE_HEADERS);
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.", undefined, NO_STORE_HEADERS);
        const cancelled = cancellations.has(String(receipt.receipt_id));
        return send(res, 200, {
          receipt_id: receipt.receipt_id,
          status: cancelled ? "cancelled" : receipt.status,
          outcome: receipt.outcome,
          lifecycle_events: eventsByReceipt.get(String(receipt.receipt_id)) ?? [],
          last_sequence: (eventsByReceipt.get(String(receipt.receipt_id)) ?? []).at(-1)?.sequence ?? null,
        }, NO_STORE_HEADERS);
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      if (err instanceof StateCapacityError) return stateCapacityExceeded(res, err.resource, err.limit);
      console.error(`[internal_error] ${err instanceof Error ? err.message : err}`);
      return fail(res, 500, "business_fault", "internal_error", "Internal error; quote the correlation_id when reporting this.");
    }
  })();
});

// Crash recovery for webhook delivery: resume persisted pending
// deliveries and enqueue post-activation events with no delivery record.
resumeEventDeliveries();
sweepState(true); // evict replayed records already past retention

server.listen(PORT, HOST, () => {
  console.log(`Merchant Agent Protocol reference business (Northwind Studio) listening on http://${displayHost}:${(server.address() as {port:number}).port}`);
  console.log(`Discovery: http://${displayHost}:${(server.address() as {port:number}).port}/.well-known/merchant-agent-protocol.json`);
});
