// Reference Business Agent Protocol business server.
// Example business: an appointment/reservation studio ("Northwind Studio").
// Zero dependencies: Node.js builtins only.
//
//   node src/server.ts            # listens on PORT (default 8787)
//
// State: in-memory by default. Set BAP_STATE_FILE=/path/to/state.jsonl to
// enable durable state: an append-only JSONL transaction log (parent
// directories are created, file mode 0600 — it contains the signing key).
// Every state mutation (quote issued, approval recorded, execution,
// cancellation, subscription snapshot, delivery snapshot) is appended as
// one JSON line and fsynced BEFORE the in-memory state changes and before
// the success response, so a failed append is a 500 with no state change
// (delivery snapshots are the one exception: a failed append is logged
// and delivery proceeds in memory, since execute/cancel already
// committed). On startup the log is replayed, rebuilding quotes,
// approvals/nonces, executions, receipts, idempotency keys, booked slots,
// cancellations, lifecycle events, event subscriptions, and deliveries.
// The first record is a meta record holding the signing key (PKCS8 PEM)
// and key_id,
// so a restart reuses the same key and earlier discovery/receipt
// signatures keep verifying (an explicitly configured BAP_KEY_FILE /
// BAP_PRIVATE_KEY_PEM still wins for the active signer and supersedes the
// meta record). A torn final line (partial JSON, no trailing newline, as
// from a crash mid-append) is truncated and ignored on startup; a corrupt
// complete line fails startup loudly rather than serving partial state.
//
// Every object on the wire is shaped exactly by the normative JSON Schemas
// in schemas/ (discovery, capability, quote, approval, receipt,
// lifecycle-event, error, dispute-evidence). tools/validate_live.py proves
// it against a running server.
//
// Endpoints (paths are the pathnames of the discovery document's
// endpoints.capabilities / endpoints.actions URLs):
//   GET  /.well-known/business-agent.json    signed discovery document  (L1)
//   GET  /bap/capabilities                   typed capabilities         (L2)
//   POST /bap/actions/quote                  signed, binding quote      (L2)
//   POST /bap/actions/approve                approval bound to hash     (L2)
//   POST /bap/actions/execute                idempotent execution       (L3)
//   GET  /bap/actions/receipts/:id           signed receipt             (L3)
//   GET  /bap/actions/status/:receiptId      follow-up status + events  (L4)
//   POST /bap/actions/cancel                 idempotent cancellation    (L4)
//   POST /bap/actions/dispute                dispute evidence bundle    (L4)
//   GET  /bap/events                         event replay (§8)          (L4)
//   POST /bap/events/subscriptions           PA event subscription (§4) (L4)
//   GET  /bap/events/subscriptions           list subscriptions         (L4)
//   POST /bap/events/subscriptions/:id/renew renew (+ re-challenge)     (L4)
//   DELETE /bap/events/subscriptions/:id     delete subscription        (L4)
import { createServer } from "node:http";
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
  mkdirSync,
  openSync,
  readSync,
  writeSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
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
  signDoc,
  verifyDoc,
} from "./protocol.ts";
import type { ErrorCategory, Hash, KeyPair, Money, Signature } from "./protocol.ts";

const PORT = Number(process.env.PORT ?? 8787);
// BAP_QUOTE_TTL_MS is a test hook (conformance/adversarial.mjs spawns a
// short-TTL instance to exercise quote expiry); default 5 minutes.
const QUOTE_TTL_MS = Math.max(1, Number(process.env.BAP_QUOTE_TTL_MS ?? 5 * 60 * 1000) || 5 * 60 * 1000);
const MAX_BODY_BYTES = 256 * 1024;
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
const approvals = new Map<string, Doc>();
const approvalNonces = new Set<string>(); // replay protection (recorded approvals only)
const approvalByQuote = new Map<string, string>(); // quote_id -> approval_id (one approval per quote)
const executedQuotes = new Set<string>(); // single-use: a quote executes at most once
const consumedApprovals = new Set<string>(); // single-use: an approval executes at most once
const receipts = new Map<string, Doc>();
const idempotency = new Map<string, { payload_hash: string; receipt_id: string }>();
const bookedSlots = new Set<string>(); // `${service_id}@${starts_at}`
const cancellations = new Map<string, Doc>(); // receipt_id -> cancellation receipt
const eventsByReceipt = new Map<string, Doc[]>(); // receipt_id -> lifecycle events
let eventSequence = 0;

// --- PA event subscriptions (spec/EVENTS-AND-LIFECYCLE.md §4-§5) ---
// A subscription is the PA-registered webhook endpoint for lifecycle
// events. Snapshots are upserted into the state log (subscription_upsert /
// delivery_upsert) so registrations, management-token hashes, delivery
// attempts, and dead letters survive restart; in-memory mode keeps the
// same maps without the log. The management token itself is never stored
// (only its SHA-256 hash); the optional subscription_secret must be stored
// to send the BAP-Subscription-Secret header after restart (state file is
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
  agent_key: { algorithm: "Ed25519"; key_id: string; public_key: string };
}
type DeliveryStatus = "pending" | "delivered" | "dead_letter";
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

// --- Durable state: append-only JSONL transaction log (BAP_STATE_FILE) ---
// One record per state mutation. Handlers build the full record (signed
// docs and lifecycle events included), commit() appends + fsyncs it, and
// only then applyRecord() mutates the in-memory maps above — so a failed
// append surfaces as a 500 with no state change, and the success response
// is never sent for a mutation that is not durable. Startup replay runs
// the same applyRecord() over the log, rebuilding every map. Handlers are
// synchronous after the request body is read, so check -> append -> apply
// cannot interleave with another request.
type StateRecord =
  | { type: "meta"; version: 1; key_id: string; private_key_pem: string; created_at: string }
  | { type: "quote_issued"; quote: Doc }
  | { type: "approval_recorded"; approval: Doc }
  | {
      type: "execution_completed";
      receipt: Doc;
      idempotency_key: string;
      payload_hash: string;
      slot: string;
      events: Doc[];
    }
  | { type: "cancellation_completed"; receipt_id: string; cancellation: Doc; slot: string; event: Doc }
  | { type: "subscription_upsert"; subscription: SubscriptionRecord }
  | { type: "delivery_upsert"; delivery: DeliveryRecord };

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

/** Apply one transaction record to the in-memory state (live commit + replay). */
function applyRecord(raw: unknown, where: string): void {
  if (!isRecordObject(raw)) throw new Error(`${where}: state record must be a JSON object`);
  switch (raw.type) {
    case "meta":
      return; // signing key only; handled during startup, no map state
    case "quote_issued": {
      const quote = recordDoc(raw, "quote", where);
      const quoteId = recordField(quote, "quote_id", where);
      if (quotes.has(quoteId)) throw new Error(`${where}: duplicate quote_id ${quoteId}`);
      quotes.set(quoteId, quote);
      return;
    }
    case "approval_recorded": {
      const approval = recordDoc(raw, "approval", where);
      const approvalId = recordField(approval, "approval_id", where);
      const quoteId = recordField(approval, "quote_id", where);
      const nonce = recordField(approval, "nonce", where);
      if (!quotes.has(quoteId)) throw new Error(`${where}: approval for unknown quote_id ${quoteId}`);
      if (approvals.has(approvalId) || approvalNonces.has(nonce) || approvalByQuote.has(quoteId)) {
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
      const slot = recordField(raw, "slot", where);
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
      if (receipts.has(receiptId) || executedQuotes.has(quoteId) || consumedApprovals.has(approvalId) ||
          idempotency.has(idempotencyKey) || bookedSlots.has(slot)) {
        throw new Error(`${where}: duplicate execution (receipt, quote, approval, idempotency key, or slot)`);
      }
      bookedSlots.add(slot);
      executedQuotes.add(quoteId);
      consumedApprovals.add(approvalId);
      receipts.set(receiptId, receipt);
      idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
      for (const event of raw.events as Doc[]) applyEvent(event, receiptId, where);
      return;
    }
    case "cancellation_completed": {
      const receiptId = recordField(raw, "receipt_id", where);
      const cancellation = recordDoc(raw, "cancellation", where);
      const cancellationId = recordField(cancellation, "receipt_id", where);
      const slot = recordField(raw, "slot", where);
      const event = recordDoc(raw, "event", where);
      if (typeof event.event_id !== "string" || !event.event_id || event.sequence !== eventSequence) {
        throw new Error(`${where}: lifecycle event sequence ${String(event.sequence)} != expected ${eventSequence}`);
      }
      if (!receipts.has(receiptId)) throw new Error(`${where}: cancellation for unknown receipt_id ${receiptId}`);
      if (cancellations.has(receiptId) || receipts.has(cancellationId)) {
        throw new Error(`${where}: duplicate cancellation for receipt_id ${receiptId}`);
      }
      bookedSlots.delete(slot);
      cancellations.set(receiptId, cancellation);
      receipts.set(cancellationId, cancellation);
      applyEvent(event, receiptId, where);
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
          typeof sub.nonce !== "string" || !isRecordObject(sub.agent_key)) {
        throw new Error(`${where}: malformed subscription snapshot`);
      }
      subscriptions.set(sub.subscription_id, structuredClone(sub));
      return;
    }
    case "delivery_upsert": {
      const delivery = recordDoc(raw, "delivery", where) as unknown as DeliveryRecord;
      recordField(delivery as unknown as Record<string, unknown>, "delivery_id", where);
      if (typeof delivery.subscription_id !== "string" || typeof delivery.event_id !== "string" ||
          !["pending", "delivered", "dead_letter"].includes(delivery.status) ||
          !Number.isInteger(delivery.attempts) || !isRecordObject(delivery.event)) {
        throw new Error(`${where}: malformed delivery snapshot`);
      }
      deliveries.set(delivery.delivery_id, structuredClone(delivery));
      deliveryKeys.add(`${delivery.subscription_id}:${delivery.event_id}`);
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
 * Persist-then-apply one mutation. With no BAP_STATE_FILE this is just the
 * apply (the original in-memory behavior). A failed append throws before
 * any in-memory change, which the router maps to a 500.
 */
function commit(record: StateRecord): void {
  stateStore?.append(record);
  applyRecord(record, "live transaction");
}

function metaRecord(key: KeyPair): StateRecord {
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
  const fd = openSync(path, "a+", 0o600);
  let broken = false;
  const store: StateStore = {
    append(record: StateRecord): void {
      if (broken) throw new Error(`state file ${path} is unwritable after a failed append; restart required`);
      const line = Buffer.from(JSON.stringify(record) + "\n", "utf8");
      const start = fstatSync(fd).size;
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
    },
  };
  try {
    fchmodSync(fd, 0o600); // the log holds the signing key; tighten pre-existing files too
    if (!existed) {
      // Make the file's creation itself durable (best effort).
      try {
        const dirFd = openSync(dirname(path), "r");
        try {
          fsyncSync(dirFd);
        } finally {
          closeSync(dirFd);
        }
      } catch { /* directory fsync unsupported on some filesystems */ }
    }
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
      if (record.type === "meta") metaKey = parseMetaKey(record, where); // later meta supersedes (key rotation)
      applyRecord(record, where);
    });
    if (needsNewline) {
      writeSync(fd, "\n", null, "utf8");
      fsyncSync(fd);
    }
    return { store, metaKey };
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

/**
 * Resolve the signing key set, replaying durable state first when
 * BAP_STATE_FILE is set. Precedence: an explicitly configured key
 * (BAP_KEY_FILE / BAP_PRIVATE_KEY_PEM) is the active signer and supersedes
 * the state file's meta record; otherwise the meta record's key is reused
 * across restarts, and on first creation a fresh key is generated and
 * persisted in the meta record before serving.
 */
function initKeySet(): { keys: KeyPair[]; active: KeyPair } {
  const keyId = process.env.BAP_KEY_ID ?? "northwind-2026-1";
  const stateFile = process.env.BAP_STATE_FILE || undefined;
  if (!stateFile) {
    return loadKeySet({ file: process.env.BAP_KEY_FILE, privateKeyPem: process.env.BAP_PRIVATE_KEY_PEM, keyId, label: "reference" });
  }
  const opened = openStateStore(stateFile);
  stateStore = opened.store;
  const metaKey = opened.metaKey;
  if (process.env.BAP_KEY_FILE || process.env.BAP_PRIVATE_KEY_PEM) {
    const configured = loadKeySet({ file: process.env.BAP_KEY_FILE, privateKeyPem: process.env.BAP_PRIVATE_KEY_PEM, keyId, label: "reference" });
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
    if (process.env.BAP_KEY_ID && process.env.BAP_KEY_ID !== metaKey.key_id) {
      console.error(`[reference] BAP_KEY_ID=${process.env.BAP_KEY_ID} ignored; reusing signing key ${metaKey.key_id} from state file ${resolve(stateFile)}`);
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
// GET /bap/events?subject=receipt:<id>&after_sequence=N&limit=100
// GET /bap/events?since=<RFC3339>&limit=100   (cross-subject catch-up)
// Returns the same signed envelopes as status/webhook delivery, in global
// sequence order (sequences are global monotonic from 0 in this
// implementation; per-subject order is the subsequence, hash-chained via
// previous_event_hash). after_sequence is exclusive. Pagination is by
// opaque next_cursor bound to the query; pass it back as ?cursor=.
// Auth/scope (§6.4): event history is personal data. When BAP_EVENTS_TOKEN
// is set, every replay requires `Authorization: Bearer <token>` plus an
// `events.read` scope in the BAP-Scopes header. Without a token configured,
// subject-scoped replay treats the unguessable receipt_id as a capability
// (same model as status polling), but cross-subject `since` replay fails
// closed (401) — it would otherwise leak every customer's events.
// Production deployments bind this to the grant/OAuth session instead.
// Retention: events older than the window (default 30 days,
// BAP_EVENT_RETENTION_DAYS; BAP_EVENT_RETENTION_MS overrides for tests)
// are not returned; the response flags the truncation as a gap so the PA
// falls back to status polling (§9) instead of assuming completeness.
const EVENT_RETENTION_DAYS = Math.max(0, Number(process.env.BAP_EVENT_RETENTION_DAYS ?? 30) || 0);
const EVENT_RETENTION_MS = Math.max(0,
  Number(process.env.BAP_EVENT_RETENTION_MS ?? EVENT_RETENTION_DAYS * 86400_000) || 0);
const EVENTS_TOKEN = process.env.BAP_EVENTS_TOKEN || null;
function replayAuthError(req: IncomingMessage, crossSubject: boolean): [number, string, string, string] | null {
  const scopes = String(req.headers["bap-scopes"] ?? "").split(/[,\s]+/).filter(Boolean);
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
        "Event replay requires the events.read scope (BAP-Scopes header)."];
    }
    return null;
  }
  if (crossSubject) {
    return [401, "consent", "event_replay_unauthorized",
      "Cross-subject event replay requires BAP_EVENTS_TOKEN + events.read scope; " +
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
  if (subjectParam) {
    const m = subjectParam.match(/^receipt:(.+)$/);
    if (!m) return fail(res, 400, "validation", "invalid_subject",
      "subject must be receipt:<receipt_id>.");
    receiptId = m[1];
  } else if (receiptParam) receiptId = receiptParam;
  if (!receiptId && !sinceParam) {
    return fail(res, 400, "validation", "missing_replay_query",
      "Provide subject=receipt:<id> (optionally after_sequence) or since=<RFC3339>.");
  }
  const authError = replayAuthError(req, !receiptId);
  if (authError) return fail(res, authError[0], authError[1] as ErrorCategory, authError[2], authError[3]);
  if (receiptId && !receiptExists(receiptId)) {
    return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  }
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
  const fingerprint = receiptId ? `receipt:${receiptId}` : `since:${new Date(sinceMs).toISOString()}`;
  const cursorParam = url.searchParams.get("cursor");
  if (cursorParam) {
    let cursor;
    try { cursor = JSON.parse(Buffer.from(cursorParam, "base64url").toString("utf8")); }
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
    Number(e.sequence) > afterSequence &&
    (!receiptId || (e.subject as Record<string, unknown> | undefined)?.receipt_id === receiptId) &&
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
    (!receiptId || (e.subject as Record<string, unknown> | undefined)?.receipt_id === receiptId) &&
    (sinceMs === null || Date.parse(String(e.occurred_at)) >= sinceMs));
  if (pruned.length) {
    gap = { detected: true, reason: "retention_window", scope: "global_sequence",
      missing_from_sequence: Number(pruned[0].sequence),
      missing_to_sequence: Number(pruned[pruned.length - 1].sequence),
      pruned_event_count: pruned.length,
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Poll status (GET /bap/actions/status/:receiptId) for authoritative state, " +
        "then resume replay from earliest_available_sequence." };
  } else if (sinceMs !== null && sinceMs < cutoffMs) {
    gap = { detected: true, reason: "retention_window", scope: "time",
      requested_since: new Date(sinceMs).toISOString(),
      retained_from: new Date(cutoffMs).toISOString(),
      recovery: "Events before retained_from are no longer replayable; poll status per receipt." };
  }
  const chainLinked = page.every((e, i) => i === 0 ||
    ((e.previous_event_hash as Hash | null)?.value ?? null) === ((page[i - 1].event_hash as Hash | undefined)?.value ?? null) ||
    // Cross-subject pages interleave subjects; linkage is per subject.
    (e.subject as Record<string, unknown> | undefined)?.receipt_id !== (page[i - 1].subject as Record<string, unknown> | undefined)?.receipt_id);
  return send(res, 200, {
    events: page,
    count: page.length,
    has_more: hasMore,
    next_cursor: nextCursor,
    query: { subject: receiptId ? `receipt:${receiptId}` : null,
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
      also: "(subject.receipt_id, sequence)",
      guidance: "Replay returns byte-identical signed envelopes; deduplicate on event_id " +
        "(second line: subject+sequence), apply in sequence order per subject, and treat " +
        "sequence <= last_applied as already applied. A detected gap means: poll status, " +
        "mark sequences up to the fetched state applied, then resume replay.",
    },
  });
}

// Extension negotiation (spec/MUST-IGNORE-AND-VERSIONING.md): unknown
// optional extensions ignored; unknown required extensions refused.
const SUPPORTED_EXTENSIONS = ["org.businessagentprotocol.reference"];
function negotiateExtensions(req: IncomingMessage, res: ServerResponse): boolean {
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

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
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
): void {
  send(res, status, {
    code: `bap.${category}.${code}`,
    category,
    message,
    retryable: category === "transient" || category === "capacity",
    http_status: status,
    ...(fieldErrors ? { field_errors: fieldErrors } : {}),
    correlation_id: `corr_${randomUUID()}`,
    occurred_at: new Date().toISOString(),
  });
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

/**
 * Read a JSON object body with a hard size cap. Oversized, malformed, and
 * non-object bodies are taxonomy errors, never 500s or unbounded reads.
 */
async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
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
  let parsed: unknown;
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

type ApprovalProblem = { status: number; category: ErrorCategory; code: string; message: string };
const problem = (status: number, category: ErrorCategory, code: string, message: string): ApprovalProblem =>
  ({ status, category, code, message });

function isMoney(v: unknown): v is Money {
  return isPlainObject(v) && Number.isInteger(v.amount_minor) && (v.amount_minor as number) >= 0 &&
    typeof v.currency === "string" && /^[A-Z]{3}$/.test(v.currency);
}

/**
 * Validate an approval against its quote (schemas/approval.schema.json +
 * consent rules). Returns the first problem found, or null. Recording
 * (nonce/id/quote binding) happens only after this passes, so a rejected
 * approval never burns the quote for the legitimate approver.
 */
function validateApproval(body: Record<string, unknown>, quote: Doc): ApprovalProblem | null {
  const price = quote.price as Money;
  for (const field of Object.keys(body)) {
    if (!APPROVAL_FIELDS.has(field)) {
      return problem(400, "validation", "unknown_field", `Unknown approval field: ${field}`);
    }
  }
  if (typeof body.approval_id !== "string" || !UUID_RE.test(body.approval_id)) {
    return problem(400, "validation", "invalid_approval_id", "approval_id must be a UUID.");
  }
  if (approvals.has(body.approval_id) || (typeof body.nonce === "string" && approvalNonces.has(body.nonce))) {
    return problem(409, "consent", "approval_replay", "Approval id/nonce was already recorded; approvals are single-use.");
  }
  // One live approval per quote; an expired recorded approval may be
  // superseded (see conformance/faults.mjs clock-skew section).
  const priorApproval = approvals.get(approvalByQuote.get(String(quote.quote_id)) ?? "");
  if (priorApproval && Date.parse(String(priorApproval.expires_at)) > Date.now()) {
    return problem(409, "consent", "approval_already_recorded", "This quote already has a recorded approval.");
  }
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return problem(403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = body.approver;
  if (!isPlainObject(approver)) {
    return problem(400, "validation", "invalid_approver", "approver is required.");
  }
  for (const field of Object.keys(approver)) {
    if (!["type", "pseudonymous_id", "platform"].includes(field)) {
      return problem(403, "policy", "data_overcollection", `approver.${field} is raw identity; only type/pseudonymous_id/platform are accepted.`);
    }
  }
  if (!["user", "delegate"].includes(String(approver.type)) ||
      typeof approver.pseudonymous_id !== "string" || !approver.pseudonymous_id ||
      typeof approver.platform !== "string" || !approver.platform) {
    return problem(400, "validation", "invalid_approver", "approver.type, approver.pseudonymous_id, and approver.platform are required.");
  }
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16 || body.nonce.length > 256) {
    return problem(400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (16-256 chars).");
  }
  const now = Date.now();
  const approvedAt = Date.parse(String(body.approved_at ?? ""));
  const expiresAt = Date.parse(String(body.expires_at ?? ""));
  // Symmetric ±5min clock-skew tolerance; backdated approvals rejected.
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
  const scope = body.scope;
  if (!isPlainObject(scope) || !isMoney(scope.max_amount) ||
      scope.max_amount.currency !== price.currency || scope.max_amount.amount_minor < price.amount_minor) {
    return problem(403, "consent", "scope_amount_insufficient", "scope.max_amount must cover the quote price in the quote currency.");
  }
  const allowedFields = new Set(
    ((quote.data_required ?? []) as Array<Record<string, unknown>>).map((d) => String(d.field)),
  );
  const consented = scope.data_fields_consented;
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
      return problem(403, "consent", "required_data_not_consented", `Required data field ${String(d.field)} was not consented to.`);
    }
  }
  const paymentRequired = (quote.payment as Record<string, unknown> | undefined)?.required === true;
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
    if (!PAYMENT_METHODS.has(String(payment.method)) || payment.status !== "authorized" ||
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

const businessRef = { domain: BUSINESS_DOMAIN, legal_name: BUSINESS_LEGAL_NAME };

function discoveryDoc(): Doc {
  return signDoc(
    {
      bap_version: PROTOCOL_VERSION,
      protocol_versions: [PROTOCOL_VERSION],
      business: {
        legal_name: BUSINESS_LEGAL_NAME,
        display_name: "Northwind Studio",
        domain: BUSINESS_DOMAIN,
        service_areas: ["US-CA"],
      },
      signing_keys: publicSigningKeys(keySet.keys, "discovery"),
      endpoints: {
        capabilities: `${PUBLIC_ORIGIN}/bap/capabilities`,
        actions: `${PUBLIC_ORIGIN}/bap/actions`,
        events: `${PUBLIC_ORIGIN}/bap/events`,
        webhooks: `${PUBLIC_ORIGIN}/bap/events/subscriptions`,
      },
      supported_action_types: ["reserve", "cancel", "support"],
      vertical_profiles: ["appointments"],
      conformance_level: "L4",
      policies: {
        data_use_url: `${PUBLIC_ORIGIN}/privacy`,
        agent_conduct_url: `${PUBLIC_ORIGIN}/agent-policy`,
        terms_url: `${PUBLIC_ORIGIN}/terms`,
        retention_days: 90,
        event_retention_days: EVENT_RETENTION_DAYS,
        rate_limits: { requests_per_minute: 60, burst: 10 },
      },
      verification_claims: [{ claim: "domain_control", issuer: BUSINESS_DOMAIN }],
      scopes_supported: [
        { id: "bookings.create", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" },
        { id: "bookings.cancel", change: "destructive", reversibility: "time_limited", personal_data: "pseudonymous" },
        { id: "messages.send", change: "write", reversibility: "irreversible", personal_data: "pseudonymous" },
        { id: "events.read", change: "read", reversibility: "fully_reversible", personal_data: "pseudonymous" },
      ],
      extensions_supported: [{ id: "org.businessagentprotocol.reference", version: "1", required: false }],
      graceful_gaps: {
        unsupported: [
          { action: "walk_in_waitlist", reason: "No live waitlist via agents", alternative: `${PUBLIC_ORIGIN}/book` },
          { action: "medical_advice", reason: "Cannot give medical advice via agents", alternative: `Email support@${BUSINESS_DOMAIN}` },
        ],
        feedback_endpoint: `${PUBLIC_ORIGIN}/bap/feedback`,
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

function capabilities(): unknown {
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
          hold_duration_seconds: QUOTE_TTL_MS / 1000,
          cancellation_policy: CANCELLATION_POLICY,
        },
        approval_requirement: "user_approval",
        scopes: [{ id: "bookings.create", change: "write", reversibility: "reversible_with_fee", personal_data: "pseudonymous" }],
        data_required: DATA_REQUIRED,
        idempotency: { required: true, key_ttl_seconds: 86400 },
        rate_limits: { requests_per_minute: 60, burst: 10 },
        sla: { response_time_ms_p95: 2000, availability_percent: 99 },
        error_codes: [
          "bap.validation.unknown_capability",
          "bap.capacity.slot_unavailable",
          "bap.consent.commitment_hash_mismatch",
          "bap.payment.payment_authorization_invalid",
        ],
        vertical_profiles: ["appointments"],
        extensions: {
          // Non-normative sample so agents/validators can construct a valid
          // request. Reference-implementation extension, not core protocol.
          "org.businessagentprotocol.reference": {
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
function buildEvent(
  eventType: string,
  subject: Record<string, unknown>,
  payload: Record<string, unknown>,
  prior: Doc[],
  sequence: number,
): Doc {
  const previous = prior[prior.length - 1];
  const unsigned: Record<string, unknown> = {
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

// --- PA event subscriptions (§4) + webhook delivery (§5) ------------------
// Registration is a signed request (like approvals): the agent signing key
// rides in extensions["org.businessagentprotocol.reference"]
// .agent_signing_key and signature verifies over the canonical body minus
// signature, signed_at within ±5 minutes, nonce replay-rejected. The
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
  "expires_at", "subscription_secret", "nonce", "signature", "extensions",
]);
const SUBSCRIPTION_SCOPES = new Set(["events.read", "receipts.read"]);
const EVENT_NAMESPACES = new Set([
  "quote", "approval", "execution", "receipt", "cancellation", "order", "business",
]);
const DAY_MS = 86400_000;

function envTimeoutMs(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
const CHALLENGE_TIMEOUT_MS = envTimeoutMs("BAP_EVENT_CHALLENGE_TIMEOUT_MS", 5000);
const DELIVERY_TIMEOUT_MS = envTimeoutMs("BAP_EVENT_DELIVERY_TIMEOUT_MS", 10000);
const DELIVERY_RETRY_DELAYS_MS: number[] = ((): number[] => {
  const raw = process.env.BAP_EVENT_DELIVERY_RETRY_DELAYS_MS;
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

/**
 * Synchronous endpoint shape checks (§4.1 + SSRF guard): https required,
 * except http to a loopback endpoint (127.0.0.1 / localhost / ::1 — the
 * local-development receiver); no credentials, no fragment; private /
 * reserved IP literals rejected. DNS is checked separately
 * (validateEndpointDns) after the registration signature verifies, so
 * unauthenticated requests cannot trigger resolver work.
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
    return { issue: invalidEndpoint("endpoint must use https (http only for loopback).") };
  }
  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host) return { issue: invalidEndpoint("endpoint must contain a host.") };
  const loopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  if (url.protocol === "http:" && !loopback) {
    return { issue: invalidEndpoint("endpoint must use https (http only for loopback 127.0.0.1/localhost/::1).") };
  }
  if (loopback && url.protocol !== "http:") {
    return { issue: invalidEndpoint("loopback endpoints are only accepted over http; private/reserved addresses are rejected.") };
  }
  if (host.endsWith(".localhost")) {
    return { issue: invalidEndpoint("endpoint host is not a public DNS name.") };
  }
  if (isIP(host) && !loopback && !isPublicIp(host)) {
    return { issue: invalidEndpoint("endpoint host is a private/reserved IP address.") };
  }
  return { check: { url, loopback } };
}

/**
 * DNS check: a hostname endpoint must resolve (all A/AAAA answers) to
 * public addresses only — one private/reserved/loopback answer poisons
 * the set. Loopback endpoints and IP literals need no lookup.
 */
async function validateEndpointDns(check: EndpointCheck): Promise<ApprovalProblem | null> {
  if (check.loopback) return null;
  let host = check.url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (isIP(host)) return null; // literal already classified in shape check
  let addresses: Array<{ address: string }>;
  try {
    addresses = await lookup(host, { all: true, verbatim: true });
  } catch {
    return invalidEndpoint("endpoint hostname does not resolve.");
  }
  if (!addresses.length || addresses.some((a) => !isPublicIp(a.address))) {
    return invalidEndpoint("endpoint hostname resolves to a private/reserved address.");
  }
  return null;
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

/** Approver identity + agent key bound to a receipt's approval, if any. */
function receiptOwner(receiptId: string): { pseudonymous_id: string; platform: string; public_key: string } | null {
  const receipt = receipts.get(receiptId);
  const approval = receipt ? approvals.get(String(receipt.approval_id)) : undefined;
  if (!approval) return null;
  const approver = approval.approver as Record<string, unknown> | undefined;
  const ext = isPlainObject(approval.extensions)
    ? (approval.extensions["org.businessagentprotocol.reference"] as Record<string, unknown> | undefined)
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
function subscriptionOwnsReceipt(sub: SubscriptionRecord, receiptId: string): boolean {
  const owner = receiptOwner(receiptId);
  return Boolean(owner &&
    owner.pseudonymous_id === sub.subscriber.pseudonymous_id &&
    owner.platform === sub.subscriber.platform &&
    owner.public_key === sub.agent_key.public_key);
}

function computedStatus(sub: SubscriptionRecord, now = Date.now()): string {
  if (sub.status !== "deleted" && Date.parse(sub.expires_at) <= now) return "expired";
  return sub.status;
}
function isDeliverable(sub: SubscriptionRecord, now = Date.now()): boolean {
  return sub.status === "active" && Date.parse(sub.expires_at) > now;
}
/** Wire view: never the token hash, subscription secret, or agent key. */
function publicSubscription(sub: SubscriptionRecord): Record<string, unknown> {
  const counts = { pending: 0, delivered: 0, dead_letter: 0 };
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
    delivery_counts: counts,
  };
}

function bearerToken(req: IncomingMessage): string {
  const match = String(req.headers.authorization ?? "").match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}
function managementTokenMatches(sub: SubscriptionRecord, presented: string): boolean {
  if (!presented) return false;
  const presentedHash = createHash("sha256").update(presented).digest();
  const storedHash = Buffer.from(sub.management_token_hash, "hex");
  return storedHash.length === presentedHash.length && timingSafeEqual(presentedHash, storedHash);
}
const invalidManagementToken = (res: ServerResponse): void =>
  fail(res, 403, "policy", "invalid_management_token",
    "Authorization: Bearer <management_token> for this subscription is required.");

/** Read a response body up to cap bytes; null when it exceeds the cap. */
async function readBodyCapped(response: Response, cap: number): Promise<string | null> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function eventPostHeaders(sub: SubscriptionRecord, event: Doc): Record<string, string> {
  return {
    "content-type": "application/json",
    "bap-event-id": String(event.event_id),
    "bap-event-type": String(event.event_type),
    "bap-signature": String((event.signature as Signature | undefined)?.value ?? ""),
    "bap-subscription-id": sub.subscription_id,
    ...(sub.subscription_secret ? { "bap-subscription-secret": sub.subscription_secret } : {}),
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
  let response: Response;
  try {
    response = await fetch(sub.endpoint, {
      method: "POST",
      headers: eventPostHeaders(sub, event),
      body: JSON.stringify(event),
      redirect: "manual",
      signal: AbortSignal.timeout(CHALLENGE_TIMEOUT_MS),
    });
  } catch (err) {
    return { ok: false, error: err instanceof Error ? `${err.name}: ${err.message}` : "challenge request failed" };
  }
  if (response.status < 200 || response.status >= 300) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, error: `challenge endpoint returned HTTP ${response.status}` };
  }
  let text: string | null;
  try {
    text = await readBodyCapped(response, 16 * 1024);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? `${err.name}: ${err.message}` : "challenge response read failed" };
  }
  if (text === null) return { ok: false, error: "challenge response exceeded 16 KiB" };
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return { ok: false, error: "challenge response was not JSON" };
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
  for (const field of Object.keys(body)) {
    if (!SUBSCRIPTION_FIELDS.has(field)) {
      return reject(problem(400, "validation", "unknown_field", `Unknown subscription field: ${field}`));
    }
  }
  // Subscriber: pseudonymous identity only, exactly {pseudonymous_id, platform}.
  const subscriberRaw = body.subscriber;
  if (isPlainObject(subscriberRaw)) {
    for (const field of Object.keys(subscriberRaw)) {
      if (!["pseudonymous_id", "platform"].includes(field)) {
        return reject(problem(400, "validation", "unknown_field", `Unknown subscription field: subscriber.${field}`));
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
          return reject(problem(400, "validation", "unknown_field", `Unknown subscription field: subject_filter.${field}`));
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
  // signature over the canonical body minus signature, ±5 minute window.
  const ext = isPlainObject(body.extensions)
    ? (body.extensions["org.businessagentprotocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKeyRaw = isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : undefined;
  const signature = isPlainObject(body.signature) ? body.signature : undefined;
  const signedAt = typeof signature?.signed_at === "string" ? Date.parse(signature.signed_at) : NaN;
  if (!agentKeyRaw || agentKeyRaw.algorithm !== "Ed25519" ||
      typeof agentKeyRaw.key_id !== "string" || !agentKeyRaw.key_id ||
      typeof agentKeyRaw.public_key !== "string" || !agentKeyRaw.public_key ||
      !signature || signature.algorithm !== "Ed25519" ||
      signature.key_id !== agentKeyRaw.key_id ||
      typeof signature.value !== "string" || !signature.value ||
      !Number.isFinite(signedAt) || Math.abs(now - signedAt) > 5 * 60_000 ||
      !verifyDoc(body, agentKeyRaw.public_key)) {
    return reject(problem(403, "consent", "invalid_subscription_signature",
      "Subscription signature does not verify against the agent signing key (signed_at must be within ±5 minutes)."));
  }
  const agentKey = {
    algorithm: "Ed25519" as const,
    key_id: agentKeyRaw.key_id,
    public_key: agentKeyRaw.public_key,
  };
  if (subscriptionNonceReplayed(subscriber, agentKey.public_key, body.nonce)) {
    return reject(problem(409, "consent", "subscription_replay",
      "Subscription nonce was already recorded; registrations are replay-protected."));
  }
  // Subject ownership (after signature verification, so receipt existence
  // never leaks to an unauthenticated caller): every filtered receipt
  // must belong to this subscriber + agent key.
  if (subjectFilter) {
    const probe: SubscriptionRecord = {
      subscription_id: "", status: "pending", endpoint, event_types: [], scopes: [],
      subject_filter: subjectFilter, subscriber, expires_at: expiresAt,
      created_at: new Date(now).toISOString(), activated_at: null, signing_kid: key.key_id,
      management_token_hash: "", subscription_secret: null, nonce: body.nonce, agent_key: agentKey,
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
      code: "bap.policy.subscription_challenge_failed",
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
  const mine = [...subscriptions.values()].filter((sub) =>
    sub.status !== "deleted" &&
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
  if (!sub) return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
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
  commit({ type: "subscription_upsert", subscription: { ...sub, status: "pending" } });
  const challenge = await runSubscriptionChallenge(sub);
  const current = subscriptions.get(id) ?? sub;
  if (!challenge.ok || current.status === "deleted") {
    if (current.status !== "deleted") {
      commit({ type: "subscription_upsert", subscription: { ...current, status: "challenge_failed" } });
    }
    return send(res, 422, {
      code: "bap.policy.subscription_challenge_failed",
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
  if (!sub) return fail(res, 404, "validation", "unknown_subscription", "subscription_id not found.");
  if (!managementTokenMatches(sub, bearerToken(req))) return invalidManagementToken(res);
  if (sub.status !== "deleted") {
    commit({ type: "subscription_upsert", subscription: { ...sub, status: "deleted" } });
    cancelDeliveryTimersForSubscription(id);
  }
  return send(res, 200, { subscription_id: id, status: "deleted" });
}

// --- Webhook delivery (§5): at-least-once, persisted, never blocking -----
// Each (subscription, event) pair gets a delivery record persisted before
// the first attempt; outcomes (attempts, next_attempt_at, last_error,
// delivered/dead_letter) are upserted after every attempt. Retries use
// BAP_EVENT_DELIVERY_RETRY_DELAYS_MS (default 1m,5m,30m,2h,6h,24h,24h,24h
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
  if (sub.subject_filter && !sub.subject_filter.receipt_ids.includes(receiptId)) return false;
  return subscriptionOwnsReceipt(sub, receiptId);
}

function createDelivery(sub: SubscriptionRecord, event: Doc, receiptId: string): DeliveryRecord | null {
  const dedupKey = `${sub.subscription_id}:${String(event.event_id)}`;
  if (deliveryKeys.has(dedupKey)) return null;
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

function retryAfterMs(response: Response): number {
  const raw = response.headers.get("retry-after");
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
        const response = await fetch(sub.endpoint, {
          method: "POST",
          headers: eventPostHeaders(sub, delivery.event),
          body: JSON.stringify(delivery.event),
          redirect: "manual",
          signal: AbortSignal.timeout(DELIVERY_TIMEOUT_MS),
        });
        if (response.status === 429) retryAfterFloorMs = retryAfterMs(response);
        await response.body?.cancel().catch(() => {}); // body ignored except challenge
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
  for (const [receiptId, events] of eventsByReceipt) {
    for (const event of events) {
      const occurredMs = Date.parse(String(event.occurred_at));
      if (!(occurredMs >= fromMs && occurredMs < untilMs)) continue;
      if (!subscriptionMatchesEvent(sub, event, receiptId)) continue;
      const delivery = createDelivery(sub, event, receiptId);
      if (delivery && isDeliverable(sub)) scheduleDelivery(delivery.delivery_id, 0);
    }
  }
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
  if (body.capability_id !== CAPABILITY_ID) {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const parameters = (body.parameters ?? body.input ?? {}) as Record<string, unknown>;
  if (!isPlainObject(parameters)) {
    return fail(res, 400, "validation", "invalid_parameters", "parameters must be an object.");
  }
  for (const field of Object.keys(parameters)) {
    if (!["service_id", "starts_at", "party_size"].includes(field)) {
      return fail(res, 400, "validation", "unknown_parameter", `Unknown parameter: ${field} (data minimization: only declared fields are accepted).`);
    }
  }
  const service = typeof parameters.service_id === "string" ? SERVICES[parameters.service_id] : undefined;
  if (!service) {
    return fail(res, 400, "validation", "unknown_service", `Unknown service_id: ${String(parameters.service_id)}`, [
      { field: "parameters.service_id", issue: "unknown service" },
    ]);
  }
  const startsAt = typeof parameters.starts_at === "string" ? parameters.starts_at : "";
  if (Number.isNaN(Date.parse(startsAt)) || Date.parse(startsAt) <= Date.now()) {
    return fail(res, 400, "validation", "invalid_starts_at", "parameters.starts_at must be a future ISO 8601 date-time.", [
      { field: "parameters.starts_at", issue: "must be a future ISO 8601 date-time" },
    ]);
  }
  const partySize = parameters.party_size ?? 1;
  if (typeof partySize !== "number" || !Number.isInteger(partySize) || partySize < 1 || partySize > 4) {
    return fail(res, 400, "validation", "invalid_party_size", "parameters.party_size must be an integer 1-4.", [
      { field: "parameters.party_size", issue: "must be an integer 1-4" },
    ]);
  }
  if (bookedSlots.has(`${parameters.service_id}@${startsAt}`)) {
    return fail(res, 409, "capacity", "slot_unavailable", "That slot is already booked.");
  }
  const price: Money = { amount_minor: service.price.amount_minor * partySize, currency: service.price.currency };
  const now = Date.now();
  const unsignedQuote: Record<string, unknown> = {
    quote_id: randomUUID(),
    capability_id: CAPABILITY_ID,
    business: businessRef,
    status: "quoted",
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + QUOTE_TTL_MS).toISOString(),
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
  commit({ type: "quote_issued", quote });
  send(res, 200, quote);
}

async function handleApprove(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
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
    ? (body.extensions["org.businessagentprotocol.reference"] as Record<string, unknown> | undefined)
    : undefined;
  const agentKey = (isPlainObject(ext?.agent_signing_key) ? ext.agent_signing_key : {}) as Record<string, unknown>;
  if (
    agentKey.algorithm !== "Ed25519" ||
    typeof agentKey.public_key !== "string" ||
    (body.signature as Signature | undefined)?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey.public_key)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  const approval = body as Doc;
  commit({ type: "approval_recorded", approval });
  // Recorded approval is returned as-is: its signature is the approver's and
  // must not be overwritten by the business.
  send(res, 200, approval);
}

async function handleExecute(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const idempotencyKey = typeof body.idempotency_key === "string" ? body.idempotency_key : "";
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
  if (!IDEMPOTENCY_KEY_RE.test(idempotencyKey)) {
    return fail(res, 400, "validation", "invalid_idempotency_key", "idempotency_key must be 8-128 printable ASCII characters, no spaces.");
  }
  const payloadHash = sha256Hash({ quote_id: body.quote_id, approval_id: body.approval_id }).value;
  const prior = idempotency.get(idempotencyKey);
  if (prior) {
    if (prior.payload_hash !== payloadHash) {
      return fail(res, 409, "validation", "idempotency_key_reuse", "idempotency_key was already used with a different payload.");
    }
    // Idempotent replay: same key + same payload returns the original receipt.
    return send(res, 200, receipts.get(prior.receipt_id));
  }
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  // Single-use enforcement before expiry/capacity: an executed quote or a
  // consumed approval can never execute again, even after cancellation
  // frees the slot (approval reuse must not resurrect a cancelled order).
  if (executedQuotes.has(String(quote.quote_id)) || consumedApprovals.has(String(body.approval_id))) {
    return fail(res, 409, "consent", "approval_already_used", "This quote/approval was already executed; approvals are single-use.");
  }
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
  }
  if (Date.parse(String(approval.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "approval_expired", "Approval has expired.");
  }
  const price = quote.price as Money;
  const payment = (approval.payment_authorization ?? {}) as Record<string, unknown>;
  const cap = payment.amount_cap as Money | undefined;
  if (!hashesEqual(payment.commitment_hash, quote.commitment_hash) || !cap || cap.currency !== price.currency || cap.amount_minor < price.amount_minor) {
    return fail(res, 402, "payment", "payment_authorization_invalid", "Payment authorization must be bound to the commitment hash with a cap >= quote price.");
  }
  const parameters = quote.parameters as Record<string, unknown>;
  const slot = `${parameters.service_id}@${parameters.starts_at}`;
  if (bookedSlots.has(slot)) return fail(res, 409, "capacity", "slot_unavailable", "That slot was booked after the quote was issued.");

  const receiptId = randomUUID();
  const bookingReference = `NW-${randomUUID().slice(0, 8).toUpperCase()}`;
  const executedAt = new Date();
  const receipt = signDoc(
    {
      receipt_id: receiptId,
      quote_id: quote.quote_id,
      approval_id: approval.approval_id,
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
        route_url: `${PUBLIC_ORIGIN}/bap/actions/dispute`,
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
  events.push(buildEvent("receipt.issued", subject, { receipt_id: receiptId, status: "completed" }, events, eventSequence + events.length));
  // One transaction record for the whole execution: slot booking,
  // single-use consumption, receipt, idempotency, and events land together
  // or (on append failure) not at all.
  commit({ type: "execution_completed", receipt, idempotency_key: idempotencyKey, payload_hash: payloadHash, slot, events });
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
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const existing = cancellations.get(String(receipt.receipt_id));
  if (existing) return send(res, 200, existing);
  const details = ((receipt.outcome as Record<string, unknown>)?.details ?? {}) as Record<string, unknown>;
  const slot = `${details.service_id}@${details.starts_at}`;
  const executedAt = new Date();
  const cancellation = signDoc(
    {
      receipt_id: randomUUID(),
      quote_id: receipt.quote_id,
      approval_id: receipt.approval_id,
      capability_id: CAPABILITY_ID,
      business: businessRef,
      commitment_hash: receipt.commitment_hash,
      status: "cancelled",
      executed_at: executedAt.toISOString(),
      idempotency_key: String(body.idempotency_key ?? `cancel_${String(receipt.receipt_id)}`),
      outcome: {
        summary: "Appointment cancelled; full refund to the original payment method.",
        details: { cancels_receipt_id: receipt.receipt_id, refund: receipt.amount_charged },
      },
      amount_charged: { amount_minor: 0, currency: (receipt.amount_charged as Money).currency },
      references: (receipt.references ?? {}) as Record<string, unknown>,
      terms_snapshot: { cancellation_policy: CANCELLATION_POLICY, terms_url: `${PUBLIC_ORIGIN}/terms` },
      dispute: {
        window_ends_at: new Date(executedAt.getTime() + 30 * 86400_000).toISOString(),
        route_url: `${PUBLIC_ORIGIN}/bap/actions/dispute`,
      },
      support: { url: `${PUBLIC_ORIGIN}/support`, email: `support@${BUSINESS_DOMAIN}` },
    },
    key,
  ) as Doc;
  const event = buildEvent(
    "cancellation.completed",
    { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled" },
    eventsByReceipt.get(String(receipt.receipt_id)) ?? [],
    eventSequence,
  );
  commit({ type: "cancellation_completed", receipt_id: String(receipt.receipt_id), cancellation, slot, event });
  // Cancellation event subject is the original receipt (subject_filter and
  // ownership match against it, not the cancellation receipt).
  enqueueEventDeliveries([event], String(receipt.receipt_id));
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
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const quote = quotes.get(String(receipt.quote_id));
  const approval = approvals.get(String(receipt.approval_id));
  if (!quote || !approval) return fail(res, 404, "validation", "unknown_receipt", "Evidence for receipt_id not found.");
  const reason = DISPUTE_REASONS.has(String(body.reason)) ? String(body.reason) : "other";
  const discovery = discoveryDoc();
  // Evidence bundle (schemas/dispute-evidence.schema.json): discovery version
  // relied on, plus the full signed quote, approval, receipt, and events.
  send(res, 201, {
    dispute_id: randomUUID(),
    status: "opened",
    opened_at: new Date().toISOString(),
    opened_by: "user",
    reason,
    description: String(body.description ?? "Dispute opened via the reference implementation."),
    receipt_id: receipt.receipt_id,
    claim_amount: receipt.amount_charged,
    requested_resolution: "refund",
    evidence: {
      discovery: {
        bap_version: PROTOCOL_VERSION,
        document_hash: sha256Hash(discovery),
        captured_at: new Date().toISOString(),
        document_url: `${PUBLIC_ORIGIN}/.well-known/business-agent.json`,
      },
      quote,
      approval,
      receipt,
      lifecycle_events: eventsByReceipt.get(String(receipt.receipt_id)) ?? [],
      payment_references: [String(((receipt.references ?? {}) as Record<string, unknown>).payment_reference ?? "")].filter(Boolean),
    },
  });
}

async function handleSupport(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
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

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/bap\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/bap\/actions\/status\/(.+)$/);
  const subscriptionRenewMatch = url.pathname.match(/^\/bap\/events\/subscriptions\/([^/]+)\/renew$/);
  const subscriptionMatch = url.pathname.match(/^\/bap\/events\/subscriptions\/([^/]+)$/);
  void (async () => {
    try {
      if (!negotiateExtensions(req, res)) return;
      if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc());
      if (route === "GET /bap/capabilities") return send(res, 200, capabilities());
      if (route === "GET /bap/events") return handleEventReplay(req, res, url,
        [...eventsByReceipt.values()].flat(), (id) => receipts.has(id));
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "POST /bap/actions/quote") return await handleQuote(req, res);
      if (route === "POST /bap/actions/approve") return await handleApprove(req, res);
      if (route === "POST /bap/actions/execute") return await handleExecute(req, res);
      if (route === "POST /bap/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /bap/actions/dispute") return await handleDispute(req, res);
      if (route === "POST /bap/actions/support") return await handleSupport(req, res);
      if (route === "POST /bap/events/subscriptions") return await handleCreateSubscription(req, res);
      if (route === "GET /bap/events/subscriptions") return handleListSubscriptions(req, res, url);
      if (req.method === "POST" && subscriptionRenewMatch) {
        return await handleRenewSubscription(req, res, decodeURIComponent(subscriptionRenewMatch[1]));
      }
      if (req.method === "DELETE" && subscriptionMatch) {
        return handleDeleteSubscription(req, res, decodeURIComponent(subscriptionMatch[1]));
      }
      if (req.method === "GET" && receiptMatch) {
        const receipt = receipts.get(decodeURIComponent(receiptMatch[1]));
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
        return send(res, 200, receipt);
      }
      if (req.method === "GET" && statusMatch) {
        const receipt = receipts.get(decodeURIComponent(statusMatch[1]));
        if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
        const cancelled = cancellations.has(String(receipt.receipt_id));
        return send(res, 200, {
          receipt_id: receipt.receipt_id,
          status: cancelled ? "cancelled" : receipt.status,
          outcome: receipt.outcome,
          lifecycle_events: eventsByReceipt.get(String(receipt.receipt_id)) ?? [],
          last_sequence: (eventsByReceipt.get(String(receipt.receipt_id)) ?? []).at(-1)?.sequence ?? null,
        });
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      if (err instanceof RequestError) return fail(res, err.status, err.category, err.code, err.message);
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

// Crash recovery for webhook delivery: resume persisted pending
// deliveries and enqueue post-activation events with no delivery record.
resumeEventDeliveries();

server.listen(PORT, () => {
  console.log(`BAP reference business (Northwind Studio) listening on http://127.0.0.1:${(server.address() as {port:number}).port}`);
  console.log(`Discovery: http://127.0.0.1:${PORT}/.well-known/business-agent.json`);
});
