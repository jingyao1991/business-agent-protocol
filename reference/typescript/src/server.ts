// Reference Business Agent Protocol business server.
// Example business: an appointment/reservation studio ("Northwind Studio").
// Zero dependencies: Node.js builtins only. State is in-memory by design —
// this demonstrates protocol semantics, not production storage.
//
//   node src/server.ts            # listens on PORT (default 8787)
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
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import {
  PROTOCOL_VERSION,
  CAPABILITY_ID,
  BUSINESS_DOMAIN,
  BUSINESS_LEGAL_NAME,
  PUBLIC_ORIGIN,
  generateKeyPair,
  signingKey,
  commitmentHash,
  sha256Hash,
  hashesEqual,
  signDoc,
  verifyDoc,
} from "./protocol.ts";
import type { ErrorCategory, Hash, Money, Signature } from "./protocol.ts";

const PORT = Number(process.env.PORT ?? 8787);
const key = generateKeyPair(process.env.BAP_KEY_ID ?? "northwind-2026-1");
const QUOTE_TTL_MS = 5 * 60 * 1000;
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
const receipts = new Map<string, Doc>();
const idempotency = new Map<string, { payload_hash: string; receipt_id: string }>();
const bookedSlots = new Set<string>(); // `${service_id}@${starts_at}`
const cancellations = new Map<string, Doc>(); // receipt_id -> cancellation receipt
const eventsByReceipt = new Map<string, Doc[]>(); // receipt_id -> lifecycle events
let eventSequence = 0;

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

async function readJson(req: IncomingMessage): Promise<Record<string, unknown> | null> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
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
      signing_keys: [signingKey(key, "discovery")],
      endpoints: {
        capabilities: `${PUBLIC_ORIGIN}/bap/capabilities`,
        actions: `${PUBLIC_ORIGIN}/bap/actions`,
      },
      supported_action_types: ["reserve", "cancel", "support"],
      vertical_profiles: ["appointments"],
      conformance_level: "L4",
      policies: {
        data_use_url: `${PUBLIC_ORIGIN}/privacy`,
        agent_conduct_url: `${PUBLIC_ORIGIN}/agent-policy`,
        terms_url: `${PUBLIC_ORIGIN}/terms`,
        retention_days: 90,
        rate_limits: { requests_per_minute: 60, burst: 10 },
      },
      verification_claims: [{ claim: "domain_control", issuer: BUSINESS_DOMAIN }],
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

/** Append a signed, hash-chained lifecycle event (schemas/lifecycle-event.schema.json). */
function recordEvent(
  eventType: string,
  subject: Record<string, unknown>,
  payload: Record<string, unknown>,
  receiptId?: string,
): Doc {
  const prior = receiptId ? eventsByReceipt.get(receiptId) ?? [] : [];
  const previous = prior[prior.length - 1];
  const unsigned: Record<string, unknown> = {
    event_id: randomUUID(),
    event_type: eventType,
    occurred_at: new Date().toISOString(),
    sequence: eventSequence++,
    actor: { type: "business", id: BUSINESS_DOMAIN },
    subject: { ...subject, capability_id: CAPABILITY_ID, business: businessRef },
    previous_event_hash: previous ? (previous.event_hash as Hash) : null,
    payload,
  };
  unsigned.event_hash = sha256Hash(unsigned);
  const event = signDoc(unsigned, key) as Doc;
  if (receiptId) {
    prior.push(event);
    eventsByReceipt.set(receiptId, prior);
  }
  return event;
}

async function handleQuote(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (!body) return fail(res, 400, "validation", "invalid_json", "Request body is not valid JSON.");
  if (body.capability_id !== CAPABILITY_ID) {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  const parameters = (body.parameters ?? body.input ?? {}) as Record<string, unknown>;
  const service = SERVICES[String(parameters.service_id)];
  if (!service) {
    return fail(res, 400, "validation", "unknown_service", `Unknown service_id: ${String(parameters.service_id)}`, [
      { field: "parameters.service_id", issue: "unknown service" },
    ]);
  }
  const startsAt = String(parameters.starts_at ?? "");
  if (Number.isNaN(Date.parse(startsAt))) {
    return fail(res, 400, "validation", "invalid_starts_at", "parameters.starts_at must be an ISO 8601 date-time.", [
      { field: "parameters.starts_at", issue: "must be an ISO 8601 date-time" },
    ]);
  }
  const partySize = Number(parameters.party_size ?? 1);
  if (!Number.isInteger(partySize) || partySize < 1 || partySize > 4) {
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
  quotes.set(String(quote.quote_id), quote);
  send(res, 200, quote);
}

async function handleApprove(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (!body) return fail(res, 400, "validation", "invalid_json", "Request body is not valid JSON.");
  const quote = quotes.get(String(body.quote_id));
  if (!quote) return fail(res, 404, "validation", "unknown_quote", "quote_id not found.");
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  if (body.capability_id !== CAPABILITY_ID) {
    return fail(res, 400, "validation", "unknown_capability", `Unknown capability: ${String(body.capability_id)}`);
  }
  // Approval is bound to the exact commitment hash; it cannot be reused
  // for a different payload (spec section 7, step 3).
  if (!hashesEqual(body.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "commitment_hash_mismatch", "Approval does not match the quoted commitment hash.");
  }
  const approver = (body.approver ?? {}) as Record<string, unknown>;
  if (!approver.pseudonymous_id) {
    return fail(res, 400, "validation", "missing_pseudonymous_id", "approver.pseudonymous_id is required (raw identity is never required).");
  }
  if (body.single_use !== true || typeof body.nonce !== "string" || body.nonce.length < 16) {
    return fail(res, 400, "consent", "invalid_approval", "Approval must be single_use with a replay-protection nonce (>= 16 chars).");
  }
  // The approval schema has no agent-key field; the reference profile carries
  // the agent platform's signing key in a namespaced extension so the
  // business can verify the approval signature. Production deployments
  // resolve platform keys from the platform's own discovery document.
  const ext = ((body.extensions ?? {}) as Record<string, unknown>)["org.businessagentprotocol.reference"] as
    | Record<string, unknown>
    | undefined;
  const agentKey = (ext?.agent_signing_key ?? {}) as Record<string, unknown>;
  if (
    agentKey.algorithm !== "Ed25519" ||
    typeof agentKey.public_key !== "string" ||
    (body.signature as Signature | undefined)?.key_id !== agentKey.key_id ||
    !verifyDoc(body, agentKey.public_key)
  ) {
    return fail(res, 403, "consent", "invalid_approval_signature", "Approval signature does not verify against the agent signing key.");
  }
  const payment = body.payment_authorization as Record<string, unknown> | undefined;
  if (payment && !hashesEqual(payment.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "payment", "payment_authorization_invalid", "Payment authorization must be bound to the commitment hash.");
  }
  const approval = body as Doc;
  approvals.set(String(approval.approval_id), approval);
  // Recorded approval is returned as-is: its signature is the approver's and
  // must not be overwritten by the business.
  send(res, 200, approval);
}

async function handleExecute(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (!body) return fail(res, 400, "validation", "invalid_json", "Request body is not valid JSON.");
  const idempotencyKey = String(body.idempotency_key ?? "");
  if (!idempotencyKey) return fail(res, 400, "validation", "missing_idempotency_key", "idempotency_key is required.");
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
  if (Date.parse(String(quote.expires_at)) < Date.now()) {
    return fail(res, 410, "consent", "quote_expired", "Quote has expired; request a new quote.");
  }
  const approval = approvals.get(String(body.approval_id));
  if (!approval || approval.quote_id !== quote.quote_id || !hashesEqual(approval.commitment_hash, quote.commitment_hash)) {
    return fail(res, 403, "consent", "approval_mismatch", "A valid approval bound to this quote's commitment hash is required.");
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
  bookedSlots.add(slot);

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
  receipts.set(receiptId, receipt);
  idempotency.set(idempotencyKey, { payload_hash: payloadHash, receipt_id: receiptId });
  recordEvent("quote.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { price }, receiptId);
  recordEvent("approval.recorded", { quote_id: quote.quote_id, receipt_id: receiptId }, { approval_id: approval.approval_id }, receiptId);
  recordEvent("execution.completed", { quote_id: quote.quote_id, receipt_id: receiptId }, { status: "completed" }, receiptId);
  recordEvent("receipt.issued", { quote_id: quote.quote_id, receipt_id: receiptId }, { receipt_id: receiptId, status: "completed" }, receiptId);
  send(res, 201, receipt);
}

async function handleCancel(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  if (!body) return fail(res, 400, "validation", "invalid_json", "Request body is not valid JSON.");
  const receipt = receipts.get(String(body.receipt_id));
  if (!receipt) return fail(res, 404, "validation", "unknown_receipt", "receipt_id not found.");
  const existing = cancellations.get(String(receipt.receipt_id));
  if (existing) return send(res, 200, existing);
  const details = ((receipt.outcome as Record<string, unknown>)?.details ?? {}) as Record<string, unknown>;
  bookedSlots.delete(`${details.service_id}@${details.starts_at}`);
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
  cancellations.set(String(receipt.receipt_id), cancellation);
  receipts.set(String(cancellation.receipt_id), cancellation);
  recordEvent(
    "cancellation.completed",
    { quote_id: receipt.quote_id, receipt_id: receipt.receipt_id },
    { cancellation_receipt_id: cancellation.receipt_id, status: "cancelled" },
    String(receipt.receipt_id),
  );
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
  if (!body) return fail(res, 400, "validation", "invalid_json", "Request body is not valid JSON.");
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

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const route = `${req.method} ${url.pathname}`;
  const receiptMatch = url.pathname.match(/^\/bap\/actions\/receipts\/(.+)$/);
  const statusMatch = url.pathname.match(/^\/bap\/actions\/status\/(.+)$/);
  void (async () => {
    try {
      if (route === "GET /.well-known/business-agent.json") return send(res, 200, discoveryDoc());
      if (route === "GET /bap/capabilities") return send(res, 200, capabilities());
      if (route === "GET /health") return send(res, 200, { ok: true });
      if (route === "POST /bap/actions/quote") return await handleQuote(req, res);
      if (route === "POST /bap/actions/approve") return await handleApprove(req, res);
      if (route === "POST /bap/actions/execute") return await handleExecute(req, res);
      if (route === "POST /bap/actions/cancel") return await handleCancel(req, res);
      if (route === "POST /bap/actions/dispute") return await handleDispute(req, res);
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
        });
      }
      return fail(res, 404, "validation", "unknown_route", `No route for ${route}`);
    } catch (err) {
      return fail(res, 500, "business_fault", "internal_error", err instanceof Error ? err.message : "internal error");
    }
  })();
});

server.listen(PORT, () => {
  console.log(`BAP reference business (Northwind Studio) listening on http://127.0.0.1:${PORT}`);
  console.log(`Discovery: http://127.0.0.1:${PORT}/.well-known/business-agent.json`);
});
