// MerchantAgentProtocolClient: personal-agent side of the Merchant Agent Protocol.
// discover -> capabilities -> quote -> approve -> execute -> receipt,
// verifying every business signature and the commitment hash locally.
// Zero dependencies: Node builtins + global fetch.
import { randomUUID } from "node:crypto";
import { canonicalize, capabilityHash, commitmentHash, generateKeyPair, hashesEqual, sign, signingKey, verify, verifyWithSigningKey } from "./crypto.ts";
import type { KeyPair } from "./crypto.ts";
import { MerchantAgentProtocolError, MerchantAgentProtocolVerificationError } from "./errors.ts";
import { DuplicateJsonKeyError, parseJsonStrict } from "./strict-json.ts";
import type {
  Approval,
  Approver,
  BusinessRef,
  Capability,
  Discovery,
  Hash,
  Money,
  PaymentAuthorization,
  PaymentPurpose,
  Quote,
  Receipt,
  ReceiptActionRequest,
  SigningKey,
  Status,
} from "./types.ts";

/**
 * Which class of signed business document is being verified.
 * "discovery" and "quote" are live documents; "receipt" and "lifecycle"
 * are archival documents that may legitimately outlive the key that
 * signed them (dispute windows run past key rotation).
 */
export type SignedDocumentKind = "discovery" | "quote" | "receipt" | "lifecycle";

const LIVE_KINDS = new Set<SignedDocumentKind>(["discovery", "quote"]);

/**
 * Signing-key status policy (docs/KEY-CUSTODY.md, schemas/discovery):
 *
 * - pending: never verifies anything. The key is published ahead of
 *   activation so agents can cache it; it must not sign yet.
 * - active: verifies live and archival documents.
 * - retiring / retired: archival only, and only when the document was
 *   signed at or before the key's valid_until (when one is published).
 *   A retiring/retired key signing a fresh discovery or quote is a
 *   rotation bug or an attacker with an old key — reject either way.
 * - revoked: archival only, and only when signed strictly before
 *   revoked_at. A revoked key with no (or an unparseable) revoked_at
 *   verifies nothing: without the timestamp there is no way to show the
 *   signature predates the revocation.
 * - unknown status: verifies nothing (fail closed).
 *
 * Returns a human-readable violation reason, or null when usable.
 * `signedAt` is the document's SIGNED body timestamp (updated_at/
 * issued_at/executed_at/occurred_at/approved_at), never the
 * unauthenticated signature.signed_at (KNOWN-ISSUES #5, cycle 19).
 */
export function keyPolicyViolation(
  key: SigningKey,
  signedAt: string | undefined,
  kind: SignedDocumentKind,
): string | null {
  const signedMs = signedAt ? Date.parse(signedAt) : Number.NaN;
  if (key.valid_from !== undefined) {
    const fromMs = Date.parse(key.valid_from);
    if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) {
      return `signing key ${key.key_id} was not yet valid at the ${kind} body timestamp`;
    }
  }
  switch (key.status) {
    case "active":
      return null;
    case "pending":
      return `signing key ${key.key_id} is pending (published but not yet active)`;
    case "retiring":
    case "retired": {
      if (LIVE_KINDS.has(kind)) {
        return `signing key ${key.key_id} is ${key.status} and must not sign live ${kind} documents`;
      }
      if (key.valid_until !== undefined) {
        const untilMs = Date.parse(key.valid_until);
        if (Number.isNaN(untilMs)) {
          return `signing key ${key.key_id} has an unparseable valid_until`;
        }
        if (Number.isNaN(signedMs) || signedMs > untilMs) {
          return `signing key ${key.key_id} is ${key.status} and the ${kind} was signed after its valid_until`;
        }
      }
      return null;
    }
    case "revoked": {
      if (LIVE_KINDS.has(kind)) {
        return `signing key ${key.key_id} is revoked and must not sign live ${kind} documents`;
      }
      if (!key.revoked_at) {
        return `signing key ${key.key_id} is revoked with no revoked_at; cannot show the ${kind} predates revocation`;
      }
      const revokedMs = Date.parse(key.revoked_at);
      if (Number.isNaN(revokedMs)) {
        return `signing key ${key.key_id} has an unparseable revoked_at`;
      }
      if (Number.isNaN(signedMs) || signedMs >= revokedMs) {
        return `signing key ${key.key_id} was revoked at ${key.revoked_at}, at or before the ${kind} was signed`;
      }
      return null;
    }
    default:
      return `signing key ${key.key_id} has unknown status ${String(key.status)}`;
  }
}

/** Boolean form of {@link keyPolicyViolation}. */
export function isKeyUsableForDocument(
  key: SigningKey,
  signedAt: string | undefined,
  kind: SignedDocumentKind,
): boolean {
  return keyPolicyViolation(key, signedAt, kind) === null;
}

/** Exact money equality: same minor units and same currency. */
export function moneyEqual(a: Money | undefined, b: Money | undefined): boolean {
  return Boolean(
    a && b && a.amount_minor === b.amount_minor && a.currency === b.currency,
  );
}

function isMoney(value: unknown): value is Money {
  const m = value as Money | undefined;
  return Boolean(
    m && typeof m === "object" && Number.isSafeInteger(m.amount_minor) &&
    m.amount_minor >= 0 && typeof m.currency === "string" && /^[A-Z]{3}$/.test(m.currency),
  );
}

/**
 * Payment purpose for a quote: "deposit" for a deposit plan
 * (parameters.payment_plan "deposit" or payment.timing
 * "deposit_then_balance"), otherwise "full_payment".
 */
export function paymentPurposeForQuote(quote: Quote): PaymentPurpose {
  const plan = (quote.parameters as Record<string, unknown> | undefined)?.payment_plan;
  return plan === "deposit" || quote.payment?.timing === "deposit_then_balance"
    ? "deposit"
    : "full_payment";
}

// Fields the SDK understands on the quote / payment / money objects.
// Anything else is an unknown critical field: the business may be
// committing the user to terms this SDK cannot see (must-ignore does
// not extend to the money/consent core), so verification fails closed.
// `extensions` remains the sanctioned place for extra data.
const QUOTE_FIELDS = new Set([
  "quote_id", "capability_id", "business", "status", "issued_at", "expires_at",
  "parameters", "price", "line_items", "taxes_included", "commitment_hash",
  "terms", "hold", "data_required", "payment", "approval_requirement",
  "signature", "extensions", "protocol_version", "capability_version", "capability_hash",
]);
const PAYMENT_FIELDS = new Set(["required", "methods", "amount_cap", "timing",
  "amount_due_on_execute", "balance_due_on_fulfillment"]);
const MONEY_FIELDS = new Set(["amount_minor", "currency"]);

function unknownFields(obj: unknown, known: Set<string>): string[] {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
  return Object.keys(obj as Record<string, unknown>).filter((k) => !known.has(k));
}

/**
 * Cycle-2 quote-terms policy, checked on every quote before it is
 * presented or approved. Returns a violation reason, or null.
 *
 * - Unknown critical fields on the quote, payment, or price/cap money
 *   objects are refused (fail closed).
 * - approval_requirement "none" combined with a positive price, a
 *   positive cap, or payment.required is a silent commitment — the
 *   business claims no approval is needed while money would move —
 *   and is refused. ("none" is only for genuinely free/no-payment
 *   quotes.)
 * - The canonical cap quote.payment.amount_cap must be present, in the
 *   price currency, and at least the price; a cap below the price can
 *   never authorize the quoted deal.
 */
export function quoteTermsViolation(quote: Quote): string | null {
  if (!quote || typeof quote !== "object") return "quote is not an object";
  const unknownQuote = unknownFields(quote, QUOTE_FIELDS);
  if (unknownQuote.length) {
    return `quote carries unknown critical field(s): ${unknownQuote.join(", ")}`;
  }
  const payment = quote.payment as Record<string, unknown> | undefined;
  if (!payment || typeof payment !== "object") return "quote.payment is missing";
  const unknownPayment = unknownFields(payment, PAYMENT_FIELDS);
  if (unknownPayment.length) {
    return `quote.payment carries unknown critical field(s): ${unknownPayment.join(", ")}`;
  }
  for (const [label, money] of [["price", quote.price], ["payment.amount_cap", payment.amount_cap]] as const) {
    const unknownMoney = unknownFields(money, MONEY_FIELDS);
    if (unknownMoney.length) {
      return `quote.${label} carries unknown critical field(s): ${unknownMoney.join(", ")}`;
    }
    if (!isMoney(money)) return `quote.${label} is not valid money (integer minor units + ISO currency)`;
  }
  const price = quote.price;
  const cap = payment.amount_cap as Money;
  if (cap.currency !== price.currency) {
    return `quote payment amount_cap currency ${cap.currency} does not match price currency ${price.currency}`;
  }
  if (cap.amount_minor < price.amount_minor) {
    return `quote payment amount_cap ${cap.amount_minor} is below the price ${price.amount_minor} ${price.currency}`;
  }
  // Core charge split (cycle 18): when present, both legs are closed
  // money in the cap currency and together never exceed the cap.
  let dueTotal = 0;
  for (const field of ["amount_due_on_execute", "balance_due_on_fulfillment"] as const) {
    const leg = payment[field];
    if (leg === undefined) continue;
    if (unknownFields(leg, MONEY_FIELDS).length || !isMoney(leg)) {
      return `quote.payment.${field} is not valid closed money`;
    }
    if ((leg as Money).currency !== cap.currency) {
      return `quote.payment.${field} currency does not match the cap currency`;
    }
    dueTotal += (leg as Money).amount_minor;
  }
  if (dueTotal > cap.amount_minor) {
    return "quote payment charge split exceeds the amount_cap";
  }
  if (!["none", "user_approval", "strong_approval"].includes(quote.approval_requirement)) {
    return `quote approval_requirement ${String(quote.approval_requirement)} is not recognized`;
  }
  if (
    quote.approval_requirement === "none" &&
    (price.amount_minor > 0 || cap.amount_minor > 0 || payment.required === true)
  ) {
    return "quote claims approval_requirement \"none\" but carries a price/cap or requires payment (silent commitment); refusing";
  }
  return null;
}

/**
 * Human-readable money from integer minor units, e.g. {4500,"USD"} ->
 * "USD 45.00". Assumes a 2-decimal currency (true for USD/EUR/GBP…);
 * zero/three-decimal currencies (JPY, KWD) are rendered with the raw
 * minor amount so the SDK never silently misstates a price.
 */
export function formatMoney(money: Money): string {
  if (!isMoney(money)) {
    const raw = money as { amount_minor?: unknown; currency?: unknown } | null | undefined;
    return `${String(raw?.amount_minor)} ${String(raw?.currency)} (invalid money)`;
  }
  const zeroDecimal = new Set(["JPY", "KRW", "VND", "CLP", "ISK"]);
  if (zeroDecimal.has(money.currency)) return `${money.currency} ${money.amount_minor}`;
  const major = Math.floor(money.amount_minor / 100);
  const minor = String(money.amount_minor % 100).padStart(2, "0");
  return `${money.currency} ${major}.${minor}`;
}

/** Everything an approval surface must render, extracted from a quote. */
export interface ApprovalPreview {
  business: string;
  capabilityId: string;
  price: string;
  /** Worst case the user can be charged: the canonical cap, formatted. */
  maxCharge: string;
  termsSummary: string;
  cancellationPolicy: string;
  expiresAt: string;
  approvalRequirement: string;
  dataRequired: string[];
  /** The exact hash the user approves; pass it back to approve(). */
  commitmentHash: Hash;
  /** Plain-text rendering for terminals/logs. Never auto-approve from it. */
  text: string;
}

/**
 * Build the approval preview for a (verified) quote: the MCP-inspector
 * lesson applied to consent — one canonical rendering of price, cap,
 * terms, expiry, and data, so every approval surface shows the same
 * deal the signature binds. Pure function; approves nothing.
 */
export function approvalPreview(quote: Quote): ApprovalPreview {
  const business = quote.business?.legal_name ?? quote.business?.domain ?? "unknown business";
  const dataRequired = (quote.data_required ?? []).map((d) => d.field);
  const lines = [
    `${business} — ${quote.capability_id}`,
    `Price: ${formatMoney(quote.price)} (max charge ${formatMoney(quote.payment.amount_cap)})`,
    ...(quote.payment.amount_due_on_execute
      ? [`Due on execute: ${formatMoney(quote.payment.amount_due_on_execute)}` +
         (quote.payment.balance_due_on_fulfillment
           ? `; balance on fulfillment: ${formatMoney(quote.payment.balance_due_on_fulfillment)}` : "")]
      : []),
    `Terms: ${quote.terms.summary}`,
    `Cancellation: ${quote.terms.cancellation_policy}`,
    `Expires: ${quote.expires_at}`,
    `Approval required: ${quote.approval_requirement}`,
    `Data shared: ${dataRequired.length ? dataRequired.join(", ") : "none"}`,
    `Commitment hash: ${quote.commitment_hash.value}`,
  ];
  return {
    business,
    capabilityId: quote.capability_id,
    price: formatMoney(quote.price),
    maxCharge: formatMoney(quote.payment.amount_cap),
    termsSummary: quote.terms.summary,
    cancellationPolicy: quote.terms.cancellation_policy,
    expiresAt: quote.expires_at,
    approvalRequirement: quote.approval_requirement,
    dataRequired,
    commitmentHash: quote.commitment_hash,
    text: lines.join("\n"),
  };
}

/**
 * Simulated payment authorization for demos/tests ONLY (Draft 0.1 has
 * no live rails). Fills the token-reference fields approve() needs so
 * a quickstart is not blocked on inventing wallet plumbing; the
 * binding fields are still filled/verified by approve() from the
 * quote. Never use with a real business expecting real payment.
 */
export function simulatedPaymentAuthorization(): PaymentAuthorizationInput {
  return {
    authorization_id: `auth_sim_${randomUUID()}`,
    method: "card_wallet",
    provider: "merchant-agent-protocol-simulated-wallet",
    token_reference: "tok_test_simulated_only",
    status: "authorized",
  };
}

export interface MerchantAgentProtocolClientOptions {
  /**
   * Business base URL, e.g. "https://bistro.example.com". Non-loopback
   * bases must use https (http is accepted only for loopback
   * development, e.g. "http://127.0.0.1:8787"); discovery endpoints must
   * be same-origin with the base, and auth is never sent cross-origin.
   */
  baseUrl: string;
  /**
   * Agent platform signing key used to sign approvals. If omitted, an
   * ephemeral key is generated per client (fine for tests; production
   * platforms should supply a stable, published key).
   */
  agentKey?: KeyPair;
  /** Optional bearer token pass-through (e.g. a PAP/OAuth session token). Never logged. */
  bearerToken?: string;
  /** Extra headers sent on every request. */
  headers?: Record<string, string>;
  /** Custom fetch implementation (defaults to global fetch). */
  fetch?: typeof fetch;
  /** Per-request timeout in milliseconds (default 15000). */
  timeoutMs?: number;
}

export interface ApproveOptions {
  /** The verified quote being approved. */
  quote: Quote;
  /**
   * The exact commitment hash the user approved, as shown on the approval
   * surface. Required, and must equal the quote's commitment_hash — the SDK
   * refuses to approve anything else. There is no auto-approve path.
   */
  commitmentHash: Hash;
  approver: Approver;
  /**
   * Spending cap consented to. The canonical cap is
   * quote.payment.amount_cap: scope.max_amount must exactly equal it,
   * so if maxAmount is supplied it must equal the quote cap or
   * approve() throws. Defaults to the quote cap.
   */
  maxAmount?: Money;
  /**
   * Data fields consented to; defaults to exactly the fields the quote
   * declares required in data_required (e.g. service.address for a
   * cleaning visit), falling back to ["user.pseudonymous_id"]. This
   * default IS consent to release those fields: the approval surface
   * must have rendered them (approvalPreview lists them) before
   * approve() is called, and a business adding a required field to a
   * later quote widens the default with no code change here. Pass
   * this explicitly to pin the set; an explicit [] consents to
   * nothing and is never widened.
   */
  dataFieldsConsented?: string[];
  purpose?: string;
  approvalMethod?: Approval["approval_method"];
  /**
   * Signer authority binding (TRUST-AND-IDENTITY.md §4.4). Required by
   * businesses advertising policies.signer_authority_required; the SDK
   * carries the caller-constructed object (key_id must be the agent key).
   */
  signer?: Approval["signer"];
  /** Principal-signed mandate; required for delegated_mandate approvals. */
  mandate?: Approval["mandate"];
  /**
   * Payment authorization bound to the same commitment hash (token
   * reference only). Required by businesses whose quote payment.required
   * is true, unless the business accepts approval without it. The SDK
   * fills the binding fields (quote_id, business, payer, purpose,
   * valid_until, commitment_hash) from the verified quote/approver;
   * any supplied binding field that disagrees — including an
   * amount_cap other than quote.payment.amount_cap — throws.
   */
  paymentAuthorization?: PaymentAuthorizationInput;
  /** Approval expiry; defaults to the quote expiry. */
  expiresAt?: string;
}

/**
 * Caller-supplied payment authorization: token reference plus optional
 * binding fields the SDK fills/verifies against the quote (see
 * ApproveOptions.paymentAuthorization). amount_cap, when supplied,
 * must exactly equal quote.payment.amount_cap.
 */
// Explicit interface, not Omit<PaymentAuthorization, ...>: the index
// signature on PaymentAuthorization makes Omit collapse the required
// fields, which strict tsc (the dist build) rejects.
export interface PaymentAuthorizationInput {
  authorization_id: string;
  method: string;
  provider?: string;
  /** Token reference only. Raw credentials must never appear here. */
  token_reference: string;
  status: string;
  grant_id?: string;
  // Binding fields: filled by approve() from the quote; when supplied,
  // each must already match the quote/approver binding exactly.
  amount_cap?: Money;
  quote_id?: string;
  business?: BusinessRef;
  payer?: { pseudonymous_id: string; platform: string; [key: string]: unknown };
  purpose?: PaymentPurpose;
  valid_until?: string;
  [key: string]: unknown;
}

export interface ExecuteOptions {
  quoteId: string;
  approvalId: string;
  /** Defaults to a generated key. Reuse the same key to retry safely. */
  idempotencyKey?: string;
  /** If given, the receipt's commitment_hash must equal this hash. */
  expectedCommitmentHash?: Hash;
}

/** Loopback hostnames: localhost (+ subdomains), 127.0.0.0/8, ::1. */
function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
}

/**
 * Validate the configured business base URL: http(s) only, no embedded
 * credentials, no query/fragment, and https unless the host is loopback
 * (local development). Throws MerchantAgentProtocolVerificationError — a base the SDK
 * cannot safely talk to is a trust failure, not a transport error.
 */
function validateBaseUrl(baseUrl: string): URL {
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    throw new MerchantAgentProtocolVerificationError(`baseUrl is not a valid URL: ${baseUrl}`);
  }
  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new MerchantAgentProtocolVerificationError(`baseUrl must use http or https, not ${base.protocol}`);
  }
  if (base.username || base.password) {
    throw new MerchantAgentProtocolVerificationError("baseUrl must not contain credentials; use bearerToken/headers instead");
  }
  if (base.search || base.hash) {
    throw new MerchantAgentProtocolVerificationError("baseUrl must not contain a query string or fragment");
  }
  if (!isLoopbackHost(base.hostname) && base.protocol !== "https:") {
    throw new MerchantAgentProtocolVerificationError(
      `baseUrl must use https for a non-loopback business (got ${base.origin}); http is only accepted for loopback development bases`,
    );
  }
  return base;
}

export class MerchantAgentProtocolClient {
  readonly baseUrl: string;
  readonly agentKey: KeyPair;
  private readonly base: URL;
  private readonly bearerToken?: string;
  private readonly headers: Record<string, string>;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private discoveryDoc: Discovery | null = null;
  // Approver remembered from approve() so cancel()/dispute() can sign
  // the ownership proof for the same approver: by approval, then by
  // receipt once execute() maps it, plus the most recent approver.
  private readonly approverByApproval = new Map<string, Approver>();
  private readonly approverByReceipt = new Map<string, Approver>();
  private lastApprover: Approver | null = null;
  // Signed cancel/dispute bodies by action:receipt:key, resent
  // byte-identically on idempotent replay (same nonce/signature).
  private readonly receiptActionBodies = new Map<string, ReceiptActionRequest>();

  constructor(options: MerchantAgentProtocolClientOptions) {
    this.base = validateBaseUrl(options.baseUrl);
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.agentKey = options.agentKey ?? generateKeyPair("merchant-agent-protocol-sdk-agent-1");
    this.bearerToken = options.bearerToken;
    this.headers = options.headers ?? {};
    this.fetchFn = options.fetch ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 15000;
  }

  /** Fetch and verify the signed discovery document. Cached after first call. */
  async discover(force = false): Promise<Discovery> {
    if (this.discoveryDoc && !force) return this.discoveryDoc;
    const doc = (await this.request("GET", `${this.baseUrl}/.well-known/merchant-agent-protocol.json`)) as Discovery;
    const key = this.keyFor(doc, doc as unknown as Record<string, unknown>, "discovery");
    if (!verifyWithSigningKey(doc as unknown as Record<string, unknown>, key)) {
      throw new MerchantAgentProtocolVerificationError("discovery document signature does not verify");
    }
    if (!doc.endpoints?.capabilities || !doc.endpoints?.actions) {
      throw new MerchantAgentProtocolVerificationError("discovery document does not declare endpoints.capabilities and endpoints.actions");
    }
    // Endpoint-origin containment, checked at discovery time: even a
    // validly signed discovery must not steer this client (or its bearer
    // token) to a cross-origin or http-downgrade endpoint.
    this.resolveEndpoint(doc.endpoints.capabilities);
    this.resolveEndpoint(doc.endpoints.actions);
    this.discoveryDoc = doc;
    return doc;
  }

  /** List the business's typed capabilities. */
  async capabilities(): Promise<Capability[]> {
    const discovery = await this.discover();
    const url = this.resolveEndpoint(discovery.endpoints.capabilities);
    const body = (await this.request("GET", url)) as { capabilities: Capability[] };
    const caps = body.capabilities ?? [];
    // Cycle 4: the capabilities endpoint is unsigned; signed discovery
    // binds each capability's semantics hash. A served capability whose
    // hash differs (or whose stated hash does not recompute) has different
    // approval/pricing/data semantics than the business signed for.
    for (const listed of discovery.capabilities ?? []) {
      const served = caps.find((c) => c.capability_id === listed.capability_id);
      if (!served) throw new MerchantAgentProtocolVerificationError(
        `discovery lists capability ${listed.capability_id} but the capabilities endpoint does not serve it`);
      if (served.version !== listed.version || !hashesEqual(served.capability_hash, listed.capability_hash) ||
          !hashesEqual(capabilityHash(served as unknown as Record<string, unknown>), listed.capability_hash))
        throw new MerchantAgentProtocolVerificationError(
          `capability ${listed.capability_id} semantics hash does not match signed discovery; refusing to transact`);
    }
    return caps;
  }

  /**
   * Request a binding quote. The returned quote's signature and
   * commitment_hash are verified locally before it is handed back;
   * an expired or unverifiable quote throws MerchantAgentProtocolVerificationError.
   */
  async quote(capabilityId: string, parameters: Record<string, unknown>): Promise<Quote> {
    const actions = await this.actionsBase();
    // Signed quote request (cycle-18 abuse tiers, TRUST-AND-IDENTITY §6):
    // proof of agent-key possession over {capability_id, parameters,
    // nonce, requested_at, audience}. Businesses may give unsigned
    // requests a smaller hold budget; the SDK always signs when the
    // verified discovery names the business domain (audience).
    const audience = this.discoveryDoc?.business?.domain;
    const signedRequest = audience ? (() => {
      const nonce = `qr-${randomUUID()}`;
      const requested_at = new Date().toISOString();
      const signed = sign(
        { capability_id: capabilityId, parameters, nonce, requested_at, audience },
        this.agentKey,
      );
      return {
        agent_signing_key: signingKey(this.agentKey),
        quote_request: { nonce, requested_at, audience, signature: signed.signature },
      };
    })() : {};
    const quote = (await this.request("POST", `${actions}/quote`, {
      capability_id: capabilityId,
      parameters,
      protocol_version: "0.1",
      ...signedRequest,
    })) as Quote;
    await this.verifyQuote(quote);
    return quote;
  }

  /**
   * Record the user's approval of one exact commitment hash. The caller
   * must pass the hash the user actually approved (see ApproveOptions);
   * the SDK re-verifies the quote and refuses on any mismatch.
   */
  async approve(options: ApproveOptions): Promise<Approval> {
    const { quote } = options;
    await this.verifyQuote(quote);
    if (!options.commitmentHash || !hashesEqual(options.commitmentHash, quote.commitment_hash)) {
      throw new MerchantAgentProtocolVerificationError(
        "approve() requires the exact commitment_hash the user approved; it does not match the quote",
      );
    }
    // Canonical cap: scope.max_amount and the payment amount_cap must
    // each exactly equal quote.payment.amount_cap (verifyQuote has
    // already refused a missing/below-price/currency-mismatched cap).
    const cap = quote.payment.amount_cap;
    if (options.expiresAt && options.expiresAt !== quote.expires_at) {
      throw new MerchantAgentProtocolVerificationError(
        "expiresAt must equal the quote expires_at (payment valid_until is bound to it)",
      );
    }
    if (options.maxAmount && !moneyEqual(options.maxAmount, cap)) {
      throw new MerchantAgentProtocolVerificationError(
        `maxAmount ${options.maxAmount.amount_minor} ${options.maxAmount.currency} must exactly equal ` +
        `the quote payment amount_cap ${cap.amount_minor} ${cap.currency}`,
      );
    }
    let paymentAuthorization: PaymentAuthorization | undefined;
    if (options.paymentAuthorization) {
      const supplied = options.paymentAuthorization;
      const purpose = paymentPurposeForQuote(quote);
      const payer = {
        pseudonymous_id: options.approver.pseudonymous_id,
        platform: options.approver.platform,
      };
      const bindingChecks: Array<[string, unknown, unknown]> = [
        ["amount_cap", supplied.amount_cap, cap],
        ["quote_id", supplied.quote_id, quote.quote_id],
        ["business", supplied.business, quote.business],
        ["payer", supplied.payer, payer],
        ["purpose", supplied.purpose, purpose],
        ["valid_until", supplied.valid_until, quote.expires_at],
      ];
      for (const [field, given, expected] of bindingChecks) {
        if (given !== undefined && canonicalize(given) !== canonicalize(expected)) {
          throw new MerchantAgentProtocolVerificationError(
            `payment authorization ${field} does not match the quote/approver binding; refusing to approve`,
          );
        }
      }
      paymentAuthorization = {
        ...supplied,
        quote_id: quote.quote_id,
        business: quote.business,
        payer,
        purpose,
        valid_until: quote.expires_at,
        amount_cap: cap,
        commitment_hash: quote.commitment_hash,
      };
    }
    const requiredDataFields = [...new Set((quote.data_required ?? [])
      .filter((d) => d.required && typeof d.field === "string" && d.field)
      .map((d) => d.field))];
    const approval = sign(
      {
        protocol_version: "0.1",
        approval_id: randomUUID(),
        quote_id: quote.quote_id,
        capability_id: quote.capability_id,
        business: quote.business,
        commitment_hash: quote.commitment_hash,
        approver: options.approver,
        approved_at: new Date().toISOString(),
        expires_at: options.expiresAt ?? quote.expires_at,
        single_use: true as const,
        nonce: `nonce-${randomUUID()}`,
        scope: {
          max_amount: cap,
          data_fields_consented: options.dataFieldsConsented ??
            (requiredDataFields.length ? requiredDataFields : ["user.pseudonymous_id"]),
          ...(options.purpose ? { purpose: options.purpose } : {}),
        },
        approval_method: options.approvalMethod ?? "explicit_confirmation",
        ...(options.signer ? { signer: options.signer } : {}),
        ...(options.mandate ? { mandate: options.mandate } : {}),
        ...(paymentAuthorization ? { payment_authorization: paymentAuthorization } : {}),
        extensions: {
          // Reference-profile extension: carries the agent platform key so
          // the business can verify the approval signature. Production
          // deployments resolve platform keys from platform discovery.
          "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(this.agentKey) },
        },
      },
      this.agentKey,
    ) as Approval;
    const actions = await this.actionsBase();
    const recorded = (await this.request("POST", `${actions}/approve`, approval)) as Approval;
    if (
      recorded.approval_id !== approval.approval_id ||
      !hashesEqual(recorded.commitment_hash, quote.commitment_hash) ||
      !verify(recorded as unknown as Record<string, unknown>, this.agentKey.public_key)
    ) {
      throw new MerchantAgentProtocolVerificationError("recorded approval does not match the approval that was sent");
    }
    this.approverByApproval.set(approval.approval_id, options.approver);
    this.lastApprover = options.approver;
    return recorded;
  }

  /**
   * Execute an approved quote. Idempotent: retrying with the same
   * idempotency key returns the original receipt. The receipt signature
   * (and commitment hash, if expectedCommitmentHash is given) is verified.
   */
  async execute(options: ExecuteOptions): Promise<Receipt> {
    const actions = await this.actionsBase();
    const receipt = (await this.request("POST", `${actions}/execute`, {
      quote_id: options.quoteId,
      approval_id: options.approvalId,
      idempotency_key: options.idempotencyKey ?? `exec_${randomUUID()}`,
    })) as Receipt;
    await this.verifyReceipt(receipt, options.expectedCommitmentHash);
    const approver = this.approverByApproval.get(options.approvalId);
    if (approver) this.approverByReceipt.set(receipt.receipt_id, approver);
    return receipt;
  }

  /** Fetch a signed receipt by ID, verifying its signature. */
  async receipt(receiptId: string): Promise<Receipt> {
    const actions = await this.actionsBase();
    const receipt = (await this.request(
      "GET",
      `${actions}/receipts/${encodeURIComponent(receiptId)}`,
      undefined, this.readHeaders("receipt.read", receiptId),
    )) as Receipt;
    await this.verifyReceipt(receipt);
    return receipt;
  }

  /**
   * Follow-up status and lifecycle events for a receipt. Every event
   * signature is REQUIRED (EVENTS-AND-LIFECYCLE.md §2) and verified
   * under the archival key policy (retiring/retired/revoked keys may
   * verify events signed before their valid_until/revoked_at); an
   * unsigned event is rejected, never passed through unverified.
   */
  async status(receiptId: string): Promise<Status> {
    const actions = await this.actionsBase();
    const status = (await this.request("GET", `${actions}/status/${encodeURIComponent(receiptId)}`, undefined, this.readHeaders("status.read", receiptId))) as Status;
    const discovery = await this.discover();
    for (const event of status.lifecycle_events ?? []) {
      if (!event.signature) {
        throw new MerchantAgentProtocolVerificationError(
          `lifecycle event ${event.event_type} is unsigned; event signature is required`,
        );
      }
      const doc = event as unknown as Record<string, unknown>;
      const key = this.keyFor(discovery, doc, "lifecycle");
      if (!verifyWithSigningKey(doc, key)) {
        throw new MerchantAgentProtocolVerificationError(
          `lifecycle event ${event.event_type} signature does not verify`,
        );
      }
    }
    return status;
  }

  /**
   * Cancel by receipt ID with a signed ownership proof (same agent key
   * and approver as the approval). The approver is taken from
   * approve()/execute() when this client recorded it; otherwise pass
   * `approver` explicitly. Idempotent; returns the signed
   * cancellation receipt.
   */
  async cancel(
    receiptId: string,
    idempotencyKey?: string,
    approver?: Approver,
    reason?: string,
  ): Promise<Receipt> {
    const actions = await this.actionsBase();
    const body = this.receiptActionBody("cancel", receiptId, idempotencyKey, approver, reason);
    const receipt = (await this.request("POST", `${actions}/cancel`, body)) as Receipt;
    await this.verifyReceipt(receipt);
    return receipt;
  }

  /**
   * Open a dispute by receipt ID with a signed ownership proof (same
   * agent key and approver as the approval; see cancel()). Returns
   * the business's dispute response (evidence bundle) unverified
   * beyond transport — verify its signed contents before relying on
   * them.
   */
  async dispute(
    receiptId: string,
    idempotencyKey?: string,
    approver?: Approver,
    reason?: string,
    description?: string,
  ): Promise<Record<string, unknown>> {
    const actions = await this.actionsBase();
    const body = this.receiptActionBody("dispute", receiptId, idempotencyKey, approver, reason, description);
    return this.request("POST", `${actions}/dispute`, body);
  }

  /**
   * Build (and cache for byte-identical idempotent replay) the signed
   * cancel/dispute ownership body. Approver resolution: explicit
   * argument, then the approver stored for this receipt/approval,
   * then the most recent approver from approve(); with none of those
   * there is no ownership proof to sign, so this throws.
   */
  private receiptActionBody(
    action: "cancel" | "dispute",
    receiptId: string,
    idempotencyKey?: string,
    approver?: Approver,
    reason?: string,
    description?: string,
  ): ReceiptActionRequest {
    const key = idempotencyKey ?? `${action}_${receiptId}`;
    const cacheKey = `${action}:${receiptId}:${key}`;
    const cached = this.receiptActionBodies.get(cacheKey);
    if (cached) return cached;
    const resolved = approver ?? this.approverByReceipt.get(receiptId) ?? this.lastApprover;
    if (!resolved?.pseudonymous_id || !resolved?.platform) {
      throw new MerchantAgentProtocolVerificationError(
        `${action} requires the approver who approved this receipt to sign the ownership proof; ` +
        "this client has none stored from approve(), so pass approver explicitly",
      );
    }
    const body = sign(
      {
        receipt_id: receiptId,
        idempotency_key: key,
        action,
        requester: {
          type: "user" as const,
          pseudonymous_id: resolved.pseudonymous_id,
          platform: resolved.platform,
        },
        nonce: `nonce-${randomUUID()}`,
        requested_at: new Date().toISOString(),
        ...(reason ? { reason } : {}),
        ...(description ? { description } : {}),
        extensions: {
          "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(this.agentKey) },
        },
      },
      this.agentKey,
    ) as ReceiptActionRequest;
    this.receiptActionBodies.set(cacheKey, body);
    return body;
  }

  // -- verification helpers -------------------------------------------------

  /** Verify a quote's signature, commitment hash, and expiry. Throws on failure. */
  async verifyQuote(quote: Quote): Promise<void> {
    const discovery = await this.discover();
    const key = this.keyFor(discovery, quote as unknown as Record<string, unknown>, "quote");
    if (!verifyWithSigningKey(quote as unknown as Record<string, unknown>, key)) {
      throw new MerchantAgentProtocolVerificationError("quote signature does not verify");
    }
    if (!hashesEqual(quote.commitment_hash, commitmentHash(quote as unknown as Record<string, unknown>))) {
      throw new MerchantAgentProtocolVerificationError("quote commitment_hash does not match the quote contents");
    }
    if (Date.parse(quote.expires_at) < Date.now()) {
      throw new MerchantAgentProtocolVerificationError(`quote ${quote.quote_id} expired at ${quote.expires_at}`);
    }
    const violation = quoteTermsViolation(quote);
    if (violation) throw new MerchantAgentProtocolVerificationError(violation);
    if (quote.protocol_version !== undefined && quote.protocol_version !== "0.1")
      throw new MerchantAgentProtocolVerificationError(`quote protocol_version ${quote.protocol_version} is not supported`);
    const listed = (discovery.capabilities ?? []).find((c) => c.capability_id === quote.capability_id);
    if (listed && (!hashesEqual(quote.capability_hash, listed.capability_hash) ||
        quote.capability_version !== listed.version))
      throw new MerchantAgentProtocolVerificationError(
        "quote capability_hash/version does not match signed discovery; capability semantics changed since discovery");
  }

  private readHeaders(action: string, receiptId: string): Record<string,string> {
    const approver = this.approverByReceipt.get(receiptId) ?? this.lastApprover;
    if (!approver) return {};
    const nonce = `nonce-${randomUUID()}`;
    const requested_at = new Date().toISOString();
    const signed = sign({ action, receipt_id: receiptId,
      requester: { type: "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
      nonce, requested_at }, this.agentKey);
    return {
      "merchant-agent-protocol-read-requester": approver.pseudonymous_id,
      "merchant-agent-protocol-read-platform": approver.platform,
      "merchant-agent-protocol-read-nonce": nonce,
      "merchant-agent-protocol-read-requested-at": requested_at,
      "merchant-agent-protocol-read-key-id": this.agentKey.key_id,
      "merchant-agent-protocol-read-signature": signed.signature.value,
    };
  }

  private async verifyReceipt(receipt: Receipt, expectedCommitmentHash?: Hash): Promise<void> {
    const discovery = await this.discover();
    const key = this.keyFor(discovery, receipt as unknown as Record<string, unknown>, "receipt");
    if (!verifyWithSigningKey(receipt as unknown as Record<string, unknown>, key)) {
      throw new MerchantAgentProtocolVerificationError("receipt signature does not verify");
    }
    if (expectedCommitmentHash && !hashesEqual(receipt.commitment_hash, expectedCommitmentHash)) {
      throw new MerchantAgentProtocolVerificationError("receipt commitment_hash does not match the approved quote");
    }
  }

  /**
   * Published business key matching a document's signature key_id,
   * checked against the key-status policy for the document kind
   * (live kinds require an active key; see keyPolicyViolation).
   * Duplicate key_id entries are rejected: which entry's status
   * applies would otherwise be ambiguous.
   */
  private keyFor(discovery: Discovery, doc: Record<string, unknown>, kind: SignedDocumentKind): SigningKey {
    const signature = doc.signature as { key_id?: string; signed_at?: string } | undefined;
    const matches = (discovery.signing_keys ?? []).filter((k) => k.key_id === signature?.key_id);
    if (matches.length === 0) {
      throw new MerchantAgentProtocolVerificationError(`signing key ${String(signature?.key_id)} is not published in discovery`);
    }
    if (matches.length > 1) {
      throw new MerchantAgentProtocolVerificationError(`signing key ${String(signature?.key_id)} is published more than once in discovery`);
    }
    const key = matches[0];
    const bodyTs = ["updated_at","issued_at","executed_at","occurred_at","approved_at"]
      .map((f) => doc[f]).find((v) => typeof v === "string") as string | undefined;
    const violation = keyPolicyViolation(key, bodyTs, kind);
    if (violation) throw new MerchantAgentProtocolVerificationError(violation);
    if (key.algorithm !== "Ed25519" && key.algorithm !== "ES256" && key.algorithm !== "RS256") {
      throw new MerchantAgentProtocolVerificationError(`unsupported signing algorithm ${String(key.algorithm)}`);
    }
    const sigAlgorithm = (doc.signature as { algorithm?: string } | undefined)?.algorithm;
    if (sigAlgorithm !== key.algorithm) {
      throw new MerchantAgentProtocolVerificationError(
        `signature algorithm ${String(sigAlgorithm)} does not match published key algorithm ${key.algorithm}`);
    }
    return key;
  }

  // -- transport ------------------------------------------------------------

  private async actionsBase(): Promise<string> {
    const discovery = await this.discover();
    return this.resolveEndpoint(discovery.endpoints.actions).replace(/\/$/, "");
  }

  /**
   * Resolve a discovery endpoint with endpoint-origin containment: a
   * (signed) discovery document must not redirect this client — or its
   * bearer token — to another origin.
   *
   * - Non-loopback base: the endpoint must be https and same-origin with
   *   the base (scheme + host + port). Cross-origin, subdomain,
   *   other-port, http-downgrade, credentialed, and non-http(s)
   *   endpoints throw MerchantAgentProtocolVerificationError. Relative endpoints resolve
   *   against the base and are same-origin.
   * - Loopback dev exception: discovery documents carry canonical https
   *   endpoint URLs naming the public host even for a local business, so
   *   only the pathname+query is taken and the request is rewritten onto
   *   the configured base (same host/port/scheme). The named host is
   *   never contacted.
   */
  private resolveEndpoint(endpoint: string): string {
    const base = this.base;
    if (typeof endpoint !== "string" || endpoint.length === 0) {
      throw new MerchantAgentProtocolVerificationError("discovery endpoint is missing or not a string");
    }
    let url: URL;
    try {
      url = new URL(endpoint, `${this.baseUrl}/`);
    } catch {
      throw new MerchantAgentProtocolVerificationError(`discovery endpoint is not a valid URL: ${endpoint}`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new MerchantAgentProtocolVerificationError(`refusing discovery endpoint with non-http(s) scheme: ${endpoint}`);
    }
    if (url.username || url.password) {
      throw new MerchantAgentProtocolVerificationError(`refusing credentialed discovery endpoint: ${url.origin}`);
    }
    url.hash = "";
    if (url.origin === base.origin) return url.toString().replace(/\/$/, "");
    if (isLoopbackHost(base.hostname)) {
      return `${this.baseUrl}${url.pathname.replace(/\/$/, "")}${url.search}`;
    }
    if (url.protocol !== "https:") {
      throw new MerchantAgentProtocolVerificationError(`refusing non-https discovery endpoint for a non-loopback business: ${endpoint}`);
    }
    throw new MerchantAgentProtocolVerificationError(
      `refusing cross-origin discovery endpoint ${url.origin}: endpoints must be same-origin with baseUrl (${base.origin})`,
    );
  }

  private async request(method: string, url: string, body?: unknown, extraHeaders: Record<string,string> = {}): Promise<Record<string, unknown>> {
    // Defense in depth: requests (and therefore the bearer token / custom
    // auth headers) go to the configured base origin only, and redirects
    // are refused rather than followed to another origin.
    const target = new URL(url);
    if (target.origin !== this.base.origin) {
      throw new MerchantAgentProtocolVerificationError(
        `refusing cross-origin Merchant Agent Protocol request to ${target.origin}; only ${this.base.origin} is allowed and auth is never sent cross-origin`,
      );
    }
    const res = await this.fetchFn(url, {
      method,
      redirect: "error",
      headers: {
        "content-type": "application/json",
        ...(this.bearerToken ? { authorization: `Bearer ${this.bearerToken}` } : {}),
        ...this.headers,
        ...extraHeaders,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const text = await res.text();
    let json: Record<string, unknown>;
    try {
      // Strict: duplicate keys at any depth reject before any
      // signature/hash check reads the document (KNOWN-ISSUES #9).
      json = parseJsonStrict(text) as Record<string, unknown>;
    } catch (err) {
      if (err instanceof DuplicateJsonKeyError) {
        throw new MerchantAgentProtocolVerificationError(
          `business response from ${url} contains duplicate JSON keys ` +
            `(merchant-agent-protocol.validation.duplicate_keys, key ${JSON.stringify(err.key)}); refusing the document`,
        );
      }
      throw new MerchantAgentProtocolError(res.status, { message: `non-JSON response from ${url}: ${text.slice(0, 200)}` });
    }
    if (!res.ok) throw new MerchantAgentProtocolError(res.status, json);
    return json;
  }
}
