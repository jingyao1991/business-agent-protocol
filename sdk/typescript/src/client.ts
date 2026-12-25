// MerchantAgentProtocolClient: personal-agent side of the Merchant Agent Protocol.
// discover -> capabilities -> quote -> approve -> execute -> receipt,
// verifying every business signature and the commitment hash locally.
// Zero dependencies: Node builtins + global fetch.
import { randomUUID } from "node:crypto";
import { canonicalize, capabilityHash, commitmentHash, generateKeyPair, hashesEqual, sha256Hash, sign, signingKey, verify, verifyWithSigningKey } from "./crypto.ts";
import type { KeyPair } from "./crypto.ts";
import {
  MerchantAgentProtocolError,
  MerchantAgentProtocolVerificationError,
  MerchantAgentProtocolVersionError,
} from "./errors.ts";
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


/** Protocol versions this SDK speaks, highest first. Draft 0.1 only. */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly string[] = ["0.1"];

/** Version-negotiation header (spec/TRANSPORT-BINDING.md §3). */
export const PROTOCOL_VERSION_HEADER = "Merchant-Agent-Protocol-Protocol-Version";

const VERSION_PATTERN = /^[0-9]+\.[0-9]+$/;

function validateVersionList(
  versions: unknown,
  label: string,
  supported: readonly string[],
): string[] {
  if (!Array.isArray(versions) || versions.length === 0 ||
      versions.some((v) => typeof v !== "string" || !VERSION_PATTERN.test(v))) {
    throw new MerchantAgentProtocolVersionError(
      `${label} must be a non-empty list of "major.minor" protocol versions, got ${JSON.stringify(versions)}; ` +
      "refusing to guess which semantics the business speaks " +
      "(merchant-agent-protocol.validation.unsupported_version)",
      Array.isArray(versions) ? versions.map(String) : [],
      [...supported],
    );
  }
  if (new Set(versions).size !== versions.length) {
    throw new MerchantAgentProtocolVersionError(
      `${label} lists a protocol version more than once (${versions.join(", ")}); ` +
      "the declaration is malformed and negotiation refuses rather than guessing",
      [...versions],
      [...supported],
    );
  }
  return [...versions];
}

function compareVersions(a: string, b: string): number {
  const [aMajor, aMinor] = a.split(".").map(Number);
  const [bMajor, bMinor] = b.split(".").map(Number);
  return aMajor - bMajor || aMinor - bMinor;
}

/**
 * Select the highest mutually supported protocol version
 * (spec/MUST-IGNORE-AND-VERSIONING.md §4, cycle 21).
 *
 * `business` is the signed discovery document (its `protocol_versions`
 * list is read, and `merchant_agent_protocol_version`, when present,
 * must be a member of it) or a bare version list. `supported` defaults
 * to {@link SUPPORTED_PROTOCOL_VERSIONS}. There is no silent downgrade:
 * no mutual version, or a malformed declaration, throws
 * {@link MerchantAgentProtocolVersionError} naming both lists — the
 * caller offers the business's human fallback or upgrades, it never
 * transacts under guessed semantics.
 */
export function negotiateProtocolVersion(
  business: { protocol_versions?: unknown; merchant_agent_protocol_version?: unknown } | readonly string[],
  supported: readonly string[] = SUPPORTED_PROTOCOL_VERSIONS,
): string {
  const supportedList = validateVersionList(supported, "supported protocol versions", supported);
  const isDoc = !Array.isArray(business);
  const businessList = validateVersionList(
    isDoc ? (business as { protocol_versions?: unknown }).protocol_versions : business,
    "discovery protocol_versions",
    supportedList,
  );
  const preferred = isDoc
    ? (business as { merchant_agent_protocol_version?: unknown }).merchant_agent_protocol_version
    : undefined;
  if (preferred !== undefined && !businessList.includes(preferred as string)) {
    throw new MerchantAgentProtocolVersionError(
      `discovery merchant_agent_protocol_version ${JSON.stringify(preferred)} is not a member of ` +
      `protocol_versions [${businessList.join(", ")}]; the signed declaration is inconsistent, refusing to negotiate`,
      businessList,
      supportedList,
    );
  }
  const mutual = businessList
    .filter((v) => supportedList.includes(v))
    .sort(compareVersions);
  if (mutual.length === 0) {
    throw new MerchantAgentProtocolVersionError(
      `no mutually supported Merchant Agent Protocol version: the business speaks ` +
      `[${businessList.join(", ")}], this client supports [${supportedList.join(", ")}] ` +
      "(merchant-agent-protocol.validation.unsupported_version); refusing rather than silently " +
      "downgrading — use the business's human fallback or upgrade the client",
      businessList,
      supportedList,
    );
  }
  return mutual[mutual.length - 1];
}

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
  // Discovery signer use restriction (TRUST-AND-IDENTITY section 1.1):
  // use:"discovery" or no use (all uses). A quote/receipt/event-only
  // key must not mint the discovery document that publishes it.
  if (kind === "discovery" && key.use !== undefined && key.use !== "discovery") {
    return `signing key ${key.key_id} has use ${String(key.use)} and must not sign discovery`;
  }
  if (key.valid_from !== undefined) {
    const fromMs = Date.parse(key.valid_from);
    if (Number.isNaN(fromMs) || Number.isNaN(signedMs) || signedMs < fromMs) {
      return `signing key ${key.key_id} was not yet valid at the ${kind} body timestamp`;
    }
  }
  switch (key.status) {
    case "active": {
      // valid_until bounds even an active key: a document signed after
      // it is signed by an expired key, whatever status claims.
      if (key.valid_until !== undefined) {
        const untilMs = Date.parse(key.valid_until);
        if (Number.isNaN(untilMs) || Number.isNaN(signedMs) || signedMs > untilMs) {
          return `signing key ${key.key_id} is active but the ${kind} was signed after its valid_until`;
        }
      }
      return null;
    }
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
  const closed = (m: Money | undefined) => Boolean(m && typeof m === "object" &&
    !Array.isArray(m) && Object.keys(m).length === 2 &&
    Number.isSafeInteger(m.amount_minor) && m.amount_minor >= 0 &&
    typeof m.currency === "string" && /^[A-Z]{3}$/.test(m.currency));
  return Boolean(closed(a) && closed(b) &&
    a!.amount_minor === b!.amount_minor && a!.currency === b!.currency);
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
  // Closed consent-bearing sub-objects + structural terms (cycle 22):
  // unknown fields in terms/business/hold/data_required/line_items
  // are unrendered terms, exactly like unknown quote/payment fields.
  const closedCheck = (obj: unknown, known: string[], label: string): string | null => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return `quote.${label} is missing or not an object`;
    }
    const unknown = unknownFields(obj, new Set(known));
    return unknown.length
      ? `quote.${label} carries unknown critical field(s): ${unknown.join(", ")}` : null;
  };
  let closedIssue =
    closedCheck(quote.business, ["domain", "legal_name"], "business") ||
    closedCheck(quote.terms,
      ["summary", "cancellation_policy", "cancellation_deadline", "refund_policy", "terms_url"],
      "terms") ||
    (quote.hold !== undefined
      ? closedCheck(quote.hold, ["hold_id", "expires_at"], "hold") : null);
  if (closedIssue) return closedIssue;
  if (typeof quote.business?.domain !== "string" ||
      !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(quote.business.domain)) {
    return "quote.business.domain is not a valid business domain";
  }
  if (typeof quote.terms?.summary !== "string" || !quote.terms.summary ||
      typeof quote.terms?.cancellation_policy !== "string" || !quote.terms.cancellation_policy) {
    return "quote.terms.summary and cancellation_policy are required";
  }
  if (quote.terms.terms_url !== undefined &&
      (typeof quote.terms.terms_url !== "string" || !quote.terms.terms_url.startsWith("https://"))) {
    return "quote.terms.terms_url must be an https URL";
  }
  if (quote.status !== "quoted") {
    return `quote status ${String(quote.status)} is not "quoted"; refusing to present or approve it`;
  }
  if (!Array.isArray(quote.line_items) || quote.line_items.length === 0) {
    return "quote.line_items must be a non-empty array";
  }
  let lineTotal = 0;
  for (const item of quote.line_items as unknown as Array<Record<string, unknown>>) {
    closedIssue = closedCheck(item,
      ["description", "quantity", "unit_amount", "amount"], "line_items[]");
    if (closedIssue) return closedIssue;
    if (typeof item.description !== "string" || !item.description ||
        !Number.isSafeInteger(item.quantity) || (item.quantity as number) < 1 ||
        unknownFields(item.amount, MONEY_FIELDS).length || !isMoney(item.amount) ||
        (item.unit_amount !== undefined &&
          (unknownFields(item.unit_amount, MONEY_FIELDS).length || !isMoney(item.unit_amount)))) {
      return "quote.line_items[] carries invalid description/quantity/money";
    }
    if ((item.amount as Money).currency !== price.currency ||
        (item.unit_amount !== undefined &&
          (item.unit_amount as Money).currency !== price.currency)) {
      return "quote.line_items[] currency does not match the price currency";
    }
    lineTotal += (item.amount as Money).amount_minor;
    if (!Number.isSafeInteger(lineTotal)) return "quote.line_items total is not a safe integer";
  }
  if (lineTotal !== price.amount_minor) {
    return `quote.line_items total ${lineTotal} does not equal the price ${price.amount_minor} ${price.currency}`;
  }
  if (!Array.isArray(quote.data_required)) return "quote.data_required must be an array";
  const dataFields = new Set<string>();
  for (const entry of quote.data_required as unknown as Array<Record<string, unknown>>) {
    closedIssue = closedCheck(entry,
      ["field", "purpose", "required", "retention_days"], "data_required[]");
    if (closedIssue) return closedIssue;
    if (typeof entry.field !== "string" ||
        !/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/.test(entry.field) ||
        typeof entry.purpose !== "string" || !entry.purpose ||
        typeof entry.required !== "boolean" ||
        (entry.retention_days !== undefined && entry.retention_days !== null &&
          (!Number.isSafeInteger(entry.retention_days) || (entry.retention_days as number) < 0))) {
      return "quote.data_required[] carries an invalid field/purpose/required/retention_days";
    }
    if (dataFields.has(entry.field)) {
      return `quote.data_required lists ${entry.field} more than once`;
    }
    dataFields.add(entry.field);
  }
  if (typeof payment.required !== "boolean" ||
      !Array.isArray(payment.methods) || payment.methods.length === 0 ||
      payment.methods.some((m) =>
        !["card_wallet", "card", "bank", "invoice", "escrow", "none"].includes(m as string)) ||
      new Set(payment.methods).size !== payment.methods.length ||
      !["on_execute", "on_fulfillment", "deposit_then_balance"].includes(payment.timing as string)) {
    return "quote.payment required/methods/timing are not recognized values";
  }
  if (payment.required && (payment.methods as string[]).includes("none")) {
    return "quote.payment.required is true but methods includes \"none\"";
  }
  if (quote.extensions !== undefined &&
      (!quote.extensions || typeof quote.extensions !== "object" ||
       Array.isArray(quote.extensions) ||
       Object.keys(quote.extensions).some((k) => !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(k)))) {
    return "quote.extensions must be an object with namespaced keys";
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
 * Signed subscription-registration / grant-issuance request builders
 * (cycle 21). Freshness is the SIGNED body `requested_at` (required,
 * ±5 minutes at the business); `signature.signed_at` is unauthenticated
 * advisory and must never be the freshness basis (KNOWN-ISSUES #5), so
 * these builders stamp `requested_at` + a fresh nonce inside the signed
 * body. They return the signed body only: POST it to the discovery
 * `endpoints.events` subscriptions route / `endpoints.grants` route and
 * retain the one-time management token from the 201 response (list /
 * renew / delete / revoke / audit are management-token bearer calls,
 * not signed requests). A captured body cannot be refreshed by
 * rewriting `signature.signed_at` — after ±5 minutes it is dead.
 */
export interface SubscriptionRequestInput {
  endpoint: string;
  event_types: string[];
  scopes?: string[];
  subscriber: { pseudonymous_id: string; platform: string };
  expires_at?: string;
  subscription_secret?: string;
  subject_filter?: { receipt_ids: string[] };
  grant_id?: string;
}
export function buildSubscriptionRequest(
  input: SubscriptionRequestInput, agentKey: KeyPair,
): Record<string, unknown> {
  const { grant_id, ...rest } = input;
  return sign({
    scopes: ["events.read"], ...rest,
    ...(grant_id ? { grant_id } : {}),
    nonce: `subnonce-${randomUUID()}`,
    requested_at: new Date().toISOString(),
    protocol_version: "0.1",
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(agentKey) },
    },
  }, agentKey) as Record<string, unknown>;
}
export interface GrantRequestInput {
  grantor: { pseudonymous_id: string; platform: string };
  business: BusinessRef;
  scopes: string[];
  capability_ids?: string[];
  data_fields?: string[];
  spending_cap?: Money | null;
  purpose: string;
  expires_at: string;
  /** Consent method the user actually completed; default explicit_confirmation. */
  consentMethod?: "explicit_confirmation" | "biometric" | "passkey";
}
export function buildGrantRequest(
  input: GrantRequestInput, agentKey: KeyPair,
): Record<string, unknown> {
  const terms = {
    business: input.business, grantor: input.grantor, scopes: input.scopes,
    capability_ids: input.capability_ids ?? [], data_fields: input.data_fields ?? [],
    spending_cap: input.spending_cap ?? null, purpose: input.purpose,
    expires_at: input.expires_at,
  };
  const now = new Date().toISOString();
  return sign({
    business: terms.business, grantor: terms.grantor, scopes: terms.scopes,
    ...(terms.capability_ids.length ? { capability_ids: terms.capability_ids } : {}),
    data_fields: terms.data_fields, spending_cap: terms.spending_cap,
    purpose: terms.purpose, expires_at: terms.expires_at,
    consent: { method: input.consentMethod ?? "explicit_confirmation",
      consented_at: now, terms_hash: sha256Hash(terms) },
    nonce: `grantnonce-${randomUUID()}`,
    requested_at: now,
    protocol_version: "0.1",
    extensions: {
      "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(agentKey) },
    },
  }, agentKey) as Record<string, unknown>;
}

/**
 * Human-readable money from integer minor units, e.g. {4500,"USD"} ->
 * "USD 45.00". ISO 4217 exponents are honoured exactly: zero-decimal
 * currencies (JPY, KRW, ...) render the raw minor amount and
 * three-decimal currencies (KWD, BHD, ...) render three fraction
 * digits -- never a /100 approximation that misstates the price by
 * 10x/100x on an approval surface (cycle 22).
 */
const ZERO_DECIMAL_CURRENCIES = new Set([
  "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF",
  "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
]);
const THREE_DECIMAL_CURRENCIES = new Set([
  "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND",
]);
export function formatMoney(money: Money): string {
  if (!isMoney(money) || Object.keys(money).length !== 2) {
    const raw = money as { amount_minor?: unknown; currency?: unknown } | null | undefined;
    return `${String(raw?.amount_minor)} ${String(raw?.currency)} (invalid money)`;
  }
  const exponent = ZERO_DECIMAL_CURRENCIES.has(money.currency) ? 0
    : THREE_DECIMAL_CURRENCIES.has(money.currency) ? 3 : 2;
  if (exponent === 0) return `${money.currency} ${money.amount_minor}`;
  const scale = 10 ** exponent;
  const major = Math.floor(money.amount_minor / scale);
  const minor = String(money.amount_minor % scale).padStart(exponent, "0");
  return `${money.currency} ${major}.${minor}`;
}

/**
 * Render a business-supplied string on one approval-text line.
 * Newlines/control characters, bidi overrides, and zero-width
 * characters are escaped visibly: a terms summary must not be able to
 * forge a second "Price: USD 0.00" line, reorder the rendered amount,
 * or hide text from the user (cycle 22, APPROVAL-UX section 1).
 */
export function sanitizeApprovalText(value: unknown): string {
  return String(value ?? "").replace(
    /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g,
    (ch) => `\\u{${ch.codePointAt(0)!.toString(16)}}`,
  );
}

/** Everything an approval surface must render, extracted from a quote. */
export interface ApprovalPreview {
  business: string;
  /** Identity anchor (APPROVAL-UX section 1: display name + domain). */
  businessDomain: string;
  capabilityId: string;
  price: string;
  /** Worst case the user can be charged: the canonical cap, formatted. */
  maxCharge: string;
  termsSummary: string;
  cancellationPolicy: string;
  cancellationDeadline?: string;
  refundPolicy?: string;
  termsUrl?: string;
  expiresAt: string;
  approvalRequirement: string;
  dataRequired: string[];
  /** Exact quote parameters the commitment binds, canonical JSON. */
  parameters: string;
  lineItems: string[];
  paymentTiming: string;
  paymentMethods: string[];
  taxesIncluded?: boolean;
  holdExpiresAt?: string;
  /** The exact hash the user approves; pass it back to approve(). */
  commitmentHash: Hash;
  /** Plain-text rendering for terminals/logs. Never auto-approve from it. */
  text: string;
}

/**
 * Build the approval preview for a (verified) quote: the MCP-inspector
 * lesson applied to consent — one canonical rendering of who (name +
 * domain), what (parameters + line items), price, cap, charge split,
 * terms, cancellation, expiry, and data, so every approval surface
 * shows the same deal the signature binds. Business strings are
 * single-line sanitized. Pure function; approves nothing.
 */
export function approvalPreview(quote: Quote): ApprovalPreview {
  const domain = sanitizeApprovalText(quote.business?.domain ?? "unknown domain");
  const legalName = quote.business?.legal_name
    ? sanitizeApprovalText(quote.business.legal_name) : null;
  const business = legalName ? `${legalName} (${domain})` : domain;
  const dataRequired = (quote.data_required ?? []).map((d) =>
    `${sanitizeApprovalText(d.field)}${d.required ? " (required)" : " (optional)"}` +
    (d.purpose ? `: ${sanitizeApprovalText(d.purpose)}` : ""));
  const parameters = sanitizeApprovalText(canonicalize(quote.parameters ?? {}));
  const lineItems = (quote.line_items ?? []).map((item) =>
    `${sanitizeApprovalText(item.description)} x${item.quantity}: ${formatMoney(item.amount)}`);
  const due = quote.payment.amount_due_on_execute;
  const balance = quote.payment.balance_due_on_fulfillment;
  const lines = [
    `${business} — ${sanitizeApprovalText(quote.capability_id)}`,
    `Parameters: ${parameters}`,
    ...lineItems.map((item) => `Line item: ${item}`),
    `Price: ${formatMoney(quote.price)} (max charge ${formatMoney(quote.payment.amount_cap)})` +
      (quote.taxes_included !== undefined
        ? `; taxes ${quote.taxes_included ? "included" : "not included"}` : ""),
    ...(due || balance
      ? [`Due on execute: ${due ? formatMoney(due) : "not stated"}` +
         `; balance on fulfillment: ${balance ? formatMoney(balance) : "not stated"}`]
      : []),
    `Payment: ${quote.payment.required ? "required" : "not required"}; ` +
      `timing ${sanitizeApprovalText(quote.payment.timing)}; ` +
      `methods ${(quote.payment.methods ?? []).map(sanitizeApprovalText).join(", ")}`,
    `Terms: ${sanitizeApprovalText(quote.terms.summary)}`,
    `Cancellation: ${sanitizeApprovalText(quote.terms.cancellation_policy)}` +
      (quote.terms.cancellation_deadline
        ? ` (deadline ${sanitizeApprovalText(quote.terms.cancellation_deadline)})` : ""),
    ...(quote.terms.refund_policy
      ? [`Refund: ${sanitizeApprovalText(quote.terms.refund_policy)}`] : []),
    ...(quote.terms.terms_url
      ? [`Terms URL: ${sanitizeApprovalText(quote.terms.terms_url)}`] : []),
    ...(quote.hold?.expires_at
      ? [`Hold expires: ${sanitizeApprovalText(quote.hold.expires_at)}`] : []),
    `Expires: ${sanitizeApprovalText(quote.expires_at)}`,
    `Approval required: ${sanitizeApprovalText(quote.approval_requirement)}`,
    `Data shared: ${dataRequired.length ? dataRequired.join("; ") : "none"}`,
    `Commitment hash: ${sanitizeApprovalText(quote.commitment_hash.value)}`,
  ];
  return {
    business,
    businessDomain: domain,
    capabilityId: quote.capability_id,
    price: formatMoney(quote.price),
    maxCharge: formatMoney(quote.payment.amount_cap),
    termsSummary: quote.terms.summary,
    cancellationPolicy: quote.terms.cancellation_policy,
    ...(quote.terms.cancellation_deadline
      ? { cancellationDeadline: quote.terms.cancellation_deadline } : {}),
    ...(quote.terms.refund_policy ? { refundPolicy: quote.terms.refund_policy } : {}),
    ...(quote.terms.terms_url ? { termsUrl: quote.terms.terms_url } : {}),
    expiresAt: quote.expires_at,
    approvalRequirement: quote.approval_requirement,
    dataRequired,
    parameters,
    lineItems,
    paymentTiming: quote.payment.timing,
    paymentMethods: [...(quote.payment.methods ?? [])],
    ...(quote.taxes_included !== undefined ? { taxesIncluded: quote.taxes_included } : {}),
    ...(quote.hold?.expires_at ? { holdExpiresAt: String(quote.hold.expires_at) } : {}),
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
  /**
   * Protocol versions this client may negotiate, highest first
   * (default {@link SUPPORTED_PROTOCOL_VERSIONS}). The negotiated
   * version is the highest entry also present in the business's signed
   * discovery `protocol_versions`; with no mutual entry discover()
   * throws MerchantAgentProtocolVersionError and no further request
   * is made — never a silent downgrade.
   */
  supportedProtocolVersions?: readonly string[];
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
  /** Versions this client may negotiate (see options). */
  readonly supportedProtocolVersions: readonly string[];
  private negotiated: string | null = null;
  private discoveryDoc: Discovery | null = null;
  private discoveryFetchedAt = 0;
  // Approver remembered from approve() so cancel()/dispute() can sign
  // the ownership proof for the same approver: by approval, then by
  // receipt once execute() maps it, plus the most recent approver.
  private readonly approverByApproval = new Map<string, Approver>();
  // Cycle 22: cap + commitment hash remembered from approve() so
  // execute() can refuse an over-cap / wrong-deal receipt even when
  // the caller omits expectedCommitmentHash.
  private readonly approvalTerms = new Map<string, { cap: Money; commitmentHash: Hash }>();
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
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) {
      throw new MerchantAgentProtocolVerificationError("timeoutMs must be a positive finite number");
    }
    this.supportedProtocolVersions = validateVersionList(
      options.supportedProtocolVersions ?? SUPPORTED_PROTOCOL_VERSIONS,
      "supportedProtocolVersions option",
      SUPPORTED_PROTOCOL_VERSIONS,
    );
  }

  /**
   * The protocol version negotiated with this business from its signed
   * discovery `protocol_versions`, or null before discover(). Sent as
   * the Merchant-Agent-Protocol-Protocol-Version header on every
   * post-discovery request and as `protocol_version` in signed bodies.
   */
  get negotiatedProtocolVersion(): string | null {
    return this.negotiated;
  }

  /** Version stamped into signed bodies; discovery has run by then. */
  private bodyVersion(): string {
    return this.negotiated ?? this.supportedProtocolVersions[0];
  }

  /**
   * A signed instance must carry the negotiated version (absent means
   * 0.1, tolerated only when 0.1 is what was negotiated). Anything
   * else is a silent version switch and is refused.
   */
  private checkDocumentVersion(doc: Record<string, unknown>, label: string): void {
    const negotiated = this.negotiated ?? "0.1";
    const present = doc.protocol_version;
    if (present === undefined) {
      if (negotiated !== "0.1") {
        throw new MerchantAgentProtocolVersionError(
          `${label} carries no protocol_version (which means 0.1) but ${negotiated} was negotiated; ` +
          "refusing a silent downgrade",
          ["0.1"],
          [...this.supportedProtocolVersions],
        );
      }
      return;
    }
    if (present !== negotiated) {
      throw new MerchantAgentProtocolVersionError(
        `${label} protocol_version ${JSON.stringify(present)} does not match the negotiated ` +
        `version ${negotiated}; refusing rather than guessing its semantics ` +
        "(merchant-agent-protocol.validation.unsupported_version)",
        [String(present)],
        [...this.supportedProtocolVersions],
      );
    }
  }

  /** Fetch and verify the signed discovery document. Cached after first call. */
  async discover(force = false): Promise<Discovery> {
    // Cached discovery is trusted for at most one hour
    // (DISCOVERY-AND-VERIFICATION section 1): a long-lived client must
    // re-fetch so key revocation/rotation propagates.
    if (this.discoveryDoc && !force &&
        Date.now() - this.discoveryFetchedAt < 3600_000) return this.discoveryDoc;
    const doc = (await this.request("GET", `${this.baseUrl}/.well-known/merchant-agent-protocol.json`)) as Discovery;
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
      throw new MerchantAgentProtocolVerificationError("discovery document is not a JSON object");
    }
    // Identity anchor (TRUST-AND-IDENTITY section 1.1): the signed
    // business.domain MUST match the serving host. The signature is
    // self-signed by keys inside the document, so without this check
    // any host could present another business's identity. Loopback
    // development bases are exempt (canonical domain, local host).
    if (!isLoopbackHost(this.base.hostname)) {
      let domain = "";
      try {
        domain = new URL(`https://${String(doc.business?.domain ?? "")}`).hostname
          .toLowerCase().replace(/\.$/, "");
      } catch { /* handled below */ }
      if (!domain || domain !== this.base.hostname.toLowerCase().replace(/\.$/, "")) {
        throw new MerchantAgentProtocolVerificationError(
          `discovery business.domain ${JSON.stringify(doc.business?.domain ?? null)} does not match ` +
          `the serving host ${this.base.hostname} (merchant-agent-protocol.consent.domain_mismatch); refusing to trust its keys or endpoints`,
        );
      }
    }
    // Key pinning: a key_id already pinned for this business must not
    // silently change its public key/algorithm on re-discovery.
    if (this.discoveryDoc) {
      const prior = new Map((this.discoveryDoc.signing_keys ?? [])
        .map((k) => [k.key_id, k]));
      for (const key of doc.signing_keys ?? []) {
        const old = prior.get(key.key_id);
        if (old && (old.public_key !== key.public_key || old.algorithm !== key.algorithm)) {
          throw new MerchantAgentProtocolVerificationError(
            `signing key ${key.key_id} changed its public key/algorithm on re-discovery; refusing an unannounced key substitution`,
          );
        }
      }
    }
    const key = this.keyFor(doc, doc as unknown as Record<string, unknown>, "discovery");
    if (!verifyWithSigningKey(doc as unknown as Record<string, unknown>, key)) {
      throw new MerchantAgentProtocolVerificationError("discovery document signature does not verify");
    }
    // Version negotiation (cycle 21): read protocol_versions from the
    // signature-verified document and select the highest mutual
    // version before any further request. No mutual version throws
    // MerchantAgentProtocolVersionError here — the client never
    // silently downgrades to a version the business did not declare,
    // and a re-discovery that would change the negotiated version
    // mid-session is refused the same way (start a new client).
    const negotiated = negotiateProtocolVersion(doc, this.supportedProtocolVersions);
    if (this.negotiated !== null && negotiated !== this.negotiated) {
      throw new MerchantAgentProtocolVersionError(
        `discovery now negotiates protocol version ${negotiated}, but this client already ` +
        `negotiated ${this.negotiated} with this business; refusing a mid-session version ` +
        "switch — create a new client to renegotiate",
        [...doc.protocol_versions],
        [...this.supportedProtocolVersions],
      );
    }
    this.negotiated = negotiated;
    if (!doc.endpoints?.capabilities || !doc.endpoints?.actions) {
      throw new MerchantAgentProtocolVerificationError("discovery document does not declare endpoints.capabilities and endpoints.actions");
    }
    // Endpoint-origin containment, checked at discovery time: even a
    // validly signed discovery must not steer this client (or its bearer
    // token) to a cross-origin or http-downgrade endpoint.
    this.resolveEndpoint(doc.endpoints.capabilities);
    this.resolveEndpoint(doc.endpoints.actions);
    this.discoveryDoc = doc;
    this.discoveryFetchedAt = Date.now();
    return doc;
  }

  /** List the business's typed capabilities. */
  async capabilities(): Promise<Capability[]> {
    const discovery = await this.discover();
    const url = this.resolveEndpoint(discovery.endpoints.capabilities);
    const body = (await this.request("GET", url)) as { capabilities: Capability[] };
    if (!body || typeof body !== "object" || !Array.isArray(body.capabilities)) {
      throw new MerchantAgentProtocolVerificationError("capabilities response does not carry a capabilities array");
    }
    const caps = body.capabilities;
    if (caps.some((c) => !c || typeof c !== "object" || Array.isArray(c) ||
        typeof c.capability_id !== "string")) {
      throw new MerchantAgentProtocolVerificationError("capabilities response carries a malformed capability entry");
    }
    if (new Set(caps.map((c) => c.capability_id)).size !== caps.length) {
      throw new MerchantAgentProtocolVerificationError("capabilities response lists a capability_id more than once");
    }
    const listedCaps = discovery.capabilities ?? [];
    if (new Set(listedCaps.map((c) => c.capability_id)).size !== listedCaps.length) {
      throw new MerchantAgentProtocolVerificationError("signed discovery lists a capability_id more than once");
    }
    // Served capabilities outside the signed list have unsigned
    // semantics: never present them as transactable.
    if (listedCaps.length) {
      const listedIds = new Set(listedCaps.map((c) => c.capability_id));
      const extra = caps.find((c) => !listedIds.has(c.capability_id));
      if (extra) throw new MerchantAgentProtocolVerificationError(
        `capabilities endpoint serves ${extra.capability_id}, which signed discovery does not list; refusing unsigned capability semantics`);
    }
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
      protocol_version: this.bodyVersion(),
      ...signedRequest,
    })) as Quote;
    await this.verifyQuote(quote);
    if (quote.capability_id !== capabilityId) {
      throw new MerchantAgentProtocolVerificationError(
        `quote capability_id ${String(quote.capability_id)} does not match the requested ${capabilityId}`);
    }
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
    // Consent/approver validation (cycle 22): the SDK signs what the
    // caller asserts, so it must not sign over-collection, a delegate
    // claim with no mandate, a downgraded approval method for a
    // strong-approval quote, or a signer naming another key.
    const approver = options.approver as Approver | undefined;
    if (!approver || typeof approver.pseudonymous_id !== "string" ||
        !approver.pseudonymous_id || typeof approver.platform !== "string" ||
        !approver.platform || !["user", "delegate"].includes(approver.type)) {
      throw new MerchantAgentProtocolVerificationError(
        "approve() requires approver {type, pseudonymous_id, platform}");
    }
    const approvalMethod = options.approvalMethod ?? "explicit_confirmation";
    if (!["explicit_confirmation", "biometric", "passkey", "delegated_mandate"].includes(approvalMethod)) {
      throw new MerchantAgentProtocolVerificationError(
        `approvalMethod ${String(approvalMethod)} is not recognized`);
    }
    if ((approvalMethod === "delegated_mandate" || approver.type === "delegate") &&
        !options.mandate) {
      throw new MerchantAgentProtocolVerificationError(
        "delegate/delegated_mandate approval requires a mandate; refusing to sign an unbacked delegation");
    }
    if (quote.approval_requirement === "strong_approval" &&
        !["biometric", "passkey"].includes(approvalMethod)) {
      throw new MerchantAgentProtocolVerificationError(
        "quote requires strong_approval (biometric/passkey); refusing a silent downgrade to explicit_confirmation");
    }
    if (options.signer && options.signer.key_id !== undefined &&
        options.signer.key_id !== this.agentKey.key_id) {
      throw new MerchantAgentProtocolVerificationError(
        "signer.key_id must be this client's agent key; refusing to sign under another key's identity");
    }
    if (options.dataFieldsConsented !== undefined) {
      const declared = new Set((quote.data_required ?? []).map((d) => d.field));
      declared.add("user.pseudonymous_id");
      if (!Array.isArray(options.dataFieldsConsented) ||
          options.dataFieldsConsented.some((f) => typeof f !== "string" || !declared.has(f)) ||
          new Set(options.dataFieldsConsented).size !== options.dataFieldsConsented.length) {
        throw new MerchantAgentProtocolVerificationError(
          "dataFieldsConsented must list each consented field once and only fields the quote declares in data_required; refusing over-collection");
      }
    }
    let paymentAuthorization: PaymentAuthorization | undefined;
    if (options.paymentAuthorization) {
      const supplied = options.paymentAuthorization;
      const PAYMENT_AUTH_FIELDS = new Set([
        "authorization_id", "method", "provider", "token_reference", "status",
        "grant_id", "amount_cap", "quote_id", "business", "payer", "purpose",
        "valid_until", "commitment_hash", "mandate_ref",
      ]);
      if (Object.keys(supplied).some((k) => !PAYMENT_AUTH_FIELDS.has(k)) ||
          typeof supplied.authorization_id !== "string" || !supplied.authorization_id ||
          typeof supplied.token_reference !== "string" || !supplied.token_reference ||
          /^[0-9 -]{13,25}$/.test(supplied.token_reference) ||
          supplied.status !== "authorized" ||
          !quote.payment.methods.includes(supplied.method) ||
          (supplied.provider !== undefined && typeof supplied.provider !== "string")) {
        throw new MerchantAgentProtocolVerificationError(
          "payment authorization must be an authorized token reference (never a raw credential) by a method the quote offers, with no unknown fields");
      }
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
      // Cycle 22: never sign a voided/captured authorization, a rail
      // the quote never offered, a PAN-shaped token, or an
      // authorization with no id (single-use cannot be enforced).
      if ((supplied.status !== undefined && supplied.status !== "authorized") ||
          (supplied.method !== undefined &&
            !(quote.payment.methods ?? []).includes(supplied.method)) ||
          typeof supplied.authorization_id !== "string" || !supplied.authorization_id ||
          typeof supplied.token_reference !== "string" || !supplied.token_reference ||
          /^[0-9][0-9 -]{11,}[0-9]$/.test(supplied.token_reference)) {
        throw new MerchantAgentProtocolVerificationError(
          "payment authorization must claim authorized status, use a quote-offered method, " +
          "carry an authorization_id, and use an opaque token_reference (never a raw credential)");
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
        protocol_version: this.bodyVersion(),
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
        approval_method: approvalMethod,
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
    this.approvalTerms.set(approval.approval_id,
      { cap: { ...cap }, commitmentHash: { ...quote.commitment_hash } });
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
    const idempotencyKey = options.idempotencyKey ?? `exec_${randomUUID()}`;
    // Cycle 21: sign the execute owner proof when the approver is known
    // (required under authenticated reads; ignored otherwise). A fresh
    // nonce per call keeps idempotent replay working.
    const receipt = (await this.request("POST", `${actions}/execute`, {
      quote_id: options.quoteId,
      approval_id: options.approvalId,
      idempotency_key: idempotencyKey,
    }, this.executeHeaders(options.quoteId, options.approvalId, idempotencyKey))) as Receipt;
    const terms = this.approvalTerms.get(options.approvalId);
    await this.verifyReceipt(receipt,
      options.expectedCommitmentHash ?? terms?.commitmentHash);
    // Cycle 22: a signed receipt for a different quote/approval, a
    // non-completed status, or a charge above the approved cap is
    // not a successful execute, however valid its signature.
    if (receipt.quote_id !== options.quoteId || receipt.approval_id !== options.approvalId ||
        receipt.status !== "completed" || !isMoney(receipt.amount_charged) ||
        (terms && (receipt.amount_charged.currency !== terms.cap.currency ||
          receipt.amount_charged.amount_minor > terms.cap.amount_minor))) {
      throw new MerchantAgentProtocolVerificationError(
        "execute receipt does not match the approved quote/approval/cap or is not completed");
    }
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
    if (receipt.receipt_id !== receiptId) {
      throw new MerchantAgentProtocolVerificationError(
        "receipt response does not match the requested receipt_id");
    }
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
    if (!status || typeof status !== "object" || Array.isArray(status) ||
        (status.receipt_id !== undefined && status.receipt_id !== receiptId) ||
        (status.lifecycle_events !== undefined && !Array.isArray(status.lifecycle_events))) {
      throw new MerchantAgentProtocolVerificationError(
        "status response is malformed or for a different receipt");
    }
    for (const event of status.lifecycle_events ?? []) {
      if (!event || typeof event !== "object" || Array.isArray(event)) {
        throw new MerchantAgentProtocolVerificationError("lifecycle event is not an object");
      }
      const subject = (event as { subject?: { receipt_id?: string; business?: { domain?: string } } }).subject;
      if ((subject?.receipt_id !== undefined && subject.receipt_id !== receiptId) ||
          (subject?.business?.domain !== undefined &&
            subject.business.domain !== discovery.business?.domain)) {
        throw new MerchantAgentProtocolVerificationError(
          `lifecycle event ${event.event_type} subject does not match this receipt/business`);
      }
      const { signature: _sig, event_hash: eventHash, ...eventUnsigned } =
        event as unknown as Record<string, unknown>;
      if (!hashesEqual(eventHash, sha256Hash(eventUnsigned))) {
        throw new MerchantAgentProtocolVerificationError(
          `lifecycle event ${event.event_type} event_hash does not recompute`);
      }
      if (!event.signature) {
        throw new MerchantAgentProtocolVerificationError(
          `lifecycle event ${event.event_type} is unsigned; event signature is required`,
        );
      }
      const doc = event as unknown as Record<string, unknown>;
      this.checkDocumentVersion(doc, `lifecycle event ${event.event_type}`);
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
    // Cycle 22: returning the original (completed) receipt, or any
    // signed receipt that is not a cancellation naming what it
    // cancels, must not read as "cancelled/refunded".
    const cancels = (receipt.outcome?.details as Record<string, unknown> | undefined)
      ?.cancels_receipt_id;
    if (receipt.status !== "cancelled" || typeof cancels !== "string" || !cancels ||
        !isMoney(receipt.amount_charged)) {
      throw new MerchantAgentProtocolVerificationError(
        "cancel response is not a signed cancellation receipt");
    }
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
        protocol_version: this.bodyVersion(),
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
    if (!quote || typeof quote !== "object" || Array.isArray(quote)) {
      throw new MerchantAgentProtocolVerificationError("quote is not a JSON object");
    }
    const discovery = await this.discover();
    const key = this.keyFor(discovery, quote as unknown as Record<string, unknown>, "quote");
    if (!verifyWithSigningKey(quote as unknown as Record<string, unknown>, key)) {
      throw new MerchantAgentProtocolVerificationError("quote signature does not verify");
    }
    if (!hashesEqual(quote.commitment_hash, commitmentHash(quote as unknown as Record<string, unknown>))) {
      throw new MerchantAgentProtocolVerificationError("quote commitment_hash does not match the quote contents");
    }
    const issuedMs = Date.parse(quote.issued_at);
    const expiresMs = Date.parse(quote.expires_at);
    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) ||
        expiresMs <= issuedMs || expiresMs < Date.now()) {
      throw new MerchantAgentProtocolVerificationError(
        `quote ${quote.quote_id} has invalid or expired issued_at/expires_at (${quote.issued_at} / ${quote.expires_at})`);
    }
    if (quote.business?.domain !== discovery.business?.domain) {
      throw new MerchantAgentProtocolVerificationError(
        `quote business.domain ${String(quote.business?.domain)} does not match signed discovery ` +
        `${String(discovery.business?.domain)}; refusing a payee substitution`);
    }
    const violation = quoteTermsViolation(quote);
    if (violation) throw new MerchantAgentProtocolVerificationError(violation);
    this.checkDocumentVersion(quote as unknown as Record<string, unknown>, "quote");
    const listedCaps = discovery.capabilities ?? [];
    const listed = listedCaps.find((c) => c.capability_id === quote.capability_id);
    if (listedCaps.length && !listed) {
      throw new MerchantAgentProtocolVerificationError(
        `quote capability ${String(quote.capability_id)} is not in signed discovery; refusing unsigned capability semantics`);
    }
    if (listed && (!hashesEqual(quote.capability_hash, listed.capability_hash) ||
        quote.capability_version !== listed.version))
      throw new MerchantAgentProtocolVerificationError(
        "quote capability_hash/version does not match signed discovery; capability semantics changed since discovery");
  }

  private executeHeaders(quoteId: string, approvalId: string, idempotencyKey: string): Record<string,string> {
    const approver = this.approverByApproval.get(approvalId) ?? this.lastApprover;
    if (!approver) return {};
    const nonce = `nonce-${randomUUID()}`;
    const requested_at = new Date().toISOString();
    const signed = sign({ action: "execute", quote_id: quoteId, approval_id: approvalId,
      idempotency_key: idempotencyKey,
      requester: { type: approver.type ?? "user", pseudonymous_id: approver.pseudonymous_id, platform: approver.platform },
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
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) ||
        typeof receipt.receipt_id !== "string" || !receipt.receipt_id) {
      throw new MerchantAgentProtocolVerificationError("receipt is not a JSON object with a receipt_id");
    }
    const discovery = await this.discover();
    if (receipt.business?.domain !== discovery.business?.domain) {
      throw new MerchantAgentProtocolVerificationError(
        `receipt business.domain ${String(receipt.business?.domain)} does not match signed discovery`);
    }
    if (receipt.amount_charged !== undefined &&
        (unknownFields(receipt.amount_charged, MONEY_FIELDS).length ||
         !isMoney(receipt.amount_charged))) {
      throw new MerchantAgentProtocolVerificationError(
        "receipt amount_charged is not valid closed money");
    }
    this.checkDocumentVersion(receipt as unknown as Record<string, unknown>, "receipt");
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
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
      throw new MerchantAgentProtocolVerificationError(`${kind} document is not a JSON object`);
    }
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
    // The negotiated version header is authoritative: a caller-supplied
    // header of the same name (any casing) must not override it, or the
    // wire version could silently differ from the negotiated one. The
    // discovery fetch itself carries no version header — negotiation
    // reads the signed discovery document first (TRANSPORT-BINDING §3).
    const callerHeaders = Object.fromEntries(
      Object.entries({ ...this.headers })
        .filter(([name]) => {
          const lower = name.toLowerCase();
          return lower !== PROTOCOL_VERSION_HEADER.toLowerCase() &&
            lower !== "content-type" &&
            !lower.startsWith("merchant-agent-protocol-read-") &&
            !(this.bearerToken && lower === "authorization");
        }),
    );
    const res = await this.fetchFn(url, {
      method,
      redirect: "error",
      headers: {
        "content-type": "application/json",
        ...(this.bearerToken ? { authorization: `Bearer ${this.bearerToken}` } : {}),
        ...callerHeaders,
        ...extraHeaders,
        ...(this.negotiated ? { [PROTOCOL_VERSION_HEADER]: this.negotiated } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    // A present response version header that differs from the
    // negotiated version is a silent downgrade/switch: refuse the
    // document. An absent header is tolerated in Draft 0.1 (servers
    // MUST send it; TRANSPORT-BINDING §3) so pre-cycle-21 peers that
    // omit it still work at the negotiated 0.1.
    const echoedVersion = res.headers.get(PROTOCOL_VERSION_HEADER);
    if (this.negotiated && echoedVersion !== null && echoedVersion !== this.negotiated) {
      throw new MerchantAgentProtocolVersionError(
        `business answered ${method} ${url} with ${PROTOCOL_VERSION_HEADER}: ${echoedVersion}, ` +
        `but ${this.negotiated} was negotiated; refusing a silent version switch`,
        [echoedVersion],
        [...this.supportedProtocolVersions],
      );
    }
    // Bounded response body (1 MiB, as the validator): a business must
    // not be able to exhaust client memory with an unbounded document.
    const MAX_RESPONSE_BYTES = 1024 * 1024;
    let text: string;
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > MAX_RESPONSE_BYTES) {
          await reader.cancel().catch(() => undefined);
          throw new MerchantAgentProtocolVerificationError(
            `business response from ${url} exceeds ${MAX_RESPONSE_BYTES} bytes; refusing the document`);
        }
        chunks.push(value);
      }
      try {
        text = new TextDecoder("utf-8", { fatal: true })
          .decode(Buffer.concat(chunks.map((c) => Buffer.from(c))));
      } catch {
        throw new MerchantAgentProtocolVerificationError(
          `business response from ${url} is not valid UTF-8; refusing the document`);
      }
    } else {
      text = await res.text();
      if (text.length > MAX_RESPONSE_BYTES) {
        throw new MerchantAgentProtocolVerificationError(
          `business response from ${url} exceeds ${MAX_RESPONSE_BYTES} bytes; refusing the document`);
      }
    }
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
    if (!json || typeof json !== "object" || Array.isArray(json)) {
      throw new MerchantAgentProtocolVerificationError(
        `business response from ${url} is not a JSON object; refusing the document`);
    }
    return json;
  }
}
