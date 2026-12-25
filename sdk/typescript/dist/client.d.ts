import type { KeyPair } from "./crypto.js";
import type { Approval, Approver, BusinessRef, Capability, Discovery, Hash, Money, PaymentPurpose, Quote, Receipt, SigningKey, Status } from "./types.js";
/** Protocol versions this SDK speaks, highest first. Draft 0.1 only. */
export declare const SUPPORTED_PROTOCOL_VERSIONS: readonly string[];
/** Version-negotiation header (spec/TRANSPORT-BINDING.md §3). */
export declare const PROTOCOL_VERSION_HEADER = "Merchant-Agent-Protocol-Protocol-Version";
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
export declare function negotiateProtocolVersion(business: {
    protocol_versions?: unknown;
    merchant_agent_protocol_version?: unknown;
} | readonly string[], supported?: readonly string[]): string;
/**
 * Which class of signed business document is being verified.
 * "discovery" and "quote" are live documents; "receipt" and "lifecycle"
 * are archival documents that may legitimately outlive the key that
 * signed them (dispute windows run past key rotation).
 */
export type SignedDocumentKind = "discovery" | "quote" | "receipt" | "lifecycle";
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
export declare function keyPolicyViolation(key: SigningKey, signedAt: string | undefined, kind: SignedDocumentKind): string | null;
/** Boolean form of {@link keyPolicyViolation}. */
export declare function isKeyUsableForDocument(key: SigningKey, signedAt: string | undefined, kind: SignedDocumentKind): boolean;
/** Exact money equality: same minor units and same currency. */
export declare function moneyEqual(a: Money | undefined, b: Money | undefined): boolean;
/**
 * Payment purpose for a quote: "deposit" for a deposit plan
 * (parameters.payment_plan "deposit" or payment.timing
 * "deposit_then_balance"), otherwise "full_payment".
 */
export declare function paymentPurposeForQuote(quote: Quote): PaymentPurpose;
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
export declare function quoteTermsViolation(quote: Quote): string | null;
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
    subscriber: {
        pseudonymous_id: string;
        platform: string;
    };
    expires_at?: string;
    subscription_secret?: string;
    subject_filter?: {
        receipt_ids: string[];
    };
    grant_id?: string;
}
export declare function buildSubscriptionRequest(input: SubscriptionRequestInput, agentKey: KeyPair): Record<string, unknown>;
export interface GrantRequestInput {
    grantor: {
        pseudonymous_id: string;
        platform: string;
    };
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
export declare function buildGrantRequest(input: GrantRequestInput, agentKey: KeyPair): Record<string, unknown>;
export declare function formatMoney(money: Money): string;
/**
 * Render a business-supplied string on one approval-text line.
 * Newlines/control characters, bidi overrides, and zero-width
 * characters are escaped visibly: a terms summary must not be able to
 * forge a second "Price: USD 0.00" line, reorder the rendered amount,
 * or hide text from the user (cycle 22, APPROVAL-UX section 1).
 */
export declare function sanitizeApprovalText(value: unknown): string;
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
export declare function approvalPreview(quote: Quote): ApprovalPreview;
/**
 * Simulated payment authorization for demos/tests ONLY (Draft 0.1 has
 * no live rails). Fills the token-reference fields approve() needs so
 * a quickstart is not blocked on inventing wallet plumbing; the
 * binding fields are still filled/verified by approve() from the
 * quote. Never use with a real business expecting real payment.
 */
export declare function simulatedPaymentAuthorization(): PaymentAuthorizationInput;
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
export interface PaymentAuthorizationInput {
    authorization_id: string;
    method: string;
    provider?: string;
    /** Token reference only. Raw credentials must never appear here. */
    token_reference: string;
    status: string;
    grant_id?: string;
    amount_cap?: Money;
    quote_id?: string;
    business?: BusinessRef;
    payer?: {
        pseudonymous_id: string;
        platform: string;
        [key: string]: unknown;
    };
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
export declare class MerchantAgentProtocolClient {
    readonly baseUrl: string;
    readonly agentKey: KeyPair;
    private readonly base;
    private readonly bearerToken?;
    private readonly headers;
    private readonly fetchFn;
    private readonly timeoutMs;
    /** Versions this client may negotiate (see options). */
    readonly supportedProtocolVersions: readonly string[];
    private negotiated;
    private discoveryDoc;
    private discoveryFetchedAt;
    private readonly approverByApproval;
    private readonly approvalTerms;
    private readonly approverByReceipt;
    private lastApprover;
    private readonly receiptActionBodies;
    constructor(options: MerchantAgentProtocolClientOptions);
    /**
     * The protocol version negotiated with this business from its signed
     * discovery `protocol_versions`, or null before discover(). Sent as
     * the Merchant-Agent-Protocol-Protocol-Version header on every
     * post-discovery request and as `protocol_version` in signed bodies.
     */
    get negotiatedProtocolVersion(): string | null;
    /** Version stamped into signed bodies; discovery has run by then. */
    private bodyVersion;
    /**
     * A signed instance must carry the negotiated version (absent means
     * 0.1, tolerated only when 0.1 is what was negotiated). Anything
     * else is a silent version switch and is refused.
     */
    private checkDocumentVersion;
    /** Fetch and verify the signed discovery document. Cached after first call. */
    discover(force?: boolean): Promise<Discovery>;
    /** List the business's typed capabilities. */
    capabilities(): Promise<Capability[]>;
    /**
     * Request a binding quote. The returned quote's signature and
     * commitment_hash are verified locally before it is handed back;
     * an expired or unverifiable quote throws MerchantAgentProtocolVerificationError.
     */
    quote(capabilityId: string, parameters: Record<string, unknown>): Promise<Quote>;
    /**
     * Record the user's approval of one exact commitment hash. The caller
     * must pass the hash the user actually approved (see ApproveOptions);
     * the SDK re-verifies the quote and refuses on any mismatch.
     */
    approve(options: ApproveOptions): Promise<Approval>;
    /**
     * Execute an approved quote. Idempotent: retrying with the same
     * idempotency key returns the original receipt. The receipt signature
     * (and commitment hash, if expectedCommitmentHash is given) is verified.
     */
    execute(options: ExecuteOptions): Promise<Receipt>;
    /** Fetch a signed receipt by ID, verifying its signature. */
    receipt(receiptId: string): Promise<Receipt>;
    /**
     * Follow-up status and lifecycle events for a receipt. Every event
     * signature is REQUIRED (EVENTS-AND-LIFECYCLE.md §2) and verified
     * under the archival key policy (retiring/retired/revoked keys may
     * verify events signed before their valid_until/revoked_at); an
     * unsigned event is rejected, never passed through unverified.
     */
    status(receiptId: string): Promise<Status>;
    /**
     * Cancel by receipt ID with a signed ownership proof (same agent key
     * and approver as the approval). The approver is taken from
     * approve()/execute() when this client recorded it; otherwise pass
     * `approver` explicitly. Idempotent; returns the signed
     * cancellation receipt.
     */
    cancel(receiptId: string, idempotencyKey?: string, approver?: Approver, reason?: string): Promise<Receipt>;
    /**
     * Open a dispute by receipt ID with a signed ownership proof (same
     * agent key and approver as the approval; see cancel()). Returns
     * the business's dispute response (evidence bundle) unverified
     * beyond transport — verify its signed contents before relying on
     * them.
     */
    dispute(receiptId: string, idempotencyKey?: string, approver?: Approver, reason?: string, description?: string): Promise<Record<string, unknown>>;
    /**
     * Build (and cache for byte-identical idempotent replay) the signed
     * cancel/dispute ownership body. Approver resolution: explicit
     * argument, then the approver stored for this receipt/approval,
     * then the most recent approver from approve(); with none of those
     * there is no ownership proof to sign, so this throws.
     */
    private receiptActionBody;
    /** Verify a quote's signature, commitment hash, and expiry. Throws on failure. */
    verifyQuote(quote: Quote): Promise<void>;
    private executeHeaders;
    private readHeaders;
    private verifyReceipt;
    /**
     * Published business key matching a document's signature key_id,
     * checked against the key-status policy for the document kind
     * (live kinds require an active key; see keyPolicyViolation).
     * Duplicate key_id entries are rejected: which entry's status
     * applies would otherwise be ambiguous.
     */
    private keyFor;
    private actionsBase;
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
    private resolveEndpoint;
    private request;
}
