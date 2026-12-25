export type JsonValue = null | boolean | number | string | JsonValue[] | {
    [key: string]: JsonValue;
};
/** Signing algorithms (spec/CANONICALIZATION.md §2.1). Ed25519 is REQUIRED to verify and RECOMMENDED to sign; ES256/RS256 are OPTIONAL to sign and MUST be verified or refused, never ignored. */
export type SigningAlgorithm = "Ed25519" | "ES256" | "RS256";
export interface Signature {
    algorithm: SigningAlgorithm;
    key_id: string;
    /** base64url-encoded signature over the canonical unsigned document. */
    value: string;
    signed_at: string;
}
export interface Hash {
    algorithm: "sha-256";
    /** Lowercase hex digest. */
    value: string;
}
export interface Money {
    /** Integer minor units (e.g. cents). Never a float. */
    amount_minor: number;
    currency: string;
}
export type SigningKeyStatus = "pending" | "active" | "retiring" | "retired" | "revoked";
export type RevocationReason = "compromise" | "loss" | "superseded" | "cessation";
export interface SigningKey {
    key_id: string;
    algorithm: SigningAlgorithm;
    /**
     * Published public key (spec/CANONICALIZATION.md §2.1), strict
     * unpadded base64url: Ed25519 = 32 raw bytes (JWK `x`);
     * ES256/RS256 = DER SubjectPublicKeyInfo.
     */
    public_key: string;
    use?: "discovery" | "quote" | "receipt" | "event";
    /**
     * Key lifecycle (see isKeyUsableForDocument in client.ts):
     * pending never verifies; active verifies live + archival documents;
     * retiring/retired verify archival documents signed at/before
     * valid_until; revoked verifies archival documents signed strictly
     * before revoked_at.
     */
    status: SigningKeyStatus;
    valid_from?: string;
    valid_until?: string;
    /** When the key was revoked; required for a revoked key to verify anything. */
    revoked_at?: string;
    revocation_reason?: RevocationReason;
}
export interface BusinessRef {
    domain: string;
    legal_name: string;
    display_name?: string;
    service_areas?: string[];
    [key: string]: unknown;
}
export interface DataField {
    field: string;
    purpose: string;
    required: boolean;
    retention_days?: number;
    [key: string]: unknown;
}
export interface LineItem {
    description: string;
    quantity: number;
    unit_amount: Money;
    amount: Money;
    [key: string]: unknown;
}
export type ConformanceLevel = "L1" | "L2" | "L3" | "L4";
/** Canonical attestation tier (TRUST-AND-IDENTITY.md §2), assessed by the
 * PA/registry from evidence — never self-declared in discovery. The L
 * namespace is conformance only; the T namespace is attestation only. */
export type AttestationTier = "T0" | "T1" | "T2" | "T3" | "T4";
export type ActionType = "search" | "quote" | "reserve" | "order" | "pay" | "modify" | "cancel" | "support" | "subscribe" | "claim" | "return";
export type ApprovalRequirement = "none" | "user_approval" | "strong_approval";
export interface Discovery {
    /** Preferred/default version; must be a member of protocol_versions. */
    merchant_agent_protocol_version: string;
    /** Every version the business speaks; negotiation selects the highest mutual entry. */
    protocol_versions: string[];
    /** Deployment environment (additive in 0.1). "test" = sandbox: no real
     * bookings/charges, sandbox tokens accepted, validator mutating probes
     * allowed. "production" or absent = not test: mutating probes refused
     * without an explicit operator override. Only trust "test" from a
     * signature-verified discovery document. */
    environment?: "test" | "production";
    business: BusinessRef;
    signing_keys: SigningKey[];
    endpoints: {
        capabilities: string;
        actions: string;
        [key: string]: string;
    };
    capabilities?: Array<{
        capability_id: string;
        version: string;
        capability_hash: Hash;
    }>;
    supported_action_types: ActionType[];
    vertical_profiles?: string[];
    conformance_level: ConformanceLevel;
    policies: Record<string, unknown>;
    verification_claims?: Array<Record<string, unknown>>;
    human_fallback: {
        url: string;
        support_email?: string;
        [key: string]: unknown;
    };
    updated_at: string;
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface Capability {
    capability_id: string;
    version: string;
    action_type: ActionType;
    title: string;
    description?: string;
    business: BusinessRef;
    input_schema: Record<string, unknown>;
    output_schema: Record<string, unknown>;
    pricing: Record<string, unknown>;
    commitment: Record<string, unknown>;
    approval_requirement: ApprovalRequirement;
    capability_hash?: Hash;
    data_required: DataField[];
    idempotency: {
        required: boolean;
        key_ttl_seconds?: number;
        [key: string]: unknown;
    };
    rate_limits?: Record<string, unknown>;
    sla?: Record<string, unknown>;
    error_codes?: string[];
    vertical_profiles?: string[];
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface Quote {
    protocol_version?: string;
    quote_id: string;
    capability_version?: string;
    capability_hash?: Hash;
    capability_id: string;
    business: BusinessRef;
    status: "quoted" | "expired" | "superseded" | "withdrawn";
    issued_at: string;
    expires_at: string;
    parameters: Record<string, unknown>;
    price: Money;
    line_items: LineItem[];
    taxes_included?: boolean;
    commitment_hash: Hash;
    terms: {
        summary: string;
        cancellation_policy: string;
        cancellation_deadline?: string;
        refund_policy?: string;
        terms_url?: string;
        [key: string]: unknown;
    };
    hold?: Record<string, unknown>;
    data_required: DataField[];
    payment: {
        required: boolean;
        methods: string[];
        /**
         * Canonical cap (cycle-2 cap-equality rule): approval
         * scope.max_amount and payment_authorization.amount_cap must each
         * exactly equal this amount (same minor units and currency).
         */
        amount_cap: Money;
        timing: "on_execute" | "on_fulfillment" | "deposit_then_balance";
        /** Core charge split (cycle 18); legs together never exceed amount_cap. */
        amount_due_on_execute?: Money;
        balance_due_on_fulfillment?: Money;
        [key: string]: unknown;
    };
    approval_requirement: ApprovalRequirement;
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface Approver {
    type: string;
    /** Pairwise pseudonymous ID. Never raw user identity by default. */
    pseudonymous_id: string;
    platform: string;
    [key: string]: unknown;
}
export type PaymentPurpose = "full_payment" | "deposit" | "hold" | "no_show_fee" | "subscription";
export interface PaymentAuthorization {
    authorization_id: string;
    /** Quote this authorization pays for; must equal the approval quote_id. */
    quote_id: string;
    /** Payee; must equal approval.business / quote.business. */
    business: BusinessRef;
    /** Payer; must match the approver's pseudonymous_id/platform. */
    payer: {
        pseudonymous_id: string;
        platform: string;
        [key: string]: unknown;
    };
    /**
     * "deposit" when the quote is a deposit plan
     * (parameters.payment_plan "deposit" or payment.timing
     * "deposit_then_balance"), otherwise "full_payment".
     */
    purpose: PaymentPurpose;
    /** Authorization expiry; the SDK sets it to the quote's expires_at. */
    valid_until: string;
    method: string;
    provider?: string;
    /** Token reference only. Raw credentials must never appear here. */
    token_reference: string;
    /** Must exactly equal quote.payment.amount_cap and scope.max_amount. */
    amount_cap: Money;
    commitment_hash: Hash;
    status: string;
    /** Standing grant this authorization is made under, if any. */
    grant_id?: string;
    [key: string]: unknown;
}
/** Scoped, expiring, revocable standing consent (schemas/grant.schema.json). */
export interface Grant {
    grant_id: string;
    status: "active" | "revoked" | "expired";
    grantor: {
        pseudonymous_id: string;
        platform: string;
        [key: string]: unknown;
    };
    business: BusinessRef;
    scopes: string[];
    capability_ids: string[];
    data_fields: string[];
    spending_cap: Money | null;
    purpose: string;
    issued_at: string;
    expires_at: string;
    revoked_at: string | null;
    revocation_reason: string | null;
    agent_key_id: string;
    usage: {
        spent_minor: number;
        reserved_minor: number;
        remaining_minor: number | null;
        currency: string | null;
        [key: string]: unknown;
    };
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
/** Signer authority binding (TRUST-AND-IDENTITY.md §4.4). */
export interface SignerAuthority {
    authority: "self_asserted" | "platform_cimd" | "web_bot_auth";
    platform_domain: string;
    client_id?: string;
    key_id: string;
    /** Same three algorithms as business/agent keys (CANONICALIZATION §2.1). */
    algorithm: SigningAlgorithm;
    public_key?: string;
    [key: string]: unknown;
}
/** Principal-signed mandate/delegation (APPROVAL-UX.md §§5-6). */
export interface Mandate {
    mandate_id: string;
    kind: "standing_mandate" | "delegation";
    principal: {
        pseudonymous_id: string;
        platform: string;
        [key: string]: unknown;
    };
    delegate?: {
        pseudonymous_id: string;
        platform: string;
        relationship: string;
        [key: string]: unknown;
    };
    scope: {
        capability_ids: string[];
        business_domains: string[];
        max_amount: Money;
        data_fields: string[];
        conditions?: {
            free_cancellation_required?: boolean;
            no_recurrence?: boolean;
        };
        [key: string]: unknown;
    };
    valid_from: string;
    valid_until: string;
    sub_delegation_allowed: false;
    principal_signing_key: SigningKey;
    principal_signature: Signature;
    mandate_hash: Hash;
    [key: string]: unknown;
}
export interface Approval {
    protocol_version?: string;
    approval_id: string;
    quote_id: string;
    capability_id: string;
    /** Business this approval is for; must equal quote.business. */
    business: BusinessRef;
    /** Standing grant this approval is made under, if any. */
    grant_id?: string;
    commitment_hash: Hash;
    approver: Approver;
    approved_at: string;
    expires_at: string;
    single_use: true;
    nonce: string;
    scope: {
        max_amount: Money;
        data_fields_consented: string[];
        purpose?: string;
        [key: string]: unknown;
    };
    approval_method: "explicit_confirmation" | "biometric" | "passkey" | "delegated_mandate";
    signer?: SignerAuthority;
    mandate?: Mandate;
    payment_authorization?: PaymentAuthorization;
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface Receipt {
    protocol_version?: string;
    receipt_id: string;
    quote_id: string;
    approval_id: string;
    capability_id: string;
    business: BusinessRef;
    commitment_hash: Hash;
    status: "completed" | "partially_completed" | "failed" | "cancelled" | "refunded";
    executed_at: string;
    idempotency_key: string;
    outcome: {
        summary: string;
        details?: Record<string, unknown>;
        [key: string]: unknown;
    };
    amount_charged: Money;
    line_items?: LineItem[];
    references?: Record<string, unknown>;
    terms_snapshot?: Record<string, unknown>;
    dispute: {
        window_ends_at: string;
        route_url: string;
        [key: string]: unknown;
    };
    support?: Record<string, unknown>;
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
/**
 * Signed ownership proof for cancel/dispute: signed by the same agent
 * key (carried in the reference extension) and for the same approver
 * (requester) as the approval that produced the receipt. Unsigned or
 * wrong-key/wrong-requester cancel/dispute requests must be rejected.
 */
export interface ReceiptActionRequest {
    receipt_id: string;
    idempotency_key: string;
    action: "cancel" | "dispute";
    requester: {
        type: "user";
        pseudonymous_id: string;
        platform: string;
    };
    nonce: string;
    requested_at: string;
    reason?: string;
    description?: string;
    extensions: {
        "io.github.jingyao1991.merchant-agent-protocol.reference": {
            agent_signing_key: SigningKey;
        };
        [key: string]: unknown;
    };
    signature: Signature;
    [key: string]: unknown;
}
export type LifecycleEventType = "quote.issued" | "quote.expired" | "approval.recorded" | "execution.completed" | "payment.captured" | "receipt.issued" | "cancellation.completed" | "refund.issued" | "subscription.cancelled" | "business.grant_issued" | "business.grant_revoked" | "business.grant_cascade_completed" | "business.key_rotated" | "business.subscription_challenge" | "quote.expiring" | "receipt.status_changed" | "receipt.delayed" | "receipt.shipped" | "receipt.delivered" | "receipt.price_changed" | "receipt.modified" | "payment.failed" | "subscription.renewing" | "business.policy_changed" | (string & {});
export interface LifecycleEvent {
    event_id: string;
    event_type: LifecycleEventType;
    occurred_at: string;
    sequence: number;
    actor: {
        type: string;
        id: string;
        [key: string]: unknown;
    };
    subject: Record<string, unknown>;
    previous_event_hash: Hash | null;
    event_hash: Hash;
    payload: Record<string, unknown>;
    correlation_id?: string;
    /** Required: an unsigned event is not a Merchant Agent Protocol event (EVENTS §2). */
    signature: Signature;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface Status {
    receipt_id: string;
    status: string;
    outcome?: Record<string, unknown>;
    lifecycle_events?: LifecycleEvent[];
    [key: string]: unknown;
}
export type ErrorCategory = "validation" | "consent" | "payment" | "capacity" | "policy" | "transient" | "business_fault" | "agent_fault";
export interface MerchantAgentProtocolErrorObject {
    code: string;
    category: ErrorCategory;
    message: string;
    retryable: boolean;
    retry_after_seconds?: number;
    http_status?: number;
    field_errors?: Array<{
        field: string;
        issue: string;
    }>;
    details?: Record<string, unknown>;
    correlation_id?: string;
    occurred_at: string;
    documentation_url?: string;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
