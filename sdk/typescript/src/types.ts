// Core Business Agent Protocol object types (Draft 0.1).
// Field names and shapes mirror the normative JSON Schemas in ../../schemas/.
// These are compile-time types only; the SDK verifies signatures and hashes
// at runtime but does not perform full JSON-Schema validation.

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface Signature {
  algorithm: "Ed25519" | "ES256" | "RS256";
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
  algorithm: "Ed25519" | "ES256" | "RS256";
  /** base64url raw public key (for Ed25519: the 32 raw bytes, JWK `x`). */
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
export type ActionType =
  | "search" | "quote" | "reserve" | "order" | "pay" | "modify"
  | "cancel" | "support" | "subscribe" | "claim" | "return";
export type ApprovalRequirement = "none" | "user_approval" | "strong_approval";

export interface Discovery {
  bap_version: "0.1";
  protocol_versions: string[];
  business: BusinessRef;
  signing_keys: SigningKey[];
  endpoints: { capabilities: string; actions: string; [key: string]: string };
  supported_action_types: ActionType[];
  vertical_profiles?: string[];
  conformance_level: ConformanceLevel;
  policies: Record<string, unknown>;
  verification_claims?: Array<Record<string, unknown>>;
  human_fallback: { url: string; support_email?: string; [key: string]: unknown };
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
  data_required: DataField[];
  idempotency: { required: boolean; key_ttl_seconds?: number; [key: string]: unknown };
  rate_limits?: Record<string, unknown>;
  sla?: Record<string, unknown>;
  error_codes?: string[];
  vertical_profiles?: string[];
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Quote {
  quote_id: string;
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
    refund_policy?: string;
    terms_url?: string;
    [key: string]: unknown;
  };
  hold?: Record<string, unknown>;
  data_required: DataField[];
  payment: {
    required: boolean;
    methods: string[];
    amount_cap?: Money;
    timing?: string;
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

export interface PaymentAuthorization {
  authorization_id: string;
  method: string;
  provider: string;
  /** Token reference only. Raw credentials must never appear here. */
  token_reference: string;
  amount_cap: Money;
  commitment_hash: Hash;
  status: string;
  [key: string]: unknown;
}

export interface Approval {
  approval_id: string;
  quote_id: string;
  capability_id: string;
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
  payment_authorization?: PaymentAuthorization;
  signature: Signature;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Receipt {
  receipt_id: string;
  quote_id: string;
  approval_id: string;
  capability_id: string;
  business: BusinessRef;
  commitment_hash: Hash;
  status: "completed" | "partially_completed" | "failed" | "cancelled" | "refunded";
  executed_at: string;
  idempotency_key: string;
  outcome: { summary: string; details?: Record<string, unknown>; [key: string]: unknown };
  amount_charged: Money;
  line_items?: LineItem[];
  references?: Record<string, unknown>;
  terms_snapshot?: Record<string, unknown>;
  dispute: { window_ends_at: string; route_url: string; [key: string]: unknown };
  support?: Record<string, unknown>;
  signature: Signature;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export type LifecycleEventType =
  | "quote.issued" | "quote.expired" | "approval.recorded"
  | "execution.started" | "execution.completed" | "execution.failed"
  | "receipt.issued" | "modification.requested" | "modification.completed"
  | "cancellation.requested" | "cancellation.completed" | "refund.issued"
  | "dispute.opened" | "dispute.resolved" | "support.message";

export interface LifecycleEvent {
  event_id: string;
  event_type: LifecycleEventType;
  occurred_at: string;
  sequence: number;
  actor: { type: string; id: string; [key: string]: unknown };
  subject: Record<string, unknown>;
  previous_event_hash?: Hash | null;
  event_hash: Hash;
  payload: Record<string, unknown>;
  correlation_id?: string;
  signature?: Signature;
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

export type ErrorCategory =
  | "validation" | "consent" | "payment" | "capacity"
  | "policy" | "transient" | "business_fault" | "agent_fault";

export interface BapErrorObject {
  code: string;
  category: ErrorCategory;
  message: string;
  retryable: boolean;
  retry_after_seconds?: number;
  http_status?: number;
  field_errors?: Array<{ field: string; issue: string }>;
  details?: Record<string, unknown>;
  correlation_id?: string;
  occurred_at: string;
  documentation_url?: string;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}
