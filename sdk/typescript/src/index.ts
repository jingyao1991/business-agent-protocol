// @merchant-agent-protocol/sdk — Merchant Agent Protocol Draft 0.1 client SDK.
// Zero runtime dependencies. Published as compiled dist/ for Node >= 18;
// in-repo source also runs directly on Node >= 22.6 (type stripping).
export {
  MerchantAgentProtocolClient,
  approvalPreview,
  formatMoney,
  isKeyUsableForDocument,
  simulatedPaymentAuthorization,
  keyPolicyViolation,
  moneyEqual,
  paymentPurposeForQuote,
  quoteTermsViolation,
} from "./client.ts";
export type {
  ApprovalPreview,
  ApproveOptions,
  MerchantAgentProtocolClientOptions,
  ExecuteOptions,
  PaymentAuthorizationInput,
  SignedDocumentKind,
} from "./client.ts";
export {
  canonical,
  canonicalize,
  capabilityHash,
  CAPABILITY_SEMANTIC_FIELDS,
  commitmentHash,
  decodeBase64UrlStrict,
  generateKeyPair,
  hashesEqual,
  sha256Hash,
  sign,
  signDocument,
  signingKey,
  verify,
  verifyDocument,
  verifyWithSigningKey,
} from "./crypto.ts";
export type { KeyPair, SigningAlgorithm } from "./crypto.ts";
export { MerchantAgentProtocolError, MerchantAgentProtocolVerificationError } from "./errors.ts";
export { DuplicateJsonKeyError, parseJsonStrict } from "./strict-json.ts";
export type {
  ActionType,
  Approval,
  ApprovalRequirement,
  Approver,
  MerchantAgentProtocolErrorObject,
  BusinessRef,
  Capability,
  ConformanceLevel,
  AttestationTier,
  DataField,
  Discovery,
  ErrorCategory,
  Grant,
  Hash,
  JsonValue,
  LifecycleEvent,
  LifecycleEventType,
  LineItem,
  Money,
  PaymentAuthorization,
  PaymentPurpose,
  Quote,
  Receipt,
  ReceiptActionRequest,
  RevocationReason,
  Signature,
  SigningKey,
  SigningKeyStatus,
  Status,
} from "./types.ts";
