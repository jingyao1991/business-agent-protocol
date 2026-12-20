// @business-agent-protocol/sdk — Business Agent Protocol Draft 0.1 client SDK.
// Zero dependencies. Node >= 22.6 (native TypeScript type stripping).
export { BapClient, isKeyUsableForDocument, keyPolicyViolation } from "./client.ts";
export type { ApproveOptions, BapClientOptions, ExecuteOptions, SignedDocumentKind } from "./client.ts";
export {
  canonical,
  canonicalize,
  commitmentHash,
  generateKeyPair,
  hashesEqual,
  sha256Hash,
  sign,
  signDocument,
  signingKey,
  verify,
  verifyDocument,
} from "./crypto.ts";
export type { KeyPair } from "./crypto.ts";
export { BapError, BapVerificationError } from "./errors.ts";
export type {
  ActionType,
  Approval,
  ApprovalRequirement,
  Approver,
  BapErrorObject,
  BusinessRef,
  Capability,
  ConformanceLevel,
  DataField,
  Discovery,
  ErrorCategory,
  Hash,
  JsonValue,
  LifecycleEvent,
  LifecycleEventType,
  LineItem,
  Money,
  PaymentAuthorization,
  Quote,
  Receipt,
  RevocationReason,
  Signature,
  SigningKey,
  SigningKeyStatus,
  Status,
} from "./types.ts";
