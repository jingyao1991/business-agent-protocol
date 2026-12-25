// @merchant-agent-protocol/sdk — Merchant Agent Protocol Draft 0.1 client SDK.
// Zero runtime dependencies. Published as compiled dist/ for Node >= 18;
// in-repo source also runs directly on Node >= 22.6 (type stripping).
export { MerchantAgentProtocolClient, SUPPORTED_PROTOCOL_VERSIONS, PROTOCOL_VERSION_HEADER, negotiateProtocolVersion, approvalPreview, buildGrantRequest, buildSubscriptionRequest, formatMoney, isKeyUsableForDocument, simulatedPaymentAuthorization, keyPolicyViolation, moneyEqual, paymentPurposeForQuote, quoteTermsViolation, sanitizeApprovalText, } from "./client.js";
export { canonical, canonicalize, capabilityHash, CAPABILITY_SEMANTIC_FIELDS, commitmentHash, decodeBase64UrlStrict, generateKeyPair, hashesEqual, sha256Hash, sign, signDocument, signingKey, verify, verifyDocument, verifyWithSigningKey, } from "./crypto.js";
export { MerchantAgentProtocolError, MerchantAgentProtocolVerificationError, MerchantAgentProtocolVersionError, } from "./errors.js";
export { DuplicateJsonKeyError, parseJsonStrict } from "./strict-json.js";
