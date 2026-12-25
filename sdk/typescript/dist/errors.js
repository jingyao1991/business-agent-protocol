/** A Merchant Agent Protocol error object returned by the business (schemas/error.schema.json). */
export class MerchantAgentProtocolError extends Error {
    status;
    body;
    code;
    category;
    retryable;
    constructor(status, body) {
        const message = typeof body.message === "string" ? body.message : `Merchant Agent Protocol request failed with HTTP ${status}`;
        super(message);
        this.name = "MerchantAgentProtocolError";
        this.status = status;
        this.body = body;
        this.code = typeof body.code === "string" ? body.code : "merchant-agent-protocol.transient.unknown";
        this.category = typeof body.category === "string" ? body.category : "transient";
        this.retryable = body.retryable === true;
    }
}
/**
 * A business document failed local verification: bad signature, mismatched
 * commitment hash, revoked/unknown signing key, or expired quote.
 * Never present such a document for approval or act on it.
 */
export class MerchantAgentProtocolVerificationError extends Error {
    constructor(message) {
        super(message);
        this.name = "MerchantAgentProtocolVerificationError";
    }
}
/**
 * Version negotiation failed (cycle 21): the business's signed discovery
 * `protocol_versions` and this client's supported versions have no
 * mutual entry, the discovery version declaration is malformed, or the
 * business answered in a different version than the one negotiated.
 * The client refuses rather than silently downgrading or guessing
 * semantics (spec/MUST-IGNORE-AND-VERSIONING.md §4,
 * spec/TRANSPORT-BINDING.md §3). `code` is the wire taxonomy code a
 * business would send for the same refusal.
 */
export class MerchantAgentProtocolVersionError extends MerchantAgentProtocolVerificationError {
    code = "merchant-agent-protocol.validation.unsupported_version";
    /** Versions the business declared, as read from signed discovery. */
    businessVersions;
    /** Versions this client supports. */
    supportedVersions;
    constructor(message, businessVersions = [], supportedVersions = []) {
        super(message);
        this.name = "MerchantAgentProtocolVersionError";
        this.businessVersions = businessVersions;
        this.supportedVersions = supportedVersions;
    }
}
