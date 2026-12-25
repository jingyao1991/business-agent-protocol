import type { MerchantAgentProtocolErrorObject } from "./types.js";
/** A Merchant Agent Protocol error object returned by the business (schemas/error.schema.json). */
export declare class MerchantAgentProtocolError extends Error {
    readonly status: number;
    readonly body: MerchantAgentProtocolErrorObject | Record<string, unknown>;
    readonly code: string;
    readonly category: string;
    readonly retryable: boolean;
    constructor(status: number, body: Record<string, unknown>);
}
/**
 * A business document failed local verification: bad signature, mismatched
 * commitment hash, revoked/unknown signing key, or expired quote.
 * Never present such a document for approval or act on it.
 */
export declare class MerchantAgentProtocolVerificationError extends Error {
    constructor(message: string);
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
export declare class MerchantAgentProtocolVersionError extends MerchantAgentProtocolVerificationError {
    readonly code = "merchant-agent-protocol.validation.unsupported_version";
    /** Versions the business declared, as read from signed discovery. */
    readonly businessVersions: string[];
    /** Versions this client supports. */
    readonly supportedVersions: string[];
    constructor(message: string, businessVersions?: string[], supportedVersions?: string[]);
}
