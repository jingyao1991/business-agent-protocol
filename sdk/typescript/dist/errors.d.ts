import type { MerchantAgentProtocolErrorObject } from "./types.ts";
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
