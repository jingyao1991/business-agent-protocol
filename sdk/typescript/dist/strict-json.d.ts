export declare class DuplicateJsonKeyError extends SyntaxError {
    readonly code = "merchant-agent-protocol.validation.duplicate_keys";
    readonly key: string;
    readonly path: string;
    constructor(key: string, path: string);
}
/**
 * Parse JSON text, rejecting duplicate object keys at any depth.
 * Returns exactly what JSON.parse returns for duplicate-free input.
 */
export declare function parseJsonStrict(text: string): unknown;
